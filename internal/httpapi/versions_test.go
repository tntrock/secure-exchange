package httpapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/incident"
)

func TestFileVersions(t *testing.T) {
	e := newEnv(t)
	e.admin(t)
	ann := e.user(t, "ann@x.com")
	e.user(t, "bob@x.com")
	v1, v2 := e.putFile(t, ann.ID, "plan.txt", []byte("one")), e.putFile(t, ann.ID, "plan-new.txt", []byte("two"))
	e.loginAs(t, "ann@x.com", "")
	share, tok := e.recipShare(t, true, []uuid.UUID{v1}, "r@y.com")
	owner := e.c.Jar
	e.recipVerify(t, tok, "r@y.com")
	shared := func() string {
		t.Helper()
		_, b := e.get(t, "/api/s/"+tok+"/files")
		var l struct{ Files []struct{ ID string } }
		if json.Unmarshal(b, &l) != nil || len(l.Files) != 1 {
			t.Fatal(string(b))
		}
		return l.Files[0].ID
	}
	wantStatus(t, e, "GET", "/api/s/"+tok+"/files/"+v1.String()+"/content", nil, 200, "one")

	replace := "/api/files/" + v1.String() + "/replace"
	wantStatus(t, e, "POST", replace, map[string]any{"with": v2}, 200, `{"shares":1,"version":2}`+"\n")
	wantStatus(t, e, "POST", replace, map[string]any{"with": v2}, 409, `{"error":"not_current"}`+"\n")
	if shared() != v2.String() {
		t.Fatal("the link still has the old version")
	}
	wantStatus(t, e, "GET", "/api/s/"+tok+"/files/"+v2.String()+"/content", nil, 200, "two")
	wantStatus(t, e, "GET", "/api/s/"+tok+"/files/"+v1.String()+"/content", nil, 404, "")
	wantStatus(t, e, "GET", "/api/files/"+v1.String()+"/content", nil, 200, "one") // still there for the owner

	_, b := e.get(t, "/api/files")
	var files []struct {
		ID                string
		Version, Versions int
	}
	if json.Unmarshal(b, &files) != nil || len(files) != 1 || files[0].ID != v2.String() || files[0].Version != 2 || files[0].Versions != 2 {
		t.Fatal(string(b))
	}
	_, b = e.get(t, "/api/files/"+v2.String()+"/versions")
	var vs []struct {
		ID      string
		Version int
		Current bool
	}
	if json.Unmarshal(b, &vs) != nil || len(vs) != 2 || vs[0].ID != v2.String() || !vs[0].Current || vs[1].Current {
		t.Fatal(string(b))
	}
	if ev := e.auditActions(t, audit.ActFileReplace); len(ev) != 1 || ev[0].Event.TargetID != v1.String() {
		t.Fatalf("%+v", ev)
	}
	if _, b = e.get(t, "/api/shares/"+share+"/audit"); !strings.Contains(string(b), "new_version") {
		t.Fatal(string(b))
	}

	e.loginAs(t, "bob@x.com", "")
	wantStatus(t, e, "GET", "/api/files/"+v2.String()+"/versions", nil, 404, "")
	wantStatus(t, e, "POST", "/api/files/"+v2.String()+"/replace", map[string]any{"with": v1}, 404, "")
	e.loginAs(t, "adm@x.com", "")
	if r := e.incident(t, incident.Query{File: v1.String()}); len(r.Shares) != 1 { // who got the old version is still known
		t.Fatalf("%+v", r)
	}

	// deleting an earlier version leaves the rest; deleting the current one takes everything
	e.c.Jar = owner
	v3 := e.putFile(t, ann.ID, "plan3.txt", []byte("three"))
	wantStatus(t, e, "POST", "/api/files/"+v2.String()+"/replace", map[string]any{"with": v3}, 200, "")
	wantStatus(t, e, "DELETE", "/api/files/"+v1.String(), nil, 204, "")
	wantStatus(t, e, "GET", "/api/files/"+v2.String()+"/content", nil, 200, "two")
	wantStatus(t, e, "DELETE", "/api/files/"+v3.String(), nil, 204, "")
	var left int
	if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM files WHERE deleted_at IS NULL`).Scan(&left); err != nil || left != 0 {
		t.Fatal(left, err)
	}
	if ev := e.auditActions(t, audit.ActDelete); len(ev) != 3 {
		t.Fatal(len(ev))
	}
}

func TestReplaceKeepsMarkPolicy(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Mark.Policy = "block" })
	ann := e.user(t, "ann@x.com")
	_, page := testPage()
	png, zip := e.putFile(t, ann.ID, "a.png", page), e.putFile(t, ann.ID, "a.zip", []byte("PK"))
	e.loginAs(t, "ann@x.com", "")
	path, body := "/api/files/"+png.String()+"/replace", map[string]any{"with": zip}
	share, _ := e.recipShareWM(t, true, true, []uuid.UUID{png}, "r@y.com")
	if resp, b := e.do(t, "POST", path, body); resp.StatusCode != 422 || !strings.Contains(string(b), "unmarkable") {
		t.Fatal(resp.StatusCode, string(b))
	}
	wantStatus(t, e, "POST", "/api/shares/"+share+"/revoke", nil, 204, "")
	wantStatus(t, e, "POST", path, body, 200, "") // no live share needs the mark any more
}

func TestVersionsDatabaseFailure(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Mark.Policy = "block" })
	ann := e.user(t, "ann@x.com")
	f, g := e.putFile(t, ann.ID, "a.txt", []byte("a")), e.putFile(t, ann.ID, "b.txt", []byte("b"))
	e.loginAs(t, "ann@x.com", "")
	exec := func(sql string) {
		t.Helper()
		if _, err := e.pool.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
	}
	p := "/api/files/" + f.String()
	wantStatus(t, e, "GET", "/api/files/x/versions", nil, 404, "")
	wantStatus(t, e, "POST", "/api/files/x/replace", nil, 404, "")
	wantStatus(t, e, "POST", p+"/replace", "nonsense", 400, "")
	exec(`ALTER TABLE files RENAME COLUMN superseded_at TO gone`)
	wantStatus(t, e, "GET", p+"/versions", nil, 500, "")
	wantStatus(t, e, "POST", p+"/replace", map[string]any{"with": g}, 500, "")
	wantStatus(t, e, "DELETE", p, nil, 500, "")
	exec(`ALTER TABLE share_files RENAME TO gone`)
	wantStatus(t, e, "POST", p+"/replace", map[string]any{"with": g}, 500, "")
}
