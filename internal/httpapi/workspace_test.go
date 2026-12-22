package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/mark"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/workspace"
)

// spaceEnv has a space of ann's with bob (member) and the vendor (member) in it, and one image in it.
func spaceEnv(t *testing.T, mods ...func(*Deps)) (e *env, base string, file uuid.UUID, vendorTOTP string) {
	e = newEnv(t, mods...)
	ann, bob := e.user(t, "ann@x.com"), e.user(t, "bob@x.com")
	vendorTOTP = e.mkVendor(t, "ven@acme.com")
	e.setRules(t, func(r *rules.Rules) { r.Workspaces = "staff" })
	e.loginAs(t, "ann@x.com", "")
	resp, b := e.do(t, "POST", "/api/workspaces", map[string]any{"name": "Bridge", "allow_download": true, "watermark": true, "expires_at": time.Now().Add(48 * time.Hour)})
	var c struct{ ID uuid.UUID }
	if json.Unmarshal(b, &c) != nil || resp.StatusCode != 201 {
		t.Fatal(resp.StatusCode, string(b))
	}
	base = "/api/workspaces/" + c.ID.String()
	for _, m := range []string{"bob@x.com", "ven@acme.com"} {
		wantStatus(t, e, "POST", base+"/members", map[string]string{"email": m, "role": "member"}, 204, "")
	}
	_, page := testPage()
	file = e.putFile(t, ann.ID, "plan.png", page)
	e.toSpace(t, file, c.ID, bob.ID)
	return e, base, file, vendorTOTP
}

func (e *env) toSpace(t *testing.T, file, space, by uuid.UUID) {
	t.Helper()
	if _, err := e.pool.Exec(context.Background(), `UPDATE files SET workspace_id = $2, uploaded_by = $3 WHERE id = $1`, file, space, by); err != nil {
		t.Fatal(err)
	}
}

func TestWorkspaceAccess(t *testing.T) {
	e, base, file, secret := spaceEnv(t)
	e.user(t, "eve@x.com")
	content := base + "/files/" + file.String() + "/content"
	e.loginAs(t, "bob@x.com", "")
	wantStatus(t, e, "GET", content, nil, 200, "")
	e.loginAs(t, "ven@acme.com", secret)
	wantStatus(t, e, "GET", content, nil, 200, "")
	ev := e.auditActions(t, audit.ActDownload)
	if len(ev) != 2 || ev[0].Event.ActorType == ev[1].Event.ActorType || ev[0].Event.Detail["workspace_id"] != strings.TrimPrefix(base, "/api/workspaces/") {
		t.Fatalf("%+v", ev)
	}
	for _, x := range ev { // the code on a leaked copy leads to the member
		code := x.Event.Detail["trace_code"].(string)
		hits, err := mark.ByCode(context.Background(), e.pool, code)
		want, method := "bob@x.com", mark.ImageInvisible // nothing to see on a colleague's copy
		if x.Event.ActorType == "vendor" {
			want, method = "ven@acme.com", mark.ImageVisible
		}
		if x.Event.Detail["mark"] != string(method) {
			t.Fatalf("%+v", x.Event)
		}
		if err != nil || len(hits) != 1 || hits[0].RecipientEmail != want || hits[0].WorkspaceID == nil || hits[0].ShareID != nil {
			t.Fatalf("%+v %v", hits, err)
		}
	}
	wantStatus(t, e, "GET", base+"/files/"+file.String()+"/preview", nil, 200, "")
	_, b := e.get(t, base)
	if s := string(b); strings.Contains(s, "@") || !strings.Contains(s, `"can_manage":false`) {
		t.Fatal(s)
	}
	_, b = e.get(t, "/api/workspaces")
	if s := string(b); !strings.Contains(s, "Bridge") || !strings.Contains(s, `"can_create":false`) || strings.Contains(s, "max_days") {
		t.Fatal(s)
	}
	wantStatus(t, e, "POST", "/api/workspaces", map[string]any{"name": "x"}, 403, "")
	wantStatus(t, e, "PUT", base, map[string]any{"name": "x", "expires_at": time.Now().Add(48 * time.Hour)}, 403, "")
	wantStatus(t, e, "POST", base+"/end", nil, 403, "")
	wantStatus(t, e, "POST", base+"/members", map[string]string{"email": "eve@x.com", "role": "viewer"}, 403, "")
	wantStatus(t, e, "DELETE", base+"/files/"+file.String(), nil, 403, "")

	// the site rules for people outside hold on the shared paths too
	e.setRules(t, func(r *rules.Rules) { r.ForbidDownload = true })
	wantStatus(t, e, "GET", content, nil, 403, `{"error":"view_only"}`+"\n")
	e.setRules(t, func(r *rules.Rules) { r.DomainBlock = []string{"acme.com"} })
	wantStatus(t, e, "GET", base, nil, 403, `{"error":"domain_blocked"}`+"\n")
	wantStatus(t, e, "GET", "/api/workspaces", nil, 200, "")
	e.setRules(t, func(r *rules.Rules) {
		r.DomainBlock = nil
		r.ExternalIPAllow = []netip.Prefix{netip.MustParsePrefix("9.9.9.9/32")}
	})
	wantStatus(t, e, "GET", "/api/workspaces", nil, 403, `{"error":"ip_denied"}`+"\n")
	wantStatus(t, e, "GET", content, nil, 403, `{"error":"ip_denied"}`+"\n")
	e.setRules(t, func(r *rules.Rules) { r.ExternalIPAllow = nil })

	// taking somebody out works on their next request
	var ven string
	if err := e.pool.QueryRow(context.Background(), `SELECT id::text FROM users WHERE email = 'ven@acme.com'`).Scan(&ven); err != nil {
		t.Fatal(err)
	}
	vendor := e.c.Jar
	e.loginAs(t, "ann@x.com", "")
	wantStatus(t, e, "PUT", base, map[string]any{"name": "Bridge 2", "allow_download": true, "expires_at": time.Now().Add(48 * time.Hour)}, 204, "")
	wantStatus(t, e, "DELETE", base+"/members/"+ven, nil, 204, "")
	wantStatus(t, e, "DELETE", base+"/members/"+ven, nil, 404, "")
	wantStatus(t, e, "DELETE", base+"/members/x", nil, 404, "")
	e.c.Jar = vendor
	wantStatus(t, e, "GET", content, nil, 404, "")
	for _, a := range []string{audit.ActWorkspaceCreate, audit.ActWorkspaceUpdate, audit.ActWorkspaceMemberRemove} {
		if ev := e.auditActions(t, a); len(ev) != 1 {
			t.Fatal(a, len(ev))
		}
	}
}

// Every route of a space refuses somebody who is not in it, an administrator included, and lets a member through.
func TestWorkspaceRoutesNeedMembership(t *testing.T) {
	e, base, file, _ := spaceEnv(t)
	e.admin(t)
	src := ""
	for _, f := range []string{"server.go", "preview_handlers.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src += string(b)
	}
	e.loginAs(t, "adm@x.com", "")
	n := 0
	for _, m := range regexp.MustCompile(`mux\.Handle\("(?:([A-Z]+) )?(/api/workspaces/\{ws\}[^"]*)", (.*)`).FindAllStringSubmatch(src, -1) {
		n++
		if !strings.Contains(m[3], "s.requireMember(") {
			t.Error(m[2], "does not go through requireMember")
		}
		method := m[1]
		if method == "" {
			method = "POST"
		}
		p := strings.NewReplacer("/api/workspaces/{ws}", base, "{fid}", file.String(), "{user}", uuid.NewString()).Replace(m[2])
		if resp, b := e.do(t, method, p, map[string]any{}); resp.StatusCode != 404 {
			t.Error(method, m[2], resp.StatusCode, string(b))
		}
	}
	if n < 12 {
		t.Fatal("only", n, "routes found")
	}
	for _, p := range []string{"/preview", "/preview/pages/0", "/preview/video.m3u8", "/preview/segments/0.ts"} {
		wantStatus(t, e, "GET", base+"/files/"+file.String()+p, nil, 404, "")
	}
	wantStatus(t, e, "GET", "/api/workspaces/nonsense", nil, 404, "")
}

// Files in a space belong to its owner on paper only: none of the owner's own routes may reach them, or they
// would leave the space by the back door.
func TestWorkspaceFilesAreNotTheOwnersOwn(t *testing.T) {
	e, base, file, _ := spaceEnv(t)
	e.loginAs(t, "ann@x.com", "")
	var ann uuid.UUID
	if err := e.pool.QueryRow(context.Background(), `SELECT id FROM users WHERE email = 'ann@x.com'`).Scan(&ann); err != nil {
		t.Fatal(err)
	}
	own := e.putFile(t, ann, "own.txt", []byte("own"))
	if _, b := e.get(t, "/api/files"); strings.Contains(string(b), file.String()) || !strings.Contains(string(b), own.String()) {
		t.Fatal(string(b))
	}
	f := "/api/files/" + file.String()
	for _, p := range []string{"/content", "/versions", "/preview", "/preview/pages/0"} {
		wantStatus(t, e, "GET", f+p, nil, 404, "")
	}
	wantStatus(t, e, "DELETE", f, nil, 404, "")
	wantStatus(t, e, "POST", f+"/replace", map[string]any{"with": own}, 404, "")
	wantStatus(t, e, "POST", "/api/files/"+own.String()+"/replace", map[string]any{"with": file}, 404, "")
	if resp, b := e.do(t, "POST", "/api/shares", map[string]any{"file_ids": []uuid.UUID{file}, "emails": []string{"r@y.com"}, "allow_download": true, "expires_at": time.Now().Add(24 * time.Hour)}); resp.StatusCode != 422 {
		t.Fatal(resp.StatusCode, string(b))
	}
	// and the other way round
	wantStatus(t, e, "GET", base+"/files/"+own.String()+"/content", nil, 404, "")
	wantStatus(t, e, "POST", base+"/files/"+file.String()+"/replace", map[string]any{"with": own}, 403, "")
	wantStatus(t, e, "DELETE", base+"/files/"+own.String(), nil, 404, "")
}

func TestWorkspaceFiles(t *testing.T) {
	e, base, file, secret := spaceEnv(t)
	space := uuid.MustParse(strings.TrimPrefix(base, "/api/workspaces/"))
	var ann, bob, ven uuid.UUID
	if err := e.pool.QueryRow(context.Background(), `SELECT (SELECT id FROM users WHERE email='ann@x.com'), (SELECT id FROM users WHERE email='bob@x.com'), (SELECT id FROM users WHERE email='ven@acme.com')`).Scan(&ann, &bob, &ven); err != nil {
		t.Fatal(err)
	}
	next := e.putFile(t, ann, "plan2.png", []byte("two"))
	e.toSpace(t, next, space, ven)
	e.loginAs(t, "ven@acme.com", secret)
	fp := base + "/files/" + file.String()
	wantStatus(t, e, "PUT", fp+"/tags", map[string]any{"tags": []string{"draft"}}, 200, `{"tags":["draft"]}`+"\n")
	wantStatus(t, e, "PUT", fp+"/tags", map[string]any{"tags": []string{strings.Repeat("x", 50)}}, 422, "")
	wantStatus(t, e, "POST", fp+"/replace", map[string]any{"with": next}, 200, `{"shares":0,"version":2}`+"\n")
	wantStatus(t, e, "POST", fp+"/replace", map[string]any{"with": next}, 409, "")
	wantStatus(t, e, "POST", base+"/files/"+next.String()+"/replace", map[string]any{"with": next}, 422, "")
	if _, b := e.get(t, base+"/files"); strings.Contains(string(b), file.String()) || !strings.Contains(string(b), `"versions":2`) {
		t.Fatal(string(b))
	}
	if _, b := e.get(t, base+"/files/"+next.String()+"/versions"); !strings.Contains(string(b), file.String()) {
		t.Fatal(string(b))
	}
	vendor := e.c.Jar
	e.loginAs(t, "ann@x.com", "")
	wantStatus(t, e, "POST", base+"/members", map[string]string{"email": "bob@x.com", "role": "viewer"}, 204, "")
	wantStatus(t, e, "POST", base+"/members", map[string]string{"email": "no@x.com", "role": "viewer"}, 422, "")
	e.loginAs(t, "bob@x.com", "")
	wantStatus(t, e, "GET", fp+"/content", nil, 404, "") // viewers do not reach earlier versions
	wantStatus(t, e, "GET", base+"/files/"+next.String()+"/versions", nil, 403, "")
	wantStatus(t, e, "POST", base+"/uploads/", nil, 403, "")
	e.loginAs(t, "ann@x.com", "")
	wantStatus(t, e, "DELETE", base+"/files/"+next.String(), nil, 204, "")
	if ev := e.auditActions(t, audit.ActDelete); len(ev) != 2 {
		t.Fatal(len(ev))
	}
	wantStatus(t, e, "POST", base+"/end", nil, 204, "")
	wantStatus(t, e, "POST", base+"/uploads/", nil, 403, "")
	e.c.Jar = vendor
	wantStatus(t, e, "GET", base, nil, 410, "")
}

func TestWorkspaceUploadCarriesAccess(t *testing.T) {
	var got *workspace.Access
	e, base, _, _ := spaceEnv(t, func(d *Deps) {
		d.Uploads = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = workspace.AccessFrom(r.Context())
			_, _ = io.WriteString(w, "ok")
		})
	})
	e.loginAs(t, "bob@x.com", "")
	wantStatus(t, e, "POST", base+"/uploads/", nil, 200, "ok")
	if got == nil || got.User.Email != "bob@x.com" || got.Role != "member" {
		t.Fatalf("%+v", got)
	}
}

func TestWorkspaceLifecycle(t *testing.T) {
	e, base, file, secret := spaceEnv(t)
	e.admin(t)
	id := strings.TrimPrefix(base, "/api/workspaces/")
	wantStatus(t, e, "GET", "/api/admin/workspaces", nil, 403, "")
	wantStatus(t, e, "PUT", base+"/notify", map[string]bool{"on": false}, 204, "")
	if _, b := e.get(t, base); !strings.Contains(string(b), `"notify":false`) {
		t.Fatal(string(b))
	}
	wantStatus(t, e, "DELETE", base, nil, 403, "") // only once it has ended
	ann := e.c.Jar

	// an administrator is no member, but sees that it exists, finds it after a leak and can end it
	e.loginAs(t, "adm@x.com", "")
	_, b := e.get(t, "/api/admin/workspaces")
	var all []workspace.Overview
	if json.Unmarshal(b, &all) != nil || len(all) != 1 || all[0].Name != "Bridge" || all[0].Staff != 2 || all[0].Vendors != 1 || all[0].Files != 1 || all[0].Owner != "ann@x.com" || all[0].Ended {
		t.Fatal(string(b))
	}
	for _, m := range []string{"VEN@acme.com", "ann@x.com"} { // the owner stays
		wantStatus(t, e, "POST", "/api/admin/incident/contain", map[string]any{"email": m}, 204, "")
	}
	if ev := e.auditActions(t, audit.ActWorkspaceMemberRemove); len(ev) != 1 || ev[0].Event.TargetID != id {
		t.Fatalf("%+v", ev)
	}
	for range 2 {
		wantStatus(t, e, "POST", "/api/admin/incident/contain", map[string]any{"workspaces": []string{id, uuid.NewString()}}, 204, "")
		wantStatus(t, e, "POST", "/api/admin/workspaces/"+id+"/end", nil, 204, "")
	}
	wantStatus(t, e, "POST", "/api/admin/workspaces/x/end", nil, 404, "")
	if ev := e.auditActions(t, audit.ActWorkspaceEnd); len(ev) != 1 || ev[0].Event.Detail["incident"] != true {
		t.Fatalf("%+v", ev)
	}
	e.loginAs(t, "ven@acme.com", secret)
	wantStatus(t, e, "GET", base, nil, 404, "")

	e.c.Jar = ann
	wantStatus(t, e, "GET", base+"/files/"+file.String()+"/content", nil, 200, "")
	wantStatus(t, e, "DELETE", base, nil, 204, "")
	wantStatus(t, e, "GET", base, nil, 404, "")
	var gone bool
	if err := e.pool.QueryRow(context.Background(), `SELECT deleted_at IS NOT NULL FROM files WHERE id = $1`, file).Scan(&gone); err != nil || !gone {
		t.Fatal(gone, err)
	}
	if ev := e.auditActions(t, audit.ActWorkspaceDelete); len(ev) != 1 || ev[0].Event.Detail["name"] != "Bridge" {
		t.Fatalf("%+v", ev)
	}
}

// A database that fails answers 500 everywhere: nothing is let through, and nothing looks like a success.
func TestWorkspaceDatabaseFailure(t *testing.T) {
	e, base, _, _ := spaceEnv(t)
	e.admin(t)
	id := strings.TrimPrefix(base, "/api/workspaces/")
	breaks := func(sql, undo string, calls ...[]any) {
		t.Helper()
		if _, err := e.pool.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
		for _, c := range calls {
			var body any
			if len(c) > 2 {
				body = c[2]
			}
			if resp, b := e.do(t, c[0].(string), c[1].(string), body); resp.StatusCode != 500 {
				t.Errorf("%s: %s %s: %d %s", sql, c[0], c[1], resp.StatusCode, b)
			}
		}
		if _, err := e.pool.Exec(context.Background(), undo); err != nil {
			t.Fatal(err)
		}
	}
	breaks(`ALTER TABLE vendor_orgs RENAME TO x`, `ALTER TABLE x RENAME TO vendor_orgs`, []any{"GET", base}, []any{"GET", base + "/files"})
	breaks(`ALTER TABLE workspace_members RENAME digest_to TO x`, `ALTER TABLE workspace_members RENAME x TO digest_to`, []any{"PUT", base + "/notify", map[string]bool{"on": true}})
	breaks(`ALTER TABLE workspace_members RENAME TO x`, `ALTER TABLE x RENAME TO workspace_members`, []any{"GET", "/api/workspaces"}, []any{"GET", base},
		[]any{"POST", "/api/workspaces", map[string]any{"name": "New", "expires_at": time.Now().Add(48 * time.Hour)}})
	wantStatus(t, e, "PUT", base+"/notify", "no object", 400, "")
	wantStatus(t, e, "POST", "/api/workspaces", "no object", 400, "")
	e.loginAs(t, "adm@x.com", "")
	breaks(`ALTER TABLE workspaces RENAME TO x`, `ALTER TABLE x RENAME TO workspaces`, []any{"GET", "/api/admin/workspaces"}, []any{"POST", "/api/admin/workspaces/" + id + "/end"},
		[]any{"POST", "/api/admin/incident/contain", map[string]any{"workspaces": []string{id}}}, []any{"POST", "/api/admin/incident/contain", map[string]any{"email": "ven@acme.com"}},
		[]any{"POST", "/api/admin/incident", map[string]string{"ip": "1.2.3.4"}})
}
