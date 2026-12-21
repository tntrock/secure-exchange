package httpapi

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
)

// A recipient with an open session loses a removed file and gains the new one at once; the change is audited.
func TestUpdateShareReachesRecipients(t *testing.T) {
	e := newEnv(t)
	a := e.user(t, "a@x.com")
	old, repl := e.putFile(t, a.ID, "old.txt", []byte("old")), e.putFile(t, a.ID, "new.txt", []byte("new"))
	e.login(t, "a@x.com", pw)
	sid, tok := e.recipShareWM(t, true, false, []uuid.UUID{old}, "r@y.com")
	e.recipVerify(t, tok, "r@y.com")
	content := func(f uuid.UUID) int {
		resp, _ := e.get(t, "/api/s/"+tok+"/files/"+f.String()+"/content")
		return resp.StatusCode
	}
	if content(old) != 200 || content(repl) != 404 {
		t.Fatal("before", content(old), content(repl))
	}
	exp := time.Now().Add(72 * time.Hour).UTC().Format(time.RFC3339)
	body := map[string]any{"file_ids": []uuid.UUID{repl}, "expires_at": exp, "max_views": 9}
	if resp, b := e.do(t, "PUT", "/api/shares/"+sid, body); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode, string(b))
	}
	if content(old) != 404 || content(repl) != 200 {
		t.Fatal("after", content(old), content(repl))
	}
	ev := e.auditOne(t, audit.ActShareUpdate)
	if ev.TargetID != sid || ev.Detail["expires_at"] != exp || ev.Detail["max_views"] != float64(9) ||
		len(ev.Detail["files_added"].([]any)) != 1 || len(ev.Detail["files_removed"].([]any)) != 1 {
		t.Fatalf("%+v", ev)
	}
	// saving without a change is fine and not audited again (auditOne fails on two)
	if resp, _ := e.do(t, "PUT", "/api/shares/"+sid, body); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	e.auditOne(t, audit.ActShareUpdate)
}

func TestUpdateShareErrors(t *testing.T) {
	e := newEnv(t)
	a := e.user(t, "a@x.com")
	e.user(t, "b@x.com")
	f := e.putFile(t, a.ID, "x.txt", []byte("x"))
	e.login(t, "a@x.com", pw)
	sid, _ := e.recipShareWM(t, true, false, []uuid.UUID{f}, "r@y.com")
	exp := time.Now().Add(72 * time.Hour)
	ok := map[string]any{"file_ids": []uuid.UUID{f}, "expires_at": exp, "max_views": nil}
	put := func(id string, body any) int {
		resp, _ := e.do(t, http.MethodPut, "/api/shares/"+id, body)
		return resp.StatusCode
	}
	if c := put(sid, map[string]any{"file_ids": []uuid.UUID{f}, "expires_at": exp}); c != 422 {
		t.Error("missing max_views:", c)
	}
	if c := put(sid, map[string]any{"file_ids": []uuid.UUID{f}, "expires_at": exp, "max_views": "x"}); c != 422 {
		t.Error("bad max_views:", c)
	}
	if c := put(sid, map[string]any{"file_ids": []uuid.UUID{}, "expires_at": exp, "max_views": nil}); c != 422 {
		t.Error("no files:", c)
	}
	if c := put("nope", ok); c != 404 {
		t.Error("bad id:", c)
	}
	if c := put(sid, "x"); c != 400 {
		t.Error("bad body:", c)
	}
	if resp, _ := e.do(t, "POST", "/api/shares/"+sid+"/revoke", nil); resp.StatusCode != 204 {
		t.Fatal(resp.StatusCode)
	}
	if c := put(sid, ok); c != 409 {
		t.Error("revoked:", c)
	}
	e.login(t, "b@x.com", pw)
	if c := put(sid, ok); c != 404 {
		t.Error("someone else's share:", c)
	}
}

// Under the block policy a file that cannot be marked may not be slipped into a watermarked download share.
func TestUpdateShareUnmarkable(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Mark.Policy = "block" })
	a := e.user(t, "a@x.com")
	_, page := testPage()
	img := e.putFile(t, a.ID, "ok.png", page)
	bad := e.putFile(t, a.ID, "raw.bin", []byte("\x00\x01"))
	e.login(t, "a@x.com", pw)
	sid, _ := e.recipShareWM(t, true, true, []uuid.UUID{img}, "r@y.com")
	resp, b := e.do(t, "PUT", "/api/shares/"+sid, map[string]any{"file_ids": []uuid.UUID{img, bad}, "expires_at": time.Now().Add(72 * time.Hour), "max_views": nil})
	if resp.StatusCode != 422 {
		t.Fatal(resp.StatusCode, string(b))
	}
}
