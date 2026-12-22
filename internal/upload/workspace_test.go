package upload

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/workspace"
)

func TestSpaceUpload(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	ven := e.vendor("ven", "a")
	exec(`UPDATE site_rules SET workspaces = 'staff', upload_exts = '{pdf}', upload_max_bytes = 100`)
	spaces := workspace.New(e.pool, mail.NewOutbox(e.pool, e.keys, &mail.Recorder{}), rules.New(e.pool, 1<<40), "https://x")
	id, err := spaces.Create(ctx, e.users["a"], workspace.Input{Name: "w", ExpiresAt: time.Now().Add(48 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO workspace_members VALUES ($1,$2,'member'), ($1,$3,'member')`, id, e.users["b"].ID, ven.ID)
	base := "/api/workspaces/" + id.String() + "/uploads/"
	// as httpapi does: the member's access goes along in the context
	send := func(user, method, path string, body []byte, hdr ...string) *httptest.ResponseRecorder {
		t.Helper()
		a, err := spaces.Open(ctx, e.users[user], id)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Tus-Resumable", "1.0.0")
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r.WithContext(workspace.WithAccess(auth.WithUser(ctx, e.users[user]), a)))
		return w
	}
	create := func(user, name, size string) *httptest.ResponseRecorder {
		t.Helper()
		return send(user, "POST", base, nil, "Upload-Length", size, "Upload-Metadata", "filename "+base64.StdEncoding.EncodeToString([]byte(name)))
	}
	for _, c := range []struct{ user, name, size, want string }{{"ven", "x.exe", "5", "ext_not_allowed"}, {"ven", "x.pdf", "101", "file_too_large"}} {
		if w := create(c.user, c.name, c.size); w.Code != 403 || w.Body.String() != c.want {
			t.Fatal(c, w.Code, w.Body.String())
		}
	}
	for _, user := range []string{"b", "ven"} { // staff are not bound by the rules for uploads from outside
		name := map[string]string{"b": "x.exe", "ven": "x.pdf"}[user]
		w := create(user, name, "5")
		loc := w.Header().Get("Location")
		if w.Code != http.StatusCreated || !strings.HasPrefix(loc, base) {
			t.Fatal(w.Code, w.Body.String())
		}
		file := strings.TrimPrefix(loc, base)
		other := map[string]string{"b": "ven", "ven": "b"}[user]
		if w := send(other, "HEAD", loc, nil); w.Code != 404 { // another member's upload
			t.Fatal(w.Code)
		}
		if resp := e.head("a", "/api/uploads/"+file); resp.StatusCode != 404 { // nor is it the owner's own
			t.Fatal(resp.StatusCode)
		}
		if w := send(user, "PATCH", loc, []byte("hello"), "Upload-Offset", "0", "Content-Type", "application/offset+octet-stream"); w.Code != 204 || w.Header().Get("X-SX-File-ID") != file {
			t.Fatal(w.Code, w.Body.String())
		}
		var owner, by, space uuid.UUID
		var vendor *uuid.UUID
		var scan string
		if err := e.pool.QueryRow(ctx, `SELECT owner_id, uploaded_by, workspace_id, vendor_id, scan_status FROM files WHERE id = $1`, file).Scan(&owner, &by, &space, &vendor, &scan); err != nil {
			t.Fatal(err)
		}
		if owner != e.users["a"].ID || by != e.users[user].ID || space != id || vendor != nil || scan != "pending" {
			t.Fatal(owner, by, space, vendor, scan)
		}
		var actor, kind, detail string
		if err := e.pool.QueryRow(ctx, `SELECT actor_id, actor_type, detail->>'workspace_id' FROM audit_log WHERE target_id = $1`, file).Scan(&actor, &kind, &detail); err != nil || actor != by.String() || (kind == "vendor") != (user == "ven") || detail != id.String() {
			t.Fatal(actor, kind, detail, err)
		}
	}
	loc := create("b", "z.pdf", "9").Header().Get("Location")
	if w := send("ven", "DELETE", loc, nil); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if w := send("b", "DELETE", loc, nil); w.Code != 204 {
		t.Fatal(w.Code)
	}
	exec(`UPDATE site_rules SET quota_bytes = 12`) // the owner's quota: 10 used
	if w := create("b", "q.pdf", "5"); w.Code != 403 || w.Body.String() != "recipient_storage_full" {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := create("a", "q.pdf", "5"); w.Code != 403 || w.Body.String() != "storage_full" {
		t.Fatal(w.Code, w.Body.String())
	}
}
