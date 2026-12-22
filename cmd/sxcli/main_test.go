package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/apitoken"
	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/blob"
	"github.com/tntrock/secure-exchange/internal/config"
	"github.com/tntrock/secure-exchange/internal/db/testdb"
	"github.com/tntrock/secure-exchange/internal/forms"
	"github.com/tntrock/secure-exchange/internal/httpapi"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/share"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
	"github.com/tntrock/secure-exchange/internal/upload"
)

// world is a real server with one staff user and a token of theirs, plus a hook to break requests.
type world struct {
	pool  *pgxpool.Pool
	url   string
	token string
	cut   atomic.Int32 // this many PATCH requests are cut after 1.5 MiB
	dir   string
}

func setup(t *testing.T, scopes ...string) *world {
	t.Helper()
	ctx := context.Background()
	pool := testdb.New(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	keys, err := sxcrypto.ParseKeyring("1:"+base64.StdEncoding.EncodeToString(k), 1)
	must(err)
	store, err := blob.NewLocal(t.TempDir())
	must(err)
	rs := rules.New(pool, 1<<30)
	must(rs.Seed(ctx, 30))
	_, err = pool.Exec(ctx, `UPDATE site_rules SET api_token_max_days = 30`)
	must(err)
	users := auth.NewUsers(pool, keys)
	uid := uuid.New()
	_, err = pool.Exec(ctx, `INSERT INTO users (id, email, role) VALUES ($1, 'ann@x.test', 'staff')`, uid)
	must(err)
	u, err := users.ByID(ctx, uid)
	must(err)
	ob := mail.NewOutbox(pool, keys, &mail.Recorder{})
	tokens := apitoken.New(pool, ob, rs, "https://x.test")
	if len(scopes) == 0 {
		scopes = apitoken.Scopes
	}
	secret, _, err := tokens.Create(ctx, u, "cli", scopes, 1)
	must(err)
	log := audit.New(pool, keys)
	fs := forms.NewService(pool, ob, keys, "https://x.test", rs, store)
	h := httpapi.NewServer(httpapi.Deps{Users: users, Sessions: auth.NewSessions(pool), Audit: log, SessionTTL: time.Hour, Pool: pool, Keys: keys,
		Store: store, Rules: rs, Shares: share.NewService(pool, ob, keys, "https://x.test", rs), Tokens: tokens, Forms: fs,
		Mark:    config.MarkConfig{MaxBytes: 1 << 20, MaxPixels: 1 << 20, Policy: "warn"},
		Uploads: upload.NewHandler(pool, keys, store, log, t.TempDir(), 1<<30, nil, config.PreviewConfig{MaxBytes: 1 << 30}, rs, fs)})
	w := &world{pool: pool, token: secret, dir: t.TempDir()}
	ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == "PATCH" && w.cut.Load() > 0 {
			w.cut.Add(-1)
			r.Body = io.NopCloser(io.MultiReader(io.LimitReader(r.Body, 3<<19), broken{})) // the line drops mid-chunk
			h.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		}
		h.ServeHTTP(rw, r)
	}))
	t.Cleanup(ts.Close)
	w.url = ts.URL
	t.Setenv("SXCLI_CONFIG", filepath.Join(w.dir, "cfg", "login.json"))
	t.Setenv("SXCLI_URL", "")
	t.Setenv("SXCLI_TOKEN", "")
	return w
}

type broken struct{}

func (broken) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func cli(t *testing.T, stdin string, args ...string) (code int, out, errOut string) {
	t.Helper()
	var o, e bytes.Buffer
	code = run(context.Background(), args, strings.NewReader(stdin), &o, &e)
	return code, strings.TrimSpace(o.String()), e.String()
}

func ok(t *testing.T, args ...string) string {
	t.Helper()
	c, out, e := cli(t, "", args...)
	if c != 0 {
		t.Fatalf("%v: exit %d: %s", args, c, e)
	}
	return out
}

func TestEndToEnd(t *testing.T) {
	w := setup(t)
	if c, _, e := cli(t, "", "ls"); c != 1 || !strings.Contains(e, "not signed in") {
		t.Fatal(c, e)
	}
	if c, out, e := cli(t, w.token+"\n", "login", w.url); c != 0 || !strings.Contains(out, "ann@x.test") || strings.Contains(out+e, w.token) {
		t.Fatal(c, out, e)
	}
	if fi, err := os.Stat(os.Getenv("SXCLI_CONFIG")); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatal(fi, err)
	}

	// a 5 MiB upload over a line that breaks twice arrives whole
	data := make([]byte, 5<<20+123)
	_, _ = rand.Read(data)
	src := filepath.Join(w.dir, "big file.bin")
	if err := os.WriteFile(src, data, 0o600); err != nil {
		t.Fatal(err)
	}
	w.cut.Store(2)
	id := ok(t, "upload", src)
	if w.cut.Load() != 0 {
		t.Fatal("the line never broke")
	}
	dst := filepath.Join(w.dir, "copy.bin")
	ok(t, "download", "-o", dst, "big file.bin")
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
		t.Fatal("content differs", err)
	}
	if c, _, e := cli(t, "", "download", "-o", dst, id); c != 1 || !strings.Contains(e, "exists") {
		t.Fatal(c, e)
	}
	ok(t, "download", "-f", "-o", dst, id)

	var files []fileInfo
	if err := json.Unmarshal([]byte(ok(t, "ls", "-json")), &files); err != nil || len(files) != 1 || files[0].ID != id {
		t.Fatal(files, err)
	}
	if out := ok(t, "ls"); !strings.Contains(out, "big file.bin") {
		t.Fatal(out)
	}

	// share the stored file and a local one (empty) in one go
	empty := filepath.Join(w.dir, "empty.txt")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sid := ok(t, "share", "-to", "bob@y.test, eve@y.test", "-download", "-no-watermark", "-views", "3", "-message", "hi", id, empty)
	if out := ok(t, "shares"); !strings.Contains(out, sid) || !strings.Contains(out, "active") {
		t.Fatal(out)
	}
	ok(t, "revoke", sid)
	if out := ok(t, "shares"); !strings.Contains(out, "revoked") {
		t.Fatal(out)
	}
	ok(t, "rm", id)
	if c, _, e := cli(t, "", "download", id); c != 1 || !strings.Contains(e, "no file") {
		t.Fatal(c, e)
	}
}

func TestShareWaitsForPreviews(t *testing.T) {
	w := setup(t)
	t.Setenv("SXCLI_URL", w.url)
	t.Setenv("SXCLI_TOKEN", w.token)
	pollEvery = 20 * time.Millisecond
	defer func() { pollEvery = 2 * time.Second }()
	doc := filepath.Join(w.dir, "doc.txt")
	if err := os.WriteFile(doc, []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, _, e := cli(t, "", "share", "-to", "bob@y.test", "-wait", "100ms", doc); c != 1 || !strings.Contains(e, "preview_pending") {
		t.Fatal(c, e)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.pool.Exec(context.Background(), `UPDATE file_previews SET status = 'ready'`)
	}()
	var files []fileInfo
	if err := json.Unmarshal([]byte(ok(t, "ls", "-json")), &files); err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	ok(t, "share", "-to", "bob@y.test", files[0].ID)
}

func TestRefusals(t *testing.T) {
	w := setup(t, apitoken.FilesRead)
	t.Setenv("SXCLI_URL", w.url)
	t.Setenv("SXCLI_TOKEN", w.token)
	id := uuid.NewString()
	for _, c := range []struct {
		code int
		want string
		args []string
	}{
		{2, "", nil},
		{2, "unknown command", []string{"frob"}},
		{2, "ID...", []string{"rm"}},
		{2, "is not an id", []string{"rm", "../admin/users"}},
		{2, "needs -to", []string{"share", id}},
		{2, "not a form id", []string{"export-form", "x"}},
		{2, "", []string{"ls", "-nope"}},
		{1, "lacks the permission files:write", []string{"rm", id}},
		{1, "lacks the permission files:write", []string{"upload", os.Args[0]}},
		{1, "lacks the permission shares:read", []string{"shares"}},
		{1, "regular file", []string{"upload", w.dir}},
	} {
		if got, _, e := cli(t, "", c.args...); got != c.code || !strings.Contains(e, c.want) {
			t.Errorf("%v: exit %d, %q", c.args, got, e)
		}
	}
	if c, out, _ := cli(t, "", "help"); c != 0 || !strings.Contains(out, "sxcli upload") {
		t.Error("help")
	}
	t.Setenv("SXCLI_TOKEN", "sxp_wrong")
	if c, _, e := cli(t, "", "ls"); c != 1 || !strings.Contains(e, "refused the token") {
		t.Error(c, e)
	}
	t.Setenv("SXCLI_URL", "")
	if c, _, e := cli(t, "", "ls"); c != 1 || !strings.Contains(e, "set both") {
		t.Error(c, e)
	}
}

func TestNewClient(t *testing.T) {
	for base, want := range map[string]bool{
		"https://files.example.com": true, "https://files.example.com/": true, "http://localhost:8080": true, "http://127.0.0.1:1": true,
		"http://files.example.com": false, "http://localhost.evil.test": false, "ftp://x": false, "files.example.com": false,
		"https://user@x.test": false, "https://x.test/path": false, "": false,
	} {
		if _, err := newClient(base, "sxp_x"); (err == nil) != want {
			t.Errorf("%q: %v", base, err)
		}
	}
	for _, tok := range []string{"", "password", "sxp_a b"} {
		if _, err := newClient("https://x.test", tok); err == nil {
			t.Errorf("token %q accepted", tok)
		}
	}
}

// The token never follows a redirect, and a tampered download is not kept.
func TestHostileServer(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { leaked.Store(true) }))
	defer other.Close()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/me":
			http.Redirect(w, r, other.URL, http.StatusFound)
		case "/api/files":
			_, _ = io.WriteString(w, `[{"id":"1","name":"../\u001b[2Jx","sha256":"00"}]`)
		default:
			_, _ = io.WriteString(w, "tampered")
		}
	}))
	defer ts.Close()
	t.Setenv("SXCLI_URL", ts.URL)
	t.Setenv("SXCLI_TOKEN", "sxp_x")
	if c, _, _ := cli(t, "", "whoami"); c != 1 || leaked.Load() {
		t.Fatal("followed a redirect")
	}
	if out := ok(t, "ls"); strings.Contains(out, "\x1b") {
		t.Fatalf("%q", out)
	}
	dir := t.TempDir()
	if c, _, e := cli(t, "", "download", "-o", filepath.Join(dir, "x"), "1"); c != 1 || !strings.Contains(e, "does not match") {
		t.Fatal(c, e)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("left", ents)
	}
}

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"a.txt": "a.txt", "../../etc/passwd": ".._.._etc_passwd", `C:\x`: "C__x", "a:stream": "a_stream", "..": "download", "": "download",
		"x. ": "x", "報告.pdf": "報告.pdf", "a\nb": "a_b",
	} {
		if got := safeName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
