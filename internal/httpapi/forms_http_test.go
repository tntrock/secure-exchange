package httpapi_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/blob"
	"github.com/tntrock/secure-exchange/internal/config"
	"github.com/tntrock/secure-exchange/internal/db/testdb"
	"github.com/tntrock/secure-exchange/internal/forms"
	"github.com/tntrock/secure-exchange/internal/httpapi"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/mail/mailtest"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
	"github.com/tntrock/secure-exchange/internal/upload"
)

type formsEnv struct {
	t     *testing.T
	pool  *pgxpool.Pool
	keys  *sxcrypto.Keyring
	rules *rules.Service
	ts    *httptest.Server
}

type client struct {
	e *formsEnv
	c *http.Client
}

func newFormsEnv(t *testing.T) *formsEnv {
	t.Helper()
	pool := testdb.New(t)
	k := make([]byte, 32)
	rand.Read(k)
	keys, err := sxcrypto.ParseKeyring("1:"+base64.StdEncoding.EncodeToString(k), 1)
	if err != nil {
		t.Fatal(err)
	}
	store, err := blob.NewLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	users, log := auth.NewUsers(pool, keys), audit.New(pool, keys)
	ctx := context.Background()
	if _, err := users.Create(ctx, "owner@x.com", "Olivia", "staff", "password-12345"); err != nil {
		t.Fatal(err)
	}
	if _, err := users.Create(ctx, "other@x.com", "", "staff", "password-12345"); err != nil {
		t.Fatal(err)
	}
	if _, err := users.Create(ctx, "admin@x.com", "", "admin", "password-12345"); err != nil {
		t.Fatal(err)
	}
	rs := rules.New(pool, 1<<30)
	if err := rs.Seed(ctx, 30); err != nil {
		t.Fatal(err)
	}
	outbox := mail.NewOutbox(pool, keys, &mail.Recorder{})
	fs := forms.NewService(pool, outbox, keys, "https://x.example", rs, store)
	ts := httptest.NewTLSServer(httpapi.NewServer(httpapi.Deps{
		Users: users, Sessions: auth.NewSessions(pool), Audit: log, SessionTTL: time.Hour,
		Pool: pool, Keys: keys, Store: store, Forms: fs, Rules: rs,
		Uploads: upload.NewHandler(pool, keys, store, log, t.TempDir(), 1<<30, nil, config.PreviewConfig{MaxBytes: 1 << 30, MaxVideoBytes: 1 << 30}, rs, fs),
	}))
	t.Cleanup(ts.Close)
	return &formsEnv{t: t, pool: pool, keys: keys, rules: rs, ts: ts}
}

func (e *formsEnv) client() *client {
	c := e.ts.Client()
	jar, _ := cookiejar.New(nil)
	return &client{e: e, c: &http.Client{Transport: c.Transport, Jar: jar}}
}

func (c *client) do(method, path string, body any, hdr ...string) (*http.Response, []byte) {
	c.e.t.Helper()
	var rd io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd, ct = bytes.NewReader(j), "application/json"
	}
	r, _ := http.NewRequest(method, c.e.ts.URL+path, rd)
	r.Header.Set("Origin", c.e.ts.URL)
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.c.Do(r)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

// must does a request and fails unless the status matches; it decodes a JSON body into out when given.
func (c *client) must(status int, method, path string, body any, out any) []byte {
	c.e.t.Helper()
	resp, b := c.do(method, path, body)
	if resp.StatusCode != status {
		c.e.t.Fatalf("%s %s: %d %s (want %d)", method, path, resp.StatusCode, b, status)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			c.e.t.Fatal(err, string(b))
		}
	}
	return b
}

func (e *formsEnv) login(email string) *client {
	c := e.client()
	c.must(200, "POST", "/api/auth/login", map[string]string{"email": email, "password": "password-12345"}, nil)
	return c
}

func (e *formsEnv) setRules(mod func(*rules.Rules)) {
	ctx := context.Background()
	r, err := e.rules.Get(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	mod(&r)
	tx, _ := e.pool.Begin(ctx)
	defer tx.Rollback(ctx)
	if _, err := e.rules.Update(ctx, tx, r); err != nil {
		e.t.Fatal(err)
	}
	tx.Commit(ctx)
}

var formLinkRE = regexp.MustCompile(`https://x\.example/f/([A-Za-z0-9_-]+)`)

type formJSON struct {
	ID     string `json:"id"`
	URL    string `json:"url"`
	Fields []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	} `json:"fields"`
	ResponseCount int `json:"response_count"`
}

func (e *formsEnv) code(email string) string {
	var code string
	for _, m := range mailtest.Messages(e.t, e.pool, e.keys) {
		if g := regexp.MustCompile(`驗證碼是：(\d{6})`).FindStringSubmatch(m.Body); g != nil && m.To == email {
			code = g[1]
		}
	}
	return code
}

// tusUpload sends a whole small file through the respondent's tus endpoint and returns the create response.
func (c *client) tusUpload(tok, field, name string, data []byte) (*http.Response, []byte) {
	c.e.t.Helper()
	meta := "filename " + base64.StdEncoding.EncodeToString([]byte(name)) + ",field " + base64.StdEncoding.EncodeToString([]byte(field))
	resp, b := c.do("POST", "/api/f/"+tok+"/uploads/", nil, "Tus-Resumable", "1.0.0", "Upload-Length", strconv.Itoa(len(data)), "Upload-Metadata", meta)
	if resp.StatusCode != 201 {
		return resp, b
	}
	return c.do("PATCH", resp.Header.Get("Location"), data, "Tus-Resumable", "1.0.0", "Content-Type", "application/offset+octet-stream", "Upload-Offset", "0")
}

func TestFormsHTTPListedFlow(t *testing.T) {
	e := newFormsEnv(t)
	staff := e.login("owner@x.com")
	exp := time.Now().Add(72 * time.Hour).UTC().Format(time.RFC3339)
	def := map[string]any{"title": "Vendor survey", "description": "Please answer", "mode": "listed", "emails": []string{"bob@x.com", "amy@x.com"},
		"expires_at": exp, "max_responses": 10, "fields": []map[string]any{
			{"type": "short_text", "label": "Company", "required": true},
			{"type": "single_choice", "label": "Tier", "options": []string{"A", "B"}},
			{"type": "file", "label": "Certificate", "max_files": 2, "exts": []string{"pdf"}},
		}}
	// validation and bad bodies
	bad := map[string]any{"title": "", "mode": "listed", "emails": []string{"b@x.com"}, "expires_at": exp, "max_responses": 1, "fields": []map[string]any{{"type": "date", "label": "d"}}}
	if b := staff.must(422, "POST", "/api/forms", bad, nil); !strings.Contains(string(b), `"field":"title"`) {
		t.Fatal(string(b))
	}
	staff.must(400, "POST", "/api/forms", []byte("{"), nil)
	var f formJSON
	staff.must(201, "POST", "/api/forms", def, &f)
	tok := formLinkRE.FindStringSubmatch(f.URL)[1]
	fileField := f.Fields[2].ID

	var list []map[string]any
	staff.must(200, "GET", "/api/forms", nil, &list)
	if len(list) != 1 {
		t.Fatal(list)
	}
	staff.must(200, "GET", "/api/forms/"+f.ID, nil, nil)
	e.login("other@x.com").must(404, "GET", "/api/forms/"+f.ID, nil, nil)
	def["title"] = "Vendor survey 2026"
	def["emails"] = []string{}
	def["fields"] = []map[string]any{
		{"id": f.Fields[0].ID, "type": "short_text", "label": "Company name", "required": true},
		{"id": f.Fields[1].ID, "type": "single_choice", "label": "Tier", "options": []string{"A", "B"}},
		{"id": fileField, "type": "file", "label": "Certificate", "max_files": 2, "exts": []string{"pdf"}},
	}
	staff.must(200, "PUT", "/api/forms/"+f.ID, def, nil)
	staff.must(404, "PUT", "/api/forms/not-a-uuid", def, nil)

	// respondent: landing, code, verify
	bob := e.client()
	var landing map[string]any
	bob.must(200, "GET", "/api/f/"+tok, nil, &landing)
	if landing["title"] != "Vendor survey 2026" || landing["owner_name"] != "Olivia" {
		t.Fatal(landing)
	}
	bob.must(401, "GET", "/api/f/"+tok+"/session", nil, nil)
	bob.must(200, "POST", "/api/f/"+tok+"/code", map[string]string{"email": "bob@x.com"}, nil)
	bob.must(401, "POST", "/api/f/"+tok+"/verify", map[string]string{"email": "bob@x.com", "code": "000000"}, nil)
	var sess map[string]any
	bob.must(200, "POST", "/api/f/"+tok+"/verify", map[string]string{"email": "bob@x.com", "code": e.code("bob@x.com")}, &sess)
	if sess["submitted"] != false || sess["listed"] != true {
		t.Fatal(sess)
	}
	bob.must(404, "GET", "/api/f/nope", nil, nil)

	// attachments over tus: wrong type, unknown field, then two good ones and a remove
	if resp, b := bob.tusUpload(tok, fileField, "a.exe", []byte("x")); resp.StatusCode != 403 || string(b) != "ext_not_allowed" {
		t.Fatal(resp.StatusCode, string(b))
	}
	if resp, b := bob.tusUpload(tok, "f_nonexist", "a.pdf", []byte("x")); resp.StatusCode != 403 || string(b) != "no_file_field" {
		t.Fatal(resp.StatusCode, string(b))
	}
	if resp, b := bob.tusUpload(tok, fileField, "cert.pdf", []byte("%PDF-1.4 cert")); resp.StatusCode != 204 {
		t.Fatal(resp.StatusCode, string(b))
	}
	if resp, b := bob.tusUpload(tok, fileField, "extra.pdf", []byte("%PDF-1.4 extra")); resp.StatusCode != 204 {
		t.Fatal(resp.StatusCode, string(b))
	}
	if resp, b := bob.tusUpload(tok, fileField, "third.pdf", []byte("x")); resp.StatusCode != 403 || string(b) != "too_many_files" {
		t.Fatal(resp.StatusCode, string(b))
	}
	var s2 struct {
		Files []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"files"`
	}
	bob.must(200, "GET", "/api/f/"+tok+"/session", nil, &s2)
	if len(s2.Files) != 2 {
		t.Fatal(s2)
	}
	bob.must(204, "DELETE", "/api/f/"+tok+"/files/"+s2.Files[1].ID, nil, nil)
	bob.must(404, "DELETE", "/api/f/"+tok+"/files/"+s2.Files[1].ID, nil, nil)
	cert := s2.Files[0].ID
	// staff cannot reach the respondent's attachment through their own tus endpoint, nor see it in their files
	var mine []map[string]any
	staff.must(200, "GET", "/api/files", nil, &mine)
	if len(mine) != 0 {
		t.Fatal("attachment listed in owner's files", mine)
	}

	// submit: content type, unknown fields, validation, then ok, then already
	if resp, _ := bob.do("POST", "/api/f/"+tok+"/submit", []byte(`{"answers":{}}`), "Content-Type", "text/plain"); resp.StatusCode != 415 {
		t.Fatal(resp.StatusCode)
	}
	bob.must(400, "POST", "/api/f/"+tok+"/submit", map[string]any{"answers": map[string]any{}, "evil": 1}, nil)
	b := bob.must(422, "POST", "/api/f/"+tok+"/submit", map[string]any{"answers": map[string]any{f.Fields[0].ID: "Acme", f.Fields[1].ID: "C"}}, nil)
	if !strings.Contains(string(b), "answers."+f.Fields[1].ID) {
		t.Fatal(string(b))
	}
	bob.must(200, "POST", "/api/f/"+tok+"/submit", map[string]any{"answers": map[string]any{
		f.Fields[0].ID: "=HYPERLINK(\"http://evil\")", f.Fields[1].ID: "B", fileField: []string{cert}}}, nil)
	bob.must(409, "POST", "/api/f/"+tok+"/submit", map[string]any{"answers": map[string]any{f.Fields[0].ID: "x"}}, nil)
	bob.must(204, "POST", "/api/f/"+tok+"/logout", nil, nil)
	bob.must(401, "GET", "/api/f/"+tok+"/session", nil, nil)

	// owner reads results
	var rows []struct {
		ID          string `json:"id"`
		Respondent  string `json:"respondent"`
		Attachments []struct {
			ID         string `json:"id"`
			ScanStatus string `json:"scan_status"`
		} `json:"attachments"`
	}
	staff.must(200, "GET", "/api/forms/"+f.ID+"/responses", nil, &rows)
	if len(rows) != 1 || rows[0].Respondent != "bob@x.com" || len(rows[0].Attachments) != 1 || rows[0].Attachments[0].ScanStatus != "pending" {
		t.Fatal(rows)
	}
	rid := rows[0].ID
	var one struct {
		Answers map[string]struct {
			T string `json:"t"`
		} `json:"answers"`
	}
	staff.must(200, "GET", "/api/forms/"+f.ID+"/responses/"+rid, nil, &one)
	if one.Answers[f.Fields[0].ID].T != "=HYPERLINK(\"http://evil\")" {
		t.Fatal(one)
	}
	var sum struct {
		Responses int `json:"responses"`
	}
	staff.must(200, "GET", "/api/forms/"+f.ID+"/summary", nil, &sum)
	if sum.Responses != 1 {
		t.Fatal(sum)
	}
	resp, csvBody := staff.do("GET", "/api/forms/"+f.ID+"/export", nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/csv; charset=utf-8" ||
		!regexp.MustCompile(`^attachment; filename="form-[0-9a-f-]{36}-\d{8}\.csv"$`).MatchString(resp.Header.Get("Content-Disposition")) {
		t.Fatal(resp.StatusCode, resp.Header)
	}
	recs, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(csvBody, []byte("\xef\xbb\xbf")))).ReadAll()
	if err != nil || len(recs) != 2 || recs[1][3] != `'=HYPERLINK("http://evil")` || recs[1][5] != "cert.pdf" {
		t.Fatal(recs, err)
	}
	// the attachment stays locked until scanned clean
	if resp, _ := staff.do("GET", "/api/files/"+cert+"/content", nil); resp.StatusCode == 200 {
		t.Fatal("unscanned attachment downloadable")
	}
	staff.must(404, "POST", "/api/forms/"+f.ID+"/responses/"+rid+"/files/"+cert+"/save", nil, nil)
	if _, err := e.pool.Exec(context.Background(), `UPDATE files SET scan_status = 'clean' WHERE id = $1`, cert); err != nil {
		t.Fatal(err)
	}
	if resp, body := staff.do("GET", "/api/files/"+cert+"/content", nil); resp.StatusCode != 200 || string(body) != "%PDF-1.4 cert" {
		t.Fatal(resp.StatusCode, string(body))
	}
	staff.must(204, "POST", "/api/forms/"+f.ID+"/responses/"+rid+"/files/"+cert+"/save", nil, nil)
	staff.must(200, "GET", "/api/files", nil, &mine)
	if len(mine) != 1 {
		t.Fatal("saved attachment not in files", mine)
	}
	// fields are locked now
	def["fields"] = []map[string]any{{"type": "date", "label": "new"}}
	staff.must(409, "PUT", "/api/forms/"+f.ID, def, nil)

	// admin views are read-only and audited
	admin := e.login("admin@x.com")
	var all []map[string]any
	admin.must(200, "GET", "/api/admin/forms?q=owner", nil, &all)
	if len(all) != 1 || all[0]["owner_email"] != "owner@x.com" {
		t.Fatal(all)
	}
	admin.must(200, "GET", "/api/admin/forms/"+f.ID, nil, nil)
	var opened int
	if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action = $1 AND target_id = $2 AND detail->>'admin' = 'true'`,
		audit.ActFormAdminView, f.ID).Scan(&opened); err != nil || opened != 1 {
		t.Fatal("admin opening a form not audited:", opened, err)
	}
	admin.must(200, "GET", "/api/admin/forms/"+f.ID+"/responses", nil, nil)
	admin.must(200, "GET", "/api/admin/forms/"+f.ID+"/responses/"+rid, nil, nil)
	admin.must(200, "GET", "/api/admin/forms/"+f.ID+"/summary", nil, nil)
	admin.must(200, "GET", "/api/admin/forms/"+f.ID+"/export", nil, nil)
	staff.must(403, "GET", "/api/admin/forms", nil, nil)
	var views int
	if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action = 'form.response.view' AND detail->>'admin' = 'true'`).Scan(&views); err != nil || views != 1 {
		t.Fatal("admin view not audited", views, err)
	}
	var leaked int
	if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE detail::text LIKE '%HYPERLINK%'`).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatal("answer content in audit log", leaked, err)
	}

	// copy, delete response, close, delete
	var c formJSON
	staff.must(201, "POST", "/api/forms/"+f.ID+"/copy", map[string]string{"suffix": " (copy)"}, &c)
	staff.must(204, "DELETE", "/api/forms/"+f.ID+"/responses/"+rid, nil, nil)
	staff.must(404, "DELETE", "/api/forms/"+f.ID+"/responses/"+rid, nil, nil)
	admin.must(204, "POST", "/api/admin/forms/"+c.ID+"/close", nil, nil)
	staff.must(204, "POST", "/api/forms/"+f.ID+"/close", nil, nil)
	bob.must(410, "GET", "/api/f/"+tok, nil, nil)
	staff.must(204, "DELETE", "/api/forms/"+f.ID, nil, nil)
	staff.must(404, "DELETE", "/api/forms/"+f.ID, nil, nil)
	staff.must(404, "GET", "/api/forms/"+f.ID+"/responses", nil, nil)
}

func TestFormsHTTPPublic(t *testing.T) {
	e := newFormsEnv(t)
	staff := e.login("owner@x.com")
	exp := time.Now().Add(72 * time.Hour).UTC().Format(time.RFC3339)
	def := map[string]any{"title": "Feedback", "mode": "public", "expires_at": exp, "max_responses": 100,
		"fields": []map[string]any{{"type": "long_text", "label": "Comments", "required": true}}}
	var f formJSON
	staff.must(201, "POST", "/api/forms", def, &f)
	tok := formLinkRE.FindStringSubmatch(f.URL)[1]

	anon := e.client()
	anon.must(401, "POST", "/api/f/"+tok+"/submit", map[string]any{"answers": map[string]any{}}, nil)
	anon.must(200, "POST", "/api/f/"+tok+"/open", nil, nil)
	// public forms take no codes
	anon.must(200, "POST", "/api/f/"+tok+"/code", map[string]string{"email": "a@x.com"}, nil)
	if n := len(mailtest.Messages(t, e.pool, e.keys)); n != 0 {
		t.Fatal("mail sent for a public form", n)
	}
	// honeypot: answered like success, nothing stored
	anon.must(200, "POST", "/api/f/"+tok+"/submit", map[string]any{"answers": map[string]any{f.Fields[0].ID: "spam"}, "website": "http://spam"}, nil)
	// attachments are off for public forms by default
	if resp, b := anon.tusUpload(tok, f.Fields[0].ID, "a.pdf", []byte("x")); resp.StatusCode != 403 || string(b) != "no_file_field" {
		t.Fatal(resp.StatusCode, string(b))
	}
	for i := range 8 { // the 401 and the honeypot attempt above count against the 10 an hour too
		anon.must(200, "POST", "/api/f/"+tok+"/submit", map[string]any{"answers": map[string]any{f.Fields[0].ID: "ok " + strconv.Itoa(i)}}, nil)
	}
	anon.must(429, "POST", "/api/f/"+tok+"/submit", map[string]any{"answers": map[string]any{f.Fields[0].ID: "eleventh"}}, nil)
	var rows []map[string]any
	staff.must(200, "GET", "/api/forms/"+f.ID+"/responses", nil, &rows)
	if len(rows) != 8 {
		t.Fatal("honeypot stored or rows lost", len(rows))
	}
	// external IP rule applies to /api/f/
	e.setRules(func(r *rules.Rules) {
		p, _ := rules.ParsePrefixes([]string{"192.0.2.0/24"}, 10)
		r.ExternalIPAllow = p
	})
	if resp, b := anon.do("GET", "/api/f/"+tok, nil); resp.StatusCode != 403 || !strings.Contains(string(b), "ip_denied") {
		t.Fatal(resp.StatusCode, string(b))
	}
	e.setRules(func(r *rules.Rules) { r.ExternalIPAllow = nil; r.FormsPublic = rules.FormsPublicOff })
	anon.must(410, "GET", "/api/f/"+tok, nil, nil)
	staff.must(403, "POST", "/api/forms", def, nil)
}

// Malformed ids, a missing session and other staff's forms all fail cleanly on every route.
func TestFormsHTTPBadRequests(t *testing.T) {
	e := newFormsEnv(t)
	staff, other, admin := e.login("owner@x.com"), e.login("other@x.com"), e.login("admin@x.com")
	exp := time.Now().Add(72 * time.Hour).UTC().Format(time.RFC3339)
	var f formJSON
	staff.must(201, "POST", "/api/forms", map[string]any{"title": "T", "mode": "public", "expires_at": exp, "max_responses": 5,
		"fields": []map[string]any{{"type": "short_text", "label": "Q"}}}, &f)
	good := "00000000-0000-0000-0000-000000000001"
	for _, r := range []struct{ method, path string }{
		{"GET", "/api/forms/x"}, {"PUT", "/api/forms/x"}, {"DELETE", "/api/forms/x"}, {"POST", "/api/forms/x/close"}, {"POST", "/api/forms/x/copy"},
		{"GET", "/api/forms/x/responses"}, {"GET", "/api/forms/x/responses/" + good}, {"GET", "/api/forms/" + good + "/responses/x"},
		{"DELETE", "/api/forms/x/responses/" + good}, {"DELETE", "/api/forms/" + good + "/responses/x"},
		{"POST", "/api/forms/x/responses/" + good + "/files/" + good + "/save"}, {"POST", "/api/forms/" + good + "/responses/x/files/" + good + "/save"},
		{"POST", "/api/forms/" + good + "/responses/" + good + "/files/x/save"},
		{"GET", "/api/forms/x/summary"}, {"GET", "/api/forms/x/export"},
	} {
		var body any
		if r.method == "PUT" || strings.HasSuffix(r.path, "/copy") {
			body = map[string]any{}
		}
		if resp, b := staff.do(r.method, r.path, body); resp.StatusCode != 404 {
			t.Errorf("%s %s: %d %s", r.method, r.path, resp.StatusCode, b)
		}
	}
	for _, p := range []string{"/api/admin/forms/x", "/api/admin/forms/x/responses", "/api/admin/forms/x/summary", "/api/admin/forms/x/export"} {
		admin.must(404, "GET", p, nil, nil)
	}
	admin.must(404, "POST", "/api/admin/forms/x/close", nil, nil)
	admin.must(404, "GET", "/api/admin/forms/"+good, nil, nil)
	admin.must(404, "POST", "/api/admin/forms/"+good+"/close", nil, nil)
	// someone else's form
	for _, r := range []struct{ method, path string }{
		{"GET", "/api/forms/" + f.ID + "/responses"}, {"GET", "/api/forms/" + f.ID + "/summary"}, {"GET", "/api/forms/" + f.ID + "/export"},
		{"POST", "/api/forms/" + f.ID + "/close"}, {"DELETE", "/api/forms/" + f.ID},
	} {
		if resp, _ := other.do(r.method, r.path, nil); resp.StatusCode != 404 {
			t.Errorf("%s %s: %d", r.method, r.path, resp.StatusCode)
		}
	}
	other.must(404, "POST", "/api/forms/"+f.ID+"/copy", map[string]string{}, nil)
	other.must(400, "POST", "/api/forms/"+f.ID+"/copy", []byte("{"), nil)
	other.must(400, "PUT", "/api/forms/"+f.ID, []byte("{"), nil)
	// respondent routes without a session or with bad bodies
	tok := formLinkRE.FindStringSubmatch(f.URL)[1]
	anon := e.client()
	anon.must(401, "GET", "/api/f/"+tok+"/session", nil, nil)
	anon.must(401, "DELETE", "/api/f/"+tok+"/files/"+good, nil, nil)
	anon.must(204, "POST", "/api/f/"+tok+"/logout", nil, nil)
	anon.must(400, "POST", "/api/f/"+tok+"/code", []byte("{"), nil)
	anon.must(400, "POST", "/api/f/"+tok+"/verify", []byte("{"), nil)
	anon.must(404, "POST", "/api/f/nope/code", map[string]string{"email": "a@b.co"}, nil)
	anon.must(404, "POST", "/api/f/nope/verify", map[string]string{"email": "a@b.co", "code": "1"}, nil)
	anon.must(404, "POST", "/api/f/nope/open", nil, nil)
	anon.must(200, "POST", "/api/f/"+tok+"/open", nil, nil)
	anon.must(404, "DELETE", "/api/f/"+tok+"/files/x", nil, nil)
	anon.must(404, "DELETE", "/api/f/"+tok+"/files/"+good, nil, nil)
	if resp, _ := anon.do("POST", "/api/f/"+tok+"/submit", []byte("{"), "Content-Type", "application/json"); resp.StatusCode != 400 {
		t.Fatal(resp.StatusCode)
	}
	// a cookie for another form's token does not open this one
	var g formJSON
	staff.must(201, "POST", "/api/forms", map[string]any{"title": "U", "mode": "public", "expires_at": exp, "max_responses": 5,
		"fields": []map[string]any{{"type": "short_text", "label": "Q"}}}, &g)
	tok2 := formLinkRE.FindStringSubmatch(g.URL)[1]
	anon.must(401, "GET", "/api/f/"+tok2+"/session", nil, nil)
}
