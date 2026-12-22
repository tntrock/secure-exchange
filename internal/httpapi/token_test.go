package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/apitoken"
	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/rules"
)

func tokensOn(r *rules.Rules) { r.APITokenMaxDays = 90 }

// newToken makes a token for the signed-in user.
func (e *env) newToken(t *testing.T, days int, scopes ...string) (secret, id string) {
	t.Helper()
	resp, b := e.do(t, "POST", "/api/me/tokens", map[string]any{"name": "script", "scopes": scopes, "days": days})
	if resp.StatusCode != 201 {
		t.Fatal(resp.StatusCode, string(b))
	}
	var out struct{ Token, ID string }
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out.Token, out.ID
}

// bearer sends a request with only the token: no cookie, no Origin, as a script does.
func (e *env) bearer(t *testing.T, method, path, token string, body io.Reader) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, e.ts.URL+path, body)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Transport: e.c.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestTokenScopesAndAudit(t *testing.T) {
	e := newEnv(t)
	a := e.user(t, "a@x.com")
	f := e.putFile(t, a.ID, "x.txt", []byte("hello"))
	e.setRules(t, tokensOn)
	e.login(t, "a@x.com", pw)
	secret, id := e.newToken(t, 30, "files:read")
	if !strings.HasPrefix(secret, apitoken.Prefix) {
		t.Fatal(secret)
	}
	if m := e.lastMail(t, "a@x.com"); !strings.Contains(m.Body, "files:read") || strings.Contains(m.Body, secret) {
		t.Fatal(m.Body)
	}
	if n := e.tokenRows(t, secret); n != 0 {
		t.Fatal("the secret is stored in clear")
	}

	if c, b := e.bearer(t, "GET", "/api/me", secret, nil); c != 200 || !strings.Contains(b, "a@x.com") {
		t.Fatal(c, b)
	}
	if c, b := e.bearer(t, "GET", "/api/files/"+f.String()+"/content", secret, nil); c != 200 || b != "hello" {
		t.Fatal(c, b)
	}
	if ev := e.auditOne(t, audit.ActDownload); ev.ActorID != a.ID.String() || ev.Detail["api_token"] != id {
		t.Fatalf("%+v", ev)
	}
	for _, x := range [][2]string{{"DELETE", "/api/files/" + f.String()}, {"GET", "/api/shares"}, {"POST", "/api/shares"}, {"POST", "/api/uploads/"}, {"GET", "/api/forms"}} {
		if c, b := e.bearer(t, x[0], x[1], secret, nil); c != 403 || !strings.Contains(b, "missing_scope") {
			t.Error(x, c, b)
		}
	}
	_, list := e.do(t, "GET", "/api/me/tokens", nil)
	if s := string(list); strings.Contains(s, secret) || !strings.Contains(s, `"last_ip":"127.0.0.1"`) || !strings.Contains(s, `"max_days":90`) {
		t.Fatal(s)
	}

	// deleting it ends it at once; someone else's token is not found
	e.user(t, "b@x.com")
	e.login(t, "b@x.com", pw)
	if resp, _ := e.do(t, "DELETE", "/api/me/tokens/"+id, nil); resp.StatusCode != 404 {
		t.Fatal(resp.StatusCode)
	}
	e.login(t, "a@x.com", pw)
	if resp, _ := e.do(t, "DELETE", "/api/me/tokens/"+id, nil); resp.StatusCode != 204 {
		t.Fatal(resp.StatusCode)
	}
	if c, _ := e.bearer(t, "GET", "/api/me", secret, nil); c != 401 {
		t.Fatal(c)
	}
	if ev := e.auditOne(t, audit.ActTokenDelete); ev.TargetID != id {
		t.Fatalf("%+v", ev)
	}
}

func (e *env) tokenRows(t *testing.T, secret string) (n int) {
	t.Helper()
	if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM api_tokens t WHERE strpos(t::text, $1) > 0`, secret).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// tokenRoutes is every route an API token may reach. Adding one is a decision: extend this list on purpose.
var tokenRoutes = []string{
	"GET /api/me", "GET /api/files", "GET /api/files/{id}/content", "DELETE /api/files/{id}", "/api/uploads/",
	"POST /api/shares", "GET /api/shares", "GET /api/shares/{id}", "PUT /api/shares/{id}", "GET /api/shares/{id}/acks.csv", "GET /api/shares/{id}/audit", "POST /api/shares/{id}/revoke",
	"POST /api/shares/{id}/recipients", "POST /api/shares/{id}/recipients/{rid}/revoke",
	"POST /api/requests", "GET /api/requests", "GET /api/requests/{id}", "POST /api/requests/{id}/revoke",
	"GET /api/forms", "GET /api/forms/{id}", "GET /api/forms/{id}/responses", "GET /api/forms/{id}/responses/{rid}",
	"GET /api/forms/{id}/summary", "GET /api/forms/{id}/export",
}

// An administrator's token with every scope still gets 401 on every signed-in route outside the list:
// administration, account settings, tokens themselves, previews, vendors.
func TestTokenReachesOnlyListedRoutes(t *testing.T) {
	e := newEnv(t)
	a := e.user(t, "a@x.com")
	if _, err := e.pool.Exec(context.Background(), `UPDATE users SET role = 'admin' WHERE id = $1`, a.ID); err != nil {
		t.Fatal(err)
	}
	e.setRules(t, tokensOn)
	e.login(t, "a@x.com", pw)
	secret, _ := e.newToken(t, 1, apitoken.Scopes...)
	var src string
	for _, f := range []string{"server.go", "preview_handlers.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src += string(b)
	}
	routes := regexp.MustCompile(`mux\.Handle(?:Func)?\("([^"]+)", (.*)`).FindAllStringSubmatch(src, -1)
	if len(routes) < 100 {
		t.Fatal("only", len(routes), "routes found: has the registration style changed?")
	}
	var open []string
	for _, m := range routes {
		pattern, handler := m[1], m[2]
		if strings.Contains(handler, "userOrToken") || strings.Contains(handler, "withToken") {
			open = append(open, pattern)
			continue
		}
		if !strings.Contains(handler, "s.require") || strings.Contains(handler, "requireRecipient") || strings.Contains(handler, "requireUploader") || strings.Contains(handler, "requireRespondent") {
			continue // public or external-session routes: a staff token means nothing there
		}
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			method, path = "GET", pattern
		}
		path = regexp.MustCompile(`\{[a-z]+\}`).ReplaceAllString(path, uuid.NewString())
		if c, b := e.bearer(t, method, path, secret, nil); c != 401 {
			t.Errorf("%s answered a token with %d %s", pattern, c, b)
		}
	}
	slices.Sort(open)
	want := slices.Sorted(slices.Values(tokenRoutes))
	if !slices.Equal(open, want) {
		t.Errorf("routes open to tokens:\n%v\nwant\n%v", open, want)
	}
}

func TestTokenRefusals(t *testing.T) {
	e := newEnv(t)
	a := e.user(t, "a@x.com")
	ctx := context.Background()
	e.login(t, "a@x.com", pw)
	post := func(body map[string]any) (int, string) {
		resp, b := e.do(t, "POST", "/api/me/tokens", body)
		return resp.StatusCode, string(b)
	}
	good := map[string]any{"name": "x", "scopes": []string{"files:read"}, "days": 5}
	if c, b := post(good); c != 403 || !strings.Contains(b, "tokens_off") { // off by default
		t.Fatal(c, b)
	}
	e.setRules(t, tokensOn)
	for field, bad := range map[string][]any{
		"name": {"", strings.Repeat("x", 101), "a\nb"}, "scopes": {[]string{}, []string{"files:read", "admin"}}, "days": {0, 91},
	} {
		for _, v := range bad {
			body := map[string]any{"name": "x", "scopes": []string{"files:read"}, "days": 5}
			body[field] = v
			if c, b := post(body); c != 422 || !strings.Contains(b, `"field":"`+field+`"`) {
				t.Error(field, v, c, b)
			}
		}
	}
	secret, _ := e.newToken(t, 60, "files:read")
	alive := func() bool { c, _ := e.bearer(t, "GET", "/api/files", secret, nil); return c == 200 }
	if !alive() {
		t.Fatal("fresh token refused")
	}
	for _, s := range []string{"", "nope", secret + "x", apitoken.Prefix, strings.TrimPrefix(secret, apitoken.Prefix)} {
		if c, _ := e.bearer(t, "GET", "/api/files", s, nil); c != 401 {
			t.Errorf("%q: %d", s, c)
		}
	}

	// rules bind existing tokens too: switched off, or a life shorter than the token has already had
	e.setRules(t, func(r *rules.Rules) { r.APITokenMaxDays = 0 })
	if alive() {
		t.Error("alive while the administrator has tokens off")
	}
	e.setRules(t, func(r *rules.Rules) { r.APITokenMaxDays = 7 })
	if !alive() {
		t.Error("refused within the new limit")
	}
	e.exec(t, `UPDATE api_tokens SET created_at = now() - interval '8 days'`)
	if alive() {
		t.Error("alive past the new limit")
	}
	e.setRules(t, tokensOn)
	e.setRules(t, func(r *rules.Rules) { r.ForceTOTP = true })
	if alive() {
		t.Error("alive without the second factor the rules demand")
	}
	e.setRules(t, func(r *rules.Rules) { r.ForceTOTP = false })
	if !alive() {
		t.Fatal("should be back")
	}
	e.exec(t, `UPDATE api_tokens SET expires_at = now() - interval '1 second'`)
	if alive() {
		t.Error("alive after expiry")
	}

	// disabling the account deletes its tokens: enabling it again does not bring them back
	secret, _ = e.newToken(t, 60, "files:read")
	if err := e.deps.Accounts.SetDisabled(ctx, a.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.deps.Accounts.SetDisabled(ctx, a.ID, false); err != nil {
		t.Fatal(err)
	}
	if alive() {
		t.Error("alive after the account was disabled")
	}
	e.login(t, "a@x.com", pw)
	for range 20 {
		e.newToken(t, 1, "files:read")
	}
	if c, _ := post(good); c != 409 {
		t.Error("21st token:", c)
	}
}

func (e *env) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := e.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// A token of a directory account is re-checked like a session: a directory outage refuses but keeps it, a
// person gone from the directory loses it for good.
func TestTokenLDAPRecheck(t *testing.T) {
	e, dir := ldapEnv(t)
	e.setRules(t, tokensOn)
	e.mustLDAPLogin(t, "alice")
	secret, _ := e.newToken(t, 60, "files:read")
	call := func() int { c, _ := e.bearer(t, "GET", "/api/files", secret, nil); return c }
	if call() != 200 || dir.lookups != 0 {
		t.Fatal("fresh token", dir.lookups)
	}
	e.exec(t, `UPDATE api_tokens SET checked_at = now() - interval '16 minutes'`)
	dir.lookErr = errors.New("directory down")
	if a, b := call(), call(); a != 401 || b != 401 {
		t.Fatal("served without a directory answer:", a, b)
	}
	dir.lookErr = nil
	n0 := dir.lookups
	if a, b := call(), call(); a != 200 || b != 200 || dir.lookups != n0+1 {
		t.Fatal("not back after the outage", a, b, dir.lookups-n0)
	}
	delete(dir.ids, "alice")
	e.exec(t, `UPDATE api_tokens SET checked_at = now() - interval '16 minutes'`)
	if c := call(); c != 401 {
		t.Fatal(c)
	}
	var n int
	if err := e.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM api_tokens) + (SELECT count(*) FROM sessions)`).Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

// Single sign-on accounts get a shorter cap, and their tokens die with the OIDC configuration.
func TestTokenOIDC(t *testing.T) {
	e := newEnv(t)
	a := e.user(t, "a@x.com")
	e.setRules(t, tokensOn)
	e.login(t, "a@x.com", pw)
	secret, _ := e.newToken(t, 60, "files:read")
	e.exec(t, `UPDATE users SET auth_source = 'oidc', external_id = 'o1', password_hash = NULL WHERE id = $1`, a.ID)
	if c, _ := e.bearer(t, "GET", "/api/files", secret, nil); c != 401 {
		t.Fatal("OIDC is off:", c)
	}
	u, err := e.users.ByID(context.Background(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := e.deps.Tokens.MaxDays(context.Background(), u); err != nil || n != apitoken.OIDCMaxDays {
		t.Fatal(n, err)
	}
	list, err := e.deps.Tokens.List(context.Background(), u)
	if err != nil || len(list) != 1 || time.Until(list[0].ExpiresAt) > (apitoken.OIDCMaxDays+1)*24*time.Hour {
		t.Fatal(list, err)
	}
}

func TestTokenStorageErrors(t *testing.T) {
	e := newEnv(t)
	e.user(t, "a@x.com")
	e.setRules(t, tokensOn)
	e.login(t, "a@x.com", pw)
	secret, id := e.newToken(t, 5, "files:read")
	e.breakTable(t, "api_tokens")
	if c, _ := e.bearer(t, "GET", "/api/files", secret, nil); c != 500 {
		t.Error("use:", c)
	}
	for _, x := range [][2]string{{"GET", ""}, {"DELETE", "/" + id}} {
		if resp, _ := e.do(t, x[0], "/api/me/tokens"+x[1], nil); resp.StatusCode != 500 {
			t.Error(x, resp.StatusCode)
		}
	}
	if resp, _ := e.do(t, "POST", "/api/me/tokens", map[string]any{"name": "x", "scopes": []string{"files:read"}, "days": 5}); resp.StatusCode != 500 {
		t.Error("create:", resp.StatusCode)
	}
}

// Without the rules nobody can tell whether tokens are allowed: every use must fail, not pass.
func TestTokenRulesUnreadable(t *testing.T) {
	e := newEnv(t)
	e.user(t, "a@x.com")
	e.setRules(t, tokensOn)
	e.login(t, "a@x.com", pw)
	secret, _ := e.newToken(t, 5, "files:read")
	e.breakTable(t, "site_rules")
	if c, b := e.bearer(t, "GET", "/api/files", secret, nil); c != 500 {
		t.Error("use:", c, b)
	}
	if resp, _ := e.do(t, "GET", "/api/me/tokens", nil); resp.StatusCode != 500 {
		t.Error("list:", resp.StatusCode)
	}
	if resp, _ := e.do(t, "POST", "/api/me/tokens", map[string]any{"name": "x", "scopes": []string{"files:read"}, "days": 5}); resp.StatusCode != 500 {
		t.Error("create:", resp.StatusCode)
	}
}
