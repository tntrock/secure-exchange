package httpapi

import (
	"context"
	"net/netip"
	"testing"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/rules"
)

func TestChangePasswordEndpoint(t *testing.T) {
	e := newEnv(t)
	u := e.user(t, "a@x.com")
	const path, newPW = "/api/me/password", "another long passphrase"
	body := func(cur, next string) map[string]string { return map[string]string{"current": cur, "password": next} }
	if resp, _ := e.do(t, "POST", path, body(pw, newPW)); resp.StatusCode != 401 {
		t.Fatal("without a session", resp.StatusCode)
	}
	e.loginAs(t, "a@x.com", "")
	wantStatus(t, e, "POST", path, body("wrong", newPW), 403, `{"error":"wrong_password"}`+"\n")
	wantStatus(t, e, "POST", path, body(pw, "short"), 422, "")
	if resp, b := e.do(t, "POST", path, body(pw, newPW)); resp.StatusCode != 204 {
		t.Fatal(resp.StatusCode, string(b))
	}
	if resp, _ := e.do(t, "GET", "/api/me", nil); resp.StatusCode != 200 {
		t.Fatal("own session ended", resp.StatusCode)
	}
	if ev := e.auditActions(t, audit.ActUserPassword); len(ev) != 2 || ev[0].Event.Result != "ok" || ev[1].Event.Result != "fail" || ev[0].Event.ActorID != u.ID.String() {
		t.Fatalf("%+v", ev)
	}
	for range 2 {
		wantStatus(t, e, "POST", path, body("guess", newPW), 403, `{"error":"wrong_password"}`+"\n")
	}
	wantStatus(t, e, "POST", path, body(newPW, pw), 429, `{"error":"rate_limited"}`+"\n") // even with the right one

	if _, err := e.pool.Exec(context.Background(), `UPDATE users SET auth_source = 'oidc', external_id = 'x' WHERE id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.do(t, "POST", path, body(newPW, pw)); resp.StatusCode == 204 {
		t.Fatal("external account changed a local password")
	}
}

func TestChangePasswordVendorNetwork(t *testing.T) {
	e := newEnv(t)
	secret := e.mkVendor(t, "v@x.com")
	e.loginAs(t, "v@x.com", secret)
	body := map[string]string{"current": pw, "password": "another long passphrase"}
	e.setRules(t, func(r *rules.Rules) { r.ExternalIPAllow = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")} })
	wantStatus(t, e, "POST", "/api/me/password", body, 403, `{"error":"ip_denied"}`+"\n")
	e.setRules(t, func(r *rules.Rules) { r.ExternalIPAllow = nil })
	if resp, b := e.do(t, "POST", "/api/me/password", body); resp.StatusCode != 204 {
		t.Fatal(resp.StatusCode, string(b))
	}
}
