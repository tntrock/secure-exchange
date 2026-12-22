package forms

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/otp"
)

// Every service method reports a database failure instead of panicking or half-succeeding.
func TestDBErrors(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModePublic, nil)
	_, a, err := e.svc.OpenPublic(ctx, token, ip, "ua")
	if err != nil {
		t.Fatal(err)
	}
	e.pool.Close()
	id, owner := f.ID, &e.owner.ID
	u := e.owner
	in := e.input(ModePublic)
	calls := map[string]func() error{
		"Create":           func() error { _, err := e.svc.Create(ctx, u, in); return err },
		"Update":           func() error { _, err := e.svc.Update(ctx, u, id, in); return err },
		"List":             func() error { _, err := e.svc.List(ctx, u.ID); return err },
		"AdminList":        func() error { _, err := e.svc.AdminList(ctx, "", 0); return err },
		"Get":              func() error { _, err := e.svc.Get(ctx, u.ID, id); return err },
		"Close":            func() error { return e.svc.Close(ctx, u.ID, id) },
		"Copy":             func() error { _, err := e.svc.Copy(ctx, u, id, "x"); return err },
		"Delete":           func() error { return e.svc.Delete(ctx, u.ID, id) },
		"Landing":          func() error { _, _, err := e.svc.Landing(ctx, token); return err },
		"RequestCode":      func() error { _, err := e.svc.RequestCode(ctx, token, "a@b.co"); return err },
		"VerifyCode":       func() error { _, _, err := e.svc.VerifyCode(ctx, token, "a@b.co", "1", ip, "ua"); return err },
		"OpenPublic":       func() error { _, _, err := e.svc.OpenPublic(ctx, token, ip, "ua"); return err },
		"Authorize":        func() error { _, err := e.svc.Authorize(ctx, "s", token); return err },
		"Logout":           func() error { return e.svc.Logout(ctx, "s") },
		"DraftFiles":       func() error { _, err := e.svc.DraftFiles(ctx, a); return err },
		"RemoveAttachment": func() error { return e.svc.RemoveAttachment(ctx, a, uuid.New()) },
		"Submit":           func() error { _, err := e.svc.Submit(ctx, a, nil, "", ""); return err },
		"Responses":        func() error { _, err := e.svc.Responses(ctx, id, owner); return err },
		"GetResponse":      func() error { _, _, err := e.svc.GetResponse(ctx, id, uuid.New(), owner); return err },
		"DeleteResponse":   func() error { return e.svc.DeleteResponse(ctx, id, uuid.New(), owner) },
		"SaveAttachment":   func() error { return e.svc.SaveAttachment(ctx, id, uuid.New(), uuid.New(), u.ID) },
		"Summary":          func() error { _, _, _, err := e.svc.Summary(ctx, id, owner); return err },
		"Export":           func() error { _, _, err := e.svc.Export(ctx, id, owner, &bytes.Buffer{}); return err },
		"Maintain":         func() error { return e.svc.Maintain(ctx, audit.New(e.pool, e.keys)) },
		"dropStaleDrafts":  func() error { return e.svc.dropStaleDrafts(ctx) },
		"sweepRetention":   func() error { return e.svc.sweepRetention(ctx, audit.New(e.pool, e.keys)) },
		"sendDigests":      func() error { return e.svc.sendDigests(ctx) },
	}
	for name, call := range calls {
		if err := call(); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRunMaintenanceStops(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.svc.RunMaintenance(ctx, audit.New(e.pool, e.keys), time.Millisecond); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
}

func TestCodeLimitsAndExpiry(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	_, token := e.newForm(t, ModeListed, nil)
	if sent, err := e.svc.RequestCode(ctx, token, "not an email"); err != nil || sent {
		t.Fatal(sent, err)
	}
	for i := range otp.PerHour {
		if sent, err := e.svc.RequestCode(ctx, token, "bob@x.com"); err != nil || !sent {
			t.Fatal(i, sent, err)
		}
	}
	if sent, err := e.svc.RequestCode(ctx, token, "bob@x.com"); err != nil || sent {
		t.Fatal("hourly cap not applied", sent, err)
	}
	if _, _, err := e.svc.VerifyCode(ctx, token, "nope", "1", ip, "ua"); !errors.Is(err, ErrBadCode) {
		t.Fatal(err)
	}
	for range otp.Attempts {
		if _, _, err := e.svc.VerifyCode(ctx, token, "bob@x.com", "999999x", ip, "ua"); !errors.Is(err, ErrBadCode) {
			t.Fatal(err)
		}
	}
	// the latest code is spent after five wrong tries, even with the right digits
	if _, _, err := e.svc.VerifyCode(ctx, token, "bob@x.com", e.lastCode(t), ip, "ua"); !errors.Is(err, ErrBadCode) {
		t.Fatal(err)
	}
	// a session expires with the form, and is unauthorized once its own time is up
	a := e.listed(t, token, "amy@x.com")
	if _, err := e.pool.Exec(ctx, `UPDATE form_sessions SET expires_at = now() - interval '1 minute' WHERE respondent_id = $1`, a.Respondent.ID); err != nil {
		t.Fatal(err)
	}
	session, _, err := e.svc.OpenPublic(ctx, token, ip, "ua")
	if !errors.Is(err, ErrUnauthorized) || session != "" {
		t.Fatal("listed form opened publicly", err)
	}
}

func TestAuthorizeExpiredSession(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	_, token := e.newForm(t, ModePublic, nil)
	s, _, err := e.svc.OpenPublic(ctx, token, ip, "ua")
	if err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(sessionTTL + time.Second)
	if _, err := e.svc.Authorize(ctx, s, token); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	if _, err := e.svc.Authorize(ctx, "unknown", token); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
}

func TestUpdateAndCopyEdges(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, _ := e.newForm(t, ModeListed, func(in *Input) { in.Title = strings.Repeat("t", MaxTitle) })
	in := e.input(ModeListed)
	in.Fields = f.Fields
	in.Emails = []string{"bad"}
	if _, err := e.svc.Update(ctx, e.owner, f.ID, in); err == nil {
		t.Fatal("bad email accepted")
	}
	in.Emails = nil
	in.Title = ""
	if _, err := e.svc.Update(ctx, e.owner, f.ID, in); err == nil {
		t.Fatal("empty title accepted")
	}
	in.Title = "ok"
	in.Fields = nil
	if _, err := e.svc.Update(ctx, e.owner, f.ID, in); err == nil {
		t.Fatal("no fields accepted")
	}
	many := make([]string, maxRespondents)
	for i := range many {
		many[i] = "u" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + "@" + string(rune('a'+i/26)) + ".co"
	}
	in.Fields, in.Emails = f.Fields, many
	if _, err := e.svc.Update(ctx, e.owner, f.ID, in); err == nil {
		t.Fatal("respondent cap not applied")
	}
	c, err := e.svc.Copy(ctx, e.owner, f.ID, " (copy)")
	if err != nil || len([]rune(c.Title)) != MaxTitle {
		t.Fatal(c, err)
	}
	if _, err := e.svc.Copy(ctx, e.owner, uuid.New(), ""); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	pub := e.input(ModePublic)
	pub.Fields = f.Fields
	if _, err := e.svc.Update(ctx, e.owner, f.ID, pub); err == nil {
		t.Fatal("mode change accepted")
	}
	g, _ := e.newForm(t, ModePublic, nil)
	pub.Fields, pub.Emails = g.Fields, []string{"a@b.co"}
	if _, err := e.svc.Update(ctx, e.owner, g.ID, pub); err == nil {
		t.Fatal("emails on a public form accepted")
	}
	if _, err := e.svc.Update(ctx, &auth.User{ID: uuid.New()}, g.ID, pub); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, _, err := e.svc.GetResponse(ctx, uuid.New(), uuid.New(), nil); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, _, _, err := e.svc.Summary(ctx, uuid.New(), nil); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := e.svc.DeleteResponse(ctx, uuid.New(), uuid.New(), nil); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestAccessContext(t *testing.T) {
	if AccessFrom(context.Background()) != nil {
		t.Fatal("empty context has access")
	}
	a := &Access{}
	if AccessFrom(WithAccess(context.Background(), a)) != a {
		t.Fatal("round trip")
	}
	if (&ValidationError{"f", "c"}).Error() != "forms: f: c" {
		t.Fatal("Error()")
	}
}
