package account

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tntrock/secure-exchange/internal/auth"
)

func TestChangePassword(t *testing.T) {
	e := setup(t)
	u, other := e.local("ann@x.com", "staff"), e.local("bob@x.com", "staff")
	login := func(id *auth.User) string {
		tok, err := e.sessions.Create(ctx, id.ID, true, "", "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	mine, elsewhere, bobs := login(u), login(u), login(other)
	const newPW = "another long passphrase"

	var ve *ValidationError
	if err := e.svc.ChangePassword(ctx, u, mine, "wrong", newPW); !errors.Is(err, ErrBadPassword) {
		t.Fatal(err)
	}
	for pw, code := range map[string]string{"short": "too_short", strings.Repeat("x", 5000): "invalid", goodPW: "unchanged"} {
		if err := e.svc.ChangePassword(ctx, u, mine, goodPW, pw); !errors.As(err, &ve) || ve.Code != code {
			t.Fatalf("%s: %v", code, err)
		}
	}
	if len(e.mails()) != 0 {
		t.Fatal("mail for a refused change")
	}

	if err := e.svc.ChangePassword(ctx, u, mine, goodPW, newPW); err != nil {
		t.Fatal(err)
	}
	now, err := e.users.ByID(ctx, u.ID)
	if err != nil || !auth.VerifyPassword(now.PasswordHash, newPW) || auth.VerifyPassword(now.PasswordHash, goodPW) {
		t.Fatal("password not replaced", err)
	}
	for tok, want := range map[string]bool{mine: true, elsewhere: false, bobs: true} {
		if _, err := e.sessions.Lookup(ctx, tok); (err == nil) != want {
			t.Fatalf("session alive=%v, want %v", err == nil, want)
		}
	}
	if m := e.mails(); len(m) != 1 || m[0].To != "ann@x.com" {
		t.Fatalf("%+v", m)
	}
	// u still holds the old hash: a second change that was checked against it loses
	if err := e.svc.ChangePassword(ctx, u, mine, goodPW, "yet another passphrase"); !errors.Is(err, ErrBadPassword) {
		t.Fatal(err)
	}
	now.AuthSource = "ldap"
	if err := e.svc.ChangePassword(ctx, now, mine, newPW, goodPW); !errors.Is(err, ErrExternal) {
		t.Fatal(err)
	}
}
