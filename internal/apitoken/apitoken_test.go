package apitoken

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/db/testdb"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/mail/mailtest"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
)

var ctx = context.Background()

type env struct {
	*Service
	t     *testing.T
	pool  *pgxpool.Pool
	keys  *sxcrypto.Keyring
	users *auth.Users
}

func setup(t *testing.T) *env {
	t.Helper()
	pool := testdb.New(t)
	keys, err := sxcrypto.ParseKeyring("1:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), 1)
	if err != nil {
		t.Fatal(err)
	}
	rs := rules.New(pool, 1<<30)
	if err := rs.Seed(ctx, 30); err != nil {
		t.Fatal(err)
	}
	e := &env{New(pool, mail.NewOutbox(pool, keys, nil), rs, "https://sx.example"), t, pool, keys, auth.NewUsers(pool, keys)}
	e.exec(`UPDATE site_rules SET api_token_max_days = 90`)
	return e
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) user(email, source string) *auth.User {
	e.t.Helper()
	id := uuid.New()
	e.exec(`INSERT INTO users (id, email, role, auth_source) VALUES ($1, $2, 'staff', $3)`, id, email, source)
	u, err := e.users.ByID(ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) create(u *auth.User, days int) (string, *Token) {
	e.t.Helper()
	secret, tok, err := e.Create(ctx, u, " nightly ", []string{FilesWrite, FilesRead, FilesRead}, days)
	if err != nil {
		e.t.Fatal(err)
	}
	return secret, tok
}

func TestLifeOfAToken(t *testing.T) {
	e := setup(t)
	ann, bob := e.user("ann@x.test", "local"), e.user("bob@x.test", "local")
	secret, tok := e.create(ann, 30)
	if !strings.HasPrefix(secret, Prefix) || tok.Name != "nightly" || !slices.Equal(tok.Scopes, []string{FilesRead, FilesWrite}) || !tok.Allows(FilesRead) || tok.Allows(SharesRead) {
		t.Fatalf("%+v", tok)
	}
	var leaked int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM api_tokens t WHERE t::text LIKE '%' || $1 || '%' OR t.token_hash = $1::bytea`, secret).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatal("the secret is stored", leaked, err)
	}
	if m := mailtest.Messages(t, e.pool, e.keys); len(m) != 1 || m[0].To != "ann@x.test" || strings.Contains(m[0].Body, secret) || !strings.Contains(m[0].Body, "nightly") {
		t.Fatal(m)
	}

	got, err := e.Lookup(ctx, secret)
	if err != nil || got.ID != tok.ID || got.UserID != ann.ID {
		t.Fatal(got, err)
	}
	if ok, err := e.Usable(ctx, got, ann); err != nil || !ok {
		t.Fatal(ok, err)
	}
	for _, s := range []string{"", "sxp_", secret + "x", strings.TrimPrefix(secret, Prefix)} {
		if _, err := e.Lookup(ctx, s); !errors.Is(err, ErrNotFound) {
			t.Error(s, err)
		}
	}
	if err := e.Used(ctx, got, "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if l, err := e.List(ctx, ann); err != nil || len(l) != 1 || l[0].LastIP != "10.0.0.1" || l[0].LastUsedAt == nil {
		t.Fatalf("%+v %v", l, err)
	}
	if l, err := e.List(ctx, bob); err != nil || len(l) != 0 {
		t.Fatal(l, err)
	}
	if err := e.Delete(ctx, bob.ID, tok.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("deleted someone else's token", err)
	}
	if err := e.Delete(ctx, ann.ID, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Lookup(ctx, secret); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestCreateRefuses(t *testing.T) {
	e := setup(t)
	u := e.user("ann@x.test", "local")
	files := []string{FilesRead}
	for _, c := range []struct {
		name        string
		scopes      []string
		days        int
		field, code string
	}{
		{" ", files, 1, "name", "required"}, {strings.Repeat("名", maxName+1), files, 1, "name", "too_long"}, {"a\nb", files, 1, "name", "invalid"},
		{"x", nil, 1, "scopes", "required"}, {"x", []string{FilesRead, "admin"}, 1, "scopes", "invalid"},
		{"x", files, 0, "days", "out_of_range"}, {"x", files, 91, "days", "out_of_range"},
	} {
		var ve *ValidationError
		if _, _, err := e.Create(ctx, u, c.name, c.scopes, c.days); !errors.As(err, &ve) || *ve != (ValidationError{c.field, c.code}) || err.Error() == "" {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for range maxPerUser {
		e.create(u, 1)
	}
	if _, _, err := e.Create(ctx, u, "x", files, 1); !errors.Is(err, ErrTooMany) {
		t.Fatal(err)
	}
	gone := e.user("gone@x.test", "local")
	e.exec(`UPDATE users SET disabled = true WHERE id = $1`, gone.ID) // between the request's check and ours
	if _, _, err := e.Create(ctx, gone, "x", files, 1); err == nil {
		t.Fatal("a disabled account got a token")
	}
	e.exec(`UPDATE site_rules SET api_token_max_days = 0`)
	if _, _, err := e.Create(ctx, u, "x", files, 1); !errors.Is(err, ErrOff) {
		t.Fatal(err)
	}
}

// The rules bind tokens made before they were tightened.
func TestRulesBindOldTokens(t *testing.T) {
	e := setup(t)
	ann, sso := e.user("ann@x.test", "local"), e.user("sso@x.test", "oidc")
	start := time.Now()
	if d, err := e.MaxDays(ctx, sso); err != nil || d != OIDCMaxDays {
		t.Fatal(d, err)
	}
	secret, _ := e.create(ann, 90)
	usable := func(after time.Duration) bool {
		t.Helper()
		e.now = func() time.Time { return start.Add(after) }
		tok, err := e.Lookup(ctx, secret)
		if errors.Is(err, ErrNotFound) {
			return false
		}
		if err != nil {
			t.Fatal(err)
		}
		ok, err := e.Usable(ctx, tok, ann)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	const day = 24 * time.Hour
	if !usable(20*day) || usable(91*day) {
		t.Fatal("wrong lifetime")
	}
	e.exec(`UPDATE site_rules SET api_token_max_days = 10`)
	if usable(20*day) || !usable(9*day) {
		t.Fatal("the shorter limit does not bind")
	}
	e.exec(`UPDATE site_rules SET force_totp = true`)
	if usable(day) {
		t.Fatal("usable without the second factor the rules demand")
	}
	e.exec(`UPDATE site_rules SET force_totp = false, api_token_max_days = 0`)
	if usable(time.Minute) {
		t.Fatal("usable while tokens are off")
	}
}

// Only one of several requests asks the directory, and a failed ask can be handed back.
func TestClaimCheck(t *testing.T) {
	e := setup(t)
	_, tok := e.create(e.user("ann@x.test", "ldap"), 5)
	claim := func() bool {
		t.Helper()
		ok, err := e.ClaimCheck(ctx, tok, 15*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if claim() {
		t.Fatal("claimed right after the sign-in that made the token")
	}
	e.exec(`UPDATE api_tokens SET checked_at = now() - interval '16 minutes'`)
	if !claim() {
		t.Fatal("a check that is due was not claimed")
	}
	if claim() {
		t.Fatal("claimed twice")
	}
	if err := e.Unclaim(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if !claim() {
		t.Fatal("a handed-back check is not due")
	}
}
