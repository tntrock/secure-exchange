// Package apitoken issues and checks the personal API tokens staff use in scripts. A token acts as its
// user, limited to the scopes it was given; it never reaches admin or account routes.
package apitoken

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/rules"
)

// Scopes. A route that takes tokens names the one it needs.
const (
	FilesRead     = "files:read"
	FilesWrite    = "files:write"
	SharesRead    = "shares:read"
	SharesWrite   = "shares:write"
	RequestsRead  = "requests:read"
	RequestsWrite = "requests:write"
	FormsRead     = "forms:read"
)

// Scopes lists every scope, in the order the page shows them.
var Scopes = []string{FilesRead, FilesWrite, SharesRead, SharesWrite, RequestsRead, RequestsWrite, FormsRead}

const (
	// Prefix marks a token, so secret scanners (and people) can recognise a leaked one.
	Prefix     = "sxp_"
	maxPerUser = 20
	maxName    = 100
	// OIDCMaxDays caps tokens of single sign-on accounts: unlike LDAP there is no directory to ask whether
	// the person still works here, so such a token must not live long.
	OIDCMaxDays = 30
)

var (
	ErrNotFound = errors.New("apitoken: not found")
	ErrOff      = errors.New("apitoken: turned off by the administrator")
	ErrTooMany  = errors.New("apitoken: too many tokens")
)

// ValidationError names the offending JSON field and a machine-readable code.
type ValidationError struct{ Field, Code string }

func (e *ValidationError) Error() string { return "apitoken: " + e.Field + ": " + e.Code }

type Token struct {
	ID, UserID           uuid.UUID
	Name                 string
	Scopes               []string
	ExpiresAt, CreatedAt time.Time
	LastUsedAt           *time.Time
	LastIP               string
}

// Allows reports whether t carries scope; "" is a route open to any token.
func (t *Token) Allows(scope string) bool { return scope == "" || slices.Contains(t.Scopes, scope) }

type Service struct {
	pool    *pgxpool.Pool
	outbox  *mail.Outbox
	rules   *rules.Service
	baseURL string
	now     func() time.Time
}

func New(pool *pgxpool.Pool, outbox *mail.Outbox, rules *rules.Service, baseURL string) *Service {
	return &Service{pool: pool, outbox: outbox, rules: rules, baseURL: baseURL, now: time.Now}
}

func hash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// MaxDays is the longest life a token of u may have now; 0 means tokens are off.
func (s *Service) MaxDays(ctx context.Context, u *auth.User) (int, error) {
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return 0, err
	}
	return maxDays(rl, u), nil
}

func maxDays(rl rules.Rules, u *auth.User) int {
	if u.AuthSource == "oidc" {
		return min(rl.APITokenMaxDays, OIDCMaxDays)
	}
	return rl.APITokenMaxDays
}

// Create returns a new token for u; the secret is shown once and only its hash is stored. The user is told by
// mail, so a token made from a hijacked session does not go unnoticed.
func (s *Service) Create(ctx context.Context, u *auth.User, name string, scopes []string, days int) (string, *Token, error) {
	limit, err := s.MaxDays(ctx, u)
	if err != nil {
		return "", nil, err
	}
	if limit == 0 {
		return "", nil, ErrOff
	}
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return "", nil, &ValidationError{"name", "required"}
	case utf8.RuneCountInString(name) > maxName:
		return "", nil, &ValidationError{"name", "too_long"}
	case !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }):
		return "", nil, &ValidationError{"name", "invalid"}
	case len(scopes) == 0:
		return "", nil, &ValidationError{"scopes", "required"}
	case days < 1 || days > limit:
		return "", nil, &ValidationError{"days", "out_of_range"}
	}
	t := &Token{ID: uuid.New(), UserID: u.ID, Name: name, CreatedAt: s.now(), ExpiresAt: s.now().AddDate(0, 0, days)}
	for _, sc := range Scopes { // canonical order, no repeats
		if slices.Contains(scopes, sc) {
			t.Scopes = append(t.Scopes, sc)
		}
	}
	if slices.ContainsFunc(scopes, func(sc string) bool { return !slices.Contains(Scopes, sc) }) {
		return "", nil, &ValidationError{"scopes", "invalid"}
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	secret := Prefix + base64.RawURLEncoding.EncodeToString(b)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback(ctx)
	// the user's row lock serialises concurrent creations, so the cap holds; a disabled account gets nothing
	var n int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM api_tokens WHERE user_id = u.id) FROM users u WHERE u.id = $1 AND NOT u.disabled FOR UPDATE`, u.ID).Scan(&n); err != nil {
		return "", nil, err
	}
	if n >= maxPerUser {
		return "", nil, ErrTooMany
	}
	if _, err := tx.Exec(ctx, `INSERT INTO api_tokens (id, user_id, token_hash, name, scopes, expires_at, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		t.ID, t.UserID, hash(secret), t.Name, t.Scopes, t.ExpiresAt, t.CreatedAt); err != nil {
		return "", nil, err
	}
	subject, body := mail.TokenCreated(t.Name, strings.Join(t.Scopes, ", "), t.ExpiresAt, s.baseURL+"/settings/tokens")
	if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: u.Email, Subject: subject, Body: body}); err != nil {
		return "", nil, err
	}
	return secret, t, tx.Commit(ctx)
}

const cols = `id, user_id, name, scopes, expires_at, created_at, last_used_at, last_ip`

func scan(row pgx.Row) (*Token, error) {
	t := &Token{}
	err := row.Scan(&t.ID, &t.UserID, &t.Name, &t.Scopes, &t.ExpiresAt, &t.CreatedAt, &t.LastUsedAt, &t.LastIP)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

// cap shortens t to what the rules allow today: tightening the rule also binds tokens already made.
func (t *Token) cap(days int) {
	if end := t.CreatedAt.AddDate(0, 0, days); end.Before(t.ExpiresAt) {
		t.ExpiresAt = end
	}
}

// List returns u's tokens, oldest first, expired ones included until they are purged.
func (s *Service) List(ctx context.Context, u *auth.User) ([]Token, error) {
	limit, err := s.MaxDays(ctx, u)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+cols+` FROM api_tokens WHERE user_id = $1 ORDER BY created_at, id`, u.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Token{}
	for rows.Next() {
		t, err := scan(rows)
		if err != nil {
			return nil, err
		}
		t.cap(limit)
		out = append(out, *t)
	}
	return out, rows.Err()
}

// Delete revokes one of userID's tokens.
func (s *Service) Delete(ctx context.Context, userID, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM api_tokens WHERE id = $1 AND user_id = $2`, id, userID)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// Lookup returns the unexpired token behind secret, or ErrNotFound. The caller loads and checks the user, then
// calls Usable.
func (s *Service) Lookup(ctx context.Context, secret string) (*Token, error) {
	if !strings.HasPrefix(secret, Prefix) {
		return nil, ErrNotFound
	}
	return scan(s.pool.QueryRow(ctx, `SELECT `+cols+` FROM api_tokens WHERE token_hash = $1 AND expires_at > $2`, hash(secret), s.now()))
}

// Usable applies the current site rules to a token of u: tokens may be off, capped to a shorter life, or need
// the second factor its user has not set up.
func (s *Service) Usable(ctx context.Context, t *Token, u *auth.User) (bool, error) {
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return false, err
	}
	t.cap(maxDays(rl, u))
	if rl.ForceTOTP && u.AuthSource == "local" && !u.TOTPEnabled {
		return false, nil
	}
	return s.now().Before(t.ExpiresAt), nil
}

// Used stamps the token's last use, at most once a minute unless the address changed.
func (s *Service) Used(ctx context.Context, t *Token, ip string) error {
	_, err := s.pool.Exec(ctx, `UPDATE api_tokens SET last_used_at = $2, last_ip = $3
		WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $2::timestamptz - interval '1 minute' OR last_ip <> $3)`, t.ID, s.now(), ip)
	return err
}

// ClaimCheck atomically claims the periodic directory re-check of an LDAP user's token; true for the one caller
// that won it. Unclaim gives it back after a re-check that could not be done, so the next call tries again.
func (s *Service) ClaimCheck(ctx context.Context, t *Token, every time.Duration) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE api_tokens SET checked_at = now() WHERE id = $1 AND checked_at < now() - $2::interval`, t.ID, every)
	return tag.RowsAffected() == 1, err
}

func (s *Service) Unclaim(ctx context.Context, t *Token) error {
	_, err := s.pool.Exec(ctx, `UPDATE api_tokens SET checked_at = '-infinity' WHERE id = $1`, t.ID)
	return err
}
