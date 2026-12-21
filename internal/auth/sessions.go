package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Session struct {
	UserID    uuid.UUID
	MFAPassed bool
	ExpiresAt time.Time
	CheckedAt time.Time
}

// Sessions stores server-side sessions keyed by SHA-256 of the bearer token.
type Sessions struct{ pool *pgxpool.Pool }

func NewSessions(pool *pgxpool.Pool) *Sessions { return &Sessions{pool} }

// TokenHash is how a session token is stored: its SHA-256.
func TokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// Create returns a new 256-bit base64url token; only its hash is stored.
func (s *Sessions) Create(ctx context.Context, userID uuid.UUID, mfaPassed bool, ip, ua string, ttl time.Duration) (string, error) {
	b := make([]byte, 32)
	rand.Read(b) // never fails (Go ≥ 1.24)
	token := base64.RawURLEncoding.EncodeToString(b)
	_, err := s.pool.Exec(ctx, `INSERT INTO sessions (token_hash, user_id, mfa_passed, ip, user_agent, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)`, TokenHash(token), userID, mfaPassed, ip, ua, time.Now().Add(ttl))
	if err != nil {
		return "", err
	}
	return token, nil
}

// Lookup returns the unexpired session for token, or ErrNotFound.
func (s *Sessions) Lookup(ctx context.Context, token string) (*Session, error) {
	se := &Session{}
	err := s.pool.QueryRow(ctx, `SELECT user_id, mfa_passed, expires_at, checked_at FROM sessions WHERE token_hash=$1 AND expires_at > now()`,
		TokenHash(token)).Scan(&se.UserID, &se.MFAPassed, &se.ExpiresAt, &se.CheckedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return se, err
}

// PendingMFATTL is how long a password-only (half-logged-in) session lives.
const PendingMFATTL = 10 * time.Minute

// MarkMFA completes the second factor and extends the session to the full ttl.
func (s *Sessions) MarkMFA(ctx context.Context, token string, ttl time.Duration) error {
	_, err := s.pool.Exec(ctx, `UPDATE sessions SET mfa_passed=true, expires_at=$2 WHERE token_hash=$1`, TokenHash(token), time.Now().Add(ttl))
	return err
}

func (s *Sessions) Revoke(ctx context.Context, token string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1`, TokenHash(token))
	return err
}

// RevokeAllForUser ends every way userID is signed in: sessions and API tokens.
func (s *Sessions) RevokeAllForUser(ctx context.Context, userID uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `WITH t AS (DELETE FROM api_tokens WHERE user_id = $1) DELETE FROM sessions WHERE user_id = $1`, userID)
	return err
}

// ClaimCheck atomically claims the periodic directory re-check; true only for the one caller that won it.
func (s *Sessions) ClaimCheck(ctx context.Context, token string, every time.Duration) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `UPDATE sessions SET checked_at = now() WHERE token_hash = $1 AND checked_at < now() - $2::interval RETURNING true`,
		TokenHash(token), every).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return ok, err
}
