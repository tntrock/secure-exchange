// Package otp issues and checks the six-digit codes that shares, upload requests and forms mail to people
// without an account. Each keeps its codes in a table of its own; the rules are the same and live here.
package otp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	TTL      = 10 * time.Minute
	Attempts = 5 // wrong guesses before a code is dead
	PerHour  = 10
	PerDay   = 20
)

// Store names a table of codes and the column holding whom a code belongs to. Both go into the SQL as they
// are: constants only.
type Store struct{ Table, Owner string }

// Hash is what is stored of a code; the code's own id salts it.
func Hash(id uuid.UUID, code string) []byte {
	h := sha256.Sum256(append(id[:], code...))
	return h[:]
}

// Issue makes a new code for owner and ends the earlier ones. ok is false when owner had too many lately: a
// backstop against guessing by requesting code after code; the HTTP rate limit is the main guard.
func (s Store) Issue(ctx context.Context, tx pgx.Tx, owner uuid.UUID, now time.Time) (code string, ok bool, err error) {
	var lastHour, lastDay int
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE created_at > now() - interval '1 hour'), count(*)
		FROM `+s.Table+` WHERE `+s.Owner+` = $1 AND created_at > now() - interval '24 hours'`, owner).Scan(&lastHour, &lastDay); err != nil {
		return "", false, err
	}
	if lastHour >= PerHour || lastDay >= PerDay {
		return "", false, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", false, err
	}
	code = fmt.Sprintf("%06d", n.Int64())
	id := uuid.New()
	if _, err := tx.Exec(ctx, `UPDATE `+s.Table+` SET used_at = now() WHERE `+s.Owner+` = $1 AND used_at IS NULL`, owner); err != nil {
		return "", false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO `+s.Table+` (id, `+s.Owner+`, code_hash, expires_at) VALUES ($1,$2,$3,$4)`, id, owner, Hash(id, code), now.Add(TTL))
	return code, err == nil, err
}

// Check uses up owner's current code if code is right. On false the caller must still commit tx, or the wrong
// guess is not counted; rolling back after true leaves the code usable.
func (s Store) Check(ctx context.Context, tx pgx.Tx, owner uuid.UUID, code string, now time.Time) (bool, error) {
	var id uuid.UUID
	var hash []byte
	var attempts int
	err := tx.QueryRow(ctx, `SELECT id, code_hash, attempts FROM `+s.Table+` WHERE `+s.Owner+` = $1 AND used_at IS NULL AND expires_at > $2
		ORDER BY created_at DESC LIMIT 1 FOR UPDATE`, owner, now).Scan(&id, &hash, &attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || attempts >= Attempts {
		return false, err
	}
	if subtle.ConstantTimeCompare(hash, Hash(id, code)) != 1 {
		_, err := tx.Exec(ctx, `UPDATE `+s.Table+` SET attempts = attempts + 1 WHERE id = $1`, id)
		return false, err
	}
	_, err = tx.Exec(ctx, `UPDATE `+s.Table+` SET used_at = now() WHERE id = $1`, id)
	return err == nil, err
}
