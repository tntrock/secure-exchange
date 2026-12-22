package account

import (
	"context"

	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/mail"
)

// ChangePassword replaces u's own password after checking the current one. Whoever knew the old one is out: every
// other session and all API tokens end, and the account's owner is told by mail. session is the caller's own.
func (s *Service) ChangePassword(ctx context.Context, u *auth.User, session, current, next string) error {
	if u.AuthSource != "local" {
		return ErrExternal
	}
	if !auth.VerifyPassword(u.PasswordHash, current) {
		return ErrBadPassword
	}
	if c := auth.ValidPassword(next); c != "" {
		return invalid("password", c)
	}
	if next == current {
		return invalid("password", "unchanged")
	}
	hash, err := auth.HashPassword(next)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// changed or reset meanwhile: what was checked above is no longer the password
	tag, err := tx.Exec(ctx, `UPDATE users SET password_hash = $3 WHERE id = $1 AND password_hash = $2 AND NOT disabled`, u.ID, u.PasswordHash, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrBadPassword
	}
	if _, err := tx.Exec(ctx, `WITH t AS (DELETE FROM api_tokens WHERE user_id = $1) DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`,
		u.ID, auth.TokenHash(session)); err != nil {
		return err
	}
	subject, body := mail.PasswordChanged(s.baseURL)
	if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: u.Email, Subject: subject, Body: body}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
