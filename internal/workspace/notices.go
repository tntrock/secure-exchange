package workspace

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tntrock/secure-exchange/internal/mail"
)

const (
	digestEvery = 24 * time.Hour
	warnBefore  = 7 * 24 * time.Hour
	digestNames = 20
)

// Run sends what is due every `every` until ctx is done.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := errors.Join(s.digests(ctx), s.warnings(ctx)); err != nil && ctx.Err() == nil {
			slog.Error("workspace notices", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// usable is the condition for an account (u) that can sign in.
const usable = `NOT u.disabled AND u.approval = 'approved' AND (u.expires_at IS NULL OR u.expires_at > now())`

// digests tells members about files others added, at most once a day each. A file still being scanned holds the
// digest's upper end back, so it is in a later one; so does the last minute, for uploads not committed yet.
func (s *Service) digests(ctx context.Context) error {
	rl, err := s.rules.Get(ctx) // before the tx: never use a pool helper while holding one
	if err != nil {
		return err
	}
	const fresh = `FROM files f WHERE f.workspace_id = w.id AND f.deleted_at IS NULL AND f.superseded_at IS NULL AND f.uploaded_by <> m.user_id
		AND ` + open + ` AND f.created_at >= m.digest_to AND f.created_at < x.upto`
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT w.id, w.name, m.user_id, u.email, u.role = 'vendor', x.upto, (SELECT count(*) `+fresh+`),
				ARRAY(SELECT f.name `+fresh+` ORDER BY f.created_at DESC LIMIT $3)
			FROM workspace_members m JOIN workspaces w ON w.id = m.workspace_id JOIN users u ON u.id = m.user_id
			CROSS JOIN LATERAL (SELECT LEAST(min(p.created_at), now() - interval '1 minute') AS upto FROM files p
				WHERE p.workspace_id = w.id AND p.deleted_at IS NULL AND p.scan_status = 'pending') x
			WHERE m.notify AND m.digest_at < $2 AND w.closed_at IS NULL AND w.expires_at > $1 AND `+usable+`
				AND EXISTS (SELECT 1 `+fresh+`) FOR UPDATE OF m SKIP LOCKED`, s.now(), s.now().Add(-digestEvery), digestNames)
		if err != nil {
			return err
		}
		type due struct {
			Space  uuid.UUID
			Name   string
			User   uuid.UUID
			Email  string
			Vendor bool
			Upto   time.Time
			Count  int
			Files  []string
		}
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
		if err != nil {
			return err
		}
		for _, d := range list {
			if !d.Vendor || rl.DomainAllowed(d.Email) {
				subject, body := mail.WorkspaceDigest(d.Name, d.Files, d.Count, s.baseURL+"/workspaces/"+d.Space.String())
				if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: d.Email, Subject: subject, Body: body}); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE workspace_members SET digest_at = $3, digest_to = $4 WHERE workspace_id = $1 AND user_id = $2`, d.Space, d.User, s.now(), d.Upto); err != nil {
				return err
			}
		}
		return nil
	})
}

// warnings reminds managers once that a space is about to end; a new end date is reminded of again.
func (s *Service) warnings(ctx context.Context) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `WITH w AS (UPDATE workspaces SET warned_for = expires_at WHERE closed_at IS NULL AND expires_at > $1 AND expires_at <= $2
				AND created_at < expires_at - ($2 - $1::timestamptz) AND warned_for IS DISTINCT FROM expires_at RETURNING id, name, expires_at)
			SELECT w.id, w.name, w.expires_at, u.email FROM w JOIN workspace_members m ON m.workspace_id = w.id AND m.role = 'manager'
			JOIN users u ON u.id = m.user_id WHERE `+usable, s.now(), s.now().Add(warnBefore))
		if err != nil {
			return err
		}
		type due struct {
			ID    uuid.UUID
			Name  string
			Ends  time.Time
			Email string
		}
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
		if err != nil {
			return err
		}
		for _, d := range list {
			subject, body := mail.WorkspaceEnding(d.Name, s.baseURL+"/workspaces/"+d.ID.String(), d.Ends)
			if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: d.Email, Subject: subject, Body: body}); err != nil {
				return err
			}
		}
		return nil
	})
}

// SetNotify turns the caller's own digest for the space on or off.
func (s *Service) SetNotify(ctx context.Context, a *Access, on bool) error {
	_, err := s.pool.Exec(ctx, `UPDATE workspace_members SET notify = $3, digest_to = now() WHERE workspace_id = $1 AND user_id = $2`, a.ID, a.User.ID, on)
	return err
}
