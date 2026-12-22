package account

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tntrock/secure-exchange/internal/mail"
)

// Holdings counts what an account owns and Handover moves.
type Holdings struct {
	Files    int64 `json:"files"`
	Bytes    int64 `json:"bytes"`
	Shares   int64 `json:"shares"`
	Requests int64 `json:"requests"`
	Forms    int64 `json:"forms"`
	Vendors  int64 `json:"vendors"`    // vendor accounts it created: they may upload to their creator
	Spaces   int64 `json:"workspaces"` // shared spaces; Files counts what is in them too
}

func (h Holdings) empty() bool { return h == Holdings{} }

func holdings(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, id uuid.UUID) (h Holdings, err error) {
	return h, q.QueryRow(ctx, `SELECT count(*), COALESCE(sum(size), 0),
			(SELECT count(*) FROM shares WHERE owner_id = $1), (SELECT count(*) FROM upload_requests WHERE owner_id = $1),
			(SELECT count(*) FROM forms WHERE owner_id = $1), (SELECT count(*) FROM users WHERE created_by = $1 AND role = 'vendor'),
			(SELECT count(*) FROM workspaces WHERE owner_id = $1)
		FROM files WHERE owner_id = $1 AND deleted_at IS NULL`, id).Scan(&h.Files, &h.Bytes, &h.Shares, &h.Requests, &h.Forms, &h.Vendors, &h.Spaces)
}

// Holdings reports what the account owns.
func (s *Service) Holdings(ctx context.Context, id uuid.UUID) (Holdings, error) {
	if _, err := s.get(ctx, id); err != nil {
		return Holdings{}, err
	}
	return holdings(ctx, s.pool, id)
}

// Handover gives everything the disabled staff account from owns to the usable staff account to, and mails the
// new owner. Links keep working: shares and requests, dead while their owner is disabled, come back to life. The
// new owner's quota is not checked, or nobody could take over a large account; it only stops their next upload.
func (s *Service) Handover(ctx context.Context, from, to uuid.UUID) (h Holdings, err error) {
	if from == to {
		return h, invalid("to", "invalid")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return h, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT `+accountCols+` WHERE id IN ($1, $2) ORDER BY id FOR UPDATE`, from, to)
	if err != nil {
		return h, err
	}
	acc := map[uuid.UUID]*Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			rows.Close()
			return h, err
		}
		acc[a.ID] = a
	}
	if err := rows.Err(); err != nil {
		return h, err
	}
	src, dst := acc[from], acc[to]
	switch {
	case src == nil:
		return h, ErrNotFound
	case src.Role == "vendor" || src.Status != "disabled": // an active owner could be changing things meanwhile
		return h, ErrState
	case dst == nil || dst.Role == "vendor" || dst.Status != "active":
		return h, invalid("to", "invalid")
	}
	// uploads first: one that finishes meanwhile is then either already a file below, or finds its new owner
	if _, err := tx.Exec(ctx, `UPDATE uploads SET owner_id = $2 WHERE owner_id = $1`, from, to); err != nil {
		return h, err
	}
	if h, err = holdings(ctx, tx, from); err != nil {
		return h, err
	}
	if h.empty() {
		return h, tx.Commit(ctx)
	}
	for _, q := range []string{
		`UPDATE files SET owner_id = $2 WHERE owner_id = $1 AND deleted_at IS NULL`,
		`UPDATE shares SET owner_id = $2 WHERE owner_id = $1`,
		`UPDATE upload_requests SET owner_id = $2 WHERE owner_id = $1`,
		`UPDATE forms SET owner_id = $2 WHERE owner_id = $1`,
		`INSERT INTO workspace_members (workspace_id, user_id, role) SELECT id, $2, 'manager' FROM workspaces WHERE owner_id = $1
			ON CONFLICT (workspace_id, user_id) DO UPDATE SET role = 'manager'`,
		`DELETE FROM workspace_members m USING workspaces w WHERE w.id = m.workspace_id AND w.owner_id = $1 AND m.user_id <> $2 AND m.user_id = $1`,
		`UPDATE workspaces SET owner_id = $2 WHERE owner_id = $1`,
		`UPDATE users SET created_by = $2 WHERE created_by = $1 AND role = 'vendor'`,
	} {
		if _, err := tx.Exec(ctx, q, from, to); err != nil {
			return h, err
		}
	}
	who := src.DisplayName
	if who == "" {
		who = src.Email
	}
	subject, body := mail.Handover(who, h.Files, h.Shares, h.Requests, h.Forms, h.Vendors, h.Spaces, s.baseURL+"/files")
	if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: dst.Email, Subject: subject, Body: body}); err != nil {
		return h, err
	}
	return h, tx.Commit(ctx)
}
