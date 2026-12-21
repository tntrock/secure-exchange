package share

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// UpdateInput is the complete new state of what an owner may change on an existing share.
type UpdateInput struct {
	FileIDs   []uuid.UUID
	ExpiresAt time.Time
	MaxViews  *int // nil = unlimited
}

// Changes says what Update did, for the audit log. A nil or empty field did not change.
type Changes struct {
	FilesAdded, FilesRemoved []uuid.UUID
	ExpiresAt                *time.Time
	MaxViewsSet              bool
	MaxViews                 *int
}

// None reports that nothing changed.
func (c Changes) None() bool {
	return len(c.FilesAdded) == 0 && len(c.FilesRemoved) == 0 && c.ExpiresAt == nil && !c.MaxViewsSet
}

// Update changes the files, expiry and view cap of a share that is not revoked. The link, the recipients and
// the views already spent stay. Only what changes is held against today's rules, so a share made under looser
// ones can still have, say, a file replaced. An expired share can be extended, which makes its link work again.
// Recipients meet the new state on their next request; nobody is mailed.
func (s *Service) Update(ctx context.Context, ownerID, id uuid.UUID, in UpdateInput) (Changes, error) {
	var ch Changes
	want := dedupIDs(in.FileIDs)
	if len(want) == 0 {
		return ch, invalid("file_ids", "required")
	}
	if len(want) > maxFiles {
		return ch, invalid("file_ids", "too_many")
	}
	if in.ExpiresAt.IsZero() {
		return ch, invalid("expires_at", "required")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ch, err
	}
	defer tx.Rollback(ctx)
	var revoked *time.Time
	var expires time.Time
	var maxViews *int
	var allowDownload bool
	err = tx.QueryRow(ctx, `SELECT revoked_at, expires_at, max_views, allow_download FROM shares WHERE id = $1 AND owner_id = $2 FOR UPDATE`,
		id, ownerID).Scan(&revoked, &expires, &maxViews, &allowDownload)
	if errors.Is(err, pgx.ErrNoRows) {
		return ch, ErrNotFound
	}
	if err != nil {
		return ch, err
	}
	if revoked != nil {
		return ch, ErrRevoked
	}
	rl, err := s.rules.GetTx(ctx, tx)
	if err != nil {
		return ch, err
	}

	// the API reports whole seconds, so an expiry sent back unchanged has lost its fraction
	if in.ExpiresAt.Unix() != expires.Unix() {
		if err := s.checkLimits(in.ExpiresAt, nil, rl); err != nil {
			return ch, err
		}
		expires, ch.ExpiresAt = in.ExpiresAt, &in.ExpiresAt
	} else if !s.now().Before(expires) {
		return ch, ErrExpired // extend it first, or together with the other changes
	}
	if ch.MaxViewsSet = (in.MaxViews == nil) != (maxViews == nil) || in.MaxViews != nil && *in.MaxViews != *maxViews; ch.MaxViewsSet {
		if in.MaxViews != nil && (*in.MaxViews < 1 || *in.MaxViews > maxViewsCap) {
			return ch, invalid("max_views", "out_of_range")
		}
		ch.MaxViews = in.MaxViews
	}

	rows, err := tx.Query(ctx, `SELECT file_id FROM share_files WHERE share_id = $1`, id)
	if err != nil {
		return ch, err
	}
	have, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return ch, err
	}
	for _, f := range want {
		if !slices.Contains(have, f) {
			ch.FilesAdded = append(ch.FilesAdded, f)
		}
	}
	for _, f := range have {
		if !slices.Contains(want, f) {
			ch.FilesRemoved = append(ch.FilesRemoved, f)
		}
	}
	if len(ch.FilesAdded) > 0 {
		if err := checkFiles(ctx, tx, ownerID, ch.FilesAdded, want, allowDownload && !rl.ForbidDownload, rl); err != nil {
			return ch, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO share_files (share_id, file_id) SELECT $1, unnest($2::uuid[])`, id, ch.FilesAdded); err != nil {
			return ch, err
		}
	}
	if len(ch.FilesRemoved) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM share_files WHERE share_id = $1 AND file_id = ANY($2)`, id, ch.FilesRemoved); err != nil {
			return ch, err
		}
	}
	if ch.None() {
		return ch, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE shares SET expires_at = $2, max_views = $3 WHERE id = $1`, id, expires, in.MaxViews); err != nil {
		return ch, err
	}
	return ch, tx.Commit(ctx)
}
