package share

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNotCurrent refuses a replacement of a version that is no longer the current one.
var ErrNotCurrent = errors.New("share: not the current version")

// Replaced says what Replace did, for the audit log.
type Replaced struct {
	Version int
	Shares  []uuid.UUID // now carry the new version
}

// Replace makes file next the current version of file cur: it takes cur's place in every share that is not
// revoked, so their links serve it from the next request on. cur stays as an earlier version. next is either a
// file with no other versions, or an earlier version of cur, which brings that one back. A share that is view-only
// takes a file whose preview is still being made; it shows as soon as it is ready. Files in a shared space have
// space set; those are never on a share.
func (s *Service) Replace(ctx context.Context, owner uuid.UUID, space *uuid.UUID, cur, next uuid.UUID) (*Replaced, error) {
	if cur == next {
		return nil, invalid("file", "invalid")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rl, err := s.rules.GetTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	// shares before files, the order Update locks in
	rows, err := tx.Query(ctx, `SELECT s.id, s.allow_download, s.revoked_at IS NULL AND s.expires_at > $2 FROM shares s
		WHERE s.revoked_at IS NULL AND s.id IN (SELECT share_id FROM share_files WHERE file_id = $1) ORDER BY s.id FOR UPDATE`, cur, s.now())
	if err != nil {
		return nil, err
	}
	type target struct {
		ID             uuid.UUID
		Download, Live bool
	}
	shares, err := pgx.CollectRows(rows, pgx.RowToStructByPos[target])
	if err != nil {
		return nil, err
	}
	type file struct {
		ID         uuid.UUID
		Series     *uuid.UUID
		Version    int
		Superseded *time.Time
		Scan       string
		Preview    string
	}
	rows, err = tx.Query(ctx, `SELECT f.id, f.series_id, f.version, f.superseded_at, f.scan_status, COALESCE((SELECT status FROM file_previews WHERE file_id = f.id), 'pending')
		FROM files f WHERE f.id IN ($1, $2) AND f.owner_id = $3 AND f.workspace_id IS NOT DISTINCT FROM $4 AND f.deleted_at IS NULL AND (f.form_field IS NULL OR f.form_saved) ORDER BY f.id FOR UPDATE`, cur, next, owner, space)
	if err != nil {
		return nil, err
	}
	files, err := pgx.CollectRows(rows, pgx.RowToStructByPos[file])
	if err != nil {
		return nil, err
	}
	if len(files) != 2 {
		return nil, ErrNotFound
	}
	old, fresh := files[0], files[1]
	if old.ID != cur {
		old, fresh = fresh, old
	}
	series := cur
	if old.Series != nil {
		series = *old.Series
	}
	switch {
	case old.Superseded != nil:
		return nil, ErrNotCurrent
	case fresh.Series != nil && *fresh.Series != series: // versions of something else
		return nil, invalid("file", "invalid")
	case !slices.Contains([]string{"none", "clean", "skipped"}, fresh.Scan):
		return nil, invalid("file", "not_scanned")
	}
	r := &Replaced{Version: fresh.Version}
	for _, sh := range shares {
		r.Shares = append(r.Shares, sh.ID)
		if sh.Live && (!sh.Download || rl.ForbidDownload) && slices.Contains([]string{"failed", "unsupported", "too_large"}, fresh.Preview) {
			return nil, invalid("file", "not_previewable")
		}
	}
	if fresh.Series == nil {
		if err := tx.QueryRow(ctx, `SELECT max(version) + 1 FROM files WHERE id = $1 OR series_id = $2`, cur, series).Scan(&r.Version); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE files SET series_id = $3, superseded_at = CASE WHEN id = $1 THEN now() END,
		version = CASE WHEN id = $2 THEN $4 ELSE version END WHERE id IN ($1, $2)`, cur, next, series, r.Version); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO share_files (share_id, file_id) SELECT unnest($1::uuid[]), $2 ON CONFLICT DO NOTHING`, r.Shares, next); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM share_files WHERE file_id = $2 AND share_id = ANY($1)`, r.Shares, cur); err != nil {
		return nil, err
	}
	if rl.MaxShareBytes > 0 {
		var over bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM share_files sf JOIN files f ON f.id = sf.file_id JOIN shares s ON s.id = sf.share_id
			WHERE sf.share_id = ANY($1) AND s.expires_at > $3 AND f.deleted_at IS NULL GROUP BY sf.share_id HAVING sum(f.size) > $2)`, r.Shares, rl.MaxShareBytes, s.now()).Scan(&over); err != nil {
			return nil, err
		}
		if over {
			return nil, invalid("file", "too_large")
		}
	}
	return r, tx.Commit(ctx)
}
