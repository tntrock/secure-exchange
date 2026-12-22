package workspace

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// open is the condition for files (f) that members other than the uploader may know about.
const open = `f.scan_status IN ('none','clean','skipped')`

type File struct {
	ID            uuid.UUID `json:"id"`
	Name          string    `json:"name"`
	Size          int64     `json:"size"`
	CreatedAt     time.Time `json:"created_at"`
	Tags          []string  `json:"tags"`
	Version       int       `json:"version"`
	Versions      int       `json:"versions"` // live ones
	Scan          string    `json:"scan_status"`
	PreviewKind   string    `json:"preview_kind"`
	PreviewStatus string    `json:"preview_status"`
	Uploader      string    `json:"uploader"`
	Mine          bool      `json:"mine"`
	Current       bool      `json:"current"`
}

func (s *Service) files(ctx context.Context, a *Access, where string, args ...any) ([]File, error) {
	rows, err := s.pool.Query(ctx, `SELECT f.id, f.name, f.size, f.created_at, f.tags, f.version,
			(SELECT count(*) FROM files x WHERE x.deleted_at IS NULL AND (x.id = f.id OR x.series_id = f.series_id)),
			f.scan_status, COALESCE(p.kind, 'none'), COALESCE(p.status, 'unsupported'), `+personName(a.User.Role == "vendor")+`, f.uploaded_by = $2, f.superseded_at IS NULL
		FROM files f JOIN users u ON u.id = f.uploaded_by LEFT JOIN vendor_orgs o ON o.id = u.vendor_org_id LEFT JOIN file_previews p ON p.file_id = f.id
		WHERE f.workspace_id = $1 AND f.deleted_at IS NULL AND (f.uploaded_by = $2 OR `+open+`) AND `+where, append([]any{a.ID, a.User.ID}, args...)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[File])
}

// Files lists the current versions. A file still being scanned, or found infected, is listed for its uploader only.
func (s *Service) Files(ctx context.Context, a *Access) ([]File, error) {
	return s.files(ctx, a, `f.superseded_at IS NULL ORDER BY f.created_at DESC, f.id`)
}

// Versions lists the live versions of a file; viewers only know the current one.
func (s *Service) Versions(ctx context.Context, a *Access, id uuid.UUID) ([]File, error) {
	if a.Role == Viewer {
		return nil, ErrForbidden
	}
	return s.files(ctx, a, `(f.id = $3 OR f.series_id = (SELECT series_id FROM files WHERE id = $3 AND workspace_id = $1)) ORDER BY f.version DESC`, id)
}

// Granted is the query for the ids of the files a may open, by space ($1).
func (a *Access) Granted() string {
	q := `SELECT f.id FROM files f WHERE f.workspace_id = $1`
	if a.Role == Viewer {
		q += ` AND f.superseded_at IS NULL`
	}
	return q
}

// CanReplace reports whether a may put file next in place of another one: it has to be a's own upload, or an
// earlier version, which any member may bring back.
func (s *Service) CanReplace(ctx context.Context, a *Access, next uuid.UUID) (ok bool, err error) {
	if !a.CanWrite() {
		return false, nil
	}
	err = s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM files WHERE id = $1 AND workspace_id = $2 AND deleted_at IS NULL
		AND (uploaded_by = $3 OR superseded_at IS NOT NULL))`, next, a.ID, a.User.ID).Scan(&ok)
	return ok, err
}

// Delete marks a file deleted, with a current version all earlier ones, and returns the storage keys to remove.
// Members delete only what they uploaded themselves, every version of it.
func (s *Service) Delete(ctx context.Context, a *Access, id uuid.UUID) (map[uuid.UUID]string, error) {
	if !a.CanWrite() && !a.CanManage() { // managers tidy up an ended space too
		return nil, ErrForbidden
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `WITH t AS (SELECT series_id, superseded_at IS NULL AS current FROM files WHERE id = $1 AND workspace_id = $2)
		UPDATE files f SET deleted_at = now() FROM t WHERE f.workspace_id = $2 AND f.deleted_at IS NULL AND (f.id = $1 OR t.current AND f.series_id = t.series_id)
		RETURNING f.id, f.storage_key, f.uploaded_by`, id, a.ID)
	if err != nil {
		return nil, err
	}
	keys, foreign := map[uuid.UUID]string{}, false
	var fid, by uuid.UUID
	var key string
	if _, err := pgx.ForEachRow(rows, []any{&fid, &key, &by}, func() error {
		keys[fid] = key
		foreign = foreign || by != a.User.ID
		return nil
	}); err != nil {
		return nil, err
	}
	switch {
	case len(keys) == 0:
		return nil, ErrNotFound
	case foreign && !a.CanManage():
		return nil, ErrForbidden
	}
	return keys, tx.Commit(ctx)
}

// SetTags replaces the tags of a file.
func (s *Service) SetTags(ctx context.Context, a *Access, id uuid.UUID, tags []string) ([]string, error) {
	if !a.CanWrite() {
		return nil, ErrForbidden
	}
	out := []string{}
	for _, t := range tags {
		t = strings.TrimSpace(strings.Map(oneLine, t))
		if utf8.RuneCountInString(t) > maxTag {
			return nil, invalid("tags", "too_long")
		}
		if t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	if len(out) > maxTags {
		return nil, invalid("tags", "too_many")
	}
	tag, err := s.pool.Exec(ctx, `UPDATE files f SET tags = $3 WHERE f.id = $1 AND f.workspace_id = $2 AND f.deleted_at IS NULL AND f.superseded_at IS NULL
		AND (f.uploaded_by = $4 OR `+open+`)`, id, a.ID, out, a.User.ID)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return out, err
}
