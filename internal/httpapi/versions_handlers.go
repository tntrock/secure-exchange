package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/share"
)

// listVersions lists the live versions of the caller's file, newest number first.
func (s *server) listVersions(w http.ResponseWriter, r *http.Request) {
	f, ok := s.ownFile(w, r)
	if !ok {
		return
	}
	rows, err := s.Pool.Query(r.Context(), `SELECT id, version, name, size, created_at, superseded_at IS NULL FROM files
		WHERE deleted_at IS NULL AND (id = $1 OR series_id = (SELECT series_id FROM files WHERE id = $1)) ORDER BY version DESC`, f.id)
	if err != nil {
		slog.Error("versions", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return
	}
	type item struct {
		ID        uuid.UUID `json:"id"`
		Version   int       `json:"version"`
		Name      string    `json:"name"`
		Size      int64     `json:"size"`
		CreatedAt time.Time `json:"created_at"`
		Current   bool      `json:"current"`
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[item])
	if err != nil {
		slog.Error("versions", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// replaceFile makes another of the caller's files the current version of file {id}.
func (s *server) replaceFile(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		With uuid.UUID `json:"with"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	u := auth.UserFrom(r.Context())
	if s.Mark.Policy == "block" { // a share that allows watermarked downloads must not get a file that cannot carry a mark
		rl, err := s.Rules.Get(r.Context())
		var marked bool
		if err == nil {
			err = s.Pool.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM shares s JOIN share_files f ON f.share_id = s.id
				WHERE f.file_id = $1 AND s.owner_id = $2 AND s.revoked_at IS NULL AND s.allow_download AND (s.watermark OR $3))`, id, u.ID, rl.ForceWatermark).Scan(&marked)
		}
		if err != nil {
			slog.Error("replace", "err", err)
			writeJSON(w, http.StatusInternalServerError, errBody("internal"))
			return
		}
		if marked && !rl.ForbidDownload && s.refuseUnmarkable(w, r, u.ID, []uuid.UUID{in.With}) {
			return
		}
	}
	done, err := s.Shares.Replace(r.Context(), u.ID, nil, id, in.With)
	if errors.Is(err, share.ErrNotCurrent) {
		writeJSON(w, http.StatusConflict, errBody("not_current"))
		return
	}
	if err != nil {
		shareErr(w, err)
		return
	}
	s.record(r, audit.Event{ActorID: u.ID.String(), Action: audit.ActFileReplace, TargetType: "file", TargetID: id.String(), Result: "ok",
		Detail: map[string]any{"new_file_id": in.With, "version": done.Version, "shares": len(done.Shares)}})
	for _, sh := range done.Shares { // so it also shows in each share's own history
		s.record(r, s.shareEvent(u, audit.ActShareUpdate, sh, map[string]any{"files_added": []uuid.UUID{in.With}, "files_removed": []uuid.UUID{id}, "new_version": done.Version}))
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": done.Version, "shares": len(done.Shares)})
}

// deleteIDs marks the caller's file deleted, and with a current version all earlier ones: they are only reachable
// through it. It returns what to remove from storage.
func (s *server) deleteIDs(r *http.Request, owner, id uuid.UUID) (keys map[uuid.UUID]string, err error) {
	rows, err := s.Pool.Query(r.Context(), `WITH t AS (SELECT series_id, superseded_at IS NULL AS current FROM files WHERE id = $1)
		UPDATE files f SET deleted_at = now() FROM t WHERE f.owner_id = $2 AND f.workspace_id IS NULL AND f.deleted_at IS NULL AND (f.id = $1 OR t.current AND f.series_id = t.series_id)
		RETURNING f.id, f.storage_key`, id, owner)
	if err != nil {
		return nil, err
	}
	keys = map[uuid.UUID]string{}
	var fid uuid.UUID
	var key string
	_, err = pgx.ForEachRow(rows, []any{&fid, &key}, func() error { keys[fid] = key; return nil })
	return keys, err
}
