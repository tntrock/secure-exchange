package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/preview"
	"github.com/tntrock/secure-exchange/internal/share"
)

// grant is one person's access to somebody else's files, as already checked for this request. The download and
// preview handlers know nothing else about where the access comes from.
type grant struct {
	files  string    // query for the ids of the files it covers, by source ($1)
	source uuid.UUID // what the files are reached through
	detail string    // the audit detail key that names source

	email                    string // on the watermark
	actorType, actorID       string
	allowDownload, watermark bool

	who         preview.Who // for the traces
	sessionHash []byte

	downloaded func(ctx context.Context, file uuid.UUID) error // after a file was sent; may be nil
}

func (s *server) shareGrant(a *share.Access) *grant {
	g := &grant{files: `SELECT file_id FROM share_files WHERE share_id = $1`, source: a.Share.ID, detail: "share_id",
		email: a.Recipient.Email, actorType: "recipient", actorID: a.Recipient.ID.String(),
		allowDownload: a.Share.AllowDownload, watermark: a.Share.Watermark,
		who: preview.Who{Share: &a.Share.ID, Recipient: &a.Recipient.ID}, sessionHash: a.SessionHash,
		downloaded: func(ctx context.Context, file uuid.UUID) error { return s.Shares.RecordDownload(ctx, a, file) }}
	if a.Recipient.VendorID != nil {
		g.actorType, g.actorID = "vendor", a.Recipient.VendorID.String()
	}
	return g
}

// event starts an audit entry for something done through g.
func (g *grant) event() audit.Event {
	return audit.Event{ActorType: g.actorType, ActorID: g.actorID, Detail: map[string]any{g.detail: g.source.String()}}
}

// grantedFile resolves {fid} to a live, scan-clean file covered by g; otherwise it writes the refusal.
// allowDownload does not matter here: files that may not be downloaded may still be viewed.
func (s *server) grantedFile(w http.ResponseWriter, r *http.Request, g *grant) (*fileRow, bool) {
	fid, ok := pathUUID(w, r, "fid")
	if !ok {
		return nil, false
	}
	f := &fileRow{id: fid}
	err := s.Pool.QueryRow(r.Context(), `SELECT name, size, sha256, wrapped_dek, key_id, storage_key, scan_status
		FROM files WHERE id = $2 AND deleted_at IS NULL AND id IN (`+g.files+`)`, g.source, fid).
		Scan(&f.name, &f.size, &f.sum, &f.wrappedDEK, &f.keyID, &f.key, &f.scan)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
		return nil, false
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return nil, false
	}
	if code, msg := scanRefusal(f.scan); code != 0 {
		writeJSON(w, code, errBody(msg))
		return nil, false
	}
	return f, true
}
