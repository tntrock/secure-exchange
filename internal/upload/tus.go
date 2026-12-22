// Package upload implements resumable tus 1.0.0 uploads (core, creation,
// termination). Data is sealed chunk by chunk before it reaches the staging
// file, so plaintext never touches disk.
package upload

import (
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/base64"
	"errors"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/blob"
	"github.com/tntrock/secure-exchange/internal/config"
	"github.com/tntrock/secure-exchange/internal/forms"
	"github.com/tntrock/secure-exchange/internal/httpapi"
	"github.com/tntrock/secure-exchange/internal/intake"
	"github.com/tntrock/secure-exchange/internal/preview"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
	"github.com/tntrock/secure-exchange/internal/vendor"
	"github.com/tntrock/secure-exchange/internal/workspace"
)

const (
	tusVersion = "1.0.0"
	maxMetaLen = 255 // bytes kept of client-supplied filename / filetype
	// a PATCH that stalls this long between body reads is cut off, freeing its upload lock
	chunkReadTimeout = 60 * time.Second
)

type handler struct {
	pool       *pgxpool.Pool
	keys       *sxcrypto.Keyring
	store      blob.Store
	audit      *audit.Log
	stagingDir string
	maxSize    int64
	trusted    []netip.Prefix
	preview    config.PreviewConfig
	rules      *rules.Service
	forms      *forms.Service
	mux        *http.ServeMux

	// ponytail: in-process lock — single instance only; use a lease column for multi-instance
	mu     sync.Mutex
	active map[uuid.UUID]bool // uploads with a PATCH/DELETE in progress
}

// NewHandler serves the tus endpoints at /api/uploads/ (staff), /api/r/{token}/uploads/
// (external uploaders), /api/f/{token}/uploads/ (form respondents), /api/vendor/uploads/ (vendors) and
// /api/workspaces/{ws}/uploads/ (members of a shared space). The caller must put the user, and for a space
// workspace.WithAccess, in the request context and create stagingDir.
func NewHandler(pool *pgxpool.Pool, keys *sxcrypto.Keyring, store blob.Store, audit *audit.Log, stagingDir string, maxSize int64, trusted []netip.Prefix, pcfg config.PreviewConfig, rules *rules.Service, forms *forms.Service) http.Handler {
	h := &handler{pool: pool, keys: keys, store: store, audit: audit, stagingDir: stagingDir, maxSize: maxSize, trusted: trusted, preview: pcfg, rules: rules, forms: forms, mux: http.NewServeMux(), active: map[uuid.UUID]bool{}}
	for _, p := range []string{"/api/uploads/", "/api/r/{token}/uploads/", "/api/f/{token}/uploads/", "/api/vendor/uploads/", "/api/workspaces/{ws}/uploads/"} {
		h.mux.HandleFunc("OPTIONS "+p, h.options)
		h.mux.HandleFunc("POST "+p+"{$}", h.create)
		h.mux.HandleFunc("HEAD "+p+"{id}", h.head)
		h.mux.HandleFunc("PATCH "+p+"{id}", h.patch)
		h.mux.HandleFunc("DELETE "+p+"{id}", h.delete)
	}
	return h
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Tus-Resumable", tusVersion)
	if r.Method != http.MethodOptions && r.Header.Get("Tus-Resumable") != tusVersion {
		w.Header().Set("Tus-Version", tusVersion)
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	if auth.UserFrom(r.Context()) == nil && intake.AccessFrom(r.Context()) == nil && forms.AccessFrom(r.Context()) == nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	h.mux.ServeHTTP(w, r)
}

func (h *handler) options(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Tus-Version", tusVersion)
	w.Header().Set("Tus-Extension", "creation,termination")
	w.Header().Set("Tus-Max-Size", strconv.FormatInt(h.maxSize, 10))
	w.WriteHeader(http.StatusNoContent)
}

type upload struct {
	id                    uuid.UUID
	owner                 uuid.UUID
	requestID, uploaderID *uuid.UUID // set for external uploads
	vendorID              *uuid.UUID // set for vendor uploads
	formResponseID        *uuid.UUID // set for form attachments: the respondent's draft response
	formField             *string
	spaceID, uploadedBy   *uuid.UUID // set for a file for a shared space; owner is then the space's
	outsider              bool       // a vendor adding to a shared space
	name, contentType     string
	size, offset          int64
	wrappedDEK            []byte
	keyID                 int
	hashState             []byte
}

func (h *handler) stagingPath(id uuid.UUID) string { return filepath.Join(h.stagingDir, id.String()) }

// sealedLen is the ciphertext length of the first off plaintext bytes of a
// size-byte file; off is a chunk boundary or size.
func sealedLen(off, size int64) int64 {
	if off < size {
		return off / sxcrypto.ChunkSize * sxcrypto.SealedChunkSize
	}
	n := sxcrypto.ChunkCount(size)
	return (n-1)*sxcrypto.SealedChunkSize + size - (n-1)*sxcrypto.ChunkSize + 16
}

func fail(w http.ResponseWriter, msg string, err error) {
	slog.Error("upload: "+msg, "err", err)
	w.WriteHeader(http.StatusInternalServerError)
}

// parseMeta decodes tus Upload-Metadata ("key b64,key b64").
func parseMeta(s string) (map[string]string, bool) {
	m := map[string]string{}
	for _, kv := range strings.Split(s, ",") {
		if kv = strings.TrimSpace(kv); kv == "" {
			continue
		}
		k, v, _ := strings.Cut(kv, " ")
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, false
		}
		// text columns reject invalid UTF-8 and NUL; names reach plain-text mail, so CR/LF and other controls go too
		m[k] = httpapi.Truncate(strings.Map(dropControl, strings.ToValidUTF8(string(b), "�")), maxMetaLen)
	}
	return m, true
}

func (h *handler) create(w http.ResponseWriter, r *http.Request) {
	size, err := strconv.ParseInt(r.Header.Get("Upload-Length"), 10, 64)
	if err != nil || size < 0 {
		w.WriteHeader(http.StatusBadRequest) // also covers Upload-Defer-Length, which is unsupported
		return
	}
	if size > h.maxSize {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	meta, ok := parseMeta(r.Header.Get("Upload-Metadata"))
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctype := meta["filetype"]
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	u := &upload{id: uuid.New(), name: meta["filename"], contentType: ctype, size: size}
	u.owner, u.requestID, u.uploaderID, u.vendorID = caller(r)
	if a := workspace.AccessFrom(r.Context()); a != nil {
		u.forSpace(a)
	}
	if forms.AccessFrom(r.Context()) != nil { // a respondent names the file field it uploads to
		field := meta["field"]
		u.formField = &field
	}
	if u.vendorID != nil { // a vendor names the staff member it uploads to
		rcpt, err := uuid.Parse(meta["recipient"])
		ok := err == nil
		if ok {
			if ok, err = vendor.CanUploadTo(r.Context(), h.pool, *u.vendorID, rcpt); err != nil {
				fail(w, "upload target", err)
				return
			}
		}
		if !ok {
			detail := map[string]any{"reason": "recipient_not_allowed"}
			if err == nil { // never log raw client bytes
				detail["recipient"] = rcpt.String()
			} else {
				detail["recipient_invalid"] = true
			}
			if err := h.audit.Append(r.Context(), audit.Event{ActorType: "vendor", ActorID: u.vendorID.String(),
				IP: httpapi.ClientIP(r, h.trusted), UserAgent: httpapi.UserAgent(r), Action: audit.ActUpload, Result: "fail",
				Detail: detail}); err != nil {
				slog.Error("audit append", "action", audit.ActUpload, "err", err)
			}
			forbid(w, "recipient_not_allowed")
			return
		}
		u.owner = rcpt
	}
	rl, err := h.rules.Get(r.Context())
	if err != nil {
		fail(w, "rules", err)
		return
	}
	external := u.external()
	switch {
	case rl.MaxFileBytes > 0 && size > rl.MaxFileBytes, external && rl.UploadMaxBytes > 0 && size > rl.UploadMaxBytes:
		forbid(w, "file_too_large")
		return
	case external && !rl.ExtAllowed(u.name):
		forbid(w, "ext_not_allowed")
		return
	}
	dek, wrapped, keyID, err := h.keys.NewDEK()
	if err != nil {
		fail(w, "new dek", err)
		return
	}
	u.wrappedDEK, u.keyID = wrapped, keyID
	if u.hashState, err = h.sealHash(u.id, sha256.New()); err != nil {
		fail(w, "seal hash state", err)
		return
	}

	f, err := os.OpenFile(h.stagingPath(u.id), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fail(w, "create staging", err)
		return
	}
	if size == 0 { // the single, empty last chunk; offset 0 == size means "complete"
		_, err = f.Write(sxcrypto.SealChunk(dek, u.id, 0, true, nil))
		if err == nil {
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = h.insertUpload(r, u, rl.QuotaBytes)
	}
	if err != nil {
		os.Remove(h.stagingPath(u.id))
		if errors.Is(err, errStorageFull) {
			code := "storage_full"
			if external || u.spaceID != nil && u.owner != *u.uploadedBy {
				code = "recipient_storage_full"
			}
			forbid(w, code)
			return
		}
		if code := intakeCode(err); code != "" {
			forbid(w, code)
			return
		}
		fail(w, "create", err)
		return
	}
	w.Header().Set("Location", r.URL.Path+u.id.String())
	if size == 0 {
		if err := h.finish(r, u, sha256.New()); err != nil {
			fail(w, "finish", err)
			return
		}
		w.Header().Set("X-SX-File-ID", u.id.String())
	}
	w.WriteHeader(http.StatusCreated)
}

// forbid answers 403 with a plain-text code; tus-js-client surfaces the body to the page.
func forbid(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, code)
}

// caller identifies who is uploading: staff (auth.User, no request), a vendor
// (vendorID set; the owner comes from the upload's metadata, so it is Nil here)
// an external uploader (owner is the request's owner) or a form respondent (owner is the form's
// owner; no request, uploader or vendor). ServeHTTP guarantees one.
func caller(r *http.Request) (owner uuid.UUID, requestID, uploaderID, vendorID *uuid.UUID) {
	if a := workspace.AccessFrom(r.Context()); a != nil {
		return a.OwnerID, nil, nil, nil
	}
	if u := auth.UserFrom(r.Context()); u != nil {
		if u.Role == "vendor" {
			return uuid.Nil, nil, nil, &u.ID
		}
		return u.ID, nil, nil, nil
	}
	if fa := forms.AccessFrom(r.Context()); fa != nil {
		return fa.Form.OwnerID, nil, nil, nil
	}
	a := intake.AccessFrom(r.Context())
	return a.Request.OwnerID, &a.Request.ID, &a.Uploader.ID, nil
}

// external reports an upload from outside staff: it is virus-scanned and bound by the external-upload rules.
func (u *upload) external() bool {
	return u.uploaderID != nil || u.vendorID != nil || u.formField != nil || u.outsider
}

// forSpace makes u an upload to a's space.
func (u *upload) forSpace(a *workspace.Access) {
	u.owner, u.outsider = a.OwnerID, a.User.Role == "vendor"
	u.spaceID, u.uploadedBy = &a.ID, &a.User.ID
}

var intakeCodes = map[error]string{intake.ErrExtNotAllowed: "ext_not_allowed", intake.ErrTooManyFiles: "too_many_files", intake.ErrQuotaExceeded: "quota_exceeded",
	forms.ErrExtNotAllowed: "ext_not_allowed", forms.ErrTooManyFiles: "too_many_files", forms.ErrTooLarge: "file_too_large",
	forms.ErrNoFileField: "no_file_field", forms.ErrGone: "gone", forms.ErrFull: "form_full", forms.ErrAlreadySent: "already_submitted"}

func intakeCode(err error) string {
	for e, c := range intakeCodes {
		if errors.Is(err, e) {
			return c
		}
	}
	return ""
}

// insertUpload records the upload; an external one first passes the request's
// limits, in the same tx so concurrent uploads are counted one after another.
func (h *handler) insertUpload(r *http.Request, u *upload, quota int64) error {
	ctx := r.Context()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if u.uploaderID != nil {
		if err := intake.CheckUpload(ctx, tx, intake.AccessFrom(ctx), u.name, u.size); err != nil {
			return err
		}
	}
	if u.formField != nil {
		draft, err := h.forms.CheckUpload(ctx, tx, forms.AccessFrom(ctx), *u.formField, u.name, u.size, httpapi.ClientIP(r, h.trusted), httpapi.UserAgent(r))
		if err != nil {
			return err
		}
		u.formResponseID = &draft
	}
	if err := h.checkQuota(ctx, tx, u, quota); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO uploads (id, owner_id, name, content_type, size, wrapped_dek, key_id, hash_state, request_id, uploader_id, vendor_id, form_response_id, form_field, workspace_id, uploaded_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, u.id, u.owner, u.name, u.contentType, u.size, u.wrappedDEK, u.keyID, u.hashState, u.requestID, u.uploaderID, u.vendorID, u.formResponseID, u.formField, u.spaceID, u.uploadedBy); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

var errStorageFull = errors.New("upload: storage full")

// checkQuota enforces the site quota on the owner's stored files plus
// in-progress uploads; the owner row lock serialises concurrent creates.
func (h *handler) checkQuota(ctx context.Context, tx pgx.Tx, u *upload, quota int64) error {
	if quota == 0 {
		return nil
	}
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, u.owner).Scan(&one); err != nil {
		return err
	}
	var used int64
	if err := tx.QueryRow(ctx, `SELECT (SELECT COALESCE(sum(size),0) FROM files WHERE owner_id = $1 AND deleted_at IS NULL)
		+ (SELECT COALESCE(sum(size),0) FROM uploads WHERE owner_id = $1)`, u.owner).Scan(&used); err != nil {
		return err
	}
	if used+u.size > quota {
		return errStorageFull
	}
	return nil
}

// sealHash encrypts the marshalled sha256 state: it carries the unprocessed
// tail of the plaintext (up to 63 bytes) in the clear.
func (h *handler) sealHash(id uuid.UUID, sum hash.Hash) ([]byte, error) {
	state, err := sum.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return nil, err
	}
	return h.keys.Seal(state, []byte("uploadhash:"+id.String()))
}

func (h *handler) openHash(u *upload) (hash.Hash, error) {
	state, err := h.keys.Open(u.hashState, []byte("uploadhash:"+u.id.String()))
	if err != nil {
		return nil, err
	}
	sum := sha256.New()
	return sum, sum.(encoding.BinaryUnmarshaler).UnmarshalBinary(state)
}

// load returns the caller's upload named in the path, or nil if it does not
// exist or belongs to someone else.
func (h *handler) load(r *http.Request) (*upload, error) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return nil, nil
	}
	u := &upload{id: id}
	// staff match only their own uploads (no uploader, no vendor, no form), uploaders, vendors and
	// respondents only their own (a respondent's are on the draft of their session)
	q, args := ` AND owner_id = $2 AND uploader_id IS NOT DISTINCT FROM $3::uuid AND vendor_id IS NULL AND form_response_id IS NULL AND workspace_id IS NULL`, []any{id}
	space := workspace.AccessFrom(r.Context())
	if space != nil {
		q, args = ` AND workspace_id = $2 AND uploaded_by = $3`, append(args, space.ID, space.User.ID)
	} else if fa := forms.AccessFrom(r.Context()); fa != nil {
		q, args = ` AND form_response_id = (SELECT id FROM form_responses WHERE session_hash = $2 AND status = 'draft')`, append(args, fa.SessionHash)
	} else if owner, _, uploader, vendorID := caller(r); vendorID != nil {
		q, args = ` AND vendor_id = $2`, append(args, *vendorID)
	} else {
		args = append(args, owner, uploader)
	}
	err = h.pool.QueryRow(r.Context(), `SELECT owner_id, name, content_type, size, "offset", wrapped_dek, key_id, hash_state, request_id, uploader_id, vendor_id,
			form_response_id, form_field, workspace_id, uploaded_by
		FROM uploads WHERE id = $1`+q, args...).
		Scan(&u.owner, &u.name, &u.contentType, &u.size, &u.offset, &u.wrappedDEK, &u.keyID, &u.hashState, &u.requestID, &u.uploaderID, &u.vendorID,
			&u.formResponseID, &u.formField, &u.spaceID, &u.uploadedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err == nil && space != nil {
		u.outsider = space.User.Role == "vendor"
	}
	return u, err
}

// tryLock marks id busy so requests on one upload never interleave; false
// means another request holds it. Release with unlock.
func (h *handler) tryLock(id uuid.UUID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active[id] {
		return false
	}
	h.active[id] = true
	return true
}

func (h *handler) unlock(id uuid.UUID) {
	h.mu.Lock()
	delete(h.active, id)
	h.mu.Unlock()
}

func (h *handler) head(w http.ResponseWriter, r *http.Request) {
	u, err := h.load(r)
	if err != nil {
		fail(w, "head", err)
		return
	}
	if u == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if u.offset == u.size { // a finish failed earlier: complete it now, or the client would report success with no file
		if !h.tryLock(u.id) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		defer h.unlock(u.id)
		if u, err = h.load(r); err != nil || u == nil { // re-read under the lock
			if err != nil {
				fail(w, "head", err)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		sum, err := h.openHash(u)
		if err == nil {
			err = h.finish(r, u, sum)
		}
		if err != nil {
			fail(w, "finish", err)
			return
		}
		w.Header().Set("X-SX-File-ID", u.id.String())
	}
	w.Header().Set("Upload-Offset", strconv.FormatInt(u.offset, 10))
	w.Header().Set("Upload-Length", strconv.FormatInt(u.size, 10))
	w.WriteHeader(http.StatusOK)
}

func (h *handler) patch(w http.ResponseWriter, r *http.Request) {
	u, err := h.load(r)
	if err != nil {
		fail(w, "patch", err)
		return
	}
	if u == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Header.Get("Content-Type") != "application/offset+octet-stream" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	off, err := strconv.ParseInt(r.Header.Get("Upload-Offset"), 10, 64)
	if err != nil || off < 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !h.tryLock(u.id) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	defer h.unlock(u.id)
	if u, err = h.load(r); err != nil || u == nil { // re-read under the lock
		if err != nil {
			fail(w, "patch", err)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	if off != u.offset || (off%sxcrypto.ChunkSize != 0 && off != u.size) {
		w.WriteHeader(http.StatusConflict)
		return
	}

	// DB work must not be lost to a client hanging up after a chunk was appended.
	ctx := context.WithoutCancel(r.Context())
	sum, err := h.openHash(u)
	if err != nil {
		fail(w, "hash state", err)
		return
	}
	rc := http.NewResponseController(w)
	defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
	if err := h.appendChunks(ctx, rc, u, r.Body, sum); err != nil {
		fail(w, "append", err)
		return
	}
	if u.offset == u.size {
		if err := h.finish(r, u, sum); err != nil {
			fail(w, "finish", err)
			return
		}
		w.Header().Set("X-SX-File-ID", u.id.String())
	}
	w.Header().Set("Upload-Offset", strconv.FormatInt(u.offset, 10))
	w.WriteHeader(http.StatusNoContent)
}

// appendChunks seals whole chunks from body onto the staging file, advancing
// u.offset; a trailing partial chunk (body ended early) is discarded.
func (h *handler) appendChunks(ctx context.Context, rc *http.ResponseController, u *upload, body io.Reader, sum hash.Hash) error {
	f, err := os.OpenFile(h.stagingPath(u.id), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	// Ciphertext past the DB offset is a chunk written before a crash; drop it
	// so no chunk index is ever sealed twice into stored data.
	want := sealedLen(u.offset, u.size)
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() < want {
		return errors.New("staging file shorter than recorded offset")
	}
	if st.Size() > want {
		if err := f.Truncate(want); err != nil {
			return err
		}
	}
	if _, err := f.Seek(want, io.SeekStart); err != nil {
		return err
	}
	dek, err := h.keys.UnwrapDEK(u.wrappedDEK, u.keyID)
	if err != nil {
		return err
	}
	buf := make([]byte, sxcrypto.ChunkSize)
	for u.offset < u.size {
		n := min(sxcrypto.ChunkSize, u.size-u.offset)
		if err := rc.SetReadDeadline(time.Now().Add(chunkReadTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		if _, err := io.ReadFull(body, buf[:n]); err != nil {
			return nil // short or broken body: keep what is committed
		}
		sum.Write(buf[:n])
		next := u.offset + n
		if _, err := f.Write(sxcrypto.SealChunk(dek, u.id, uint64(u.offset/sxcrypto.ChunkSize), next == u.size, buf[:n])); err != nil { //nolint:gosec // G115: offset is never negative
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
		state, err := h.sealHash(u.id, sum)
		if err != nil {
			return err
		}
		tag, err := h.pool.Exec(ctx, `UPDATE uploads SET "offset" = $2, hash_state = $3, updated_at = now() WHERE id = $1`, u.id, next, state)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("upload row vanished")
		}
		u.offset = next
	}
	return nil
}

// finish moves the complete staging file into the blob store and turns the
// upload into a file with the same id.
func (h *handler) finish(r *http.Request, u *upload, sum hash.Hash) error {
	ctx := context.WithoutCancel(r.Context())
	key := u.id.String()
	f, err := os.Open(h.stagingPath(u.id))
	if err != nil {
		return err
	}
	err = h.store.Put(ctx, key, f, sealedLen(u.size, u.size))
	f.Close()
	if err != nil {
		return err
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Re-read under lock: since PATCH began, key rotation may have re-wrapped the DEK and a handover changed the owner.
	if err := tx.QueryRow(ctx, `SELECT wrapped_dek, key_id, owner_id FROM uploads WHERE id = $1 FOR UPDATE`, u.id).Scan(&u.wrappedDEK, &u.keyID, &u.owner); err != nil {
		return err
	}
	external := u.external() || u.spaceID != nil // scanned before anybody else can open it
	scan := "none"
	if external {
		scan = "pending"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO files (id, owner_id, name, content_type, size, sha256, wrapped_dek, key_id, storage_key, request_id, uploader_id, vendor_id, scan_status,
			form_response_id, form_field, workspace_id, uploaded_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`, u.id, u.owner, u.name, u.contentType, u.size, sum.Sum(nil), u.wrappedDEK, u.keyID, key, u.requestID, u.uploaderID, u.vendorID, scan,
		u.formResponseID, u.formField, u.spaceID, u.uploadedBy); err != nil {
		return err
	}
	if external {
		if _, err := tx.Exec(ctx, `INSERT INTO scan_jobs (file_id) VALUES ($1)`, u.id); err != nil {
			return err
		}
	}
	// Classify from chunk 0 of the staging file: the upload may have spanned
	// several requests or a restart, so no first segment is kept in memory.
	// A classify failure must not fail an otherwise complete upload.
	kind, status := preview.KindNone, preview.StatusFailed
	if head, err := h.stagingHead(u); err != nil {
		slog.Error("upload: classify", "id", key, "err", err)
	} else {
		kind, status = preview.Classify(u.name, head, u.size, h.preview)
	}
	if err := preview.Enqueue(ctx, tx, u.id, kind, status); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM uploads WHERE id = $1`, u.id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("upload row vanished")
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if err := os.Remove(h.stagingPath(u.id)); err != nil {
		slog.Error("upload: remove staging", "id", key, "err", err) // the janitor sweeps orphans
	}
	ev := audit.Event{ActorType: "user", ActorID: u.owner.String(),
		IP: httpapi.ClientIP(r, h.trusted), UserAgent: httpapi.UserAgent(r), Action: audit.ActUpload,
		TargetType: "file", TargetID: key, Result: "ok", Detail: map[string]any{"name": u.name, "size": u.size}}
	if a := intake.AccessFrom(r.Context()); u.uploaderID != nil && a != nil {
		ev.ActorType, ev.ActorID = "uploader", a.Uploader.Email
		ev.Detail = map[string]any{"name": u.name, "size": u.size, "request_id": u.requestID.String()}
	}
	if u.vendorID != nil {
		ev.ActorType, ev.ActorID = "vendor", u.vendorID.String()
		ev.Detail = map[string]any{"name": u.name, "size": u.size, "recipient_id": u.owner.String()}
	}
	if u.spaceID != nil {
		ev.ActorID = u.uploadedBy.String()
		if u.outsider {
			ev.ActorType = "vendor"
		}
		ev.Detail = map[string]any{"name": u.name, "size": u.size, "workspace_id": u.spaceID.String()}
	}
	if fa := forms.AccessFrom(r.Context()); u.formField != nil && fa != nil {
		ev.ActorType, ev.ActorID = "respondent", "public"
		if fa.Respondent != nil {
			ev.ActorID = fa.Respondent.Email
		}
		ev.Detail = map[string]any{"name": u.name, "size": u.size, "form_id": fa.Form.ID.String()}
	}
	if err := h.audit.Append(ctx, ev); err != nil {
		slog.Error("audit append", "action", audit.ActUpload, "err", err)
	}
	return nil
}

// stagingHead decrypts chunk 0 of the complete staging file (in memory only)
// and returns its first preview.HeadLen plaintext bytes.
func (h *handler) stagingHead(u *upload) ([]byte, error) {
	f, err := os.Open(h.stagingPath(u.id))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dek, err := h.keys.UnwrapDEK(u.wrappedDEK, u.keyID)
	if err != nil {
		return nil, err
	}
	n := min(sxcrypto.SealedChunkSize, sealedLen(u.size, u.size))
	sealed := make([]byte, n)
	if _, err := f.ReadAt(sealed, 0); err != nil {
		return nil, err
	}
	plain, err := sxcrypto.OpenChunk(dek, u.id, 0, sxcrypto.ChunkCount(u.size) == 1, sealed)
	if err != nil {
		return nil, err
	}
	return plain[:min(len(plain), preview.HeadLen)], nil
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request) {
	u, err := h.load(r)
	if err != nil {
		fail(w, "delete", err)
		return
	}
	if u == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !h.tryLock(u.id) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	defer h.unlock(u.id)
	tag, err := h.pool.Exec(r.Context(), `DELETE FROM uploads WHERE id = $1 AND owner_id = $2 AND uploader_id IS NOT DISTINCT FROM $3::uuid AND vendor_id IS NOT DISTINCT FROM $4::uuid
		AND form_response_id IS NOT DISTINCT FROM $5::uuid`, u.id, u.owner, u.uploaderID, u.vendorID, u.formResponseID)
	if err != nil {
		fail(w, "delete", err)
		return
	}
	if tag.RowsAffected() == 0 { // completed or deleted while we waited for the lock
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if err := os.Remove(h.stagingPath(u.id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Error("upload: remove staging", "id", u.id, "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

func dropControl(r rune) rune {
	if unicode.IsControl(r) {
		return -1
	}
	return r
}
