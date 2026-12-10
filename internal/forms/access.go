package forms

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/preview"
	"github.com/tntrock/secure-exchange/internal/rules"
)

const (
	otpTTL      = 10 * time.Minute
	otpAttempts = 5
	otpsPerHour = 10
	otpsPerDay  = 20
	sessionTTL  = 24 * time.Hour
	// DraftTTL is how long an unsent draft and its attachments are kept (the maintenance job drops older ones).
	DraftTTL = 24 * time.Hour
)

// Access is a respondent's view of one form: a listed respondent (Respondent set) or a public visitor.
type Access struct {
	Form        *Form
	Respondent  *Respondent // nil on a public form
	SessionHash []byte
}

type ctxKey struct{}

func WithAccess(ctx context.Context, a *Access) context.Context {
	return context.WithValue(ctx, ctxKey{}, a)
}

// AccessFrom returns the Access carried by ctx, or nil.
func AccessFrom(ctx context.Context) *Access {
	a, _ := ctx.Value(ctxKey{}).(*Access)
	return a
}

// check reports whether f may take responses now under rl.
func (s *Service) check(f *Form, rl rules.Rules) error {
	if f.ClosedAt != nil || f.OwnerDisabled || !s.now().Before(f.ExpiresAt) {
		return ErrGone
	}
	if f.Mode == ModePublic && rl.FormsPublic == rules.FormsPublicOff {
		return ErrGone // rule tightened after the form was made: the link stops working at once
	}
	return nil
}

// FilesAllowed reports whether f's file fields take uploads now: a public form loses them when the rule
// no longer allows attachments on public forms.
func FilesAllowed(f *Form, rl rules.Rules) bool {
	return f.Mode == ModeListed || rl.FormsPublic == rules.FormsPublicOn
}

// Landing finds the form behind a link token and checks it may take responses.
func (s *Service) Landing(ctx context.Context, token string) (*Form, rules.Rules, error) {
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return nil, rl, err
	}
	f, err := scanForm(s.pool.QueryRow(ctx, `SELECT `+formCols+` FROM forms f JOIN users u ON u.id = f.owner_id WHERE f.token_hash = $1`, hashString(token)))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, rl, ErrNotFound
	}
	if err != nil {
		return nil, rl, err
	}
	return f, rl, s.check(f, rl)
}

func otpHash(id uuid.UUID, code string) []byte {
	h := hashString(string(id[:]) + code)
	return h
}

// RequestCode mails a fresh code if email is listed on the (listed) form; otherwise it does nothing.
// sent reports which happened, for the audit log only: callers must answer both cases alike.
func (s *Service) RequestCode(ctx context.Context, token, email string) (sent bool, err error) {
	f, _, err := s.Landing(ctx, token)
	if err != nil {
		return false, err
	}
	if f.Mode != ModeListed {
		return false, nil
	}
	email, ok := mail.ValidAddress(email)
	if !ok {
		return false, nil
	}
	var rid uuid.UUID
	err = s.pool.QueryRow(ctx, `SELECT id FROM form_respondents WHERE form_id = $1 AND lower(email) = $2`, f.ID, email).Scan(&rid)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var lastHour, lastDay int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE created_at > now() - interval '1 hour'), count(*)
		FROM form_otps WHERE respondent_id = $1 AND created_at > now() - interval '24 hours'`, rid).Scan(&lastHour, &lastDay); err != nil {
		return false, err
	}
	if lastHour >= otpsPerHour || lastDay >= otpsPerDay {
		return false, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return false, err
	}
	code := fmt.Sprintf("%06d", n.Int64())
	id := uuid.New()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE form_otps SET used_at = now() WHERE respondent_id = $1 AND used_at IS NULL`, rid); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO form_otps (id, respondent_id, code_hash, expires_at) VALUES ($1,$2,$3,$4)`,
		id, rid, otpHash(id, code), s.now().Add(otpTTL)); err != nil {
		return false, err
	}
	subject, body := mail.OTPCode(code)
	if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: email, Subject: subject, Body: body}); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// newSession stores a session for the form (and respondent, if listed) lasting 24 hours or until the form ends.
func (s *Service) newSession(ctx context.Context, tx pgx.Tx, f *Form, respondent *uuid.UUID, ip netip.Addr, ua string) (string, []byte, error) {
	session, err := newToken()
	if err != nil {
		return "", nil, err
	}
	expires := s.now().Add(sessionTTL)
	if f.ExpiresAt.Before(expires) {
		expires = f.ExpiresAt
	}
	h := hashString(session)
	if _, err := tx.Exec(ctx, `INSERT INTO form_sessions (token_hash, form_id, respondent_id, ip, user_agent, expires_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		h, f.ID, respondent, ip.String(), ua, expires); err != nil {
		return "", nil, err
	}
	return session, h, nil
}

// VerifyCode consumes a listed respondent's code and opens a session. Unknown addresses and missing, expired,
// exhausted or wrong codes all return ErrBadCode. ua must already be length-capped by the caller.
func (s *Service) VerifyCode(ctx context.Context, token, email, code string, ip netip.Addr, ua string) (string, *Access, error) {
	f, _, err := s.Landing(ctx, token)
	if err != nil {
		return "", nil, err
	}
	email, ok := mail.ValidAddress(email)
	if !ok || f.Mode != ModeListed {
		return "", nil, ErrBadCode
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback(ctx)
	var otpID uuid.UUID
	var hash []byte
	var attempts int
	r := Respondent{}
	err = tx.QueryRow(ctx, `SELECT o.id, o.code_hash, o.attempts, q.id, q.email
		FROM form_otps o JOIN form_respondents q ON q.id = o.respondent_id
		WHERE q.form_id = $1 AND lower(q.email) = $2 AND o.used_at IS NULL AND o.expires_at > $3
		ORDER BY o.created_at DESC LIMIT 1 FOR UPDATE OF o`, f.ID, email, s.now()).Scan(&otpID, &hash, &attempts, &r.ID, &r.Email)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, ErrBadCode
	}
	if err != nil {
		return "", nil, err
	}
	if attempts >= otpAttempts {
		return "", nil, ErrBadCode
	}
	if subtle.ConstantTimeCompare(hash, otpHash(otpID, code)) != 1 {
		if _, err := tx.Exec(ctx, `UPDATE form_otps SET attempts = attempts + 1 WHERE id = $1`, otpID); err != nil {
			return "", nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return "", nil, err
		}
		return "", nil, ErrBadCode
	}
	if _, err := tx.Exec(ctx, `UPDATE form_otps SET used_at = now() WHERE id = $1`, otpID); err != nil {
		return "", nil, err
	}
	session, h, err := s.newSession(ctx, tx, f, &r.ID, ip, ua)
	if err != nil {
		return "", nil, err
	}
	if err := tx.QueryRow(ctx, `UPDATE form_respondents SET first_opened_at = coalesce(first_opened_at, now())
		WHERE id = $1 RETURNING first_opened_at, submitted_at`, r.ID).Scan(&r.FirstOpenedAt, &r.SubmittedAt); err != nil {
		return "", nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", nil, err
	}
	return session, &Access{Form: f, Respondent: &r, SessionHash: h}, nil
}

// OpenPublic opens an anonymous session on a public form.
func (s *Service) OpenPublic(ctx context.Context, token string, ip netip.Addr, ua string) (string, *Access, error) {
	f, _, err := s.Landing(ctx, token)
	if err != nil {
		return "", nil, err
	}
	if f.Mode != ModePublic {
		return "", nil, ErrUnauthorized
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback(ctx)
	session, h, err := s.newSession(ctx, tx, f, nil, ip, ua)
	if err != nil {
		return "", nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", nil, err
	}
	return session, &Access{Form: f, SessionHash: h}, nil
}

// Authorize resolves a session for the form behind token and rechecks the form on every call.
func (s *Service) Authorize(ctx context.Context, sessionToken, token string) (*Access, error) {
	h := hashString(sessionToken)
	var formID uuid.UUID
	var rid *uuid.UUID
	var expires time.Time
	err := s.pool.QueryRow(ctx, `SELECT ss.form_id, ss.respondent_id, ss.expires_at FROM form_sessions ss JOIN forms f ON f.id = ss.form_id
		WHERE ss.token_hash = $1 AND f.token_hash = $2`, h, hashString(token)).Scan(&formID, &rid, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return nil, err
	}
	f, err := scanForm(s.pool.QueryRow(ctx, `SELECT `+formCols+` FROM forms f JOIN users u ON u.id = f.owner_id WHERE f.id = $1`, formID))
	if err != nil {
		return nil, err
	}
	if err := s.check(f, rl); err != nil {
		return nil, err
	}
	if !s.now().Before(expires) {
		return nil, ErrUnauthorized
	}
	a := &Access{Form: f, SessionHash: h}
	if rid != nil {
		r := Respondent{ID: *rid}
		if err := s.pool.QueryRow(ctx, `SELECT email, first_opened_at, submitted_at FROM form_respondents WHERE id = $1`, *rid).
			Scan(&r.Email, &r.FirstOpenedAt, &r.SubmittedAt); err != nil {
			return nil, err
		}
		a.Respondent = &r
	}
	return a, nil
}

// Logout ends a session; an unknown token is not an error.
func (s *Service) Logout(ctx context.Context, sessionToken string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM form_sessions WHERE token_hash = $1`, hashString(sessionToken))
	return err
}

// Submitted reports whether a listed respondent has already answered (a public visitor never has).
func (a *Access) Submitted() bool { return a.Respondent != nil && a.Respondent.SubmittedAt != nil }

// Attachment is a file on a draft or a response.
type Attachment struct {
	ID         uuid.UUID
	Field      string
	Name       string
	Size       int64
	ScanStatus string
	Saved      bool
	Deleted    bool
}

// DraftFiles lists the caller's finished attachments on their draft.
func (s *Service) DraftFiles(ctx context.Context, a *Access) ([]Attachment, error) {
	return s.attachments(ctx, `f.form_response_id = (SELECT id FROM form_responses WHERE session_hash = $1 AND status = 'draft')
		AND f.deleted_at IS NULL`, a.SessionHash)
}

func (s *Service) attachments(ctx context.Context, where string, args ...any) ([]Attachment, error) {
	rows, err := s.pool.Query(ctx, `SELECT f.id, f.form_field, f.name, f.size, f.scan_status, f.form_saved, f.deleted_at IS NOT NULL
		FROM files f WHERE `+where+` ORDER BY f.created_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Attachment{}
	for rows.Next() {
		var x Attachment
		if err := rows.Scan(&x.ID, &x.Field, &x.Name, &x.Size, &x.ScanStatus, &x.Saved, &x.Deleted); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// lockForm locks the form row inside tx and rechecks it may take responses.
func (s *Service) lockForm(ctx context.Context, tx pgx.Tx, a *Access) (rules.Rules, error) {
	rl, err := s.rules.GetTx(ctx, tx)
	if err != nil {
		return rl, err
	}
	f, err := scanForm(tx.QueryRow(ctx, `SELECT `+formCols+` FROM forms f JOIN users u ON u.id = f.owner_id WHERE f.id = $1 FOR UPDATE OF f`, a.Form.ID))
	if err != nil {
		return rl, err
	}
	a.Form = f
	if err := s.check(f, rl); err != nil {
		return rl, err
	}
	if a.Respondent != nil {
		var sent bool
		if err := tx.QueryRow(ctx, `SELECT submitted_at IS NOT NULL FROM form_respondents WHERE id = $1`, a.Respondent.ID).Scan(&sent); err != nil {
			return rl, err
		}
		if sent {
			return rl, ErrAlreadySent
		}
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM form_responses WHERE form_id = $1 AND status = 'submitted'`, f.ID).Scan(&n); err != nil {
		return rl, err
	}
	if n >= f.MaxResponses {
		return rl, ErrFull
	}
	return rl, nil
}

// CheckUpload runs inside the tx that inserts the uploads row. It locks the form, checks the file against the
// field's and the site's limits and the field's file count (finished files and uploads in progress), and returns
// the caller's draft response, creating it if needed. ip and ua are recorded on a new draft.
func (s *Service) CheckUpload(ctx context.Context, tx pgx.Tx, a *Access, fieldID, name string, size int64, ip, ua string) (uuid.UUID, error) {
	rl, err := s.lockForm(ctx, tx, a)
	if err != nil {
		return uuid.Nil, err
	}
	i := slices.IndexFunc(a.Form.Fields, func(f Field) bool { return f.ID == fieldID && f.Type == TypeFile })
	if i < 0 || !FilesAllowed(a.Form, rl) {
		return uuid.Nil, ErrNoFileField
	}
	fd := a.Form.Fields[i]
	exts, none := fd.AllowedExts(rl.UploadExts)
	if ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(name)), "."); none || len(exts) > 0 && !slices.Contains(exts, ext) {
		return uuid.Nil, ErrExtNotAllowed
	}
	if size > fd.MaxBytes || rl.UploadMaxBytes > 0 && size > rl.UploadMaxBytes {
		return uuid.Nil, ErrTooLarge
	}
	draft := uuid.New()
	err = tx.QueryRow(ctx, `INSERT INTO form_responses (id, form_id, respondent_id, session_hash, status, ip, user_agent)
		VALUES ($1,$2,$3,$4,'draft',$5,$6)
		ON CONFLICT (session_hash) WHERE status = 'draft' DO UPDATE SET session_hash = EXCLUDED.session_hash RETURNING id`,
		draft, a.Form.ID, respondentID(a), a.SessionHash, ip, ua).Scan(&draft)
	if err != nil {
		return uuid.Nil, err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM files WHERE form_response_id = $1 AND form_field = $2 AND deleted_at IS NULL)
		+ (SELECT count(*) FROM uploads WHERE form_response_id = $1 AND form_field = $2)`, draft, fieldID).Scan(&n); err != nil {
		return uuid.Nil, err
	}
	if n >= fd.MaxFiles {
		return uuid.Nil, ErrTooManyFiles
	}
	return draft, nil
}

func respondentID(a *Access) *uuid.UUID {
	if a.Respondent == nil {
		return nil
	}
	return &a.Respondent.ID
}

// RemoveAttachment deletes one of the caller's draft attachments.
func (s *Service) RemoveAttachment(ctx context.Context, a *Access, fileID uuid.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	keys, err := dropAttachments(ctx, tx, `id = $1 AND form_response_id = (SELECT id FROM form_responses WHERE session_hash = $2 AND status = 'draft')`,
		fileID, a.SessionHash)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.deleteBlobs(ctx, keys)
	return nil
}

type dropped struct {
	id  uuid.UUID
	key string
}

// dropAttachments marks live, unsaved attachment files matching where (on files) deleted and returns them;
// the caller deletes their blobs after commit. Uploads in progress go with their response (FK cascade).
func dropAttachments(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]dropped, error) {
	rows, err := tx.Query(ctx, `UPDATE files SET deleted_at = now() WHERE `+where+` AND deleted_at IS NULL AND NOT form_saved
		AND form_field IS NOT NULL RETURNING id, storage_key`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []dropped
	for rows.Next() {
		var d dropped
		if err := rows.Scan(&d.id, &d.key); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// deleteBlobs removes the blobs and previews of files already marked deleted; failures are logged only.
func (s *Service) deleteBlobs(ctx context.Context, ds []dropped) {
	ctx = context.WithoutCancel(ctx)
	for _, d := range ds {
		if err := s.store.Delete(ctx, d.key); err != nil {
			slog.Error("forms: delete blob", "file", d.id, "err", err)
		}
		if err := preview.DeleteItems(ctx, s.pool, s.store, d.id); err != nil {
			slog.Error("forms: delete preview items", "file", d.id, "err", err)
		}
	}
}

// Submit validates raw answers against the form and stores them sealed, as the caller's draft (if any) or a new
// response. Attachments on the draft that no answer names are dropped. Returns the response id.
func (s *Service) Submit(ctx context.Context, a *Access, raw map[string]json.RawMessage, ip, ua string) (uuid.UUID, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer tx.Rollback(ctx)
	rl, err := s.lockForm(ctx, tx, a)
	if err != nil {
		return uuid.Nil, err
	}
	var draft *uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM form_responses WHERE session_hash = $1 AND status = 'draft'`, a.SessionHash).Scan(&draft); err != nil &&
		!errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, err
	}
	files := map[string][]string{}
	if draft != nil {
		rows, err := tx.Query(ctx, `SELECT id, form_field FROM files WHERE form_response_id = $1 AND deleted_at IS NULL`, *draft)
		if err != nil {
			return uuid.Nil, err
		}
		for rows.Next() {
			var id uuid.UUID
			var field string
			if err := rows.Scan(&id, &field); err != nil {
				rows.Close()
				return uuid.Nil, err
			}
			files[field] = append(files[field], id.String())
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return uuid.Nil, err
		}
	}
	fields := a.Form.Fields
	if !FilesAllowed(a.Form, rl) { // attachments were switched off for public forms: file fields stop being required
		fields = slices.Clone(fields)
		for i := range fields {
			if fields[i].Type == TypeFile {
				fields[i].Required = false
			}
		}
	}
	answers, err := ValidateAnswers(fields, raw, files)
	if err != nil {
		return uuid.Nil, err
	}
	plain, err := json.Marshal(answers)
	if err != nil {
		return uuid.Nil, err
	}
	id := uuid.New()
	if draft != nil {
		id = *draft
	}
	sealed, err := s.keys.Seal(plain, []byte("form_answers:"+id.String()))
	if err != nil {
		return uuid.Nil, err
	}
	if draft != nil {
		_, err = tx.Exec(ctx, `UPDATE form_responses SET status = 'submitted', session_hash = NULL, answers_sealed = $2, submitted_at = now(),
			ip = $3, user_agent = $4 WHERE id = $1`, id, sealed, ip, ua)
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO form_responses (id, form_id, respondent_id, status, answers_sealed, ip, user_agent, submitted_at)
			VALUES ($1,$2,$3,'submitted',$4,$5,$6,now())`, id, a.Form.ID, respondentID(a), sealed, ip, ua)
	}
	if err != nil {
		return uuid.Nil, err
	}
	keep := []uuid.UUID{} // never nil: NOT (id = ANY(NULL)) would keep every leftover
	for _, ans := range answers {
		for _, f := range ans.Files {
			keep = append(keep, uuid.MustParse(f))
		}
	}
	var leftovers []dropped
	if draft != nil {
		if leftovers, err = dropAttachments(ctx, tx, `form_response_id = $1 AND NOT (id = ANY($2))`, id, keep); err != nil {
			return uuid.Nil, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM uploads WHERE form_response_id = $1`, id); err != nil {
			return uuid.Nil, err
		}
	}
	if a.Respondent != nil {
		if _, err := tx.Exec(ctx, `UPDATE form_respondents SET submitted_at = now() WHERE id = $1`, a.Respondent.ID); err != nil {
			return uuid.Nil, err
		}
	}
	if a.Form.Notify == NotifyEach {
		var notify bool
		if err := tx.QueryRow(ctx, `SELECT notify_upload FROM users WHERE id = $1`, a.Form.OwnerID).Scan(&notify); err != nil {
			return uuid.Nil, err
		}
		if notify {
			subject, body := mail.NotifyFormResponse(a.Form.Title, s.baseURL+"/forms/"+a.Form.ID.String())
			if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: a.Form.OwnerEmail, Subject: subject, Body: body}); err != nil {
				return uuid.Nil, err
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, err
	}
	s.deleteBlobs(ctx, leftovers)
	if a.Respondent != nil {
		now := s.now()
		a.Respondent.SubmittedAt = &now
	}
	return id, nil
}
