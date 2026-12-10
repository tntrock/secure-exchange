// Package forms implements survey forms: staff build a form, external respondents fill it in (a listed email
// with a code, or anyone with a public link), and the answers are stored sealed for the owner to read and export.
// Every answer is untrusted data: see docs/superpowers/specs/2026-12-10-forms-design.md §6.
package forms

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/blob"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
)

const (
	ModeListed = "listed"
	ModePublic = "public"

	NotifyEach  = "each"
	NotifyDaily = "daily"
	NotifyOff   = "off"

	maxRespondents = 200
)

var (
	ErrNotFound      = errors.New("forms: not found")
	ErrGone          = errors.New("forms: closed or expired")
	ErrBadCode       = errors.New("forms: invalid verification code")
	ErrUnauthorized  = errors.New("forms: no valid respondent session")
	ErrAlreadySent   = errors.New("forms: already submitted")
	ErrFull          = errors.New("forms: response limit reached")
	ErrLocked        = errors.New("forms: fields are locked once responses exist")
	ErrPublicOff     = errors.New("forms: public forms are not allowed")
	ErrExtNotAllowed = errors.New("forms: file type not allowed")
	ErrTooManyFiles  = errors.New("forms: file count limit reached")
	ErrTooLarge      = errors.New("forms: file too large")
	ErrNoFileField   = errors.New("forms: no such file field")
)

// Form is one form as staff see it. URL is filled by Get only.
type Form struct {
	ID, OwnerID           uuid.UUID
	OwnerName, OwnerEmail string
	OwnerDisabled         bool
	Title, Description    string
	Mode                  string
	Fields                []Field
	ExpiresAt             time.Time
	MaxResponses          int
	Notify                string
	ClosedAt              *time.Time
	CreatedAt, UpdatedAt  time.Time
	ResponseCount         int
	RespondentCount       int
	Respondents           []Respondent // filled by Get only
	URL                   string       // filled by Get only
}

type Respondent struct {
	ID                         uuid.UUID
	Email                      string
	FirstOpenedAt, SubmittedAt *time.Time
}

// Input is what staff send to create or update a form. Emails apply to listed forms.
type Input struct {
	Title, Description string
	Mode               string
	Emails             []string
	Fields             []Field
	ExpiresAt          time.Time
	MaxResponses       int
	Notify             string
}

type Service struct {
	pool    *pgxpool.Pool
	outbox  *mail.Outbox
	keys    *sxcrypto.Keyring
	baseURL string
	rules   *rules.Service
	store   blob.Store
	now     func() time.Time
}

func NewService(pool *pgxpool.Pool, outbox *mail.Outbox, keys *sxcrypto.Keyring, baseURL string, rules *rules.Service, store blob.Store) *Service {
	return &Service{pool: pool, outbox: outbox, keys: keys, baseURL: baseURL, rules: rules, store: store, now: time.Now}
}

func hashString(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func normEmails(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		a, ok := mail.ValidAddress(s)
		if !ok {
			return nil, invalid("emails", "invalid")
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if len(out) > maxRespondents {
		return nil, invalid("emails", "too_many")
	}
	return out, nil
}

// fileLimits is what a form in mode may do with attachments under rl.
func (s *Service) fileLimits(rl rules.Rules, mode string) FileLimits {
	return FileLimits{AllowFiles: mode == ModeListed || rl.FormsPublic == rules.FormsPublicOn,
		Exts: rl.UploadExts, MaxBytes: rl.UploadMaxBytes, HardMax: s.rules.HardMaxFile()}
}

// normalize validates the settings shared by create and update; fields are checked by the caller.
func (s *Service) normalize(in *Input, rl rules.Rules) error {
	var err error
	if in.Title, err = cleanLabel("title", in.Title, MaxTitle, false); err != nil {
		return err
	}
	if in.Title == "" {
		return invalid("title", "required")
	}
	if in.Description, err = cleanLabel("description", in.Description, MaxDescription, true); err != nil {
		return err
	}
	switch in.Mode {
	case ModeListed:
	case ModePublic:
		if rl.FormsPublic == rules.FormsPublicOff {
			return ErrPublicOff
		}
	default:
		return invalid("mode", "invalid")
	}
	now := s.now()
	if in.ExpiresAt.Before(now.Add(time.Hour)) || in.ExpiresAt.After(now.AddDate(0, 0, rl.ShareMaxDays)) {
		return invalid("expires_at", "out_of_range")
	}
	if in.MaxResponses < 1 || in.MaxResponses > rl.FormsMaxResponses {
		return invalid("max_responses", "out_of_range")
	}
	switch in.Notify {
	case "":
		in.Notify = NotifyEach
		if in.Mode == ModePublic {
			in.Notify = NotifyDaily
		}
	case NotifyEach, NotifyDaily, NotifyOff:
	default:
		return invalid("notify", "invalid")
	}
	return nil
}

// Create stores a new form and, for a listed form, invites every address.
func (s *Service) Create(ctx context.Context, owner *auth.User, in Input) (*Form, error) {
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.normalize(&in, rl); err != nil {
		return nil, err
	}
	fields, err := NormalizeFields(in.Fields, nil, s.fileLimits(rl, in.Mode))
	if err != nil {
		return nil, err
	}
	var emails []string
	if in.Mode == ModeListed {
		if emails, err = normEmails(in.Emails); err != nil {
			return nil, err
		}
		if len(emails) == 0 {
			return nil, invalid("emails", "required")
		}
	} else if len(in.Emails) > 0 {
		return nil, invalid("emails", "invalid")
	}
	fj, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	token, err := newToken()
	if err != nil {
		return nil, err
	}
	id := uuid.New()
	sealed, err := s.keys.Seal([]byte(token), []byte("formtoken:"+id.String()))
	if err != nil {
		return nil, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO forms (id, owner_id, token_hash, token_sealed, title, description, mode, fields, expires_at, max_responses, notify)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, owner.ID, hashString(token), sealed, in.Title, in.Description, in.Mode, fj,
		in.ExpiresAt, in.MaxResponses, in.Notify); err != nil {
		return nil, err
	}
	if err := s.invite(ctx, tx, owner, id, token, in.Title, in.ExpiresAt, emails); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.Get(ctx, owner.ID, id)
}

// invite adds respondents and mails them the link. The form title is staff text: mail.FormInvitation strips CR/LF.
func (s *Service) invite(ctx context.Context, tx pgx.Tx, owner *auth.User, formID uuid.UUID, token, title string, expires time.Time, emails []string) error {
	name := owner.DisplayName
	if name == "" {
		name = owner.Email
	}
	subject, body := mail.FormInvitation(s.baseURL+"/f/"+token, name, title, expires)
	for _, e := range emails {
		tag, err := tx.Exec(ctx, `INSERT INTO form_respondents (id, form_id, email) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, uuid.New(), formID, e)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			continue // already on the list
		}
		if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: e, Subject: subject, Body: body}); err != nil {
			return err
		}
	}
	return nil
}

// Update changes a form. Fields may change only while no response was submitted (ErrLocked otherwise; sending
// the same definition back is fine). The mode cannot change. Emails are added to a listed form, never removed.
func (s *Service) Update(ctx context.Context, owner *auth.User, id uuid.UUID, in Input) (*Form, error) {
	f, err := s.Get(ctx, owner.ID, id)
	if err != nil {
		return nil, err
	}
	if in.Mode != f.Mode {
		return nil, invalid("mode", "locked")
	}
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.normalize(&in, rl); err != nil {
		return nil, err
	}
	fields, err := NormalizeFields(in.Fields, f.Fields, s.fileLimits(rl, in.Mode))
	if err != nil {
		return nil, err
	}
	emails, err := normEmails(in.Emails)
	if err != nil {
		return nil, err
	}
	if in.Mode == ModePublic && len(emails) > 0 {
		return nil, invalid("emails", "invalid")
	}
	if len(emails)+f.RespondentCount > maxRespondents {
		return nil, invalid("emails", "too_many")
	}
	fj, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	old, err := json.Marshal(f.Fields)
	if err != nil {
		return nil, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var submitted int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM form_responses WHERE form_id = f.id AND status = 'submitted')
		FROM forms f WHERE f.id = $1 FOR UPDATE`, id).Scan(&submitted); err != nil {
		return nil, err
	}
	if submitted > 0 && string(fj) != string(old) {
		return nil, ErrLocked
	}
	if _, err := tx.Exec(ctx, `UPDATE forms SET title=$2, description=$3, fields=$4, expires_at=$5, max_responses=$6, notify=$7, updated_at=now()
		WHERE id = $1`, id, in.Title, in.Description, fj, in.ExpiresAt, in.MaxResponses, in.Notify); err != nil {
		return nil, err
	}
	if len(emails) > 0 {
		token, err := s.token(f.ID, f.URL)
		if err != nil {
			return nil, err
		}
		if err := s.invite(ctx, tx, owner, id, token, in.Title, in.ExpiresAt, emails); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.Get(ctx, owner.ID, id)
}

// token recovers the link token from a URL built by get.
func (s *Service) token(_ uuid.UUID, url string) (string, error) {
	prefix := s.baseURL + "/f/"
	if len(url) <= len(prefix) {
		return "", errors.New("forms: no link")
	}
	return url[len(prefix):], nil
}

const formCols = `f.id, f.owner_id, CASE WHEN u.display_name = '' THEN u.email ELSE u.display_name END, u.email, u.disabled,
	f.title, f.description, f.mode, f.fields, f.expires_at, f.max_responses, f.notify, f.closed_at, f.created_at, f.updated_at,
	(SELECT count(*) FROM form_responses x WHERE x.form_id = f.id AND x.status = 'submitted'),
	(SELECT count(*) FROM form_respondents x WHERE x.form_id = f.id)`

func scanForm(row pgx.Row, extra ...any) (*Form, error) {
	f := &Form{}
	var fj []byte
	if err := row.Scan(append([]any{&f.ID, &f.OwnerID, &f.OwnerName, &f.OwnerEmail, &f.OwnerDisabled, &f.Title, &f.Description, &f.Mode, &fj,
		&f.ExpiresAt, &f.MaxResponses, &f.Notify, &f.ClosedAt, &f.CreatedAt, &f.UpdatedAt, &f.ResponseCount, &f.RespondentCount}, extra...)...); err != nil {
		return nil, err
	}
	return f, json.Unmarshal(fj, &f.Fields)
}

// List returns the owner's forms, newest first.
func (s *Service) List(ctx context.Context, ownerID uuid.UUID) ([]Form, error) {
	return s.list(ctx, `WHERE f.owner_id = $1 ORDER BY f.created_at DESC`, ownerID)
}

// AdminList lists every owner's forms, 100 a page; q matches the owner's email or the title.
func (s *Service) AdminList(ctx context.Context, q string, offset int) ([]Form, error) {
	return s.list(ctx, `WHERE $1 = '' OR strpos(lower(u.email), lower($1)) > 0 OR strpos(lower(f.title), lower($1)) > 0
		ORDER BY f.created_at DESC, f.id LIMIT 100 OFFSET $2`, q, max(offset, 0))
}

func (s *Service) list(ctx context.Context, where string, args ...any) ([]Form, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+formCols+` FROM forms f JOIN users u ON u.id = f.owner_id `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Form{}
	for rows.Next() {
		f, err := scanForm(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

// Get returns one of the owner's forms with its respondents and link.
func (s *Service) Get(ctx context.Context, ownerID, id uuid.UUID) (*Form, error) {
	return s.get(ctx, id, &ownerID)
}

// AdminGet is Get for any owner.
func (s *Service) AdminGet(ctx context.Context, id uuid.UUID) (*Form, error) {
	return s.get(ctx, id, nil)
}

func (s *Service) get(ctx context.Context, id uuid.UUID, owner *uuid.UUID) (*Form, error) {
	var sealed []byte
	f, err := scanForm(s.pool.QueryRow(ctx, `SELECT `+formCols+`, f.token_sealed FROM forms f JOIN users u ON u.id = f.owner_id
		WHERE f.id = $1 AND ($2::uuid IS NULL OR f.owner_id = $2)`, id, owner), &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	tok, err := s.keys.Open(sealed, []byte("formtoken:"+id.String()))
	if err != nil {
		return nil, err
	}
	f.URL = s.baseURL + "/f/" + string(tok)
	rows, err := s.pool.Query(ctx, `SELECT id, email, first_opened_at, submitted_at FROM form_respondents
		WHERE form_id = $1 ORDER BY created_at, email`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	f.Respondents = []Respondent{}
	for rows.Next() {
		var r Respondent
		if err := rows.Scan(&r.ID, &r.Email, &r.FirstOpenedAt, &r.SubmittedAt); err != nil {
			return nil, err
		}
		f.Respondents = append(f.Respondents, r)
	}
	return f, rows.Err()
}

// Close stops a form taking responses; idempotent. Sessions are rechecked on every call, so none need ending.
func (s *Service) Close(ctx context.Context, ownerID, id uuid.UUID) error {
	return s.close(ctx, id, &ownerID)
}

// AdminClose is Close for any owner.
func (s *Service) AdminClose(ctx context.Context, id uuid.UUID) error { return s.close(ctx, id, nil) }

func (s *Service) close(ctx context.Context, id uuid.UUID, owner *uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `UPDATE forms SET closed_at = coalesce(closed_at, now()) WHERE id = $1 AND ($2::uuid IS NULL OR owner_id = $2)`, id, owner)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Copy makes a new form with the same title (marked), description, mode, fields and limits, a fresh link,
// no respondents and an expiry ShareDefaultDays from now.
func (s *Service) Copy(ctx context.Context, owner *auth.User, id uuid.UUID, copySuffix string) (*Form, error) {
	f, err := s.Get(ctx, owner.ID, id)
	if err != nil {
		return nil, err
	}
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return nil, err
	}
	title := f.Title + copySuffix
	if runes(title) > MaxTitle {
		title = string([]rune(title)[:MaxTitle])
	}
	in := Input{Title: title, Description: f.Description, Mode: f.Mode, Fields: f.Fields, MaxResponses: min(f.MaxResponses, rl.FormsMaxResponses),
		Notify: f.Notify, ExpiresAt: s.now().AddDate(0, 0, rl.ShareDefaultDays)}
	for _, r := range f.Respondents {
		in.Emails = append(in.Emails, r.Email)
	}
	for i := range in.Fields {
		in.Fields[i].ID = "" // fresh ids: answers of the two forms must never be confused
	}
	return s.Create(ctx, owner, in)
}

// Delete removes a form, its responses and the attachments not saved to the owner's files.
func (s *Service) Delete(ctx context.Context, ownerID, id uuid.UUID) error {
	return s.delete(ctx, id, &ownerID)
}

func (s *Service) delete(ctx context.Context, id uuid.UUID, owner *uuid.UUID) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM forms WHERE id = $1 AND ($2::uuid IS NULL OR owner_id = $2) FOR UPDATE`, id, owner).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	keys, err := dropAttachments(ctx, tx, `form_response_id IN (SELECT id FROM form_responses WHERE form_id = $1)`, id)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM forms WHERE id = $1`, id); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.deleteBlobs(ctx, keys)
	return nil
}
