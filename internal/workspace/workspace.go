// Package workspace holds shared spaces: files several staff members and vendors work on together for months.
//
// Every request looks the caller up again (Open), so taking somebody out works at once. Managers and members who
// are staff get files without a visible watermark, though still with a trace code; vendors and viewers fall under
// the space's settings, and vendors under the site rules for people outside.
package workspace

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/rules"
)

const (
	Manager = "manager"
	Member  = "member"
	Viewer  = "viewer"

	maxName, maxDescription = 120, 2000
	maxMembers              = 200
	maxTags, maxTag         = 10, 40

	// Grace is how long staff can still read an ended space. Managers can for as long as it exists, to extend or
	// delete it.
	Grace = 30 * 24 * time.Hour
)

var (
	ErrNotFound  = errors.New("workspace: not found")
	ErrForbidden = errors.New("workspace: not allowed")
	ErrEnded     = errors.New("workspace: ended")
	ErrBlocked   = errors.New("workspace: email domain not allowed")
)

type ValidationError struct{ Field, Code string }

func (e *ValidationError) Error() string { return "workspace: " + e.Field + ": " + e.Code }

func invalid(field, code string) error { return &ValidationError{field, code} }

type Workspace struct {
	ID            uuid.UUID `json:"id"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	AllowDownload bool      `json:"allow_download"`
	Watermark     bool      `json:"watermark"`
	ExpiresAt     time.Time `json:"expires_at"`
	CreatedAt     time.Time `json:"created_at"`
	OwnerID       uuid.UUID `json:"-"`
	Role          string    `json:"role"`  // the caller's
	Ended         bool      `json:"ended"` // staff may only read
	Files         int       `json:"files"`
	Notify        bool      `json:"notify"` // the caller gets the daily digest
}

// Input is what a manager decides about a space.
type Input struct {
	Name, Description        string
	AllowDownload, Watermark bool
	ExpiresAt                time.Time
}

type Service struct {
	pool    *pgxpool.Pool
	outbox  *mail.Outbox
	rules   *rules.Service
	baseURL string
	now     func() time.Time
}

func New(pool *pgxpool.Pool, outbox *mail.Outbox, rules *rules.Service, baseURL string) *Service {
	return &Service{pool: pool, outbox: outbox, rules: rules, baseURL: baseURL, now: time.Now}
}

// Access is one person's standing in one space, as of this request.
type Access struct {
	Workspace
	User     *auth.User
	Download bool // may take files away
	Marked   bool // sees and gets files with a watermark
}

func (a *Access) CanWrite() bool  { return a.Role != Viewer && !a.Ended }
func (a *Access) CanManage() bool { return a.Role == Manager }

// ViewKey is what view traces of the space are kept under for a login session.
func (a *Access) ViewKey(session []byte) []byte {
	h := sha256.Sum256(append(append([]byte("workspace:"), session...), a.ID[:]...))
	return h[:]
}

const cols = `w.id, w.name, w.description, w.allow_download, w.watermark, w.expires_at, w.created_at, w.owner_id, m.role,
	(SELECT count(*) FROM files f WHERE f.workspace_id = w.id AND f.deleted_at IS NULL AND f.superseded_at IS NULL), m.notify
	FROM workspaces w JOIN workspace_members m ON m.workspace_id = w.id`

func scan(row pgx.Row) (w Workspace, err error) {
	err = row.Scan(&w.ID, &w.Name, &w.Description, &w.AllowDownload, &w.Watermark, &w.ExpiresAt, &w.CreatedAt, &w.OwnerID, &w.Role, &w.Files, &w.Notify)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return w, err
}

// Open lets u into space id, or says why not. A space u is not in does not exist for them.
func (s *Service) Open(ctx context.Context, u *auth.User, id uuid.UUID) (*Access, error) {
	w, err := scan(s.pool.QueryRow(ctx, `SELECT `+cols+` WHERE w.id = $1 AND m.user_id = $2 AND w.closed_at IS NULL`, id, u.ID))
	if err != nil {
		return nil, err
	}
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return nil, err
	}
	a := &Access{Workspace: w, User: u}
	vendor := u.Role == "vendor"
	if vendor && !rl.DomainAllowed(u.Email) {
		return nil, ErrBlocked
	}
	if now := s.now(); !now.Before(w.ExpiresAt) {
		a.Ended = true
		if vendor || w.Role != Manager && !now.Before(w.ExpiresAt.Add(Grace)) {
			return nil, ErrEnded
		}
	}
	a.Download = (w.Role != Viewer || w.AllowDownload) && (!vendor || !rl.ForbidDownload)
	a.Marked = (vendor || w.Role == Viewer) && w.Watermark || vendor && rl.ForceWatermark
	return a, nil
}

// List returns the spaces u can open, the ones ending soonest first.
func (s *Service) List(ctx context.Context, u *auth.User) ([]Workspace, error) {
	grace := Grace
	if u.Role == "vendor" { // who is never a manager
		grace = 0
	}
	rows, err := s.pool.Query(ctx, `SELECT `+cols+` WHERE m.user_id = $1 AND w.closed_at IS NULL AND (w.expires_at > $2 OR m.role = 'manager') ORDER BY w.expires_at, w.id`, u.ID, s.now().Add(-grace))
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Workspace, error) { return scan(r) })
	for i := range out {
		out[i].Ended = !s.now().Before(out[i].ExpiresAt)
	}
	return out, err
}

// check validates in against the site rules.
func (s *Service) check(in *Input, rl rules.Rules) error {
	in.Name, in.Description = strings.TrimSpace(strings.Map(oneLine, in.Name)), strings.TrimSpace(in.Description)
	now := s.now()
	switch {
	case in.Name == "":
		return invalid("name", "required")
	case utf8.RuneCountInString(in.Name) > maxName:
		return invalid("name", "too_many")
	case utf8.RuneCountInString(in.Description) > maxDescription:
		return invalid("description", "too_many")
	case in.ExpiresAt.Before(now.Add(time.Hour)) || in.ExpiresAt.After(now.AddDate(0, 0, rl.WorkspaceMaxDays)):
		return invalid("expires_at", "out_of_range")
	}
	return nil
}

// oneLine keeps names out of mail headers' way.
func oneLine(r rune) rune {
	if unicode.IsControl(r) {
		return ' '
	}
	return r
}

// CanCreate reports whether the site rules let u open a new space.
func CanCreate(rl rules.Rules, u *auth.User) bool {
	return rl.Workspaces == rules.WorkspacesStaff && u.Role != "vendor" || rl.Workspaces == rules.WorkspacesAdmins && u.Role == "admin"
}

// Relevant reports whether u is in any space or could open one.
func (s *Service) Relevant(ctx context.Context, u *auth.User) (ok bool, err error) {
	rl, err := s.rules.Get(ctx)
	if err != nil || CanCreate(rl, u) {
		return err == nil, err
	}
	err = s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM workspace_members m JOIN workspaces w ON w.id = m.workspace_id WHERE m.user_id = $1 AND w.closed_at IS NULL)`, u.ID).Scan(&ok)
	return ok, err
}

// Create opens a space with u as its first manager.
func (s *Service) Create(ctx context.Context, u *auth.User, in Input) (uuid.UUID, error) {
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	if !CanCreate(rl, u) {
		return uuid.Nil, ErrForbidden
	}
	if err := s.check(&in, rl); err != nil {
		return uuid.Nil, err
	}
	id := uuid.New()
	_, err = s.pool.Exec(ctx, `WITH w AS (INSERT INTO workspaces (id, name, description, owner_id, allow_download, watermark, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, owner_id)
		INSERT INTO workspace_members (workspace_id, user_id, role) SELECT id, owner_id, 'manager' FROM w`,
		id, in.Name, in.Description, u.ID, in.AllowDownload, in.Watermark, in.ExpiresAt)
	return id, err
}

// Update changes the space's settings; a later end date brings an ended one back.
func (s *Service) Update(ctx context.Context, a *Access, in Input) error {
	if !a.CanManage() {
		return ErrForbidden
	}
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return err
	}
	if err := s.check(&in, rl); err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE workspaces SET name = $2, description = $3, allow_download = $4, watermark = $5, expires_at = $6 WHERE id = $1`,
		a.ID, in.Name, in.Description, in.AllowDownload, in.Watermark, in.ExpiresAt)
	return err
}

// End ends the space now: vendors are out at once, staff keep reading for Grace.
func (s *Service) End(ctx context.Context, a *Access) error {
	if !a.CanManage() {
		return ErrForbidden
	}
	_, err := s.pool.Exec(ctx, `UPDATE workspaces SET expires_at = LEAST(expires_at, $2) WHERE id = $1`, a.ID, s.now())
	return err
}

// Close deletes an ended space with everything in it, and returns the storage keys to remove.
func (s *Service) Close(ctx context.Context, a *Access) (map[uuid.UUID]string, error) {
	if !a.CanManage() || !a.Ended {
		return nil, ErrForbidden
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	// still ended: another manager may have extended it since
	tag, err := tx.Exec(ctx, `UPDATE workspaces SET closed_at = now() WHERE id = $1 AND closed_at IS NULL AND expires_at <= $2`, a.ID, s.now())
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrForbidden
	}
	rows, err := tx.Query(ctx, `UPDATE files SET deleted_at = now() WHERE workspace_id = $1 AND deleted_at IS NULL RETURNING id, storage_key`, a.ID)
	if err != nil {
		return nil, err
	}
	keys := map[uuid.UUID]string{}
	var id uuid.UUID
	var key string
	if _, err := pgx.ForEachRow(rows, []any{&id, &key}, func() error { keys[id] = key; return nil }); err != nil {
		return nil, err
	}
	return keys, tx.Commit(ctx)
}

// Overview is a space as administrators see it, without what is in it.
type Overview struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Owner     string    `json:"owner_email"`
	Staff     int       `json:"staff"`
	Vendors   int       `json:"vendors"`
	Files     int       `json:"files"`
	Bytes     int64     `json:"bytes"`
	ExpiresAt time.Time `json:"expires_at"`
	Ended     bool      `json:"ended"`
}

// All lists every space that is not deleted. ponytail: no paging; a site has dozens of spaces, not thousands.
func (s *Service) All(ctx context.Context) ([]Overview, error) {
	rows, err := s.pool.Query(ctx, `SELECT w.id, w.name, o.email,
			(SELECT count(*) FROM workspace_members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = w.id AND u.role <> 'vendor'),
			(SELECT count(*) FROM workspace_members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = w.id AND u.role = 'vendor'),
			(SELECT count(*) FROM files f WHERE f.workspace_id = w.id AND f.deleted_at IS NULL AND f.superseded_at IS NULL),
			(SELECT COALESCE(sum(size), 0)::bigint FROM files f WHERE f.workspace_id = w.id AND f.deleted_at IS NULL), w.expires_at, w.expires_at <= $1
		FROM workspaces w JOIN users o ON o.id = w.owner_id WHERE w.closed_at IS NULL ORDER BY w.expires_at DESC, w.id`, s.now())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Overview])
}

// AdminEnd ends space id now, whoever manages it; false means there was nothing to end.
func (s *Service) AdminEnd(ctx context.Context, id uuid.UUID) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE workspaces SET expires_at = $2 WHERE id = $1 AND closed_at IS NULL AND expires_at > $2`, id, s.now())
	return tag.RowsAffected() > 0, err
}

// RemoveEverywhere takes the account with this address out of every space it does not own, and returns those.
func (s *Service) RemoveEverywhere(ctx context.Context, email string) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `DELETE FROM workspace_members m USING workspaces w, users u WHERE w.id = m.workspace_id AND u.id = m.user_id
		AND w.owner_id <> u.id AND lower(u.email) = lower($1) RETURNING w.id`, strings.TrimSpace(email))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// Person is a member as another member may see them: vendors see names and companies, never addresses.
type Person struct {
	ID     uuid.UUID `json:"id"`
	Name   string    `json:"name"`
	Email  string    `json:"email,omitempty"`
	Vendor bool      `json:"vendor"`
	Role   string    `json:"role"`
	Owner  bool      `json:"owner"`
	Active bool      `json:"active"`
}

// personName is what user u (vendor organisation o) is called towards a caller who is ($vendor) a vendor or not.
func personName(vendorSees bool) string {
	if vendorSees {
		return `CASE WHEN u.role = 'vendor' THEN COALESCE(o.name, '') ELSE u.display_name END`
	}
	return `CASE WHEN o.name IS NOT NULL THEN o.name || ' · ' ELSE '' END || COALESCE(NULLIF(u.display_name, ''), u.email)`
}

func (s *Service) Members(ctx context.Context, a *Access) ([]Person, error) {
	vendor := a.User.Role == "vendor"
	rows, err := s.pool.Query(ctx, `SELECT u.id, `+personName(vendor)+`, CASE WHEN $2 THEN '' ELSE u.email END, u.role = 'vendor', m.role, u.id = w.owner_id,
			NOT u.disabled AND u.approval = 'approved' AND (u.expires_at IS NULL OR u.expires_at > now())
		FROM workspace_members m JOIN workspaces w ON w.id = m.workspace_id JOIN users u ON u.id = m.user_id LEFT JOIN vendor_orgs o ON o.id = u.vendor_org_id
		WHERE m.workspace_id = $1 ORDER BY u.role = 'vendor', 2, u.id`, a.ID, vendor)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Person])
}

// SetMember adds the account with this address to the space, or changes its role, and mails somebody new.
func (s *Service) SetMember(ctx context.Context, a *Access, email, role string) (user uuid.UUID, err error) {
	if !a.CanManage() || a.Ended {
		return user, ErrForbidden
	}
	if !slices.Contains([]string{Manager, Member, Viewer}, role) {
		return user, invalid("role", "invalid")
	}
	rl, err := s.rules.Get(ctx)
	if err != nil {
		return user, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return user, err
	}
	defer tx.Rollback(ctx)
	var owner uuid.UUID // the lock makes the count below hold
	if err := tx.QueryRow(ctx, `SELECT owner_id FROM workspaces WHERE id = $1 FOR UPDATE`, a.ID).Scan(&owner); err != nil {
		return user, err
	}
	var address, kind string
	err = tx.QueryRow(ctx, `SELECT id, email, role FROM users WHERE lower(email) = lower($1) AND NOT disabled AND approval = 'approved'
		AND (expires_at IS NULL OR expires_at > now())`, strings.TrimSpace(email)).Scan(&user, &address, &kind)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return user, invalid("email", "not_found")
	case err != nil:
		return user, err
	case kind == "vendor" && role == Manager:
		return user, invalid("role", "vendor_manager")
	case kind == "vendor" && !rl.DomainAllowed(address):
		return user, invalid("email", "domain_blocked")
	case user == owner && role != Manager:
		return user, invalid("role", "owner")
	}
	var fresh bool
	if err := tx.QueryRow(ctx, `INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1,$2,$3)
		ON CONFLICT (workspace_id, user_id) DO UPDATE SET role = $3 RETURNING xmax = 0`, a.ID, user, role).Scan(&fresh); err != nil {
		return user, err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM workspace_members WHERE workspace_id = $1`, a.ID).Scan(&n); err != nil {
		return user, err
	}
	if n > maxMembers {
		return user, invalid("email", "too_many")
	}
	if fresh {
		by := a.User.DisplayName
		if by == "" {
			by = a.User.Email
		}
		subject, body := mail.WorkspaceAdded(a.Name, by, s.baseURL+"/workspaces/"+a.ID.String(), a.ExpiresAt)
		if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: address, Subject: subject, Body: body}); err != nil {
			return user, err
		}
	}
	return user, tx.Commit(ctx)
}

// RemoveMember takes user out of the space; their files stay. Everybody but the owner may leave on their own.
func (s *Service) RemoveMember(ctx context.Context, a *Access, user uuid.UUID) error {
	if user != a.User.ID && !a.CanManage() {
		return ErrForbidden
	}
	if user == a.OwnerID {
		return invalid("role", "owner")
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM workspace_members m USING workspaces w WHERE w.id = m.workspace_id AND m.workspace_id = $1 AND m.user_id = $2 AND w.owner_id <> $2`, a.ID, user)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

type accessKey struct{}

// WithAccess hands a to the upload handler.
func WithAccess(ctx context.Context, a *Access) context.Context {
	return context.WithValue(ctx, accessKey{}, a)
}

// AccessFrom returns the space a request is for, or nil.
func AccessFrom(ctx context.Context) *Access {
	a, _ := ctx.Value(accessKey{}).(*Access)
	return a
}
