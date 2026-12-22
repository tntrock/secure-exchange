// Package incident answers the first questions after a leak: what did this person, file or IP address touch,
// and who was it given to.
package incident

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// maxRows caps each list of a Report; Truncated tells when one was cut.
const maxRows = 200

// ErrQuery reports a query that is empty, malformed, or names more than one thing.
var ErrQuery = errors.New("incident: bad query")

// Query names exactly one of the three.
type Query struct {
	Person string `json:"person"` // full email address
	File   string `json:"file"`   // part of the name, the file id, or the SHA-256
	IP     string `json:"ip"`
}

type Account struct {
	ID       uuid.UUID `json:"id"`
	Email    string    `json:"email"`
	Role     string    `json:"role"`
	Disabled bool      `json:"disabled"`
	Sessions int       `json:"sessions"` // live browser sessions
	Tokens   int       `json:"tokens"`   // live API tokens
}

type File struct {
	ID         uuid.UUID `json:"id"`
	Name       string    `json:"name"`
	OwnerEmail string    `json:"owner_email"`
	Deleted    bool      `json:"deleted"`
}

// Recipient times cover only the looked-up files when the query is a file.
type Recipient struct {
	Email        string     `json:"email"`
	Revoked      bool       `json:"revoked"`
	ViewedAt     *time.Time `json:"viewed_at"`
	DownloadedAt *time.Time `json:"downloaded_at"`
}

type Share struct {
	ID         uuid.UUID   `json:"id"`
	OwnerEmail string      `json:"owner_email"`
	Active     bool        `json:"active"`
	CreatedAt  time.Time   `json:"created_at"`
	Files      []string    `json:"files"`
	Recipients []Recipient `json:"recipients"`
}

type Event struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	IP     string    `json:"ip"`
	Action string    `json:"action"`
	Result string    `json:"result"`
	File   string    `json:"file"` // name, when the event is about a file
}

// Space is a shared space the person, file or address had to do with.
type Space struct {
	ID         uuid.UUID `json:"id"`
	Name       string    `json:"name"`
	OwnerEmail string    `json:"owner_email"`
	Active     bool      `json:"active"`
	Members    []string  `json:"members"` // now
	Got        []string  `json:"got"`     // who viewed or downloaded; for a file, that file
}

type Report struct {
	Accounts  []Account `json:"accounts"`
	Files     []File    `json:"files"` // what a file query matched
	Shares    []Share   `json:"shares"`
	Spaces    []Space   `json:"workspaces"`
	Events    []Event   `json:"events"`
	Truncated bool      `json:"truncated"`
}

// The scopes below give, for one kind of query, the ids to report on. $1 is the query value.
type scope struct{ files, events, shares, accounts, spaces string }

const (
	personUsers = `SELECT id FROM users WHERE lower(email) = $1`
	fileIDs     = `SELECT id FROM files WHERE strpos(lower(name), $1) > 0 OR id::text = $1 OR encode(sha256, 'hex') = $1`
)

// tracedSpaces wants a condition on t after it.
const tracedSpaces = `SELECT t.workspace_id FROM (SELECT workspace_id, user_id, ip FROM view_traces UNION ALL SELECT workspace_id, user_id, ip FROM download_traces) t WHERE `

var scopes = map[string]scope{
	"person": {
		files: `SELECT NULL::uuid WHERE $1 = ''`,
		events: `a.actor_id IN (SELECT $1 UNION ALL SELECT id::text FROM users WHERE lower(email) = $1
			UNION ALL SELECT id::text FROM share_recipients WHERE lower(email) = $1
			UNION ALL SELECT id::text FROM request_uploaders WHERE lower(email) = $1)`,
		shares:   `SELECT id FROM shares WHERE owner_id IN (` + personUsers + `) UNION SELECT share_id FROM share_recipients WHERE lower(email) = $1`,
		accounts: personUsers,
		spaces:   `SELECT workspace_id FROM workspace_members WHERE user_id IN (` + personUsers + `) UNION ` + tracedSpaces + `t.user_id IN (` + personUsers + `)`,
	},
	"file": {
		files:  fileIDs,
		events: `a.target_id IN (SELECT id::text FROM (` + fileIDs + `) f)`,
		// the traces find shares the file has since been taken off or replaced on
		shares: `SELECT share_id FROM share_files WHERE file_id IN (` + fileIDs + `)
			UNION SELECT share_id FROM download_traces WHERE file_id IN (` + fileIDs + `)
			UNION SELECT share_id FROM view_traces WHERE share_id IS NOT NULL AND file_id IN (` + fileIDs + `)`,
		accounts: `SELECT owner_id FROM files WHERE id IN (` + fileIDs + `)
			UNION SELECT u.id FROM users u JOIN audit_log a ON a.actor_id = u.id::text WHERE a.target_id IN (SELECT id::text FROM (` + fileIDs + `) f)`,
		spaces: `SELECT workspace_id FROM files WHERE id IN (` + fileIDs + `)`,
	},
	"ip": {
		files:  `SELECT NULL::uuid WHERE $1 = ''`,
		events: `a.ip = $1`,
		shares: `SELECT s.id FROM shares s JOIN audit_log a ON a.ip = $1 AND a.result = 'ok'
				AND (a.detail->>'share_id' = s.id::text OR a.target_type = 'share' AND a.target_id = s.id::text)
			UNION SELECT r.share_id FROM share_sessions x JOIN share_recipients r ON r.id = x.recipient_id WHERE x.ip = $1`,
		accounts: `SELECT u.id FROM users u JOIN audit_log a ON a.actor_id = u.id::text AND a.ip = $1 AND a.result = 'ok'
			UNION SELECT user_id FROM sessions WHERE ip = $1`,
		spaces: tracedSpaces + `t.ip = $1`,
	},
}

// Kind returns which of the three q asks for and its normalized value.
func (q Query) Kind() (kind, value string, err error) {
	for k, v := range map[string]string{"person": q.Person, "file": q.File, "ip": q.IP} {
		if v = strings.ToLower(strings.TrimSpace(v)); v == "" {
			continue
		}
		if kind != "" {
			return "", "", ErrQuery
		}
		kind, value = k, v
	}
	if kind == "ip" {
		a, err := netip.ParseAddr(value)
		if err != nil {
			return "", "", ErrQuery
		}
		value = a.Unmap().String()
	}
	if kind == "" || kind == "file" && len([]rune(value)) < 3 { // two letters would match half the site
		return "", "", ErrQuery
	}
	return kind, value, nil
}

func list[T any](ctx context.Context, pool *pgxpool.Pool, cut *bool, sql string, args ...any) ([]T, error) {
	rows, err := pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[T])
	if len(out) > maxRows {
		out, *cut = out[:maxRows], true
	}
	return out, err
}

// Find reports everything known about q, newest first.
func Find(ctx context.Context, pool *pgxpool.Pool, q Query) (*Report, error) {
	kind, v, err := q.Kind()
	if err != nil {
		return nil, err
	}
	sc, r := scopes[kind], &Report{}
	const limit = ` LIMIT 201` // maxRows + 1, to notice a cut
	if r.Accounts, err = list[Account](ctx, pool, &r.Truncated, `SELECT u.id, u.email, u.role, u.disabled,
			(SELECT count(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > now()),
			(SELECT count(*) FROM api_tokens t WHERE t.user_id = u.id AND t.expires_at > now())
		FROM users u WHERE u.id IN (`+sc.accounts+`) ORDER BY u.email`+limit, v); err != nil {
		return nil, err
	}
	if r.Files, err = list[File](ctx, pool, &r.Truncated, `SELECT f.id, f.name, o.email, f.deleted_at IS NOT NULL
		FROM files f JOIN users o ON o.id = f.owner_id WHERE f.id IN (`+sc.files+`) ORDER BY f.created_at DESC`+limit, v); err != nil {
		return nil, err
	}
	if r.Events, err = list[Event](ctx, pool, &r.Truncated, `SELECT a.at, COALESCE(u.email, sr.email, ru.email, a.actor_id), a.ip, a.action, a.result, COALESCE(f.name, '')
		FROM audit_log a LEFT JOIN users u ON u.id::text = a.actor_id LEFT JOIN share_recipients sr ON sr.id::text = a.actor_id
		LEFT JOIN request_uploaders ru ON ru.id::text = a.actor_id LEFT JOIN files f ON a.target_type = 'file' AND f.id::text = a.target_id
		WHERE `+sc.events+` ORDER BY a.id DESC`+limit, v); err != nil {
		return nil, err
	}
	type shareRow struct {
		ID        uuid.UUID
		Owner     string
		Active    bool
		CreatedAt time.Time
		Files     []string
	}
	shares, err := list[shareRow](ctx, pool, &r.Truncated, `SELECT s.id, o.email, s.revoked_at IS NULL AND s.expires_at > now() AND NOT o.disabled, s.created_at,
			ARRAY(SELECT f.name FROM share_files sf JOIN files f ON f.id = sf.file_id WHERE sf.share_id = s.id ORDER BY f.name)
		FROM shares s JOIN users o ON o.id = s.owner_id WHERE s.id IN (`+sc.shares+`) ORDER BY s.created_at DESC`+limit, v)
	if err != nil {
		return nil, err
	}
	ids, at := make([]uuid.UUID, len(shares)), map[uuid.UUID]int{}
	r.Shares = make([]Share, len(shares))
	for i, s := range shares {
		ids[i], at[s.ID] = s.ID, i
		r.Shares[i] = Share{ID: s.ID, OwnerEmail: s.Owner, Active: s.Active, CreatedAt: s.CreatedAt, Files: s.Files, Recipients: []Recipient{}}
	}
	only := `($2 <> 'file' OR t.file_id IN (` + fileIDs + `))`
	rows, err := pool.Query(ctx, `SELECT r.share_id, r.email, r.revoked_at IS NOT NULL,
			(SELECT max(t.created_at) FROM view_traces t WHERE t.recipient_id = r.id AND `+only+`),
			(SELECT max(t.created_at) FROM download_traces t WHERE t.recipient_id = r.id AND `+only+`)
		FROM share_recipients r WHERE r.share_id = ANY($3) ORDER BY r.email`, v, kind, ids)
	if err != nil {
		return nil, err
	}
	var share uuid.UUID
	var rc Recipient
	_, err = pgx.ForEachRow(rows, []any{&share, &rc.Email, &rc.Revoked, &rc.ViewedAt, &rc.DownloadedAt}, func() error {
		s := &r.Shares[at[share]]
		s.Recipients = append(s.Recipients, rc)
		return nil
	})
	if err != nil {
		return nil, err
	}
	r.Spaces, err = list[Space](ctx, pool, &r.Truncated, `SELECT w.id, w.name, o.email, w.closed_at IS NULL AND w.expires_at > now(),
			ARRAY(SELECT u.email FROM workspace_members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = w.id ORDER BY u.email),
			ARRAY(SELECT DISTINCT u.email FROM (SELECT workspace_id, user_id, file_id FROM view_traces UNION ALL SELECT workspace_id, user_id, file_id FROM download_traces) t
				JOIN users u ON u.id = t.user_id WHERE t.workspace_id = w.id AND `+only+` ORDER BY u.email)
		FROM workspaces w JOIN users o ON o.id = w.owner_id WHERE w.id IN (`+sc.spaces+`) ORDER BY w.created_at DESC`+limit, v, kind)
	return r, err
}
