// Package alert watches the audit log for unusual behaviour (many files taken in a short time, runs of failed
// sign-ins, a sign-in from a new network) and tells the administrators.
package alert

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/rules"
)

// Kinds.
const (
	ManyFiles     = "many_files"     // one person downloaded or viewed many different files
	LoginsAccount = "logins_account" // many failed sign-ins for one account or address
	LoginsIP      = "logins_ip"      // many failed sign-ins from one IP address
	NewNetwork    = "new_network"    // a staff account signed in from a network it had not used
	AuditLost     = "audit_lost"     // an audit row that was known is gone or was changed
)

const (
	window     = time.Hour            // what the thresholds count over
	quiet      = 24 * time.Hour       // the same alert about the same subject only counts up within this time
	mailEvery  = 15 * time.Minute     // administrators get at most one digest per this time
	history    = 180 * 24 * time.Hour // sign-ins older than this no longer make a network known
	maxInMail  = 50
	listLimit  = 200
	loginFails = `(a.result = 'fail' AND a.action IN ('auth.login.fail','share.otp.verify','request.otp.verify','form.otp.verify','user.password'))`
	fileReads  = `(a.result = 'ok' AND a.action IN ('file.download','file.view'))`
)

var ErrNotFound = errors.New("alert: not found")

type Alert struct {
	ID                uuid.UUID
	Kind, Subject     string
	ActorType, IP     string
	Count             int
	CreatedAt, LastAt time.Time
	AckedAt           *time.Time
	Label             string // the account's or recipient's address when Subject is an id
	AckedBy           string
}

type Service struct {
	pool    *pgxpool.Pool
	outbox  *mail.Outbox
	rules   *rules.Service
	log     *audit.Log
	baseURL string
	now     func() time.Time
}

func New(pool *pgxpool.Pool, outbox *mail.Outbox, rules *rules.Service, log *audit.Log, baseURL string) *Service {
	return &Service{pool: pool, outbox: outbox, rules: rules, log: log, baseURL: baseURL, now: time.Now}
}

// Run calls Step every `every` until ctx is done.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Step(ctx); err != nil && ctx.Err() == nil {
			slog.Error("alerts", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Step looks at the audit events since the last call and raises what they add up to.
// ponytail: the thresholds count the hour before now, so events that waited longer (the app was down) are not
// judged; nothing can happen through this app while it is down.
func (s *Service) Step(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var last *int64
	var upto int64
	// the row lock makes a second instance skip its turn instead of raising everything twice
	err = tx.QueryRow(ctx, `SELECT last_audit_id FROM alert_state WHERE id = 1 FOR UPDATE SKIP LOCKED`).Scan(&last)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(id), 0) FROM audit_log`).Scan(&upto); err != nil {
		return err
	}
	var raised []Alert
	if last != nil && *last < upto {
		if raised, err = s.detect(ctx, tx, *last, upto); err != nil {
			return err
		}
	}
	if err := s.digest(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE alert_state SET last_audit_id = $1 WHERE id = 1`, upto); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.record(ctx, raised)
	return nil
}

// record writes new alerts to the audit log.
func (s *Service) record(ctx context.Context, raised []Alert) {
	for _, a := range raised { // also reaches a SIEM through syslog forwarding
		if err := s.log.Append(context.WithoutCancel(ctx), audit.Event{ActorType: "system", ActorID: "alerts", Action: audit.ActAlertRaise, TargetType: "alert",
			TargetID: a.ID.String(), Result: "ok", Detail: map[string]any{"kind": a.Kind, "subject": a.Subject, "ip": a.IP, "count": a.Count}}); err != nil {
			slog.Error("alerts: audit", "err", err)
		}
	}
}

// AuditLost raises the alert that audit row id, known earlier, is gone or was changed. Step mails it.
func (s *Service) AuditLost(ctx context.Context, id int64) error {
	a := Alert{Kind: AuditLost, Subject: strconv.FormatInt(id, 10), ActorType: "system", Count: 1}
	var isNew bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) (err error) {
		isNew, err = s.raise(ctx, tx, &a)
		return err
	})
	if err == nil && isNew {
		s.record(ctx, []Alert{a})
	}
	return err
}

// detect judges the events in (from, upto] and returns the alerts that are new.
func (s *Service) detect(ctx context.Context, tx pgx.Tx, from, upto int64) ([]Alert, error) {
	rl, err := s.rules.GetTx(ctx, tx)
	if err != nil {
		return nil, err
	}
	var found []Alert
	// count groups the last hour's matching events by key, for the keys the new events touch
	count := func(kind, match, key, what string, min int) error {
		if min <= 0 {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT `+key+` AS k, min(a.actor_type), max(a.ip), count(`+what+`) FROM audit_log a
			WHERE `+match+` AND a.at > $1 AND a.id <= $3 AND `+key+` <> ''
			  AND `+key+` IN (SELECT `+key+` FROM audit_log a WHERE a.id > $2 AND a.id <= $3 AND `+match+`)
			GROUP BY k HAVING count(`+what+`) >= $4`, s.now().Add(-window), from, upto, min)
		if err != nil {
			return err
		}
		got, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Alert, error) {
			a := Alert{Kind: kind}
			return a, r.Scan(&a.Subject, &a.ActorType, &a.IP, &a.Count)
		})
		found = append(found, got...)
		return err
	}
	if err := count(ManyFiles, fileReads, `a.actor_id`, `DISTINCT a.target_id`, rl.AlertFilesPerHour); err != nil {
		return nil, err
	}
	if err := count(LoginsAccount, loginFails, `coalesce(nullif(lower(a.detail->>'email'), ''), a.actor_id)`, `*`, rl.AlertFailedLogins); err != nil {
		return nil, err
	}
	if err := count(LoginsIP, loginFails, `a.ip`, `*`, rl.AlertFailedLogins); err != nil {
		return nil, err
	}
	if rl.AlertNewNetwork {
		got, err := s.newNetworks(ctx, tx, from, upto)
		if err != nil {
			return nil, err
		}
		found = append(found, got...)
	}
	var raised []Alert
	for _, a := range found {
		isNew, err := s.raise(ctx, tx, &a)
		if err != nil {
			return nil, err
		}
		if isNew {
			raised = append(raised, a)
		}
	}
	return raised, nil
}

// raise stores a, or counts up the same alert when one is less than a day old.
func (s *Service) raise(ctx context.Context, tx pgx.Tx, a *Alert) (isNew bool, err error) {
	tag, err := tx.Exec(ctx, `UPDATE alerts SET count = greatest(count, $3), last_at = $4 WHERE kind = $1 AND subject = $2 AND created_at > $5`,
		a.Kind, a.Subject, a.Count, s.now(), s.now().Add(-quiet))
	if err != nil || tag.RowsAffected() > 0 {
		return false, err
	}
	a.ID = uuid.New()
	_, err = tx.Exec(ctx, `INSERT INTO alerts (id, kind, subject, actor_type, ip, count, created_at, last_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$7)`,
		a.ID, a.Kind, a.Subject, a.ActorType, a.IP, a.Count, s.now())
	return true, err
}

// network is the part of an address that identifies where someone is: a /24 for IPv4, a /48 for IPv6.
func network(ip string) (netip.Prefix, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap().WithZone("")
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, err := a.Prefix(bits)
	return p, err == nil
}

// newNetworks finds sign-ins of staff and admins from a network they had not signed in from in the last 180
// days. A first sign-in ever is not one. The person is mailed here; administrators only see it in the list,
// unless the account is an administrator's.
func (s *Service) newNetworks(ctx context.Context, tx pgx.Tx, from, upto int64) ([]Alert, error) {
	rows, err := tx.Query(ctx, `SELECT a.id, a.at, a.ip, u.id::text, u.email FROM audit_log a JOIN users u ON u.id::text = a.actor_id
		WHERE a.id > $1 AND a.id <= $2 AND a.action = 'auth.login.ok' AND u.role IN ('staff','admin') ORDER BY a.id`, from, upto)
	if err != nil {
		return nil, err
	}
	type signIn struct {
		id                int64
		at                time.Time
		ip, userID, email string
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (signIn, error) {
		var x signIn
		return x, r.Scan(&x.id, &x.at, &x.ip, &x.userID, &x.email)
	})
	if err != nil {
		return nil, err
	}
	var out []Alert
	for _, x := range list {
		net, ok := network(x.ip)
		if !ok {
			continue
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT ip FROM audit_log WHERE actor_id = $1 AND action = 'auth.login.ok' AND id < $2 AND at > $3`,
			x.userID, x.id, x.at.Add(-history))
		if err != nil {
			return nil, err
		}
		seen, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
		if len(seen) == 0 || slices.ContainsFunc(seen, func(ip string) bool { p, ok := network(ip); return ok && p == net }) {
			continue
		}
		subject, body := mail.NewNetwork(x.ip, x.at, s.baseURL)
		if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: x.email, Subject: subject, Body: body}); err != nil {
			return nil, err
		}
		out = append(out, Alert{Kind: NewNetwork, Subject: x.userID, ActorType: "user", IP: x.ip, Count: 1})
	}
	return out, nil
}

// digest mails the administrators the alerts they have not been told about, at most one mail per mailEvery.
func (s *Service) digest(ctx context.Context, tx pgx.Tx) error {
	var recent bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM alerts WHERE mailed_at > $1)`, s.now().Add(-mailEvery)).Scan(&recent); err != nil || recent {
		return err
	}
	// a new network is worth an administrator's mail only for an administrator's account
	rows, err := tx.Query(ctx, `SELECT `+cols+joins+` WHERE al.mailed_at IS NULL AND al.acked_at IS NULL AND al.created_at > $1
		AND (al.kind <> 'new_network' OR u.role = 'admin') ORDER BY al.created_at, al.id`, s.now().Add(-quiet))
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, scan)
	if err != nil || len(list) == 0 {
		return err
	}
	var lines []string
	ids := make([]uuid.UUID, len(list))
	for i, a := range list {
		ids[i] = a.ID
		if i < maxInMail {
			lines = append(lines, line(a))
		}
	}
	if n := len(list) - maxInMail; n > 0 {
		lines = append(lines, fmt.Sprintf("… +%d", n))
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT lower(email) FROM users WHERE role = 'admin' AND NOT disabled`)
	if err != nil {
		return err
	}
	admins, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	subject, body := mail.Alerts(lines, s.baseURL+"/admin/alerts")
	for _, to := range admins {
		if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: to, Subject: subject, Body: body}); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE alerts SET mailed_at = $2 WHERE id = ANY($1)`, ids, s.now())
	return err
}

// who names a's subject for a mail. The address of a failed sign-in is whatever a stranger typed, so anything
// but a plain address is left out: it must not smuggle text or links into the administrators' mail.
func who(a Alert) string {
	if a.Label != "" {
		return a.Label
	}
	if _, err := uuid.Parse(a.Subject); err == nil {
		return a.Subject
	}
	if _, err := netip.ParseAddr(a.Subject); err == nil {
		return a.Subject
	}
	if addr, ok := mail.ValidAddress(a.Subject); ok {
		return addr
	}
	return "(?)"
}

func line(a Alert) string {
	switch a.Kind {
	case AuditLost:
		return fmt.Sprintf("稽核紀錄 #%s 遺失或被更改 / audit record #%s is missing or was changed", a.Subject, a.Subject)
	case ManyFiles:
		return fmt.Sprintf("%s — 一小時內存取 %d 個檔案 / accessed %d files within an hour (IP %s)", who(a), a.Count, a.Count, a.IP)
	case NewNetwork:
		return fmt.Sprintf("%s — 從新的網路登入 / signed in from a new network (IP %s)", who(a), a.IP)
	}
	return fmt.Sprintf("%s — 一小時內登入或驗證失敗 %d 次 / %d failed sign-ins within an hour (IP %s)", who(a), a.Count, a.Count, a.IP)
}

const (
	cols = `al.id, al.kind, al.subject, al.actor_type, al.ip, al.count, al.created_at, al.last_at, al.acked_at,
		coalesce(u.email, sr.email, ru.email, ''), coalesce(ab.email, '')`
	joins = ` FROM alerts al LEFT JOIN users u ON u.id::text = al.subject LEFT JOIN share_recipients sr ON sr.id::text = al.subject
		LEFT JOIN request_uploaders ru ON ru.id::text = al.subject LEFT JOIN users ab ON ab.id = al.acked_by`
)

func scan(r pgx.CollectableRow) (Alert, error) {
	var a Alert
	return a, r.Scan(&a.ID, &a.Kind, &a.Subject, &a.ActorType, &a.IP, &a.Count, &a.CreatedAt, &a.LastAt, &a.AckedAt, &a.Label, &a.AckedBy)
}

// List returns the newest 200 alerts (only the ones not dealt with unless all) and how many are open in all.
func (s *Service) List(ctx context.Context, all bool) (list []Alert, open int, err error) {
	rows, err := s.pool.Query(ctx, `SELECT `+cols+joins+` WHERE $1 OR al.acked_at IS NULL ORDER BY al.last_at DESC, al.id LIMIT $2`, all, listLimit)
	if err != nil {
		return nil, 0, err
	}
	if list, err = pgx.CollectRows(rows, scan); err != nil {
		return nil, 0, err
	}
	return list, open, s.pool.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE acked_at IS NULL`).Scan(&open)
}

// Ack marks an alert as dealt with; the first administrator to do so stays on record.
func (s *Service) Ack(ctx context.Context, id, by uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `UPDATE alerts SET acked_at = coalesce(acked_at, $2), acked_by = coalesce(acked_by, $3) WHERE id = $1`, id, s.now(), by)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}
