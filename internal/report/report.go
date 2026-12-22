// Package report mails the administrators a monthly summary: how much went out and came in, which vendor
// accounts are about to expire, which shares nobody opens, and how storage grows.
package report

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/rules"
)

const (
	staleDays  = 14 // a live share untouched this long is worth a look
	expireDays = 30
	maxLines   = 20
	trend      = 6 // months of storage history
)

// Month sums up one calendar month (UTC).
type Month struct {
	Start                       time.Time
	Shares, Recipients          int64 // created
	Views, Downloads            int64 // by people outside
	Uploads, UploadBytes, Forms int64 // from people outside
}

type Vendor struct {
	Email     string
	ExpiresAt time.Time
}

// Space is a shared space that ends within expireDays.
type Space struct {
	Name, Owner string
	ExpiresAt   time.Time
}

type Stale struct {
	Owner               string
	Files               int64
	CreatedAt, LastUsed time.Time // LastUsed is CreatedAt when nobody ever opened it
}

type Storage struct {
	At    time.Time
	Bytes int64
}

type Report struct {
	This, Before Month
	Active       int64 // live shares now
	Spaces       int64 // shared spaces in use now
	Ending       []Space
	Expiring     []Vendor
	Stale        []Stale
	Storage      []Storage // oldest first; the last one is the end of the month reported on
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

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// Run looks every `every` whether a month has ended that has not been reported.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Step(ctx); err != nil && ctx.Err() == nil {
			slog.Error("monthly report", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Step mails the report on last month once. After a longer pause only the newest month is sent.
func (s *Service) Step(ctx context.Context) error {
	month := monthStart(s.now()).AddDate(0, -1, 0)
	rl, err := s.rules.Get(ctx) // before the tx: never use a pool helper while holding one
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// the update is the claim: a second instance waits here and then finds nothing to do
	tag, err := tx.Exec(ctx, `UPDATE report_state SET last_month = $1 WHERE last_month < $1`, month)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if rl.MonthlyReport {
		rows, err := tx.Query(ctx, `SELECT DISTINCT lower(email) FROM users WHERE role = 'admin' AND NOT disabled`)
		if err != nil {
			return err
		}
		admins, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if err := s.send(ctx, tx, month, admins...); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// SendTo mails one administrator the figures of the current month so far.
func (s *Service) SendTo(ctx context.Context, email string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return s.send(ctx, tx, monthStart(s.now()), email) })
}

func (s *Service) send(ctx context.Context, tx pgx.Tx, month time.Time, to ...string) error {
	r, err := s.build(ctx, tx, month)
	if err != nil {
		return err
	}
	zh, en := r.text()
	subject, body := mail.MonthlyReport(month.Format("2006-01"), zh, en, s.baseURL+"/admin/shares", s.baseURL+"/admin/rules")
	for _, addr := range to {
		if err := s.outbox.Enqueue(ctx, tx, mail.Message{To: addr, Subject: subject, Body: body}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) build(ctx context.Context, tx pgx.Tx, month time.Time) (*Report, error) {
	r := &Report{}
	var err error
	if r.This, err = sum(ctx, tx, month); err != nil {
		return nil, err
	}
	if r.Before, err = sum(ctx, tx, month.AddDate(0, -1, 0)); err != nil {
		return nil, err
	}
	now := s.now()
	const live = `s.revoked_at IS NULL AND s.expires_at > $1 AND NOT o.disabled`
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM shares s JOIN users o ON o.id = s.owner_id WHERE `+live, now).Scan(&r.Active); err != nil {
		return nil, err
	}
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM workspaces WHERE closed_at IS NULL AND expires_at > $1`, now).Scan(&r.Spaces); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT w.name, o.email, w.expires_at FROM workspaces w JOIN users o ON o.id = w.owner_id
		WHERE w.closed_at IS NULL AND w.expires_at > $1 AND w.expires_at <= $2 ORDER BY w.expires_at, w.name`, now, now.AddDate(0, 0, expireDays))
	if err != nil {
		return nil, err
	}
	if r.Ending, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Space]); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT email, expires_at FROM users WHERE role = 'vendor' AND approval = 'approved' AND NOT disabled
		AND expires_at > $1 AND expires_at <= $2 ORDER BY expires_at, email`, now, now.AddDate(0, 0, expireDays))
	if err != nil {
		return nil, err
	}
	if r.Expiring, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Vendor]); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT * FROM (SELECT o.email, (SELECT count(*) FROM share_files f WHERE f.share_id = s.id), s.created_at,
			COALESCE((SELECT max(last_access_at) FROM share_recipients r WHERE r.share_id = s.id), s.created_at) AS used
		FROM shares s JOIN users o ON o.id = s.owner_id WHERE `+live+`) x WHERE used < $2 ORDER BY used, email`, now, now.AddDate(0, 0, -staleDays))
	if err != nil {
		return nil, err
	}
	if r.Stale, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Stale]); err != nil {
		return nil, err
	}
	// file rows outlive their content (deleted_at), so past usage can still be added up
	for i := trend - 1; i >= 0; i-- {
		p := Storage{At: month.AddDate(0, 1-i, 0)}
		if p.At.After(now) {
			p.At = now
		}
		if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(size), 0)::bigint FROM files WHERE created_at < $1 AND (deleted_at IS NULL OR deleted_at >= $1)`, p.At).Scan(&p.Bytes); err != nil {
			return nil, err
		}
		r.Storage = append(r.Storage, p)
	}
	return r, nil
}

func sum(ctx context.Context, tx pgx.Tx, month time.Time) (Month, error) {
	m := Month{Start: month}
	const in = ` >= $1 AND %[1]s < $2`
	during := func(col string) string { return col + fmt.Sprintf(in, col) }
	err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM shares WHERE `+during("created_at")+`),
		(SELECT count(*) FROM share_recipients WHERE `+during("created_at")+`),
		(SELECT count(*) FROM audit_log WHERE `+during("at")+` AND action = 'file.view' AND result = 'ok' AND actor_type IN ('recipient','vendor')),
		(SELECT count(*) FROM audit_log WHERE `+during("at")+` AND action = 'file.download' AND result = 'ok' AND actor_type IN ('recipient','vendor')),
		(SELECT count(*) FROM files WHERE `+during("created_at")+` AND (uploader_id IS NOT NULL OR vendor_id IS NOT NULL OR form_response_id IS NOT NULL
			OR uploaded_by IN (SELECT id FROM users WHERE role = 'vendor'))),
		(SELECT COALESCE(sum(size), 0)::bigint FROM files WHERE `+during("created_at")+` AND (uploader_id IS NOT NULL OR vendor_id IS NOT NULL OR form_response_id IS NOT NULL
			OR uploaded_by IN (SELECT id FROM users WHERE role = 'vendor'))),
		(SELECT count(*) FROM audit_log WHERE `+during("at")+` AND action = 'form.submit' AND result = 'ok')`, month, month.AddDate(0, 1, 0)).
		Scan(&m.Shares, &m.Recipients, &m.Views, &m.Downloads, &m.Uploads, &m.UploadBytes, &m.Forms)
	return m, err
}

func size(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	f, i := float64(n)/unit, 0
	for ; f >= unit && i < 4; i++ {
		f /= unit
	}
	return fmt.Sprintf("%.1f %ciB", f, "KMGTP"[i])
}

// text renders the report in Chinese and English.
func (r *Report) text() (zh, en string) {
	var z, e strings.Builder
	line := func(zf, ef string, a ...any) {
		fmt.Fprintf(&z, zf+"\n", a...)
		fmt.Fprintf(&e, ef+"\n", a...)
	}
	day := func(t time.Time) string { return t.UTC().Format("2006-01-02") }
	more := func(n int) {
		if n > maxLines {
			line("  …另有 %d 筆", "  … and %d more", n-maxLines)
		}
	}
	t, b := r.This, r.Before
	line("【對外分享】（括號內為前一個月）", "[Shared outside] (previous month in brackets)")
	line("  新分享：%d（%d）", "  New shares: %d (%d)", t.Shares, b.Shares)
	line("  收件人：%d（%d）", "  Recipients: %d (%d)", t.Recipients, b.Recipients)
	line("  檢視：%d（%d）", "  Views: %d (%d)", t.Views, b.Views)
	line("  下載：%d（%d）", "  Downloads: %d (%d)", t.Downloads, b.Downloads)
	line("  目前有效的分享：%d", "  Active shares now: %d", r.Active)
	line("\n【外部傳入】", "\n[Received from outside]")
	line("  檔案：%d（%d），共 %s（%s）", "  Files: %d (%d), %s (%s) in total", t.Uploads, b.Uploads, size(t.UploadBytes), size(b.UploadBytes))
	line("  表單回覆：%d（%d）", "  Form responses: %d (%d)", t.Forms, b.Forms)
	line("\n【%d 天內到期的廠商帳號】%d 個", "\n[Vendor accounts expiring within %d days] %d", expireDays, len(r.Expiring))
	for _, v := range r.Expiring[:min(len(r.Expiring), maxLines)] {
		line("  %s  %s", "  %s  %s", day(v.ExpiresAt), v.Email)
	}
	more(len(r.Expiring))
	line("\n【專案空間】使用中 %d 個，%d 天內結束 %d 個", "\n[Shared spaces] %d in use, ending within %d days: %d", r.Spaces, expireDays, len(r.Ending))
	for _, v := range r.Ending[:min(len(r.Ending), maxLines)] {
		line("  %s  %s（%s）", "  %s  %s (%s)", day(v.ExpiresAt), v.Name, v.Owner)
	}
	more(len(r.Ending))
	line("\n【%d 天以上沒有人開啟、仍有效的分享】%d 個", "\n[Active shares nobody opened for %d days or more] %d", staleDays, len(r.Stale))
	for _, v := range r.Stale[:min(len(r.Stale), maxLines)] {
		if v.LastUsed.Equal(v.CreatedAt) {
			line("  %s：%d 個檔案，%s 建立，從未開啟", "  %s: %d files, created %s, never opened", v.Owner, v.Files, day(v.CreatedAt))
		} else {
			line("  %s：%d 個檔案，%s 建立，最後開啟 %s", "  %s: %d files, created %s, last opened %s", v.Owner, v.Files, day(v.CreatedAt), day(v.LastUsed))
		}
	}
	more(len(r.Stale))
	line("\n【儲存空間】", "\n[Storage]")
	for i, p := range r.Storage {
		grow := ""
		if i > 0 {
			if d := p.Bytes - r.Storage[i-1].Bytes; d >= 0 {
				grow = " (+" + size(d) + ")"
			} else {
				grow = " (-" + size(-d) + ")"
			}
		}
		line("  %s  %s%s", "  %s  %s%s", day(p.At), size(p.Bytes), grow)
	}
	return z.String(), e.String()
}
