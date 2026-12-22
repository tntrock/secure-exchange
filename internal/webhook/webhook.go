// Package webhook tells another system (a chat channel or a program) about new external uploads, scan results,
// form responses and alerts. It follows the audit log, so an event is sent once its audit row exists.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/config"
)

const (
	lockKey = 7464 // audit uses 7461, syslogfwd 7462, db 7463
	batch   = 200
	maxAge  = 24 * time.Hour // older news is dropped, so a long outage does not end in a flood
	maxWait = 5 * time.Minute
)

// Event is the JSON body of format "json"; the chat formats show Text and URL. Actor, Name and Detail are only
// filled when SX_WEBHOOK_DETAILS is on.
type Event struct {
	ID     int64     `json:"id"` // audit row; the same event sent twice has the same id
	Event  string    `json:"event"`
	At     time.Time `json:"at"`
	Text   string    `json:"text"`
	URL    string    `json:"url"`
	Target string    `json:"target,omitempty"` // file, form or alert id
	Result string    `json:"result,omitempty"` // scan status
	Actor  string    `json:"actor,omitempty"`
	Name   string    `json:"name,omitempty"`   // file name or form title
	Detail string    `json:"detail,omitempty"` // virus name or alert kind
}

type Sender struct {
	Pool    *pgxpool.Pool
	Cfg     config.WebhookConfig
	BaseURL string
	Client  *http.Client  // default: 10 s timeout, redirects refused
	Every   time.Duration // idle poll, default 5s
}

func (s *Sender) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	// a redirect would turn the POST into a GET, or carry it somewhere the operator did not name
	return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Run steps until ctx is done, waiting longer after each failure in a row.
func (s *Sender) Run(ctx context.Context) {
	every := s.Every
	if every == 0 {
		every = 5 * time.Second
	}
	wait := every
	for {
		if err := s.Step(ctx); err == nil {
			wait = every
		} else if ctx.Err() == nil {
			wait = min(wait*2, maxWait)
			slog.Error("webhook: will retry", "in", wait, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Step sends the events recorded since the last call, in order, and stops at the first that cannot be delivered.
func (s *Sender) Step(ctx context.Context) error {
	tx, err := s.Pool.Begin(ctx) // holds the lock only: progress is saved per event outside it
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var mine bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, lockKey).Scan(&mine); err != nil || !mine {
		return err
	}
	var last *int64
	if err := tx.QueryRow(ctx, `SELECT last_id FROM webhook_cursor`).Scan(&last); err != nil {
		return err
	}
	if last == nil {
		_, err := s.Pool.Exec(ctx, `UPDATE webhook_cursor SET last_id = (SELECT COALESCE(max(id), 0) FROM audit_log)`)
		return err
	}
	for {
		rows, err := audit.After(ctx, tx, *last, batch)
		if err != nil {
			return err
		}
		for i := range rows {
			if err := s.one(ctx, &rows[i]); err != nil {
				return err
			}
			// WithoutCancel: what was delivered must not be sent again after a restart
			if _, err := s.Pool.Exec(context.WithoutCancel(ctx), `UPDATE webhook_cursor SET last_id = $1`, rows[i].ID); err != nil {
				return err
			}
			*last = rows[i].ID
		}
		if len(rows) < batch {
			return nil
		}
	}
}

// one sends the row if it is an event of interest. A target that rejects the content itself is not asked again.
func (s *Sender) one(ctx context.Context, row *audit.Entry) error {
	ev, err := s.event(ctx, row)
	if err != nil || ev == nil {
		return err
	}
	if time.Since(row.At) > maxAge {
		slog.Warn("webhook: dropped, too old", "event", ev.Event, "id", ev.ID)
		return nil
	}
	err = s.post(ctx, ev)
	var se *statusError
	if errors.As(err, &se) && (se.code == 400 || se.code == 413 || se.code == 422) {
		slog.Error("webhook: dropped, refused by the target", "event", ev.Event, "id", ev.ID, "err", err)
		return nil
	}
	return err
}

// Test sends a made-up event.
func (s *Sender) Test(ctx context.Context) error {
	return s.post(ctx, &Event{Event: "test", At: time.Now().UTC(), Text: "Secure Exchange 測試通知 / test notification", URL: s.BaseURL})
}

func (s *Sender) wants(kind string) bool { return s.Cfg.Events[kind] }

// event turns an audit row into an Event, or nil when it is none.
func (s *Sender) event(ctx context.Context, row *audit.Entry) (*Event, error) {
	a := &row.Event
	ev := &Event{ID: row.ID, At: row.At, Target: a.TargetID, Actor: row.ActorLabel}
	if ev.Actor == "" {
		ev.Actor = a.ActorID
	}
	str := func(k string) string { v, _ := a.Detail[k].(string); return v }
	var zh, en, nameSQL string
	switch {
	case a.Action == audit.ActUpload && a.Result == "ok" && (a.ActorType == "uploader" || a.ActorType == "vendor") && s.wants("upload"):
		ev.Event, ev.URL, ev.Name = "file.uploaded", "/files", str("name")
		zh, en = "收到外部上傳的檔案", "New file from outside"
	case a.Action == audit.ActFileScan && s.wants("scan"):
		ev.Event, ev.URL, ev.Result, ev.Detail, ev.Actor = "file.scanned", "/files", a.Result, str("signature"), ""
		zh, en = scanText(a.Result)
		nameSQL = `SELECT name FROM files WHERE id::text = $1`
	case a.Action == audit.ActFormSubmit && a.Result == "ok" && s.wants("form"):
		ev.Event, ev.URL = "form.submitted", "/forms/"+a.TargetID
		zh, en = "收到新的表單回覆", "New form response"
		nameSQL = `SELECT title FROM forms WHERE id::text = $1`
	case a.Action == audit.ActAlertRaise && s.wants("alert"):
		ev.Event, ev.URL, ev.Detail, ev.Actor = "alert.raised", "/admin/alerts", str("kind"), ""
		zh, en = "偵測到異常活動，請管理員查看", "Unusual activity: an administrator should look"
	default:
		return nil, nil
	}
	ev.URL = s.BaseURL + ev.URL
	if !s.Cfg.Details {
		ev.Actor, ev.Name, ev.Detail = "", "", ""
	} else if nameSQL != "" {
		if err := s.Pool.QueryRow(ctx, nameSQL, a.TargetID).Scan(&ev.Name); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
	}
	ev.Text = zh + " / " + en
	var more []string
	for _, v := range []string{ev.Name, ev.Actor, ev.Detail} {
		if v != "" {
			more = append(more, short(v))
		}
	}
	if len(more) > 0 {
		ev.Text += ": " + strings.Join(more, ", ")
	}
	return ev, nil
}

func scanText(status string) (zh, en string) {
	switch status {
	case "clean":
		return "檔案掃描完成，未發現病毒", "File scanned, no virus found"
	case "infected":
		return "檔案含有病毒，已隔離", "Virus found, file quarantined"
	case "skipped":
		return "檔案過大，未掃描病毒", "File too large, not scanned for viruses"
	}
	return "檔案無法掃描，已封鎖", "File could not be scanned, blocked"
}

// short keeps outsiders' text to one line of at most 120 characters.
func short(s string) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > 120 {
		r = append(r[:119], '…')
	}
	return string(r)
}

// body renders ev for the target. File names come from outsiders, so none may act as markup: Slack's control
// characters are escaped, and a Teams text run is never parsed.
func body(format string, ev *Event) ([]byte, error) {
	switch format {
	case "slack": // also Mattermost and Rocket.Chat
		esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
		return json.Marshal(map[string]string{"text": esc.Replace(ev.Text) + "\n" + ev.URL})
	case "teams": // a Teams workflow, "When a Teams webhook request is received"
		return json.Marshal(map[string]any{"type": "message", "attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
				"body":    []any{map[string]any{"type": "RichTextBlock", "inlines": []any{map[string]string{"type": "TextRun", "text": ev.Text}}}},
				"actions": []any{map[string]string{"type": "Action.OpenUrl", "title": "Secure Exchange", "url": ev.URL}}},
		}}})
	}
	return json.Marshal(ev)
}

type statusError struct{ code int }

func (e *statusError) Error() string { return "the webhook target answered " + strconv.Itoa(e.code) }

func (s *Sender) post(ctx context.Context, ev *Event) error {
	b, err := body(s.Cfg.Format, ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Cfg.URL, bytes.NewReader(b))
	if err != nil {
		return errors.New("webhook: bad URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "secure-exchange")
	if s.Cfg.Secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("X-SX-Timestamp", ts)
		req.Header.Set("X-SX-Signature", "sha256="+Sign(s.Cfg.Secret, ts, b))
	}
	resp, err := s.client().Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // its text holds the URL, which is a secret for chat systems
			err = ue.Err
		}
		return fmt.Errorf("webhook: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return &statusError{resp.StatusCode}
	}
	return nil
}

// Sign is the hex HMAC-SHA256 of "<timestamp>.<body>".
func Sign(secret, ts string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}
