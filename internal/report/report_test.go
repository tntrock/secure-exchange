package report

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/db/testdb"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
)

func TestReport(t *testing.T) {
	ctx, pool := context.Background(), testdb.New(t)
	keys, err := sxcrypto.ParseKeyring("1:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), 1)
	if err != nil {
		t.Fatal(err)
	}
	rs := rules.New(pool, 1<<40)
	if err := rs.Seed(ctx, 30); err != nil {
		t.Fatal(err)
	}
	s := New(pool, mail.NewOutbox(pool, keys, &mail.Recorder{}), rs, "https://sx")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	mails := func() (to, bodies []string) {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT id, to_addr, body_sealed FROM mail_outbox ORDER BY to_addr`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var addr string
			var sealed []byte
			if err := rows.Scan(&id, &addr, &sealed); err != nil {
				t.Fatal(err)
			}
			plain, err := keys.Open(sealed, []byte("mail:"+id.String()))
			var m struct{ Subject, Body string }
			if err != nil || json.Unmarshal(plain, &m) != nil {
				t.Fatal(err)
			}
			to, bodies = append(to, addr), append(bodies, m.Subject+"\n"+m.Body)
		}
		return to, bodies
	}

	now := time.Date(2030, 3, 1, 0, 30, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	feb, jan := now.AddDate(0, 0, -10), now.AddDate(0, 0, -40)
	exec(`UPDATE report_state SET last_month = '2030-01-01'`)
	adm, own, ven := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users (id, email, display_name, role) VALUES ($1, 'Adm@x.com', '', 'admin'), ($2, 'own@x.com', '', 'staff')`, adm, own)
	exec(`INSERT INTO users (id, email, display_name, role, disabled) VALUES ($1, 'old@x.com', '', 'admin', true)`, uuid.New())
	exec(`INSERT INTO users (id, email, display_name, role, approval, expires_at) VALUES ($1, 'soon@v.com', '', 'vendor', 'approved', $2), ($3, 'later@v.com', '', 'vendor', 'approved', $4)`,
		ven, now.AddDate(0, 0, 5), uuid.New(), now.AddDate(0, 0, 60))
	file := func(size int64, vendor any, created time.Time, deleted any) {
		exec(`INSERT INTO files (id, owner_id, name, content_type, size, sha256, wrapped_dek, key_id, storage_key, vendor_id, created_at, deleted_at)
			VALUES ($1::uuid, $2, 'SECRET', 'x', $3, '', '', 1, $1::text, $4, $5, $6)`, uuid.New(), own, size, vendor, created, deleted)
	}
	file(3<<20, nil, jan, feb) // counted at the end of January, gone at the end of February
	file(1<<20, ven, feb, nil)
	share := func(created time.Time, used any, revoked any) {
		id := uuid.New()
		exec(`INSERT INTO shares (id, owner_id, token_hash, token_sealed, allow_download, watermark, expires_at, created_at, revoked_at) VALUES ($1::uuid, $2, $1::text::bytea, '', true, false, $3, $4, $5)`,
			id, own, now.AddDate(0, 0, 9), created, revoked)
		exec(`INSERT INTO share_recipients (id, share_id, email, created_at, last_access_at) VALUES ($1, $2, 'r@y.com', $3, $4)`, uuid.New(), id, created, used)
	}
	share(jan, nil, nil)                    // stale: never opened
	share(jan, now.AddDate(0, 0, -20), nil) // stale: opened long ago
	share(jan, now.AddDate(0, 0, -2), nil)
	share(jan, nil, feb)
	share(feb, nil, nil)
	for name, end := range map[string]time.Time{"Bridge": now.AddDate(0, 0, 4), "Tunnel": now.AddDate(0, 0, 90), "Past": now.AddDate(0, 0, -1)} {
		exec(`INSERT INTO workspaces (id, name, owner_id, allow_download, watermark, expires_at) VALUES ($1, $2, $3, false, false, $4)`, uuid.New(), name, own, end)
	}
	exec(`INSERT INTO files (id, owner_id, name, content_type, size, sha256, wrapped_dek, key_id, storage_key, workspace_id, uploaded_by, created_at)
		SELECT gen_random_uuid(), $1, 'SECRET', 'x', 0, '', '', 1, u::text, w.id, u, $3 FROM workspaces w, unnest(ARRAY[$1, $2]::uuid[]) u WHERE w.name = 'Bridge'`, own, ven, feb) // the vendor's counts
	audit := func(actor, action, result string, at time.Time) {
		exec(`INSERT INTO audit_log (at, actor_type, actor_id, ip, user_agent, action, target_type, target_id, result, prev_hash, hash, v) VALUES ($1, $2, '', '', '', $3, '', '', $4, '', '', 1)`, at, actor, action, result)
	}
	audit("recipient", "file.download", "ok", feb)
	audit("vendor", "file.download", "ok", feb)
	audit("user", "file.download", "ok", feb)
	audit("recipient", "file.download", "fail", feb)
	audit("recipient", "file.view", "ok", jan)
	audit("respondent", "form.submit", "ok", feb)

	for range 2 { // the second call finds nothing to do
		if err := s.Step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	to, bodies := mails()
	if len(to) != 1 || to[0] != "adm@x.com" {
		t.Fatal(to)
	}
	for _, want := range []string{"2030-02 usage report", "New shares: 1 (4)", "Recipients: 1 (4)", "Views: 0 (1)", "Downloads: 2 (0)", "Active shares now: 4",
		"[Shared spaces] 2 in use, ending within 30 days: 1", "2030-03-05  Bridge (own@x.com)", "Files: 2 (0), 1.0 MiB (0 B) in total", "Form responses: 1 (0)", "within 30 days] 1", "2030-03-06  soon@v.com", "14 days or more] 2",
		"own@x.com: 0 files, created 2030-01-20, never opened", "last opened 2030-02-09", "2030-02-01  3.0 MiB (+3.0 MiB)", "2030-03-01  1.0 MiB (-2.0 MiB)",
		"從未開啟", "https://sx/admin/rules"} {
		if !strings.Contains(bodies[0], want) {
			t.Errorf("missing %q in:\n%s", want, bodies[0])
		}
	}
	if strings.Contains(bodies[0], "SECRET") || strings.Contains(bodies[0], "later@v.com") {
		t.Error(bodies[0])
	}

	// switched off: the month passes without a mail and is not sent later either
	exec(`UPDATE site_rules SET monthly_report = false`)
	now = now.AddDate(0, 1, 0)
	if err := s.Step(ctx); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE site_rules SET monthly_report = true`)
	if err := s.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if to, _ := mails(); len(to) != 1 {
		t.Fatal(to)
	}
	// on request: this month so far, also right after the start of a month
	if err := s.SendTo(ctx, "me@x.com"); err != nil {
		t.Fatal(err)
	}
	if to, b := mails(); len(to) != 2 || !strings.Contains(b[1], "2030-04 usage report") {
		t.Fatal(to, b)
	}

	// Run picks up a finished month by itself
	exec(`UPDATE report_state SET last_month = '2030-01-01'`)
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { s.Run(rctx, time.Hour); close(done) }()
	for i := 0; ; i++ {
		if to, _ := mails(); len(to) == 3 {
			break
		}
		if i > 200 {
			t.Fatal("Run sent nothing")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
}

// A fresh installation must not report on a month it did not see.
func TestFirstRunSendsNothing(t *testing.T) {
	pool := testdb.New(t)
	rs := rules.New(pool, 1<<40)
	if err := rs.Seed(context.Background(), 30); err != nil {
		t.Fatal(err)
	}
	if err := New(pool, nil, rs, "").Step(context.Background()); err != nil { // a nil outbox would panic
		t.Fatal(err)
	}
}

func TestTextCapsLists(t *testing.T) {
	r := &Report{}
	for i := range 25 {
		r.Expiring = append(r.Expiring, Vendor{Email: fmt.Sprintf("v%02d@x", i)})
	}
	zh, en := r.text()
	if !strings.Contains(en, "v19@x") || strings.Contains(en, "v20@x") || !strings.Contains(en, "and 5 more") || !strings.Contains(zh, "另有 5 筆") {
		t.Fatal(en)
	}
}

func TestSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 5 << 30: "5.0 GiB", 3 << 40: "3.0 TiB"} {
		if got := size(n); got != want {
			t.Errorf("%d: %s", n, got)
		}
	}
}
