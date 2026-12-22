package alert

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/db/testdb"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/mail/mailtest"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
)

type env struct {
	t    *testing.T
	pool *pgxpool.Pool
	keys *sxcrypto.Keyring
	log  *audit.Log
	svc  *Service
	now  time.Time
}

func setup(t *testing.T) *env {
	t.Helper()
	pool := testdb.New(t)
	keys, err := sxcrypto.ParseKeyring("1:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), 1)
	if err != nil {
		t.Fatal(err)
	}
	rs := rules.New(pool, 1<<30)
	if err := rs.Seed(context.Background(), 30); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, pool: pool, keys: keys, log: audit.New(pool, keys), now: time.Now()}
	e.svc = New(pool, mail.NewOutbox(pool, keys, nil), rs, e.log, "https://sx.example")
	e.svc.now = func() time.Time { return e.now }
	e.exec(`UPDATE site_rules SET alert_files_per_hour = 5, alert_failed_logins = 4`)
	return e
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.pool.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) user(email, role string) string {
	e.t.Helper()
	id := uuid.NewString()
	e.exec(`INSERT INTO users (id, email, role) VALUES ($1, $2, $3)`, id, email, role)
	return id
}

func (e *env) event(ev audit.Event) {
	e.t.Helper()
	if ev.ActorType == "" {
		ev.ActorType = "user"
	}
	if ev.Result == "" {
		ev.Result = "ok"
	}
	if err := e.log.Append(context.Background(), ev); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) step() {
	e.t.Helper()
	if err := e.svc.Step(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) open() []Alert {
	e.t.Helper()
	l, n, err := e.svc.List(context.Background(), false)
	if err != nil || n != len(l) {
		e.t.Fatal(n, len(l), err)
	}
	return l
}

func (e *env) mails(to string) (out []mail.Message) {
	e.t.Helper()
	for _, m := range mailtest.Messages(e.t, e.pool, e.keys) {
		if m.To == to {
			out = append(out, m)
		}
	}
	return out
}

func TestManyFiles(t *testing.T) {
	e := setup(t)
	e.user("boss@x.test", "admin")
	ann := e.user("ann@x.test", "staff")
	read := func(n int, file string) {
		for i := range n {
			e.event(audit.Event{ActorID: ann, IP: "10.0.0.1", Action: audit.ActDownload, TargetType: "file", TargetID: fmt.Sprintf(file, i)})
		}
	}
	read(9, "old%d") // before the first step: years of history must not raise anything on an upgrade
	e.step()
	if l := e.open(); len(l) != 0 {
		t.Fatal(l)
	}
	e.now = e.now.Add(2 * time.Hour) // the nine are out of the window now
	e.exec(`UPDATE alert_state SET last_audit_id = last_audit_id`)
	read(1, "x")
	e.step()
	if l := e.open(); len(l) != 0 {
		t.Fatal("events outside the hour counted", l)
	}
	e.now = time.Now()
	e.exec(`UPDATE alert_state SET last_audit_id = (SELECT max(id) FROM audit_log)`)

	bob := e.user("bob@x.test", "staff")
	for range 20 { // the same file over and over (a video, a resumed download) is one file
		e.event(audit.Event{ActorID: bob, IP: "10.0.0.2", Action: audit.ActFileView, TargetID: "same"})
	}
	for i := range 4 {
		e.event(audit.Event{ActorID: bob, IP: "10.0.0.2", Action: audit.ActDownload, TargetID: fmt.Sprint("f", i), Result: "fail"})
	}
	e.step()
	if l := e.open(); len(l) != 0 {
		t.Fatal(l)
	}
	for i := range 5 {
		e.event(audit.Event{ActorID: bob, IP: "10.0.0.2", Action: audit.ActDownload, TargetID: fmt.Sprint("f", i)})
	}
	e.step()
	l := e.open()
	if len(l) != 1 || l[0].Kind != ManyFiles || l[0].Label != "bob@x.test" || l[0].Count != 6 || l[0].IP != "10.0.0.2" {
		t.Fatalf("%+v", l)
	}
	if m := e.mails("boss@x.test"); len(m) != 1 || !strings.Contains(m[0].Body, "bob@x.test") || !strings.Contains(m[0].Body, "https://sx.example/admin/alerts") {
		t.Fatal(m)
	}
	if m := e.mails("bob@x.test"); len(m) != 0 {
		t.Fatal("the suspect was told", m)
	}

	// going on only counts up; the audit log has the alert once
	e.event(audit.Event{ActorID: bob, IP: "10.0.0.2", Action: audit.ActDownload, TargetID: "f9"})
	e.step()
	if l := e.open(); len(l) != 1 || l[0].Count != 7 || len(e.mails("boss@x.test")) != 1 {
		t.Fatalf("%+v", l)
	}
	es, _, err := e.log.List(context.Background(), audit.Filter{ActionPrefix: audit.ActAlertRaise})
	if err != nil || len(es) != 1 || es[0].Event.TargetID != l[0].ID.String() {
		t.Fatal(es, err)
	}
}

func TestFailedLogins(t *testing.T) {
	e := setup(t)
	e.user("boss@x.test", "admin")
	e.step()
	evil := "x https://evil.test/click-here"
	for i := range 4 { // one address typed from four places, four addresses tried from one place
		e.event(audit.Event{IP: fmt.Sprint("10.1.0.", i), Action: audit.ActLoginFail, Result: "fail", Detail: map[string]any{"email": evil}})
		e.event(audit.Event{ActorType: "recipient", ActorID: fmt.Sprintf("r%d@y.test", i), IP: "10.2.0.9", Action: audit.ActShareOTPVerify, Result: "fail"})
	}
	e.step()
	kinds := map[string]Alert{}
	for _, a := range e.open() {
		kinds[a.Kind] = a
	}
	if len(kinds) != 2 || kinds[LoginsAccount].Subject != evil || kinds[LoginsIP].Subject != "10.2.0.9" {
		t.Fatalf("%+v", kinds)
	}
	if m := e.mails("boss@x.test"); len(m) != 1 || strings.Contains(m[0].Body, "evil") || !strings.Contains(m[0].Body, "10.2.0.9") {
		t.Fatal("a stranger's text reached the administrators' mail:", m)
	}

	// a second alert soon after waits for the next digest
	for range 4 {
		e.event(audit.Event{IP: "10.3.0.1", Action: audit.ActLoginFail, Result: "fail"})
	}
	e.step()
	if len(e.open()) != 3 || len(e.mails("boss@x.test")) != 1 {
		t.Fatal("mailed twice within 15 minutes")
	}
	e.now = e.now.Add(16 * time.Minute)
	e.step()
	if m := e.mails("boss@x.test"); len(m) != 2 {
		t.Fatal(len(m))
	}

	// off means off
	e.exec(`UPDATE site_rules SET alert_failed_logins = 0`)
	for range 9 {
		e.event(audit.Event{IP: "10.4.0.1", Action: audit.ActLoginFail, Result: "fail"})
	}
	e.step()
	if len(e.open()) != 3 {
		t.Fatal("raised while off")
	}
}

func TestNewNetwork(t *testing.T) {
	e := setup(t)
	boss, ann, ven := e.user("boss@x.test", "admin"), e.user("ann@x.test", "staff"), e.user("ven@x.test", "vendor")
	e.step()
	in := func(id, ip string) {
		e.event(audit.Event{ActorID: id, IP: ip, Action: audit.ActLoginOK})
		e.step()
	}
	in(ann, "192.0.2.7")   // the first ever
	in(ann, "192.0.2.200") // same /24
	in(ven, "192.0.2.7")
	in(ven, "203.0.113.1") // vendors are not staff
	in(ann, "not an ip")
	if l := e.open(); len(l) != 0 {
		t.Fatal(l)
	}
	in(ann, "203.0.113.5")
	in(ann, "203.0.113.6") // known from now on
	in(ann, "192.0.2.1")
	l := e.open()
	if len(l) != 1 || l[0].Kind != NewNetwork || l[0].Label != "ann@x.test" || l[0].IP != "203.0.113.5" {
		t.Fatalf("%+v", l)
	}
	if m := e.mails("ann@x.test"); len(m) != 1 || !strings.Contains(m[0].Body, "203.0.113.5") {
		t.Fatal(m)
	}
	if m := e.mails("boss@x.test"); len(m) != 0 {
		t.Fatal("administrators are mailed about administrators only", m)
	}
	in(boss, "2001:db8:1::1")
	in(boss, "2001:db8:1:ffff::1") // same /48
	in(boss, "2001:db8:2::1")
	if m := e.mails("boss@x.test"); len(m) != 2 { // as the person, and as an administrator
		t.Fatal(len(m), m)
	}
	e.exec(`UPDATE site_rules SET alert_new_network = false`)
	in(ann, "198.51.100.1")
	if len(e.open()) != 2 {
		t.Fatal("raised while off")
	}
}

func TestAckAndList(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	boss := uuid.MustParse(e.user("boss@x.test", "admin"))
	id := uuid.New()
	e.exec(`INSERT INTO alerts (id, kind, subject) VALUES ($1, 'logins_ip', '10.0.0.1')`, id)
	if err := e.svc.Ack(ctx, id, boss); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Ack(ctx, uuid.New(), boss); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if len(e.open()) != 0 {
		t.Fatal("still open")
	}
	all, n, err := e.svc.List(ctx, true)
	if err != nil || n != 0 || len(all) != 1 || all[0].AckedBy != "boss@x.test" || all[0].AckedAt == nil {
		t.Fatalf("%+v %d %v", all, n, err)
	}
}

// A second instance skips its turn while the first is working.
func TestStepIsExclusive(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.step()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM alert_state FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	for range 9 {
		e.event(audit.Event{IP: "10.4.0.1", Action: audit.ActLoginFail, Result: "fail"})
	}
	e.step()
	if len(e.open()) != 0 {
		t.Fatal("both worked")
	}
	_ = tx.Rollback(ctx)
	e.step()
	if len(e.open()) != 1 {
		t.Fatal("the skipped events are lost")
	}
}

func TestRunStops(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.svc.Run(ctx, time.Hour)
}

func TestAuditLost(t *testing.T) {
	e := setup(t)
	e.user("boss@x.test", "admin")
	for range 3 { // reported every minute while it lasts, listed and audited once
		if err := e.svc.AuditLost(context.Background(), 42); err != nil {
			t.Fatal(err)
		}
	}
	e.step()
	if l := e.open(); len(l) != 1 || l[0].Kind != AuditLost || l[0].Subject != "42" {
		t.Fatalf("%+v", l)
	}
	if m := e.mails("boss@x.test"); len(m) != 1 || !strings.Contains(m[0].Body, "#42") {
		t.Fatalf("%+v", m)
	}
	ents, _, err := e.log.List(context.Background(), audit.Filter{ActionPrefix: audit.ActAlertRaise})
	if err != nil || len(ents) != 1 {
		t.Fatal(len(ents), err)
	}
}
