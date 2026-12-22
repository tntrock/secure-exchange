package workspace

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/auth"
)

func (e *env) mailed() string {
	e.Helper()
	rows, err := e.pool.Query(ctx, `DELETE FROM mail_outbox RETURNING to_addr`)
	if err != nil {
		e.Fatal(err)
	}
	defer rows.Close()
	var to []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			e.Fatal(err)
		}
		to = append(to, a)
	}
	sort.Strings(to)
	return strings.Join(to, " ")
}

func TestDigests(t *testing.T) {
	e := setup(t)
	id := e.space()
	for _, u := range []struct {
		role string
		who  int
	}{{Member, 0}, {Viewer, 1}, {Member, 2}} {
		e.add(id, []*auth.User{e.bob, e.ven, e.adm}[u.who], u.role)
	}
	e.mailed()
	e.exec(`UPDATE workspace_members SET digest_to = now() - interval '1 day'`)
	at := func(f uuid.UUID, ago string) {
		e.exec(`UPDATE files SET created_at = now() - $2::interval WHERE id = $1`, f, ago)
	}
	step := func(want string) {
		t.Helper()
		if err := e.svc.digests(ctx); err != nil {
			t.Fatal(err)
		}
		if got := e.mailed(); got != want {
			t.Fatalf("mailed %q, want %q", got, want)
		}
	}
	step("")
	at(e.file(id, e.bob, "clean"), "3 hours")
	at(e.file(id, e.ann, "infected"), "3 hours")
	slow := e.file(id, e.ann, "pending")
	at(slow, "2 hours")
	if err := e.svc.SetNotify(ctx, e.open(e.adm, id), false); err != nil {
		t.Fatal(err)
	}
	step("ann@x.com ven@acme.com") // not the uploader, nor who switched it off
	step("")
	e.exec(`UPDATE files SET scan_status = 'clean' WHERE id = $1`, slow)
	step("bob@x.com") // the others were told today
	now := time.Now().Add(25 * time.Hour)
	e.svc.now = func() time.Time { return now }
	step("ven@acme.com") // the slow file was not lost; ann added it herself

	e.exec(`UPDATE workspace_members SET digest_to = now() - interval '10 minutes'`)
	at(e.file(id, e.ann, "clean"), "5 minutes")
	now = now.Add(20 * time.Hour)
	step("bob@x.com") // ven was told less than a day ago; bob's day is over
	now = now.Add(48 * time.Hour)
	step("") // the space has ended
}

func TestWarnings(t *testing.T) {
	e := setup(t)
	in := input()
	in.ExpiresAt = time.Now().AddDate(0, 0, 30)
	id, err := e.svc.Create(ctx, e.ann, in)
	if err != nil {
		t.Fatal(err)
	}
	e.space() // ends in two days, but was made that short
	e.add(id, e.bob, Manager)
	e.add(id, e.ven, Member)
	e.mailed()
	now := time.Now()
	e.svc.now = func() time.Time { return now }
	step := func(want string) {
		t.Helper()
		if err := e.svc.warnings(ctx); err != nil {
			t.Fatal(err)
		}
		if got := e.mailed(); got != want {
			t.Fatalf("mailed %q, want %q", got, want)
		}
	}
	step("")
	now = now.AddDate(0, 0, 24)
	step("ann@x.com bob@x.com")
	step("")
	e.exec(`UPDATE workspaces SET expires_at = expires_at + interval '1 day' WHERE id = $1`, id)
	step("ann@x.com bob@x.com") // a new date, a new reminder

	rctx, cancel := context.WithCancel(ctx)
	e.exec(`UPDATE workspaces SET warned_for = NULL WHERE id = $1`, id)
	done := make(chan struct{})
	go func() { e.svc.Run(rctx, 10*time.Millisecond); close(done) }()
	for i := 0; e.mailed() == ""; i++ {
		if i > 200 {
			t.Fatal("Run sent nothing")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestManagersKeepAnEndedSpace(t *testing.T) {
	e := setup(t)
	id := e.space()
	e.add(id, e.bob, Member)
	f := e.file(id, e.bob, "clean")
	if _, err := e.svc.Close(ctx, e.open(e.ann, id)); err == nil {
		t.Fatal("closed a running space")
	}
	e.svc.now = func() time.Time { return time.Now().AddDate(0, 0, 60) }
	if _, err := e.svc.Open(ctx, e.bob, id); err == nil {
		t.Fatal("a member still gets in after the grace period")
	}
	a := e.open(e.ann, id)
	keys, err := e.svc.Close(ctx, a)
	if err != nil || len(keys) != 1 || keys[f] != f.String() {
		t.Fatal(keys, err)
	}
	if _, err := e.svc.Close(ctx, a); err == nil {
		t.Fatal("closed twice")
	}
	if l, err := e.svc.All(ctx); err != nil || len(l) != 0 {
		t.Fatal(l, err)
	}
	e.pool.Close()
	if _, err := e.svc.Close(ctx, a); err == nil {
		t.Fatal("no error from a closed pool")
	}
	if e.svc.digests(ctx) == nil || e.svc.warnings(ctx) == nil {
		t.Fatal("no error from a closed pool")
	}
}

func TestAdministration(t *testing.T) {
	e := setup(t)
	id, other := e.space(), e.space()
	e.add(id, e.ven, Member)
	e.add(other, e.ven, Viewer)
	e.file(id, e.ven, "clean")
	l, err := e.svc.All(ctx)
	if err != nil || len(l) != 2 {
		t.Fatal(l, err)
	}
	for _, o := range l {
		if o.Owner != "ann@x.com" || o.Staff != 1 || o.Vendors != 1 || o.Ended || (o.ID == id) != (o.Files == 1 && o.Bytes == 10) {
			t.Fatalf("%+v", o)
		}
	}
	if ids, err := e.svc.RemoveEverywhere(ctx, " VEN@acme.com"); err != nil || len(ids) != 2 {
		t.Fatal(ids, err)
	}
	if ids, err := e.svc.RemoveEverywhere(ctx, "ann@x.com"); err != nil || len(ids) != 0 { // the owner stays
		t.Fatal(ids, err)
	}
	for _, want := range []bool{true, false} {
		if ended, err := e.svc.AdminEnd(ctx, id); err != nil || ended != want {
			t.Fatal(ended, err)
		}
	}
	a := e.open(e.ann, other)
	e.pool.Close()
	_, e1 := e.svc.All(ctx)
	_, e2 := e.svc.RemoveEverywhere(ctx, "x")
	_, e3 := e.svc.AdminEnd(ctx, other)
	_, e4 := e.svc.Members(ctx, a)
	_, e5 := e.svc.Files(ctx, a)
	_, e6 := e.svc.Relevant(ctx, e.bob)
	for i, err := range []error{e1, e2, e3, e4, e5, e6} {
		if err == nil {
			t.Error("no error from a closed pool:", i+1)
		}
	}
}
