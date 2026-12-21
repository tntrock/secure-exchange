package forms

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/otp"
	"github.com/tntrock/secure-exchange/internal/rules"
)

// failNth is a pgx tracer that cancels the context of the nth query, so that query fails.
type failNth struct{ left atomic.Int64 }

func (f *failNth) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	if f.left.Add(-1) == 0 {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		return ctx
	}
	return ctx
}

func (f *failNth) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// flaky returns a service on the same schema whose nth query (from the last arm call) fails.
func (e *env) flaky(t *testing.T) (*Service, *failNth) {
	t.Helper()
	cfg := e.pool.Config()
	tr := &failNth{}
	cfg.ConnConfig.Tracer = tr
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	svc := NewService(pool, mail.NewOutbox(pool, e.keys, nil), e.keys, "https://sx.example", rules.New(pool, 1<<30), e.store)
	svc.now = e.svc.now
	return svc, tr
}

// snapshot is everything a half-finished respondent call could leave behind.
func (e *env) snapshot(t *testing.T) string {
	t.Helper()
	var s string
	if err := e.pool.QueryRow(context.Background(), `SELECT concat_ws(' ',
		(SELECT count(*) FROM form_sessions), (SELECT count(*) FROM form_responses WHERE status = 'submitted'),
		(SELECT count(*) FROM form_responses WHERE status = 'draft'),
		(SELECT count(*) FROM form_respondents WHERE submitted_at IS NOT NULL),
		(SELECT count(*) FROM form_otps), (SELECT count(*) FROM form_otps WHERE used_at IS NOT NULL),
		(SELECT count(*) FROM files WHERE deleted_at IS NOT NULL), (SELECT count(*) FROM mail_outbox))`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// A database failure at any query of a respondent's call is reported and leaves nothing half done.
func TestAccessFailsWhole(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModeListed, func(in *Input) {
		in.Fields = append(in.Fields, Field{Type: TypeFile, Label: "CV", MaxFiles: 3, MaxBytes: 100})
	})
	fileField := f.Fields[3].ID
	pub, pubToken := e.newForm(t, ModePublic, nil)
	svc, tr := e.flaky(t)

	bob := e.listed(t, token, "bob@x.com")
	kept, err := e.attach(t, bob, fileField, "kept.pdf", 1)
	if err != nil {
		t.Fatal(err)
	}
	var spare []uuid.UUID // one is removed by RemoveAttachment, the other dropped by Submit
	for _, n := range []string{"a.pdf", "b.pdf"} {
		id, err := e.attach(t, bob, fileField, n, 1)
		if err != nil {
			t.Fatal(err)
		}
		spare = append(spare, id)
	}
	session, visitor, err := e.svc.OpenPublic(ctx, pubToken, ip, "ua")
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := e.svc.RequestCode(ctx, token, "amy@x.com"); err != nil || !sent {
		t.Fatal(sent, err)
	}
	code := e.lastCode(t)
	bobAnswers := answers(t, f, "Bob", "M", "41", []string{kept.String()})

	for _, c := range []struct {
		name string
		call func() error
	}{
		{"VerifyCode", func() error { _, _, err := svc.VerifyCode(ctx, token, "amy@x.com", code, ip, "ua"); return err }},
		{"RequestCode", func() error {
			sent, err := svc.RequestCode(ctx, token, "amy@x.com")
			if err == nil && !sent {
				return errors.New("not sent")
			}
			return err
		}},
		{"OpenPublic", func() error { _, _, err := svc.OpenPublic(ctx, pubToken, ip, "ua"); return err }},
		{"Authorize", func() error { _, err := svc.Authorize(ctx, session, pubToken); return err }},
		{"DraftFiles", func() error { _, err := svc.DraftFiles(ctx, bob); return err }},
		{"RemoveAttachment", func() error { return svc.RemoveAttachment(ctx, bob, spare[0]) }},
		{"Submit with a draft", func() error { _, err := svc.Submit(ctx, bob, bobAnswers, "1.2.3.4", "ua"); return err }},
		{"Submit without a draft", func() error {
			_, err := svc.Submit(ctx, visitor, answers(t, pub, "Anon"), "1.2.3.4", "ua")
			return err
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := e.snapshot(t)
			for n := int64(1); ; n++ {
				if n > 60 {
					t.Fatal("never succeeded")
				}
				tr.left.Store(n)
				err := c.call()
				if tr.left.Load() > 0 { // the call ended before its nth query: nothing was injected
					if err != nil {
						t.Fatal("clean run failed:", err)
					}
					return
				}
				if err == nil {
					// the only queries allowed to fail quietly are the preview clean-up after the commit
					if c.name != "RemoveAttachment" && c.name != "Submit with a draft" {
						t.Fatalf("failure of query %d was swallowed", n)
					}
					return
				}
				if got := e.snapshot(t); got != before {
					t.Fatalf("query %d failed but left changes: %s, was %s", n, got, before)
				}
			}
		})
	}
}

// Two correct attempts with one code: only one opens a session.
func TestCodeIsSingleUse(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	_, token := e.newForm(t, ModeListed, nil)
	if sent, err := e.svc.RequestCode(ctx, token, "bob@x.com"); err != nil || !sent {
		t.Fatal(sent, err)
	}
	code := e.lastCode(t)
	var wg sync.WaitGroup
	var ok atomic.Int64
	for range 6 {
		wg.Go(func() {
			if _, _, err := e.svc.VerifyCode(ctx, token, "bob@x.com", code, ip, "ua"); err == nil {
				ok.Add(1)
			} else if !errors.Is(err, ErrBadCode) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatal("sessions opened:", ok.Load())
	}
}

// A code works only for its own address, on its own form, until it expires or a newer one replaces it.
func TestCodeScope(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	_, token := e.newForm(t, ModeListed, nil)
	_, other := e.newForm(t, ModeListed, nil)
	request := func(email string) string {
		t.Helper()
		if sent, err := e.svc.RequestCode(ctx, token, email); err != nil || !sent {
			t.Fatal(sent, err)
		}
		return e.lastCode(t)
	}
	bad := func(what, token, email, code string) {
		t.Helper()
		if _, _, err := e.svc.VerifyCode(ctx, token, email, code, ip, "ua"); !errors.Is(err, ErrBadCode) {
			t.Fatal(what, err)
		}
	}
	old := request("bob@x.com")
	bad("other address", token, "amy@x.com", old)
	bad("other form", other, "bob@x.com", old)
	code := request("bob@x.com")
	if code != old {
		bad("replaced code", token, "bob@x.com", old)
	}
	start := e.now
	e.now = start.Add(otp.TTL + time.Second)
	bad("expired code", token, "bob@x.com", code)
	e.now = start
	if _, _, err := e.svc.VerifyCode(ctx, token, " BOB@x.com ", code, ip, "ua"); err != nil {
		t.Fatal(err)
	}
}

// One session's draft files can be neither removed nor claimed by another session, even of the same form.
func TestDraftFilesBelongToTheirSession(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModeListed, func(in *Input) {
		in.Fields = append(in.Fields, Field{Type: TypeFile, Label: "CV", MaxFiles: 2, MaxBytes: 100})
	})
	bob, amy := e.listed(t, token, "bob@x.com"), e.listed(t, token, "amy@x.com")
	id, err := e.attach(t, bob, f.Fields[3].ID, "bob.pdf", 1)
	if err != nil {
		t.Fatal(err)
	}
	if files, err := e.svc.DraftFiles(ctx, amy); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
	if err := e.svc.RemoveAttachment(ctx, amy, id); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	var ve *ValidationError
	if _, err := e.svc.Submit(ctx, amy, answers(t, f, "Amy", nil, nil, []string{id.String()}), "1.2.3.4", "ua"); !errors.As(err, &ve) {
		t.Fatal("claimed another session's file:", err)
	}
	if _, err := e.svc.Submit(ctx, bob, answers(t, f, "Bob", nil, nil, []string{id.String()}), "1.2.3.4", "ua"); err != nil {
		t.Fatal(err)
	}
}

// Disabling the owner's account stops the form at once, for new and open sessions alike.
func TestOwnerDisabledClosesForm(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModePublic, nil)
	session, a, err := e.svc.OpenPublic(ctx, token, ip, "ua")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE users SET disabled = true WHERE id = $1`, e.owner.ID); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"Landing":   func() error { _, _, err := e.svc.Landing(ctx, token); return err },
		"Authorize": func() error { _, err := e.svc.Authorize(ctx, session, token); return err },
		"Submit": func() error {
			_, err := e.svc.Submit(ctx, a, map[string]json.RawMessage{f.Fields[0].ID: json.RawMessage(`"x"`)}, "1.2.3.4", "ua")
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrGone) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
