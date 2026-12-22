package forms

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/blob"
	"github.com/tntrock/secure-exchange/internal/db/testdb"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/mail/mailtest"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
)

type env struct {
	pool  *pgxpool.Pool
	keys  *sxcrypto.Keyring
	rules *rules.Service
	store blob.Store
	svc   *Service
	owner *auth.User
	now   time.Time
}

var ip = netip.MustParseAddr("203.0.113.7")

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
	store, err := blob.NewLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(pool, mail.NewOutbox(pool, keys, nil), keys, "https://sx.example", rs, store)
	e := &env{pool: pool, keys: keys, rules: rs, store: store, svc: svc, now: time.Now().Truncate(time.Second)}
	svc.now = func() time.Time { return e.now }
	e.owner = e.user(t, "owner@x.com", "Olivia")
	return e
}

func (e *env) user(t *testing.T, email, name string) *auth.User {
	t.Helper()
	u := &auth.User{ID: uuid.New(), Email: email, DisplayName: name}
	if _, err := e.pool.Exec(context.Background(), `INSERT INTO users (id,email,display_name,role) VALUES ($1,$2,$3,'staff')`, u.ID, email, name); err != nil {
		t.Fatal(err)
	}
	return u
}

func (e *env) setRules(t *testing.T, mod func(*rules.Rules)) {
	t.Helper()
	ctx := context.Background()
	r, err := e.rules.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mod(&r)
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := e.rules.Update(ctx, tx, r); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func (e *env) input(mode string) Input {
	in := Input{Title: "Survey", Description: "Tell us", Mode: mode, ExpiresAt: e.now.Add(7 * 24 * time.Hour), MaxResponses: 100,
		Fields: []Field{
			{Type: TypeShortText, Label: "Name", Required: true},
			{Type: TypeSingleChoice, Label: "Size", Options: []string{"S", "M"}},
			{Type: TypeNumber, Label: "Age"},
		}}
	if mode == ModeListed {
		in.Emails = []string{"bob@x.com", "amy@x.com"}
	}
	return in
}

var (
	linkRE = regexp.MustCompile(`https://sx\.example/f/([A-Za-z0-9_-]+)`)
	codeRE = regexp.MustCompile(`驗證碼是：(\d{6})`)
)

func (e *env) newForm(t *testing.T, mode string, mod func(*Input)) (*Form, string) {
	t.Helper()
	in := e.input(mode)
	if mod != nil {
		mod(&in)
	}
	f, err := e.svc.Create(context.Background(), e.owner, in)
	if err != nil {
		t.Fatal(err)
	}
	m := linkRE.FindStringSubmatch(f.URL)
	if m == nil {
		t.Fatal("no link", f.URL)
	}
	return f, m[1]
}

// lastCode returns the code in the newest mail.
func (e *env) lastCode(t *testing.T) string {
	t.Helper()
	msgs := mailtest.Messages(t, e.pool, e.keys)
	m := codeRE.FindStringSubmatch(msgs[len(msgs)-1].Body)
	if m == nil {
		t.Fatal("no code")
	}
	return m[1]
}

// listed signs bob@x.com in to a listed form.
func (e *env) listed(t *testing.T, token, email string) *Access {
	t.Helper()
	ctx := context.Background()
	sent, err := e.svc.RequestCode(ctx, token, email)
	if err != nil || !sent {
		t.Fatal(sent, err)
	}
	_, a, err := e.svc.VerifyCode(ctx, token, email, e.lastCode(t), ip, "ua")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func answers(t *testing.T, f *Form, vals ...any) map[string]json.RawMessage {
	t.Helper()
	m := map[string]any{}
	for i, v := range vals {
		m[f.Fields[i].ID] = v
	}
	return raw(t, m)
}

func TestCreateListedInvitesAndGet(t *testing.T) {
	e := setup(t)
	f, token := e.newForm(t, ModeListed, func(in *Input) { in.Emails = []string{"Bob@X.com", "bob@x.com", "amy@x.com"} })
	if f.Mode != ModeListed || f.Notify != NotifyEach || len(f.Respondents) != 2 || f.RespondentCount != 2 || len(token) < 40 {
		t.Fatalf("%+v", f)
	}
	msgs := mailtest.Messages(t, e.pool, e.keys)
	if len(msgs) != 2 || !strings.Contains(msgs[0].Body, "Survey") || !strings.Contains(msgs[0].Body, "/f/"+token) {
		t.Fatal(msgs)
	}
	list, err := e.svc.List(context.Background(), e.owner.ID)
	if err != nil || len(list) != 1 || list[0].ID != f.ID {
		t.Fatal(list, err)
	}
	other := e.user(t, "other@x.com", "")
	if _, err := e.svc.Get(context.Background(), other.ID, f.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if got, err := e.svc.AdminGet(context.Background(), f.ID); err != nil || got.URL != f.URL {
		t.Fatal(got, err)
	}
	all, err := e.svc.AdminList(context.Background(), "owner@", 0)
	if err != nil || len(all) != 1 {
		t.Fatal(all, err)
	}
}

func TestCreateValidation(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for _, c := range []struct {
		name        string
		mode        string
		mod         func(*Input)
		field, code string
	}{
		{"no title", ModeListed, func(in *Input) { in.Title = " " }, "title", "required"},
		{"title ctrl", ModeListed, func(in *Input) { in.Title = "a\x1bb" }, "title", "invalid"},
		{"bad mode", "secret", nil, "mode", "invalid"},
		{"no emails", ModeListed, func(in *Input) { in.Emails = nil }, "emails", "required"},
		{"bad email", ModeListed, func(in *Input) { in.Emails = []string{"x"} }, "emails", "invalid"},
		{"public with emails", ModePublic, func(in *Input) { in.Emails = []string{"a@b.co"} }, "emails", "invalid"},
		{"expiry soon", ModeListed, func(in *Input) { in.ExpiresAt = e.now.Add(time.Minute) }, "expires_at", "out_of_range"},
		{"expiry far", ModeListed, func(in *Input) { in.ExpiresAt = e.now.AddDate(0, 0, 31) }, "expires_at", "out_of_range"},
		{"max responses", ModeListed, func(in *Input) { in.MaxResponses = 1001 }, "max_responses", "out_of_range"},
		{"notify", ModeListed, func(in *Input) { in.Notify = "hourly" }, "notify", "invalid"},
		{"public file default rule", ModePublic, func(in *Input) { in.Fields = append(in.Fields, Field{Type: TypeFile, Label: "f"}) }, "fields.3.type", "not_allowed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := e.input(c.mode)
			if c.mod != nil {
				c.mod(&in)
			}
			_, err := e.svc.Create(ctx, e.owner, in)
			wantCode(t, err, c.field, c.code)
		})
	}
	e.setRules(t, func(r *rules.Rules) { r.FormsPublic = rules.FormsPublicOff })
	if _, err := e.svc.Create(ctx, e.owner, e.input(ModePublic)); !errors.Is(err, ErrPublicOff) {
		t.Fatal(err)
	}
}

func TestPublicFormDefaultsDailyAndFilesByRule(t *testing.T) {
	e := setup(t)
	f, _ := e.newForm(t, ModePublic, nil)
	if f.Notify != NotifyDaily || len(f.Respondents) != 0 {
		t.Fatalf("%+v", f)
	}
	e.setRules(t, func(r *rules.Rules) { r.FormsPublic = rules.FormsPublicOn })
	f, _ = e.newForm(t, ModePublic, func(in *Input) { in.Fields = append(in.Fields, Field{Type: TypeFile, Label: "f"}) })
	if !HasFileField(f.Fields) {
		t.Fatal("file field dropped")
	}
}

func TestUpdateLocksFieldsAfterResponse(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModeListed, nil)
	in := e.input(ModeListed)
	in.Emails = []string{"new@x.com"}
	in.Fields = f.Fields
	in.Fields[0].Label = "Full name"
	in.Title = "Survey 2"
	g, err := e.svc.Update(ctx, e.owner, f.ID, in)
	if err != nil || g.Title != "Survey 2" || g.Fields[0].ID != f.Fields[0].ID || g.Fields[0].Label != "Full name" || len(g.Respondents) != 3 {
		t.Fatal(g, err)
	}
	in.Mode = ModePublic
	if _, err := e.svc.Update(ctx, e.owner, f.ID, in); err == nil {
		t.Fatal("mode changed")
	}
	in.Mode, in.Emails = ModeListed, nil
	a := e.listed(t, token, "bob@x.com")
	if _, err := e.svc.Submit(ctx, a, answers(t, g, "Bob"), "1.2.3.4", "ua"); err != nil {
		t.Fatal(err)
	}
	in.Fields = g.Fields
	if _, err := e.svc.Update(ctx, e.owner, f.ID, in); err != nil { // same definition: fine
		t.Fatal(err)
	}
	in.Fields = append(in.Fields, Field{Type: TypeDate, Label: "When"})
	if _, err := e.svc.Update(ctx, e.owner, f.ID, in); !errors.Is(err, ErrLocked) {
		t.Fatal(err)
	}
	other := e.user(t, "o@x.com", "")
	if _, err := e.svc.Update(ctx, other, f.ID, in); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestListedFlow(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModeListed, nil)
	if sent, err := e.svc.RequestCode(ctx, token, "stranger@x.com"); err != nil || sent {
		t.Fatal(sent, err)
	}
	if _, _, err := e.svc.VerifyCode(ctx, token, "bob@x.com", "000000", ip, "ua"); !errors.Is(err, ErrBadCode) {
		t.Fatal(err)
	}
	a := e.listed(t, token, "bob@x.com")
	if a.Submitted() || a.Respondent.FirstOpenedAt == nil {
		t.Fatalf("%+v", a.Respondent)
	}
	if _, err := e.svc.Submit(ctx, a, answers(t, f, "Bob", "XL"), "1.2.3.4", "ua"); err == nil {
		t.Fatal("bad choice accepted")
	}
	id, err := e.svc.Submit(ctx, a, answers(t, f, "Bob <b>", "M", "41"), "1.2.3.4", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Submit(ctx, a, answers(t, f, "Bob"), "1.2.3.4", "ua"); !errors.Is(err, ErrAlreadySent) {
		t.Fatal(err)
	}
	// owner notified without the answers
	msgs := mailtest.Messages(t, e.pool, e.keys)
	last := msgs[len(msgs)-1]
	if last.To != "owner@x.com" || strings.Contains(last.Body, "Bob <b>") || !strings.Contains(last.Body, "/forms/"+f.ID.String()) {
		t.Fatal(last)
	}
	// a new session for the same respondent knows it already answered
	b := e.listed(t, token, "bob@x.com")
	if !b.Submitted() {
		t.Fatal("not marked submitted")
	}
	// answers are sealed at rest
	var sealed []byte
	if err := e.pool.QueryRow(ctx, `SELECT answers_sealed FROM form_responses WHERE id = $1`, id).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("Bob")) {
		t.Fatal("answers stored in the clear")
	}
	_, r, err := e.svc.GetResponse(ctx, f.ID, id, &e.owner.ID)
	if err != nil || r.Respondent != "bob@x.com" || r.Answers[f.Fields[0].ID].Text != "Bob <b>" {
		t.Fatal(r, err)
	}
	other := e.user(t, "o@x.com", "")
	if _, _, err := e.svc.GetResponse(ctx, f.ID, id, &other.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// deleting the response lets bob answer again
	if err := e.svc.DeleteResponse(ctx, f.ID, id, &e.owner.ID); err != nil {
		t.Fatal(err)
	}
	c := e.listed(t, token, "bob@x.com")
	if c.Submitted() {
		t.Fatal("still submitted")
	}
	if err := e.svc.DeleteResponse(ctx, f.ID, id, &e.owner.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestPublicFlowAndGone(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModePublic, nil)
	if _, _, err := e.svc.VerifyCode(ctx, token, "bob@x.com", "123456", ip, "ua"); !errors.Is(err, ErrBadCode) {
		t.Fatal(err)
	}
	if sent, err := e.svc.RequestCode(ctx, token, "bob@x.com"); err != nil || sent {
		t.Fatal(sent, err)
	}
	session, a, err := e.svc.OpenPublic(ctx, token, ip, "ua")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // a public visitor may answer more than once
		if _, err := e.svc.Submit(ctx, a, answers(t, f, "Anon"), "1.2.3.4", "ua"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.Authorize(ctx, session, "wrong-token"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	if _, err := e.svc.Authorize(ctx, session, token); err != nil {
		t.Fatal(err)
	}
	// rule tightened: the public link stops working
	e.setRules(t, func(r *rules.Rules) { r.FormsPublic = rules.FormsPublicOff })
	if _, err := e.svc.Authorize(ctx, session, token); !errors.Is(err, ErrGone) {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Landing(ctx, token); !errors.Is(err, ErrGone) {
		t.Fatal(err)
	}
	e.setRules(t, func(r *rules.Rules) { r.FormsPublic = rules.FormsPublicNoFiles })
	if err := e.svc.Close(ctx, e.owner.ID, f.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Submit(ctx, a, answers(t, f, "Late"), "1.2.3.4", "ua"); !errors.Is(err, ErrGone) {
		t.Fatal(err)
	}
	if err := e.svc.Logout(ctx, session); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Landing(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// expiry
	g, token2 := e.newForm(t, ModePublic, nil)
	e.now = g.ExpiresAt
	if _, _, err := e.svc.OpenPublic(ctx, token2, ip, "ua"); !errors.Is(err, ErrGone) {
		t.Fatal(err)
	}
	if _, _, err := e.svc.OpenPublic(ctx, "nope", ip, "ua"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestMaxResponsesIsSerialised(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModePublic, func(in *Input) { in.MaxResponses = 3 })
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, a, err := e.svc.OpenPublic(ctx, token, ip, "ua")
			if err == nil {
				_, err = e.svc.Submit(ctx, a, answers(t, f, "x"), "1.2.3.4", "ua")
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	ok, full := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrFull):
			full++
		default:
			t.Fatal(err)
		}
	}
	if ok != 3 || full != 5 {
		t.Fatalf("ok=%d full=%d", ok, full)
	}
}

// attach simulates a finished upload on the caller's draft: CheckUpload, then the files row the tus handler writes.
func (e *env) attach(t *testing.T, a *Access, field, name string, size int64) (uuid.UUID, error) {
	t.Helper()
	ctx := context.Background()
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	draft, err := e.svc.CheckUpload(ctx, tx, a, field, name, size, "1.2.3.4", "ua")
	if err != nil {
		return uuid.Nil, err
	}
	id := uuid.New()
	if err := e.store.Put(ctx, id.String(), strings.NewReader("x"), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO files (id,owner_id,name,content_type,size,sha256,wrapped_dek,key_id,storage_key,scan_status,form_response_id,form_field)
		VALUES ($1,$2,$3,'application/pdf',$4,'\x00','\x00',1,$5,'clean',$6,$7)`, id, a.Form.OwnerID, name, size, id.String(), draft, field); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return id, nil
}

func TestAttachments(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.setRules(t, func(r *rules.Rules) { r.UploadExts = []string{"pdf", "png"} })
	f, token := e.newForm(t, ModeListed, func(in *Input) {
		in.Fields = append(in.Fields, Field{Type: TypeFile, Label: "CV", Required: true, MaxFiles: 2, MaxBytes: 100, Exts: []string{"pdf"}})
	})
	fileField := f.Fields[3].ID
	a := e.listed(t, token, "bob@x.com")
	if _, err := e.attach(t, a, f.Fields[0].ID, "a.pdf", 10); !errors.Is(err, ErrNoFileField) {
		t.Fatal(err)
	}
	if _, err := e.attach(t, a, fileField, "a.png", 10); !errors.Is(err, ErrExtNotAllowed) {
		t.Fatal(err)
	}
	if _, err := e.attach(t, a, fileField, "a.pdf", 101); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	f1, err := e.attach(t, a, fileField, "one.pdf", 10)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := e.attach(t, a, fileField, "two.pdf", 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.attach(t, a, fileField, "three.pdf", 10); !errors.Is(err, ErrTooManyFiles) {
		t.Fatal(err)
	}
	files, err := e.svc.DraftFiles(ctx, a)
	if err != nil || len(files) != 2 {
		t.Fatal(files, err)
	}
	// another respondent cannot see or remove them, nor name them in answers
	b := e.listed(t, token, "amy@x.com")
	if err := e.svc.RemoveAttachment(ctx, b, f1); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := e.svc.Submit(ctx, b, answers(t, f, "Amy", nil, nil, []string{f1.String()}), "1.2.3.4", "ua"); err == nil {
		t.Fatal("foreign attachment accepted")
	}
	if err := e.svc.RemoveAttachment(ctx, a, f2); err != nil {
		t.Fatal(err)
	}
	f3, err := e.attach(t, a, fileField, "three.pdf", 10)
	if err != nil {
		t.Fatal(err)
	}
	// submit naming only f1: f3 is a leftover and goes
	id, err := e.svc.Submit(ctx, a, answers(t, f, "Bob", nil, nil, []string{f1.String()}), "1.2.3.4", "ua")
	if err != nil {
		t.Fatal(err)
	}
	var deleted bool
	if err := e.pool.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM files WHERE id = $1`, f3).Scan(&deleted); err != nil || !deleted {
		t.Fatal("leftover kept", err)
	}
	rs, err := e.svc.Responses(ctx, f.ID, &e.owner.ID)
	if err != nil || len(rs) != 1 || rs[0].ID != id || len(rs[0].Attachments) != 1 || rs[0].Attachments[0].ID != f1 {
		t.Fatal(rs, err)
	}
	// save to my files, then deleting the response keeps the saved file
	if err := e.svc.SaveAttachment(ctx, f.ID, id, f1, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := e.svc.SaveAttachment(ctx, f.ID, id, f1, e.owner.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteResponse(ctx, f.ID, id, &e.owner.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.pool.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM files WHERE id = $1`, f1).Scan(&deleted); err != nil || deleted {
		t.Fatal("saved file deleted", err)
	}
}

func TestPublicFilesSwitchedOff(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.setRules(t, func(r *rules.Rules) { r.FormsPublic = rules.FormsPublicOn })
	f, token := e.newForm(t, ModePublic, func(in *Input) { in.Fields = append(in.Fields, Field{Type: TypeFile, Label: "f", Required: true}) })
	_, a, err := e.svc.OpenPublic(ctx, token, ip, "ua")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Submit(ctx, a, answers(t, f, "x"), "1.2.3.4", "ua"); err == nil {
		t.Fatal("required file skipped")
	}
	e.setRules(t, func(r *rules.Rules) { r.FormsPublic = rules.FormsPublicNoFiles })
	if _, err := e.attach(t, a, f.Fields[3].ID, "a.pdf", 1); !errors.Is(err, ErrNoFileField) {
		t.Fatal(err)
	}
	if _, err := e.svc.Submit(ctx, a, answers(t, f, "x"), "1.2.3.4", "ua"); err != nil { // the file field is no longer required
		t.Fatal(err)
	}
}

func TestSummaryAndExport(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModePublic, func(in *Input) {
		in.Fields = append(in.Fields, Field{Type: TypeMultiChoice, Label: "Tags", Options: []string{"a", "b"}})
	})
	for _, v := range [][]any{{"=evil()", "S", "10", []string{"a", "b"}}, {"two", "S", "2.5", []string{"b"}}, {"three", "M", nil, nil}} {
		_, a, err := e.svc.OpenPublic(ctx, token, ip, "ua")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Submit(ctx, a, answers(t, f, v...), "1.2.3.4", "ua"); err != nil {
			t.Fatal(err)
		}
	}
	_, n, sums, err := e.svc.Summary(ctx, f.ID, &e.owner.ID)
	if err != nil || n != 3 {
		t.Fatal(n, err)
	}
	if sums[1].Counts["S"] != 2 || sums[1].Counts["M"] != 1 || sums[3].Counts["b"] != 2 || sums[3].Answered != 2 {
		t.Fatalf("%+v", sums)
	}
	if *sums[2].Min != "2.5" || *sums[2].Max != "10" || *sums[2].Mean != "6.25" || sums[2].Answered != 2 {
		t.Fatalf("%+v", sums[2])
	}
	var buf bytes.Buffer
	if _, n, err := e.svc.Export(ctx, f.ID, nil, &buf); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	if !strings.Contains(buf.String(), "'=evil()") || strings.Contains(buf.String(), ",=evil()") {
		t.Fatal(buf.String())
	}
	other := e.user(t, "o@x.com", "")
	if _, _, err := e.svc.Export(ctx, f.ID, &other.ID, &buf); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := e.svc.Responses(ctx, f.ID, &other.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestCopyAndDelete(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModeListed, nil)
	a := e.listed(t, token, "bob@x.com")
	if _, err := e.svc.Submit(ctx, a, answers(t, f, "Bob"), "1.2.3.4", "ua"); err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.Copy(ctx, e.owner, f.ID, " (copy)")
	if err != nil {
		t.Fatal(err)
	}
	if c.ID == f.ID || c.Title != "Survey (copy)" || c.URL == f.URL || c.ResponseCount != 0 || len(c.Respondents) != 2 ||
		c.Fields[0].ID == f.Fields[0].ID || c.Fields[0].Label != "Name" {
		t.Fatalf("%+v", c)
	}
	if err := e.svc.Delete(ctx, e.owner.ID, f.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Get(ctx, e.owner.ID, f.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := e.svc.Delete(ctx, e.owner.ID, f.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := e.svc.AdminClose(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Close(ctx, e.owner.ID, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestMaintain(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	log := audit.New(e.pool, e.keys)
	e.setRules(t, func(r *rules.Rules) { r.FormsPublic = rules.FormsPublicOn; r.RetentionDays = 5 })
	f, token := e.newForm(t, ModePublic, func(in *Input) { in.Fields = append(in.Fields, Field{Type: TypeFile, Label: "f"}) })
	_, a, err := e.svc.OpenPublic(ctx, token, ip, "ua")
	if err != nil {
		t.Fatal(err)
	}
	stale, err := e.attach(t, a, f.Fields[3].ID, "a.pdf", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE form_responses SET created_at = now() - interval '25 hours' WHERE status = 'draft'`); err != nil {
		t.Fatal(err)
	}
	_, b, err := e.svc.OpenPublic(ctx, token, ip, "ua")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Submit(ctx, b, answers(t, f, "x"), "1.2.3.4", "ua"); err != nil {
		t.Fatal(err)
	}
	before := len(mailtest.Messages(t, e.pool, e.keys))
	if err := e.svc.Maintain(ctx, log); err != nil {
		t.Fatal(err)
	}
	var deleted bool
	if err := e.pool.QueryRow(ctx, `SELECT deleted_at IS NOT NULL FROM files WHERE id = $1`, stale).Scan(&deleted); err != nil || !deleted {
		t.Fatal("stale draft kept", err)
	}
	msgs := mailtest.Messages(t, e.pool, e.keys)
	if len(msgs) != before+1 || !strings.Contains(msgs[len(msgs)-1].Body, "1") {
		t.Fatal("no digest", msgs)
	}
	if err := e.svc.Maintain(ctx, log); err != nil { // nothing new, and not a day later
		t.Fatal(err)
	}
	if len(mailtest.Messages(t, e.pool, e.keys)) != before+1 {
		t.Fatal("digest repeated")
	}
	// retention: the form ended more than 5 days ago
	if err := e.svc.Close(ctx, e.owner.ID, f.ID); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.AddDate(0, 0, 6)
	if err := e.svc.Maintain(ctx, log); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM form_responses WHERE form_id = $1`, f.ID).Scan(&n); err != nil || n != 0 {
		t.Fatal("retention kept responses", n, err)
	}
}

func TestRotateKeysCoversForms(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	f, token := e.newForm(t, ModePublic, nil)
	_, a, err := e.svc.OpenPublic(ctx, token, ip, "ua")
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.svc.Submit(ctx, a, answers(t, f, "x"), "1.2.3.4", "ua")
	if err != nil {
		t.Fatal(err)
	}
	k1 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	k2 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	keys, err := sxcrypto.ParseKeyring("1:"+k1+",2:"+k2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sxcrypto.RotateAll(ctx, e.pool, keys); err != nil {
		t.Fatal(err)
	}
	e.svc.keys = keys
	if _, r, err := e.svc.GetResponse(ctx, f.ID, id, &e.owner.ID); err != nil || r.Answers[f.Fields[0].ID].Text != "x" {
		t.Fatal(r, err)
	}
	if g, err := e.svc.Get(ctx, e.owner.ID, f.ID); err != nil || g.URL != f.URL {
		t.Fatal(g, err)
	}
}
