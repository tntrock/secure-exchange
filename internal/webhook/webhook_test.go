package webhook

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/config"
	"github.com/tntrock/secure-exchange/internal/db/testdb"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
)

var ctx = context.Background()

type target struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	got    []Event
	hdr    http.Header
	raw    []byte
}

func newTarget(t *testing.T) *target {
	tg := &target{status: 204}
	tg.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tg.mu.Lock()
		defer tg.mu.Unlock()
		tg.raw, _ = io.ReadAll(r.Body)
		tg.hdr = r.Header
		if tg.status/100 == 2 {
			var e Event
			_ = json.Unmarshal(tg.raw, &e)
			tg.got = append(tg.got, e)
		}
		w.WriteHeader(tg.status)
	}))
	t.Cleanup(tg.Close)
	return tg
}

func (tg *target) take() []Event { g := tg.got; tg.got = nil; return g }

func TestStep(t *testing.T) {
	pool := testdb.New(t)
	keys, err := sxcrypto.ParseKeyring("1:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), 1)
	if err != nil {
		t.Fatal(err)
	}
	log := audit.New(pool, keys)
	add := func(actorType, actor, action, targetID, result string, detail map[string]any) {
		t.Helper()
		if err := log.Append(ctx, audit.Event{ActorType: actorType, ActorID: actor, Action: action, TargetType: "x", TargetID: targetID, Result: result, Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	tg := newTarget(t)
	s := &Sender{Pool: pool, BaseURL: "https://sx", Cfg: config.WebhookConfig{URL: tg.URL, Format: "json", Details: true,
		Events: map[string]bool{"upload": true, "scan": true, "form": true, "alert": true}}}
	step := func(wantErr bool) {
		t.Helper()
		if err := s.Step(ctx); (err != nil) != wantErr {
			t.Fatal(err)
		}
	}
	owner, ven, file := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users (id, email, display_name, role) VALUES ($1, 'own@x.com', '', 'staff')`, owner)
	exec(`INSERT INTO users (id, email, display_name, role, expires_at) VALUES ($1, 'ven@x.com', '', 'vendor', now() + interval '1 day')`, ven)
	exec(`INSERT INTO files (id, owner_id, name, content_type, size, sha256, wrapped_dek, key_id, storage_key) VALUES ($1::uuid, $2, 'virus.exe', 'x', 1, '', '', 1, $1::text)`, file, owner)

	add("vendor", ven.String(), audit.ActUpload, file.String(), "ok", map[string]any{"name": "history"})
	step(false) // the first run only marks where to start
	add("user", owner.String(), audit.ActUpload, file.String(), "ok", nil)
	add("vendor", ven.String(), audit.ActUpload, file.String(), "fail", nil)
	add("respondent", "public", audit.ActFormSubmit, uuid.NewString(), "fail", nil)
	step(false)
	if g := tg.take(); len(g) != 0 {
		t.Fatalf("%+v", g)
	}

	form := uuid.NewString()
	add("vendor", ven.String(), audit.ActUpload, file.String(), "ok", map[string]any{"name": "a\nb.pdf"})
	add("uploader", "up@y.com", audit.ActUpload, file.String(), "ok", map[string]any{"name": strings.Repeat("長", 200)})
	add("system", "scanner", audit.ActFileScan, file.String(), "infected", map[string]any{"signature": "Eicar"})
	add("respondent", "r@y.com", audit.ActFormSubmit, form, "ok", nil)
	add("system", "alerts", audit.ActAlertRaise, "a1", "ok", map[string]any{"kind": "many_files"})
	step(false)
	g := tg.take()
	if len(g) != 5 {
		t.Fatalf("%+v", g)
	}
	if e := g[0]; e.Event != "file.uploaded" || e.Actor != "ven@x.com" || e.URL != "https://sx/files" || !strings.HasSuffix(e.Text, ": a b.pdf, ven@x.com") || e.ID == 0 {
		t.Fatalf("%+v", e)
	}
	if e := g[1]; e.Actor != "up@y.com" || !strings.Contains(e.Text, "長…, up@y.com") {
		t.Fatalf("%+v", e)
	}
	if e := g[2]; e.Event != "file.scanned" || e.Result != "infected" || e.Name != "virus.exe" || e.Detail != "Eicar" || e.Actor != "" {
		t.Fatalf("%+v", e)
	}
	if e := g[3]; e.Event != "form.submitted" || e.URL != "https://sx/forms/"+form || e.Target != form {
		t.Fatalf("%+v", e)
	}
	if e := g[4]; e.Event != "alert.raised" || e.Detail != "many_files" {
		t.Fatalf("%+v", e)
	}

	// without details nothing that names a person or a file leaves; unwanted kinds are skipped
	s.Cfg.Details, s.Cfg.Events = false, map[string]bool{"scan": true}
	add("uploader", "up@y.com", audit.ActUpload, file.String(), "ok", map[string]any{"name": "x"})
	add("system", "scanner", audit.ActFileScan, file.String(), "infected", map[string]any{"signature": "Eicar"})
	step(false)
	if g := tg.take(); len(g) != 1 || g[0].Result != "infected" || bytes.Contains(tg.raw, []byte("virus.exe")) || bytes.Contains(tg.raw, []byte("Eicar")) {
		t.Fatalf("%s", tg.raw)
	}

	// an outage keeps the order and loses nothing; a refused event is skipped
	for _, st := range []string{"clean", "skipped", "error"} {
		add("system", "scanner", audit.ActFileScan, file.String(), st, nil)
	}
	tg.status = 503
	step(true)
	tg.status = 302 // not followed
	step(true)
	tg.status = 204
	step(false)
	if g := tg.take(); len(g) != 3 || g[0].Result != "clean" || g[2].Result != "error" {
		t.Fatalf("%+v", g)
	}
	tg.status = 400
	add("system", "scanner", audit.ActFileScan, file.String(), "clean", nil)
	step(false)
	tg.status = 204
	step(false)
	if g := tg.take(); len(g) != 0 {
		t.Fatalf("%+v", g)
	}

	// old news is dropped
	if err := s.one(ctx, &audit.Entry{At: time.Now().Add(-25 * time.Hour), Event: audit.Event{Action: audit.ActFileScan}}); err != nil || len(tg.take()) != 0 {
		t.Fatal(err)
	}

	// another instance holding the lock: nothing is sent
	add("system", "scanner", audit.ActFileScan, file.String(), "clean", nil)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		t.Fatal(err)
	}
	step(false)
	if len(tg.take()) != 0 {
		t.Fatal("sent without the lock")
	}
	_ = tx.Rollback(ctx)

	// Run sends it, also after a failure
	rctx, cancel := context.WithCancel(ctx)
	tg.mu.Lock()
	tg.status = 500
	tg.mu.Unlock()
	s.Every = 10 * time.Millisecond
	done := make(chan struct{})
	go func() { s.Run(rctx); close(done) }()
	time.Sleep(100 * time.Millisecond)
	tg.mu.Lock()
	tg.status = 200
	tg.mu.Unlock()
	for i := 0; ; i++ {
		tg.mu.Lock()
		n := len(tg.got)
		tg.mu.Unlock()
		if n == 1 {
			break
		}
		if i > 500 {
			t.Fatal("Run did not deliver")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestFormatsAndSignature(t *testing.T) {
	tg := newTarget(t)
	s := &Sender{BaseURL: "https://sx", Cfg: config.WebhookConfig{URL: tg.URL, Format: "json", Secret: "k"}}
	if err := s.Test(ctx); err != nil || len(tg.got) != 1 || tg.got[0].Event != "test" {
		t.Fatal(err, tg.got)
	}
	if want := "sha256=" + Sign("k", tg.hdr.Get("X-SX-Timestamp"), tg.raw); tg.hdr.Get("X-SX-Signature") != want {
		t.Fatal(tg.hdr)
	}
	if got := Sign("key", "1", []byte("a")); got != "32a5f52f8b585db06b5960c1b30992c0575588cf6343eeb646efa5bfd9ca5a17" {
		t.Fatal(got)
	}
	ev := &Event{Text: "<!channel> <http://evil|ok> [x](http://evil)", URL: "https://sx/files"}
	b, err := body("slack", ev)
	var sl struct{ Text string }
	if json.Unmarshal(b, &sl) != nil || err != nil || strings.ContainsAny(sl.Text, "<>") || !strings.HasSuffix(sl.Text, "\nhttps://sx/files") {
		t.Fatal(string(b), err)
	}
	b, err = body("teams", ev)
	if err != nil || !bytes.Contains(b, []byte(`"type":"TextRun"`)) || !bytes.Contains(b, []byte(`"type":"AdaptiveCard"`)) || bytes.Contains(b, []byte(`"TextBlock"`)) {
		t.Fatal(string(b), err)
	}
}

// The URL of a chat webhook is a credential: no error may show it.
func TestErrorsHideURL(t *testing.T) {
	tg := newTarget(t)
	u := tg.URL + "/SECRET"
	tg.Close()
	for _, raw := range []string{u, "http://%zz/SECRET"} {
		err := (&Sender{Cfg: config.WebhookConfig{URL: raw}}).Test(ctx)
		if err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Fatal(err)
		}
	}
}
