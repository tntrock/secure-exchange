package httpapi

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/time/rate"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/preview"
)

// A recipient who skips page 0 of an unwatermarked share is still traced and audited, once.
func TestViewAuditedWhicheverPageComesFirst(t *testing.T) {
	e := newEnv(t)
	a := e.user(t, "a@x.com")
	f := e.putFile(t, a.ID, "doc.pdf", []byte("x"))
	e.seedPreview(t, f, preview.KindPages, preview.StatusReady, 3)
	e.login(t, "a@x.com", pw)
	_, tok := e.recipShareWM(t, true, false, []uuid.UUID{f}, "r@y.com")
	e.recipVerify(t, tok, "r@y.com")
	for _, n := range []string{"2", "1"} {
		if resp, _ := e.get(t, "/api/s/"+tok+"/files/"+f.String()+"/preview/pages/"+n); resp.StatusCode != 200 {
			t.Fatal(n, resp.StatusCode)
		}
	}
	if n := e.traces(t, f); n != 1 {
		t.Fatalf("%d traces", n)
	}
	if ev := e.auditOne(t, audit.ActFileView); ev.TargetID != f.String() {
		t.Fatalf("%+v", ev)
	}
}

// With every render slot taken a page answers 503 and leaves no trace; a freed slot serves again.
func TestPageRenderSlots(t *testing.T) {
	oldSlots, oldWait := renderSlots, renderWait
	renderSlots, renderWait = make(chan struct{}, 1), 20*time.Millisecond
	defer func() { renderSlots, renderWait = oldSlots, oldWait }()
	e := newEnv(t)
	a := e.user(t, "a@x.com")
	f := e.putFile(t, a.ID, "doc.pdf", []byte("x"))
	e.seedPreview(t, f, preview.KindPages, preview.StatusReady, 1)
	e.login(t, "a@x.com", pw)
	url := "/api/files/" + f.String() + "/preview/pages/0"
	release, ok := renderSlot(context.Background(), renderWait)
	if !ok {
		t.Fatal("no slot")
	}
	if resp, _ := e.get(t, url); resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" {
		t.Fatal(resp.StatusCode)
	}
	release()
	release() // idempotent
	for range 3 {
		if resp, _ := e.get(t, url); resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode)
		}
	}
	if len(renderSlots) != 0 {
		t.Fatal("slot leaked")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	renderSlots <- struct{}{}
	if _, ok := renderSlot(ctx, time.Minute); ok {
		t.Fatal("slot for a gone client")
	}
}

func TestSecurityAndCacheHeaders(t *testing.T) {
	e := newEnv(t)
	resp, _ := e.get(t, "/api/auth/methods")
	if resp.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatal(resp.Header)
	}
	for _, d := range []string{"base-uri 'none'", "form-action 'self'", "object-src 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(resp.Header.Get("Content-Security-Policy"), d) {
			t.Error("CSP lacks", d)
		}
	}
	if resp, _ := e.get(t, "/"); resp.Header.Get("Cache-Control") == "private, no-store" {
		t.Error("static files must stay cacheable")
	}
}

// A JSON body that never finishes is given up on, padded recipient routes included.
func TestSlowJSONBody(t *testing.T) {
	old := jsonReadTimeout
	jsonReadTimeout = 200 * time.Millisecond
	defer func() { jsonReadTimeout = old }()
	e := newEnv(t)
	for p, start := range map[string]string{"/api/auth/login": "{", "/api/s/x/code": "{", "/api/r/x/code": "{}"} { // "{}": valid, but the rest never comes
		c, err := tls.Dial("tcp", strings.TrimPrefix(e.ts.URL, "https://"), &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- test server
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n%s", p, start)
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(p, err)
		}
		resp.Body.Close()
		if want := map[bool]int{true: 404, false: 400}[start == "{}"]; resp.StatusCode != want {
			t.Fatal(p, resp.StatusCode)
		}
	}
}

// A flood of live keys costs a full scan only each time the map has doubled.
func TestLimiterSweepAmortised(t *testing.T) {
	l := newLimiter(rate.Every(time.Hour), 2)
	for i := range limiterSweepAt + 2 {
		l.allow(fmt.Sprint(i))
	}
	if l.sweep < 2*limiterSweepAt {
		t.Fatal("next sweep at", l.sweep)
	}
}
