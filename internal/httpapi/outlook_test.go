package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/apitoken"
)

func TestOutlookAddIn(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.OutlookURL = "https://files.example.com/a&b" })
	resp, b := e.get(t, "/outlook/manifest.xml")
	if resp.StatusCode != 200 || strings.Contains(string(b), "{{") || !strings.Contains(string(b), `"https://files.example.com/a&amp;b/outlook/pane"`) {
		t.Fatal(resp.StatusCode, string(b))
	}
	d := xml.NewDecoder(strings.NewReader(string(b)))
	for {
		if _, err := d.Token(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if _, again := e.get(t, "/outlook/manifest.xml"); string(again) != string(b) {
		t.Fatal("the id must not change between downloads")
	}
	resp, _ = e.get(t, "/outlook/pane")
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors https://outlook.office.com") || !strings.Contains(csp, "script-src 'self' https://officeapis") {
		t.Fatal(csp)
	}
	for _, p := range []string{"/", "/outlook.html", "/api/me"} { // no other page may be framed
		if resp, _ := e.get(t, p); !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatal(p)
		}
	}
}

func TestOutlookAddInOff(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/outlook/manifest.xml", "/outlook/pane"} {
		if resp, _ := e.get(t, p); strings.Contains(resp.Header.Get("Content-Security-Policy"), "office") || strings.Contains(resp.Header.Get("Content-Type"), "xml") {
			t.Fatal(p, "is served while the add-in is off")
		}
	}
}

// The add-in puts the link in the user's own message, so the system must not mail it too.
func TestShareWithoutInvitation(t *testing.T) {
	e := newEnv(t)
	a := e.user(t, "a@x.com")
	f := e.putFile(t, a.ID, "a.txt", []byte("x"))
	e.setRules(t, tokensOn)
	e.login(t, "a@x.com", pw)
	secret, _ := e.newToken(t, 1, apitoken.SharesWrite)
	mails := func() (n int) {
		t.Helper()
		if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM mail_outbox`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := mails()
	body := func(quiet bool) io.Reader {
		b, _ := json.Marshal(map[string]any{"file_ids": []uuid.UUID{f}, "emails": []string{"r@y.com"}, "allow_download": true, "expires_at": time.Now().Add(24 * time.Hour), "no_invitation": quiet})
		return bytes.NewReader(b)
	}
	c, b := e.bearer(t, "POST", "/api/shares", secret, body(true))
	if c != 201 || !strings.Contains(string(b), `/s/`) || mails() != before {
		t.Fatal(c, string(b), mails()-before)
	}
	if c, b := e.bearer(t, "POST", "/api/shares", secret, body(false)); c != 201 || strings.Contains(string(b), `/s/`) || mails() != before+1 {
		t.Fatal(c, mails()-before)
	}
}
