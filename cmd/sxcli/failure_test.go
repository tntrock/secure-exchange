package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const someID = "00000000-0000-4000-8000-000000000001"

// fake points the CLI at h and returns a client for it that retries at once.
func fake(t *testing.T, h http.HandlerFunc) *client {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	t.Setenv("SXCLI_URL", ts.URL)
	t.Setenv("SXCLI_TOKEN", "sxp_x")
	c, err := newClient(ts.URL, "sxp_x")
	if err != nil {
		t.Fatal(err)
	}
	c.retryWait = time.Millisecond
	return c
}

func tempFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// How an upload ends when the server misbehaves: it gives up with a reason, never loops, and never reports a
// file that did not arrive.
func TestUploadFailures(t *testing.T) {
	const loc = "/api/uploads/u1"
	for _, c := range []struct {
		name          string
		post          func(w http.ResponseWriter)
		patch, head   func(w http.ResponseWriter)
		wantID, want  string
		wantAtMostTry int
	}{
		{name: "foreign upload address", post: func(w http.ResponseWriter) { w.Header().Set("Location", "https://evil.test/x") }, want: "unexpected upload address"},
		{name: "refused at the start", post: func(w http.ResponseWriter) { http.Error(w, "quota exceeded", http.StatusRequestEntityTooLarge) }, want: "413: quota exceeded"},
		{name: "refused on the way", patch: func(w http.ResponseWriter) { http.Error(w, "gone", http.StatusGone) }, want: "410: gone", wantAtMostTry: 1},
		{name: "server broken for good", patch: func(w http.ResponseWriter) { w.WriteHeader(500) }, head: func(w http.ResponseWriter) { w.WriteHeader(502) },
			want: "after 6 tries", wantAtMostTry: uploadTries},
		{name: "accepts and keeps nothing", patch: func(w http.ResponseWriter) { w.WriteHeader(204) }, head: func(w http.ResponseWriter) { w.Header().Set("Upload-Offset", "0") },
			want: "only part of the file", wantAtMostTry: uploadTries},
		{name: "upload dropped by the server", patch: func(w http.ResponseWriter) { w.WriteHeader(500) }, head: func(w http.ResponseWriter) { w.WriteHeader(404) },
			want: "answered 404", wantAtMostTry: 1},
		{name: "offset past the end", patch: func(w http.ResponseWriter) { w.WriteHeader(500) }, head: func(w http.ResponseWriter) { w.Header().Set("Upload-Offset", "999") },
			want: "unexpected upload offset", wantAtMostTry: 1},
		{name: "only the answer was lost", patch: func(w http.ResponseWriter) { w.WriteHeader(500) }, head: func(w http.ResponseWriter) { w.Header().Set("X-SX-File-ID", someID) },
			wantID: someID, wantAtMostTry: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			tries := 0
			cl := fake(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case "POST":
					if c.post != nil {
						c.post(w)
						return
					}
					w.Header().Set("Location", loc)
				case "PATCH":
					tries++
					c.patch(w)
				case "HEAD":
					c.head(w)
				}
			})
			id, err := cl.upload(context.Background(), tempFile(t, "hello"))
			if id != c.wantID || c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("id %q, err %v", id, err)
			}
			if tries > c.wantAtMostTry {
				t.Fatal("tries:", tries)
			}
		})
	}
}

func TestUploadCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.Header().Set("Location", "/api/uploads/u1")
			return
		}
		w.WriteHeader(500)
	})
	c.retryWait = time.Hour
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := c.upload(ctx, tempFile(t, "hello")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := c.upload(context.Background(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatal(err)
	}
}

// Every command reports a failing server with exit code 1, and a wrong command line with 2.
func TestExitCodes(t *testing.T) {
	fake(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	f := tempFile(t, "x")
	dst := filepath.Join(t.TempDir(), "out")
	for _, args := range [][]string{{"whoami"}, {"ls"}, {"shares"}, {"upload", f}, {"download", "x"}, {"rm", someID}, {"revoke", someID},
		{"share", "-to", "a@x.test", f}, {"share", "-to", "a@x.test", someID}, {"export-form", "-o", dst, someID}} {
		if c, _, e := cli(t, "", args...); c != 1 || !strings.Contains(e, "503") {
			t.Errorf("%v: %d %s", args, c, e)
		}
	}
	if _, err := os.Stat(dst); err == nil {
		t.Error("a failed export left a file")
	}
	for _, args := range [][]string{{}, {"nope"}, {"ls", "extra"}, {"ls", "-x"}, {"upload"}, {"download"}, {"rm"}, {"rm", "../x"}, {"share"}, {"share", someID},
		{"export-form"}, {"export-form", "x"}, {"login"}} {
		if c, _, e := cli(t, "", args...); c != 2 {
			t.Errorf("%v: %d %s", args, c, e)
		}
	}
	for _, args := range [][]string{{"help"}, {"-h"}, {"ls", "-h"}, {"share", "-h"}} {
		if c, _, e := cli(t, "", args...); c != 0 {
			t.Errorf("%v: %d %s", args, c, e)
		}
	}
}

func TestExportForm(t *testing.T) {
	fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/forms/"+someID+"/export" {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte("a,b\n"))
	})
	t.Chdir(t.TempDir())
	name := ok(t, "export-form", someID)
	if b, err := os.ReadFile(name); err != nil || string(b) != "a,b\n" || name != "form-"+someID+".csv" {
		t.Fatal(name, string(b), err)
	}
	if c, _, e := cli(t, "", "export-form", someID); c != 1 || !strings.Contains(e, "exists") {
		t.Fatal(c, e)
	}
	ok(t, "export-form", "-f", someID)
	if c, _, _ := cli(t, "", "export-form", "-o", filepath.Join("missing", "dir", "x"), someID); c != 1 {
		t.Fatal(c)
	}
}

func TestSavedLogin(t *testing.T) {
	c := fake(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"email":"ann@x.test"}`)) })
	t.Setenv("SXCLI_URL", "")
	if code, _, e := cli(t, "", "whoami"); code != 1 || !strings.Contains(e, "both") { // a lone token must not go to a saved address
		t.Fatal(code, e)
	}
	t.Setenv("SXCLI_TOKEN", "")
	dir := t.TempDir()
	p := filepath.Join(dir, "login.json")
	t.Setenv("SXCLI_CONFIG", p)
	if err := os.WriteFile(p, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, e := cli(t, "", "whoami"); code != 1 || !strings.Contains(e, "login.json") {
		t.Fatal(code, e)
	}
	t.Setenv("SXCLI_CONFIG", dir) // a directory: neither readable as a file nor replaceable
	if code, _, _ := cli(t, "", "whoami"); code != 1 {
		t.Fatal(code)
	}
	if code, _, _ := cli(t, "sxp_x\n", "login", c.base); code != 1 {
		t.Fatal(code)
	}
	if code, _, e := cli(t, "not-a-token\n", "login", c.base); code != 1 || !strings.Contains(e, "not an API token") {
		t.Fatal(code, e)
	}
	t.Setenv("SXCLI_CONFIG", p)
	if code, _, e := cli(t, "sxp_x", "login", c.base); code != 0 { // no newline at the end of input
		t.Fatal(code, e)
	}
	ok(t, "whoami")
}
