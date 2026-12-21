package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// client talks to one secure-exchange server with an API token.
type client struct {
	base, token string
	http        *http.Client
	retryWait   time.Duration // first wait before resuming a broken upload; doubles each time
}

// newClient refuses anything but https, except to this very machine: the token must not cross a network in clear.
func newClient(base, token string) (*client, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return nil, fmt.Errorf("%q is not a server address like https://files.example.com", base)
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("refusing to send the token over plain http; use the https address")
	}
	if !strings.HasPrefix(token, "sxp_") || strings.ContainsAny(token, " \r\n\t") {
		return nil, errors.New("that is not an API token (it starts with sxp_); create one under Settings > API tokens")
	}
	// a redirect would mean a wrong address; following it could hand the token to another host
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &client{base: u.Scheme + "://" + u.Host, token: token, http: hc, retryWait: time.Second}, nil
}

// apiError is a non-2xx answer.
type apiError struct {
	Status             int
	Code, Field, Scope string
	Detail             string // the validation code for Field
}

func (e *apiError) Error() string {
	switch {
	case e.Status == http.StatusUnauthorized:
		return "the server refused the token: it may be mistyped, expired or deleted, or the administrator may have turned tokens off"
	case e.Code == "missing_scope":
		return "this token lacks the permission " + e.Scope
	case e.Field != "":
		return fmt.Sprintf("the server refused %s: %s", e.Field, e.Detail)
	case e.Code != "":
		return fmt.Sprintf("the server answered %d: %s", e.Status, e.Code)
	}
	return fmt.Sprintf("the server answered %d", e.Status)
}

func readError(resp *http.Response) error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var j struct{ Error, Field, Code, Scope string }
	e := &apiError{Status: resp.StatusCode}
	if json.Unmarshal(b, &j) == nil {
		e.Code, e.Field, e.Detail, e.Scope = j.Error, j.Field, j.Code, j.Scope
	} else if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") { // upload refusals
		e.Code = strings.TrimSpace(string(b))
	}
	return e
}

func (c *client) request(ctx context.Context, method, path string, body io.Reader, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "sxcli")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		return nil, readError(resp)
	}
	return resp, nil
}

// call sends in as JSON (when not nil) and decodes the answer into out (when not nil).
func (c *client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	hdr := map[string]string{}
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body, hdr["Content-Type"] = bytes.NewReader(b), "application/json"
	}
	resp, err := c.request(ctx, method, path, body, hdr)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

type fileInfo struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
	CreatedAt     string `json:"created_at"`
	PreviewStatus string `json:"preview_status"`
	ScanStatus    string `json:"scan_status"`
}

func (c *client) files(ctx context.Context) ([]fileInfo, error) {
	var out []fileInfo
	return out, c.call(ctx, "GET", "/api/files", nil, &out)
}

// find resolves an id or an exact name; a name several files share must be given as an id.
func (c *client) find(ctx context.Context, ref string) (*fileInfo, error) {
	list, err := c.files(ctx)
	if err != nil {
		return nil, err
	}
	var hit []fileInfo
	for _, f := range list {
		if f.ID == ref {
			return &f, nil
		}
		if f.Name == ref {
			hit = append(hit, f)
		}
	}
	switch len(hit) {
	case 0:
		return nil, fmt.Errorf("no file %q", ref)
	case 1:
		return &hit[0], nil
	}
	return nil, fmt.Errorf("%d files are named %q: use the id from sxcli ls", len(hit), ref)
}

const uploadTries = 6

// upload sends the file at path (tus), picking up where it stopped when the connection breaks.
func (c *client) upload(ctx context.Context, path string) (id string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	size := fi.Size()
	tus := map[string]string{"Tus-Resumable": "1.0.0", "Upload-Length": strconv.FormatInt(size, 10),
		"Upload-Metadata": "filename " + base64.StdEncoding.EncodeToString([]byte(filepath.Base(path)))}
	resp, err := c.request(ctx, "POST", "/api/uploads/", nil, tus)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/api/uploads/") {
		return "", errors.New("unexpected upload address from the server")
	}
	if id := resp.Header.Get("X-SX-File-ID"); id != "" { // empty file: done already
		return id, nil
	}
	wait, offset := c.retryWait, int64(0)
	for try := 1; ; try++ {
		id, err := c.patch(ctx, loc, f, offset, size)
		if err == nil && id != "" {
			return id, nil
		}
		var ae *apiError
		if errors.As(err, &ae) && ae.Status < 500 && ae.Status != http.StatusConflict { // 409: the broken request still holds the lock
			return "", err
		}
		if err == nil {
			err = errors.New("the server kept only part of the file")
		}
		if try == uploadTries {
			return "", fmt.Errorf("upload failed after %d tries: %w", try, err)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(wait):
		}
		wait *= 2
		resp, herr := c.request(ctx, "HEAD", loc, nil, map[string]string{"Tus-Resumable": "1.0.0"})
		if herr != nil {
			if errors.As(herr, &ae) && ae.Status < 500 {
				return "", herr
			}
			continue // still unreachable: the old offset gets corrected by a 409 and the next HEAD
		}
		resp.Body.Close()
		if id := resp.Header.Get("X-SX-File-ID"); id != "" { // it had arrived; only the answer was lost
			return id, nil
		}
		now, perr := strconv.ParseInt(resp.Header.Get("Upload-Offset"), 10, 64)
		if perr != nil || now < 0 || now > size {
			return "", errors.New("unexpected upload offset from the server")
		}
		if now > offset {
			try, wait = 0, c.retryWait // progress: start counting again
		}
		offset = now
	}
}

func (c *client) patch(ctx context.Context, loc string, f io.ReaderAt, offset, size int64) (string, error) {
	resp, err := c.request(ctx, "PATCH", loc, io.NewSectionReader(f, offset, size-offset), map[string]string{
		"Tus-Resumable": "1.0.0", "Upload-Offset": strconv.FormatInt(offset, 10), "Content-Type": "application/offset+octet-stream"})
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	return resp.Header.Get("X-SX-File-ID"), nil
}

// safeName makes a server-supplied file name usable as a plain name in the current directory on any system.
func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, s)
	if s = strings.TrimRight(s, ". "); s == "" { // "", ".", ".." and names Windows would silently change
		return "download"
	}
	return s
}

// save streams a GET into dst through a temporary file next to it, so dst is only ever complete. wantSum, when
// set, must match the content's SHA-256.
func (c *client) save(ctx context.Context, path, dst, wantSum string, force bool) error {
	if _, err := os.Lstat(dst); err == nil && !force {
		return fmt.Errorf("%s exists; use -f to replace it or -o for another name", dst)
	}
	resp, err := c.request(ctx, "GET", path, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".sxcli-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), resp.Body)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); wantSum != "" && got != wantSum {
		return fmt.Errorf("the downloaded content does not match its SHA-256 (got %s, want %s)", got, wantSum)
	}
	return os.Rename(tmp.Name(), dst)
}
