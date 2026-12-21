// Command sxcli uploads, downloads and shares files on a secure-exchange server from scripts, with a personal
// API token (Settings > API tokens).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
)

const usage = `sxcli works with files on a secure-exchange server.

  sxcli login https://files.example.com   save the address and an API token (asked for, or piped in)
  sxcli whoami                            show whose token this is
  sxcli ls [-json]                        list your files
  sxcli upload FILE...                    upload; prints one file id per line
  sxcli download [-o PATH] [-f] ID|NAME   download one file and check its SHA-256
  sxcli rm ID...                          delete files
  sxcli share -to A,B [options] ID|FILE...
                                          share files; a path to a local file is uploaded first
      -download          let recipients download (default: view only)
      -no-watermark      do not watermark
      -days N            lifetime (default 7)
      -views N           limit how often it can be opened
      -message TEXT      note for the recipients
      -wait DURATION     wait this long for new files to be ready (default 5m)
  sxcli shares [-json]                    list your shares
  sxcli revoke SHARE_ID...                revoke shares
  sxcli export-form [-o PATH] [-f] FORM_ID
                                          save a form's responses as CSV

SXCLI_URL and SXCLI_TOKEN override the saved login. The token needs the matching permissions.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// errUsage means the command line was wrong: exit 2.
var errUsage = errors.New("usage")

type app struct {
	in       io.Reader
	out, err io.Writer
}

func run(ctx context.Context, args []string, in io.Reader, out, errw io.Writer) int {
	a := &app{in, out, errw}
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(out, usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	cmds := map[string]func(context.Context, *client, []string) error{
		"whoami": a.whoami, "ls": a.ls, "upload": a.upload, "download": a.download, "rm": a.rm,
		"share": a.share, "shares": a.shares, "revoke": a.revoke, "export-form": a.exportForm,
	}
	err := func() error {
		if args[0] == "login" {
			return a.login(ctx, args[1:])
		}
		f, ok := cmds[args[0]]
		if !ok {
			return fmt.Errorf("%w: unknown command %q; see sxcli help", errUsage, args[0])
		}
		c, err := connect()
		if err != nil {
			return err
		}
		return f(ctx, c, args[1:])
	}()
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	}
	fmt.Fprintln(errw, "sxcli:", err)
	if errors.Is(err, errUsage) {
		return 2
	}
	return 1
}

type login struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

func configPath() (string, error) {
	if p := os.Getenv("SXCLI_CONFIG"); p != "" {
		return p, nil
	}
	d, err := os.UserConfigDir()
	return filepath.Join(d, "sxcli", "login.json"), err
}

func connect() (*client, error) {
	l := login{os.Getenv("SXCLI_URL"), os.Getenv("SXCLI_TOKEN")}
	if (l.URL == "") != (l.Token == "") {
		return nil, errors.New("set both SXCLI_URL and SXCLI_TOKEN, or neither") // never send a saved token to another address
	}
	if l.URL == "" {
		p, err := configPath()
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("not signed in; run sxcli login https://your-server")
		}
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &l); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	return newClient(l.URL, l.Token)
}

func (a *app) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("sxcli "+name, flag.ContinueOnError)
	fs.SetOutput(a.err)
	return fs
}

// parse reads flags and checks that between lo and hi arguments follow (hi < 0: any number).
func parse(fs *flag.FlagSet, args []string, lo, hi int, want string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %w", errUsage, err)
	}
	if n := fs.NArg(); n < lo || hi >= 0 && n > hi {
		return fmt.Errorf("%w: %s %s", errUsage, fs.Name(), want)
	}
	return nil
}

func (a *app) login(ctx context.Context, args []string) error {
	fs := a.flags("login")
	if err := parse(fs, args, 1, 1, "https://your-server"); err != nil {
		return err
	}
	fmt.Fprint(a.err, "API token (from Settings > API tokens): ")
	line, err := bufio.NewReader(a.in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	c, err := newClient(fs.Arg(0), strings.TrimSpace(line))
	if err != nil {
		return err
	}
	if err := a.whoami(ctx, c, nil); err != nil {
		return err
	}
	p, err := configPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(login{c.base, c.token})
	if err != nil {
		return err
	}
	// a fresh file each time: an existing one could have wider permissions
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return err
	}
	fmt.Fprintln(a.err, "saved in", p)
	return nil
}

func (a *app) whoami(ctx context.Context, c *client, _ []string) error {
	var me struct{ Email string }
	if err := c.call(ctx, "GET", "/api/me", nil, &me); err != nil {
		return err
	}
	fmt.Fprintln(a.out, clean(me.Email), "on", c.base)
	return nil
}

// clean keeps control characters in server-supplied text from driving the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r < 0xa0 {
			return '?'
		}
		return r
	}, s)
}

func (a *app) list(name string, args []string, get func() (any, error), table func(io.Writer, any)) error {
	fs := a.flags(name)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parse(fs, args, 0, 0, "[-json]"); err != nil {
		return err
	}
	v, err := get()
	if err != nil {
		return err
	}
	if *asJSON {
		e := json.NewEncoder(a.out)
		e.SetIndent("", "  ")
		return e.Encode(v)
	}
	w := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	table(w, v)
	return w.Flush()
}

func (a *app) ls(ctx context.Context, c *client, args []string) error {
	return a.list("ls", args, func() (any, error) { return c.files(ctx) }, func(w io.Writer, v any) {
		fmt.Fprintln(w, "ID\tSIZE\tCREATED\tNAME")
		for _, f := range v.([]fileInfo) {
			fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", f.ID, f.Size, f.CreatedAt, clean(f.Name))
		}
	})
}

type shareInfo struct {
	ID         string `json:"id"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at"`
	Revoked    bool   `json:"revoked"`
	Expired    bool   `json:"expired"`
	Files      int    `json:"file_count"`
	Recipients int    `json:"recipient_count"`
	Views      int    `json:"view_count"`
	MaxViews   *int   `json:"max_views"`
}

func (a *app) shares(ctx context.Context, c *client, args []string) error {
	return a.list("shares", args, func() (any, error) {
		var out []shareInfo
		return out, c.call(ctx, "GET", "/api/shares", nil, &out)
	}, func(w io.Writer, v any) {
		fmt.Fprintln(w, "ID\tSTATUS\tEXPIRES\tFILES\tRECIPIENTS\tVIEWS")
		for _, s := range v.([]shareInfo) {
			status := "active"
			if s.Revoked {
				status = "revoked"
			} else if s.Expired {
				status = "expired"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%d\n", s.ID, status, s.ExpiresAt, s.Files, s.Recipients, s.Views)
		}
	})
}

func (a *app) upload(ctx context.Context, c *client, args []string) error {
	fs := a.flags("upload")
	if err := parse(fs, args, 1, -1, "FILE..."); err != nil {
		return err
	}
	for _, p := range fs.Args() {
		id, err := c.upload(ctx, p)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		fmt.Fprintln(a.out, id)
	}
	return nil
}

func (a *app) download(ctx context.Context, c *client, args []string) error {
	fs := a.flags("download")
	out := fs.String("o", "", "write to this path")
	force := fs.Bool("f", false, "replace an existing file")
	if err := parse(fs, args, 1, 1, "[-o PATH] [-f] ID|NAME"); err != nil {
		return err
	}
	f, err := c.find(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	dst := *out
	if dst == "" {
		dst = safeName(f.Name)
	}
	if err := c.save(ctx, "/api/files/"+f.ID+"/content", dst, f.SHA256, *force); err != nil {
		return err
	}
	fmt.Fprintln(a.out, dst)
	return nil
}

func (a *app) exportForm(ctx context.Context, c *client, args []string) error {
	fs := a.flags("export-form")
	out := fs.String("o", "", "write to this path")
	force := fs.Bool("f", false, "replace an existing file")
	if err := parse(fs, args, 1, 1, "[-o PATH] [-f] FORM_ID"); err != nil {
		return err
	}
	id := fs.Arg(0)
	if !isID(id) {
		return fmt.Errorf("%w: %q is not a form id", errUsage, id)
	}
	dst := *out
	if dst == "" {
		dst = "form-" + id + ".csv"
	}
	if err := c.save(ctx, "/api/forms/"+id+"/export", dst, "", *force); err != nil {
		return err
	}
	fmt.Fprintln(a.out, dst)
	return nil
}

// isID reports whether s looks like one of the server's ids, so it can go into a path as it is.
func isID(s string) bool {
	return len(s) == 36 && strings.Trim(s, "0123456789abcdefABCDEF-") == ""
}

// each calls method on path(id) for every argument, all of which must be ids.
func (a *app) each(ctx context.Context, c *client, name string, args []string, method, before, after string) error {
	fs := a.flags(name)
	if err := parse(fs, args, 1, -1, "ID..."); err != nil {
		return err
	}
	for _, id := range fs.Args() {
		if !isID(id) {
			return fmt.Errorf("%w: %q is not an id", errUsage, id)
		}
	}
	for _, id := range fs.Args() {
		if err := c.call(ctx, method, before+id+after, nil, nil); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
	}
	return nil
}

func (a *app) rm(ctx context.Context, c *client, args []string) error {
	return a.each(ctx, c, "rm", args, "DELETE", "/api/files/", "")
}

func (a *app) revoke(ctx context.Context, c *client, args []string) error {
	return a.each(ctx, c, "revoke", args, "POST", "/api/shares/", "/revoke")
}

func (a *app) share(ctx context.Context, c *client, args []string) error {
	fs := a.flags("share")
	to := fs.String("to", "", "recipient addresses, comma-separated")
	download := fs.Bool("download", false, "let recipients download")
	plain := fs.Bool("no-watermark", false, "do not watermark")
	days := fs.Int("days", 7, "lifetime in days")
	views := fs.Int("views", 0, "limit how often it can be opened (0 = no limit)")
	message := fs.String("message", "", "note for the recipients")
	wait := fs.Duration("wait", 5*time.Minute, "how long to wait for new files to be ready")
	if err := parse(fs, args, 1, -1, "-to A,B [options] ID|FILE..."); err != nil {
		return err
	}
	var emails []string
	for _, e := range strings.Split(*to, ",") {
		if e = strings.TrimSpace(e); e != "" {
			emails = append(emails, e)
		}
	}
	if len(emails) == 0 {
		return fmt.Errorf("%w: sxcli share needs -to", errUsage)
	}
	ids := make([]string, fs.NArg())
	for i, ref := range fs.Args() {
		if isID(ref) {
			ids[i] = ref
			continue
		}
		id, err := c.upload(ctx, ref)
		if err != nil {
			return fmt.Errorf("%s: %w", ref, err)
		}
		fmt.Fprintln(a.err, "uploaded", ref, "as", id)
		ids[i] = id
	}
	body := map[string]any{"file_ids": ids, "emails": emails, "allow_download": *download, "watermark": !*plain,
		"expires_at": time.Now().Add(time.Duration(*days) * 24 * time.Hour).UTC().Format(time.RFC3339), "message": *message}
	if *views > 0 {
		body["max_views"] = *views
	}
	deadline := time.Now().Add(*wait)
	for {
		var out struct{ ID string }
		err := c.call(ctx, "POST", "/api/shares", body, &out)
		if err == nil {
			fmt.Fprintln(a.out, out.ID)
			return nil
		}
		// a view-only share needs its previews, which a fresh upload does not have yet
		var ae *apiError
		if !errors.As(err, &ae) || ae.Detail != "preview_pending" || time.Now().Add(pollEvery).After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollEvery):
		}
	}
}

var pollEvery = 2 * time.Second // a var for tests
