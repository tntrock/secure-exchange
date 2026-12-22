package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/account"
	"github.com/tntrock/secure-exchange/internal/alert"
	"github.com/tntrock/secure-exchange/internal/apitoken"
	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/blob"
	"github.com/tntrock/secure-exchange/internal/config"
	"github.com/tntrock/secure-exchange/internal/db"
	"github.com/tntrock/secure-exchange/internal/forms"
	"github.com/tntrock/secure-exchange/internal/httpapi"
	"github.com/tntrock/secure-exchange/internal/intake"
	"github.com/tntrock/secure-exchange/internal/ldapauth"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/oidcauth"
	"github.com/tntrock/secure-exchange/internal/preview"
	"github.com/tntrock/secure-exchange/internal/purge"
	"github.com/tntrock/secure-exchange/internal/report"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/scan"
	"github.com/tntrock/secure-exchange/internal/share"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
	"github.com/tntrock/secure-exchange/internal/syslogfwd"
	"github.com/tntrock/secure-exchange/internal/upload"
	"github.com/tntrock/secure-exchange/internal/vendor"
	"github.com/tntrock/secure-exchange/internal/webhook"
	"github.com/tntrock/secure-exchange/internal/workspace"
)

// version is set at build time: -ldflags "-X main.version=1.0.0".
var version = "dev"

func main() {
	slog.Info("secure-exchange", "version", version)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// run dispatches a subcommand and returns the process exit code.
func run(ctx context.Context, args []string) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	cmds := map[string]func(context.Context) error{"serve": serve, "rotate-keys": rotateKeys, "worker": worker, "webhook-test": webhookTest}
	f, ok := cmds[cmd]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		return 2
	}
	if err := f(ctx); err != nil {
		slog.Error("fatal", "err", err)
		return 1
	}
	return 0
}

func serve(ctx context.Context) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	keys, err := sxcrypto.ParseKeyring(cfg.MasterKeys, cfg.ActiveKeyID)
	if err != nil {
		return fmt.Errorf("master keys: %w", err)
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	auditLog := audit.New(pool, keys)
	auditLog.AnchorFile = filepath.Join(cfg.StagingDir, "audit-anchor.json")
	if err := auditLog.Init(ctx); err != nil { // before the worker may log in: its role cannot create the key
		return err
	}
	if cfg.WorkerDBPassword != "" {
		if err := db.GrantWorker(ctx, pool, cfg.WorkerDBPassword); err != nil {
			return err
		}
	}
	users := auth.NewUsers(pool, keys)
	if err := users.EnsureInitialAdmin(ctx, cfg.InitAdminEmail, cfg.InitAdminPassword); err != nil {
		return fmt.Errorf("initial admin: %w", err)
	}
	store, err := blob.New(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StagingDir, 0o700); err != nil {
		return fmt.Errorf("staging dir: %w", err)
	}
	go func() {
		if n, err := preview.Backfill(ctx, pool, store, keys, cfg.Preview); err != nil {
			slog.Error("preview backfill", "err", err)
		} else {
			slog.Info("preview backfill", "files", n)
		}
	}()
	outbox := mail.NewOutbox(pool, keys, mail.NewSMTP(cfg.SMTP))
	go outbox.Run(ctx)
	go upload.RunJanitor(ctx, pool, store, cfg.StagingDir, 24*time.Hour)
	go purge.Run(ctx, pool, slog.Default(), time.Hour)
	sessions := auth.NewSessions(pool)
	siteRules := rules.New(pool, cfg.MaxFileSize)
	if err := siteRules.Seed(ctx, cfg.ShareMaxDays); err != nil {
		return fmt.Errorf("seed rules: %w", err)
	}
	go siteRules.RunRetention(ctx, store, auditLog, time.Hour)
	formsSvc := forms.NewService(pool, outbox, keys, cfg.BaseURL, siteRules, store)
	go formsSvc.RunMaintenance(ctx, auditLog, time.Hour)
	if cfg.Syslog.Addr != "" {
		host, _ := os.Hostname()
		go (&syslogfwd.Forwarder{Pool: pool, Cfg: cfg.Syslog, Host: host}).Run(ctx)
	}
	if cfg.Webhook.URL != "" {
		go newWebhook(cfg, pool).Run(ctx)
	}
	var dir httpapi.Directory // stays a nil interface when LDAP is off
	if cfg.LDAP.URL != "" {
		if cfg.LDAP.TLSInsecure {
			slog.Warn("SX_LDAP_TLS_INSECURE is on: LDAP server certificates are not verified")
		}
		d, err := ldapauth.New(cfg.LDAP)
		if err != nil {
			return fmt.Errorf("ldap: %w", err)
		}
		dir = d
	}
	var oidcp httpapi.OIDCProvider // stays a nil interface when OIDC is off
	if cfg.OIDC.Issuer != "" {
		p, err := oidcauth.New(cfg.OIDC, strings.TrimRight(cfg.BaseURL, "/")+"/api/auth/oidc/callback")
		if err != nil {
			return fmt.Errorf("oidc: %w", err)
		}
		oidcp = p
	}
	alerts := alert.New(pool, outbox, siteRules, auditLog, strings.TrimRight(cfg.BaseURL, "/"))
	go alerts.Run(ctx, time.Minute)
	go auditLog.RunAnchor(ctx, time.Minute, alerts.AuditLost)
	reports := report.New(pool, outbox, siteRules, strings.TrimRight(cfg.BaseURL, "/"))
	go reports.Run(ctx, time.Hour)
	spaces := workspace.New(pool, outbox, siteRules, strings.TrimRight(cfg.BaseURL, "/"))
	go spaces.Run(ctx, time.Hour)
	var outlookURL string
	if cfg.OutlookAddIn {
		outlookURL = strings.TrimRight(cfg.BaseURL, "/")
	}
	handler := httpapi.NewServer(httpapi.Deps{
		OutlookURL: outlookURL,
		LDAP:       dir, Version: version,
		OIDC: oidcp, OIDCLabel: cfg.OIDC.ButtonText,
		Users: users, Sessions: sessions, Audit: auditLog,
		Pool: pool, Keys: keys, Store: store, Shares: share.NewService(pool, outbox, keys, cfg.BaseURL, siteRules),
		Alerts:         alerts,
		Reports:        reports,
		Tokens:         apitoken.New(pool, outbox, siteRules, strings.TrimRight(cfg.BaseURL, "/")),
		Requests:       intake.NewService(pool, outbox, keys, cfg.BaseURL, siteRules),
		Forms:          formsSvc,
		Vendors:        vendor.NewService(pool, users, sessions, outbox, cfg.BaseURL, cfg.VendorCreation, siteRules),
		Accounts:       account.New(pool, users, sessions, outbox, siteRules, cfg.BaseURL),
		Workspaces:     spaces,
		Rules:          siteRules,
		SyslogEnabled:  cfg.Syslog.Addr != "",
		TrustedProxies: cfg.TrustedProxies, SessionTTL: cfg.SessionTTL, CodeDelay: 300 * time.Millisecond,
		FontFile: cfg.FontFile, Mark: cfg.Mark,
		Uploads: upload.NewHandler(pool, keys, store, auditLog, cfg.StagingDir, cfg.MaxFileSize, cfg.TrustedProxies, cfg.Preview, siteRules, formsSvc),
	})
	srv := &http.Server{Addr: cfg.Listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("listening", "addr", cfg.Listen)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	// ctx is already canceled here; shutdown needs its own deadline
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) { //nolint:contextcheck // see above
		return err
	}
	return nil
}

func newWebhook(cfg *config.Config, pool *pgxpool.Pool) *webhook.Sender {
	return &webhook.Sender{Pool: pool, Cfg: cfg.Webhook, BaseURL: strings.TrimRight(cfg.BaseURL, "/")}
}

// webhookTest sends one made-up event with the settings of the running container.
func webhookTest(ctx context.Context) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	if cfg.Webhook.URL == "" {
		return errors.New("SX_WEBHOOK_URL is not set")
	}
	if err := newWebhook(cfg, nil).Test(ctx); err != nil {
		return err
	}
	slog.Info("webhook: test notification accepted by the target")
	return nil
}

// worker drains the preview render queue. SX_WORKER_TMP must already exist (a tmpfs
// mount): it is never created here, so plaintext cannot land on a real disk by accident.
func worker(ctx context.Context) error {
	cfg, err := config.LoadWorker(os.Getenv)
	if err != nil {
		return err
	}
	keys, err := sxcrypto.ParseKeyring(cfg.MasterKeys, cfg.ActiveKeyID)
	if err != nil {
		return fmt.Errorf("master keys: %w", err)
	}
	// non-dumpable: sandboxed children run as this uid and must not read /proc/<pid>/environ (keys)
	if err := preview.NoDump(); err != nil {
		return fmt.Errorf("prctl PR_SET_DUMPABLE: %w", err)
	}
	if cfg.WorkerTmp, err = filepath.Abs(cfg.WorkerTmp); err != nil {
		return fmt.Errorf("SX_WORKER_TMP: %w", err)
	}
	if fi, err := os.Stat(cfg.WorkerTmp); err != nil || !fi.IsDir() {
		return fmt.Errorf("SX_WORKER_TMP %q must be an existing directory (tmpfs)", cfg.WorkerTmp)
	}
	if os.Getenv("SX_WORKER_ALLOW_NON_TMPFS") != "1" {
		if err := preview.CheckTmpfs(cfg.WorkerTmp); err != nil {
			return fmt.Errorf("SX_WORKER_TMP: %w (set SX_WORKER_ALLOW_NON_TMPFS=1 only for development)", err)
		}
	}
	pool, err := db.OpenWorker(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	store, err := blob.New(cfg)
	if err != nil {
		return err
	}
	go (&scan.Worker{Pool: pool, Store: store, Keys: keys, Outbox: mail.NewOutbox(pool, keys, nil), Audit: audit.New(pool, keys),
		Cfg: cfg.Scan, BaseURL: cfg.BaseURL}).Run(ctx)
	slog.Info("preview worker started", "tmp", cfg.WorkerTmp)
	(&preview.Worker{Pool: pool, Store: store, Keys: keys, Cfg: cfg.Preview, Sandbox: preview.Sandbox{Root: cfg.WorkerTmp}}).Run(ctx)
	return nil
}

// rotateKeys re-wraps/re-seals all stored secrets under the active master key.
func rotateKeys(ctx context.Context) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	keys, err := sxcrypto.ParseKeyring(cfg.MasterKeys, cfg.ActiveKeyID)
	if err != nil {
		return fmt.Errorf("master keys: %w", err)
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	n, err := sxcrypto.RotateAll(ctx, pool, keys)
	if err != nil {
		return err
	}
	if err := audit.New(pool, keys).Append(ctx, audit.Event{
		ActorType: "system", ActorID: "rotate-keys", Action: audit.ActKeyRotate,
		TargetType: "keyring", TargetID: fmt.Sprint(keys.ActiveID()), Result: "ok",
		Detail: map[string]any{"count": n, "active_key_id": keys.ActiveID()},
	}); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	fmt.Printf("rotated %d values to key %d\n", n, keys.ActiveID())
	return nil
}
