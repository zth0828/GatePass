package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	qrcode "github.com/skip2/go-qrcode"
	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/audit"
	"github.com/zth0828/gatepass/internal/auth"
	"github.com/zth0828/gatepass/internal/config"
	"github.com/zth0828/gatepass/internal/helper"
	"github.com/zth0828/gatepass/internal/ipc"
	"github.com/zth0828/gatepass/internal/mcp"
	"github.com/zth0828/gatepass/internal/secdesk"
	"github.com/zth0828/gatepass/internal/tlsutil"
	"github.com/zth0828/gatepass/internal/web"
)

var (
	// Overridable via -ldflags "-X main.version=... -X main.commit=... -X main.buildDate=..."
	version   = "0.4.0"
	commit    = "none"
	buildDate = "unknown"
)

func formatVersion(v, c, d, goos, goarch string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		v = "0.4.0"
	}
	base := fmt.Sprintf("gatepass %s (%s/%s)", v, goos, goarch)
	var meta []string
	if c = strings.TrimSpace(c); c != "" && c != "none" {
		meta = append(meta, "commit="+c)
	}
	if d = strings.TrimSpace(d); d != "" && d != "unknown" {
		meta = append(meta, "date="+d)
	}
	if len(meta) > 0 {
		return base + " [" + strings.Join(meta, ", ") + "]"
	}
	return base
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "mcp":
		err = runMCP(os.Args[2:])
	case "wait":
		exitCode, waitErr := runWait(os.Args[2:])
		if waitErr != nil {
			fmt.Fprintf(os.Stderr, "gatepass wait error: %v\n", waitErr)
		}
		if exitCode != 0 {
			os.Exit(exitCode)
		}
		return
	case "enroll":
		err = runEnroll(os.Args[2:])
	case "helper":
		err = runHelper(os.Args[2:])
	case "secdesk-service":
		err = runSecDeskService(os.Args[2:])
	case "secdesk-agent":
		err = secdesk.RunAgent()
	case "secdesk-install":
		err = secdesk.Install()
	case "secdesk-uninstall":
		err = secdesk.Uninstall()
	case "audit-verify":
		err = runAuditVerify()
	case "version", "--version", "-v":
		fmt.Println(formatVersion(version, commit, buildDate, runtime.GOOS, runtime.GOARCH))
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatepass %s error: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `GatePass %s — Zero-Background Phone Fingerprint (WebAuthn) Approval Gateway & Privileged MCP Server

Usage:
  gatepass serve [flags]            Start Phone Approval HTTPS server + local IPC (supports --idle-timeout)
  gatepass mcp                      Run MCP stdio JSON-RPC 2.0 server (0-process read-only, auto-spawns serve on demand)
  gatepass wait <id> [--timeout 5m] Event-driven zero-polling wait for approval request settlement
  gatepass enroll [--root] [flags]  Generate a 5-min Passkey enrollment link + QR (--root writes system credentials.json)
  gatepass helper [flags]           macOS/Unix on-demand privileged allowlist/ad-hoc helper
  gatepass secdesk-service [flags]  Windows LocalSystem secure-desktop (UAC) service
  gatepass secdesk-agent            Windows console-session SYSTEM agent (spawned by service)
  gatepass secdesk-install          Install & start GatePassSecDesk Windows service (Admin)
  gatepass secdesk-uninstall        Stop & remove GatePassSecDesk Windows service (Admin)
  gatepass audit-verify             Verify tamper-evident JSONL audit log hash chain
  gatepass version                  Print version
`, version)
}

type tlsFlags struct {
	mode     string
	devLocal bool
	tsServe  bool
	bindHost string
	port     int
	certFile string
	keyFile  string
	rpID     string
	rpOrigin string
}

func bindTLSFlags(fs *flag.FlagSet) *tlsFlags {
	tf := &tlsFlags{}
	fs.StringVar(&tf.mode, "tls-mode", "", "TLS mode: tailscale-cert (default), tailscale-serve, custom-tls, dev-local")
	fs.BoolVar(&tf.devLocal, "dev-local", false, "Shorthand for --tls-mode dev-local (http://localhost:<port> for local WebAuthn testing)")
	fs.BoolVar(&tf.tsServe, "behind-tailscale-serve", false, "Shorthand for --tls-mode tailscale-serve (binds 127.0.0.1 behind `tailscale serve`)")
	fs.StringVar(&tf.bindHost, "bind", "", "Bind IP (Tailscale IP or 127.0.0.1; 0.0.0.0 is strictly forbidden)")
	fs.IntVar(&tf.port, "port", config.DefaultPort, "Listen port")
	fs.StringVar(&tf.certFile, "tls-cert", "", "Path to custom TLS certificate PEM")
	fs.StringVar(&tf.keyFile, "tls-key", "", "Path to custom TLS private key PEM")
	fs.StringVar(&tf.rpID, "rp-id", "", "Optional WebAuthn Relying Party ID override")
	fs.StringVar(&tf.rpOrigin, "rp-origin", "", "Optional WebAuthn Relying Party Origin override")
	return tf
}

func (tf *tlsFlags) resolve(ctx context.Context, certsDir string) (*tlsutil.EndpointConfig, error) {
	mode := tlsutil.TLSMode(strings.TrimSpace(tf.mode))
	if mode == "" {
		switch {
		case tf.devLocal:
			mode = tlsutil.ModeDevLocal
		case tf.tsServe:
			mode = tlsutil.ModeTailscaleServe
		case tf.certFile != "" || tf.keyFile != "":
			mode = tlsutil.ModeCustomTLS
		default:
			mode = tlsutil.ModeTailscaleCert
		}
	}
	return tlsutil.ResolveEndpoint(ctx, tlsutil.Options{
		Mode:     mode,
		BindHost: tf.bindHost,
		Port:     tf.port,
		CertFile: tf.certFile,
		KeyFile:  tf.keyFile,
		CertsDir: certsDir,
		RPID:     tf.rpID,
		RPOrigin: tf.rpOrigin,
	})
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	tf := bindTLSFlags(fs)
	actionsFlag := fs.String("actions", "", "Path to actions.yaml allowlist")
	ttlFlag := fs.Duration("ttl", time.Duration(config.DefaultRequestTTL)*time.Second, "Approval request TTL")
	idleTimeoutFlag := fs.Duration("idle-timeout", 0, "Auto-exit gracefully after being idle with no active requests (0 disables auto-exit)")
	postDecisionGraceFlag := fs.Duration("post-decision-grace", 30*time.Second, "Grace window after all requests settle so phone UI can fetch receipt before idle exit")
	if err := fs.Parse(args); err != nil {
		return err
	}

	paths, err := config.DefaultPaths()
	if err != nil {
		return err
	}
	if err := paths.EnsureDirs(); err != nil {
		return err
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(sigCtx)
	defer cancel()

	ep, err := tf.resolve(ctx, paths.CertsDir())
	if err != nil {
		return err
	}

	actionsPath := config.ResolveActionsFile(*actionsFlag, paths)
	var actionsCfg *config.ActionsConfig
	if actionsPath != "" {
		actionsCfg, err = config.LoadActions(actionsPath)
		if err != nil {
			return fmt.Errorf("load actions config %s: %w", actionsPath, err)
		}
	} else {
		log.Printf("warning: no actions.yaml found (checked %s and %s); allow_adhoc and allow_add_action default to false", config.SystemActionsFile(), paths.ActionsFile())
		actionsCfg = &config.ActionsConfig{Version: 1, AllowAdhoc: false, AllowAddAction: false}
	}

	credStore, err := auth.NewStore(paths.CredentialsFile())
	if err != nil {
		return err
	}
	authSvc, err := auth.NewService(auth.Config{
		RPID:          ep.RPID,
		RPDisplayName: "GatePass",
		RPOrigins:     []string{ep.RPOrigin},
	}, credStore)
	if err != nil {
		return err
	}
	auditLog, err := audit.NewLogger(paths.AuditLogFile())
	if err != nil {
		return err
	}
	mgr := approval.NewManager(*ttlFlag)
	mgr.StartReaper(ctx, time.Second)

	gatewayMode := "persistent"
	var idleTracker *web.IdleTracker
	if *idleTimeoutFlag > 0 {
		gatewayMode = "on-demand"
		idleTracker = web.NewIdleTracker(
			*idleTimeoutFlag,
			*postDecisionGraceFlag,
			func() int {
				return mgr.ActiveCount() + authSvc.ActiveEnrollCount()
			},
			func() {
				log.Printf("GatePass idle auto-exit triggered (idle=%s, grace=%s); shutting down cleanly", *idleTimeoutFlag, *postDecisionGraceFlag)
				cancel()
			},
		)
	}

	execImpl := helper.NewDefaultExecutor(actionsPath, actionsCfg)
	gw, err := web.NewGateway(web.GatewayConfig{
		PublicBaseURL: ep.PublicBaseURL,
		TLSMode:       string(ep.Mode),
		GatewayMode:   gatewayMode,
		RPID:          ep.RPID,
		ActionsPath:   actionsPath,
		Actions:       actionsCfg,
		Auth:          authSvc,
		Approvals:     mgr,
		Executor:      execImpl,
		Audit:         auditLog,
		Idle:          idleTracker,
	})
	if err != nil {
		return err
	}

	// Start Phone Approval HTTP/HTTPS Server FIRST so that once ipc.sock appears,
	// both IPC and HTTPS /healthz are immediately ready for on-demand callers.
	ln, err := net.Listen("tcp", ep.BindAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", ep.BindAddr, err)
	}
	if ep.TLSConfig != nil {
		ln = tls.NewListener(ln, ep.TLSConfig)
	}
	pubSrv := &http.Server{
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := pubSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	// Start local MCP IPC (read/submit/wait ONLY)
	mcpEP, err := ipc.ListenMCP(paths)
	if err != nil {
		_ = pubSrv.Close()
		return fmt.Errorf("start MCP IPC: %w", err)
	}
	defer func() {
		mcpEP.Cleanup()
		_ = os.Remove(paths.ServeLockPath())
	}()
	mcpHTTPSrv := &http.Server{Handler: ipc.NewMCPHTTPHandler(mcpEP.Token, gw)}
	go func() {
		if err := mcpHTTPSrv.Serve(mcpEP.Listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("mcp ipc error: %v", err)
		}
	}()

	// Start separate Admin IPC (for `gatepass enroll` CLI ONLY)
	adminEP, err := ipc.ListenAdmin(paths)
	if err != nil {
		_ = mcpHTTPSrv.Close()
		_ = pubSrv.Close()
		return fmt.Errorf("start Admin IPC: %w", err)
	}
	defer adminEP.Cleanup()
	adminHTTPSrv := &http.Server{Handler: ipc.NewAdminHTTPHandler(adminEP.Token, gw)}
	go func() {
		if err := adminHTTPSrv.Serve(adminEP.Listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("admin ipc error: %v", err)
		}
	}()

	if idleTracker != nil {
		idleTracker.Start()
		defer idleTracker.Stop()
	}

	log.Printf("GatePass %s listening on %s (mode=%s, gateway=%s, idle=%s, grace=%s)", version, ep.BindAddr, ep.Mode, gatewayMode, *idleTimeoutFlag, *postDecisionGraceFlag)
	log.Printf("Phone Approval Base URL: %s (RPID=%s, passkeys=%d)", ep.PublicBaseURL, ep.RPID, credStore.Count())
	if credStore.Count() == 0 {
		log.Printf("No passkeys enrolled yet. Run `gatepass enroll` in another terminal to register your phone fingerprint.")
	}
	if ep.Mode == tlsutil.ModeTailscaleServe {
		log.Printf("Ensure Tailscale Serve is forwarding HTTPS: tailscale serve --bg https / http://%s", ep.BindAddr)
	}

	select {
	case <-ctx.Done():
		log.Printf("shutting down GatePass...")
		shCtx, shCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shCancel()
		_ = pubSrv.Shutdown(shCtx)
		_ = mcpHTTPSrv.Shutdown(shCtx)
		_ = adminHTTPSrv.Shutdown(shCtx)
		_ = gw.WaitCallbacks(shCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func runMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths, err := config.DefaultPaths()
	if err != nil {
		return err
	}
	backend := mcp.NewOnDemandBackend(paths, ipc.LaunchOptions{})
	srv := mcp.NewServer(backend)
	return srv.ServeStdio(context.Background(), os.Stdin, os.Stdout)
}

func runWait(args []string) (int, error) {
	// Support both `gatepass wait <request_id> --timeout 5m` and `gatepass wait --timeout 5m <request_id>`.
	var timeout time.Duration = 5 * time.Minute
	var reqID string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			fmt.Fprintln(os.Stderr, "Usage: gatepass wait <request_id> [--timeout 5m]")
			return 0, nil
		case a == "--timeout" || a == "-timeout":
			if i+1 >= len(args) {
				return 2, errors.New("--timeout requires a duration argument")
			}
			i++
			d, err := time.ParseDuration(args[i])
			if err != nil {
				return 2, fmt.Errorf("invalid --timeout %q: %w", args[i], err)
			}
			timeout = d
		case strings.HasPrefix(a, "--timeout="):
			raw := strings.TrimPrefix(a, "--timeout=")
			d, err := time.ParseDuration(raw)
			if err != nil {
				return 2, fmt.Errorf("invalid --timeout %q: %w", raw, err)
			}
			timeout = d
		case strings.HasPrefix(a, "-"):
			return 2, fmt.Errorf("unknown flag %q", a)
		default:
			if reqID != "" {
				return 2, fmt.Errorf("unexpected extra argument %q", a)
			}
			reqID = a
		}
	}
	if reqID == "" {
		return 2, errors.New("usage: gatepass wait <request_id> [--timeout 5m]")
	}

	paths, err := config.DefaultPaths()
	if err != nil {
		return 1, err
	}
	client, err := ipc.DialMCP(paths)
	if err != nil {
		return 1, err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	resp, err := client.WaitRequest(ctx, reqID, timeout)
	if err != nil {
		return 1, err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(resp)

	if resp.Status == approval.StatusCompleted {
		return 0, nil
	}
	return 1, nil
}

func runEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	tf := bindTLSFlags(fs)
	ttlFlag := fs.Duration("ttl", time.Duration(config.DefaultEnrollTTL)*time.Second, "Enrollment token TTL")
	standalone := fs.Bool("standalone", false, "Start an ephemeral enrollment server instead of using `gatepass serve`")
	rootMode := fs.Bool("root", false, "Enroll passkey into root/SYSTEM-owned system credentials.json with authoritative rp_id and rp_origins")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths, err := config.DefaultPaths()
	if err != nil {
		return err
	}
	if err := paths.EnsureDirs(); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *rootMode {
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			return errors.New("--root requires root privileges; run: sudo gatepass enroll --root")
		}
	}

	// Try running or on-demand `gatepass serve` via separate Admin IPC first (unless --root, --standalone, or custom TLS flags set).
	hasCustomTLSFlag := tf.mode != "" || tf.devLocal || tf.tsServe || tf.bindHost != "" || tf.certFile != "" || tf.keyFile != "" || tf.port != config.DefaultPort
	if !*rootMode && !*standalone {
		if adminClient, err := ipc.DialAdmin(paths); err == nil {
			if resp, err := adminClient.CreateEnrollToken(ctx, *ttlFlag); err == nil {
				printEnrollBanner(resp.EnrollURL, resp.ExpiresAt)
				return nil
			}
		} else if !hasCustomTLSFlag {
			if _, err := ipc.EnsureRunning(ctx, paths, ipc.LaunchOptions{}); err == nil {
				if adminClient, err := ipc.DialAdmin(paths); err == nil {
					if resp, err := adminClient.CreateEnrollToken(ctx, *ttlFlag); err == nil {
						printEnrollBanner(resp.EnrollURL, resp.ExpiresAt)
						return nil
					}
				}
			}
		}
	}

	// Fallback (and required path for --root): start ephemeral enrollment server until one passkey registers or TTL elapses.
	certsDir := paths.CertsDir()
	credsPath := paths.CredentialsFile()
	if *rootMode {
		credsPath = config.SystemCredentialsFile()
		sysDir := filepath.Dir(credsPath)
		if err := os.MkdirAll(sysDir, 0o755); err != nil {
			return fmt.Errorf("create system config dir %s: %w", sysDir, err)
		}
		certsDir = filepath.Join(sysDir, "certs")
		if err := os.MkdirAll(certsDir, 0o700); err != nil {
			return fmt.Errorf("create system certs dir %s: %w", certsDir, err)
		}
	}

	ep, err := tf.resolve(ctx, certsDir)
	if err != nil {
		return err
	}
	credStore, err := auth.NewStore(credsPath)
	if err != nil {
		return err
	}
	if *rootMode {
		if runtime.GOOS != "windows" {
			credStore.SetFileMode(0o644)
		}
		credStore.SetRPConfig(ep.RPID, []string{ep.RPOrigin})
	} else {
		credStore.SetRPConfig(ep.RPID, []string{ep.RPOrigin})
	}
	authSvc, err := auth.NewService(auth.Config{
		RPID:          ep.RPID,
		RPDisplayName: "GatePass",
		RPOrigins:     []string{ep.RPOrigin},
	}, credStore)
	if err != nil {
		return err
	}
	auditLog, err := audit.NewLogger(paths.AuditLogFile())
	if err != nil {
		return err
	}
	gw, err := web.NewGateway(web.GatewayConfig{
		PublicBaseURL: ep.PublicBaseURL,
		TLSMode:       string(ep.Mode),
		GatewayMode:   "on-demand",
		RPID:          ep.RPID,
		Auth:          authSvc,
		Approvals:     approval.NewManager(90 * time.Second),
		Audit:         auditLog,
	})
	if err != nil {
		return err
	}
	enrolledCh := make(chan *auth.StoredCredential, 1)
	gw.OnEnrolled = func(c *auth.StoredCredential) {
		select {
		case enrolledCh <- c:
		default:
		}
	}

	resp, err := gw.CreateEnrollToken(ctx, *ttlFlag)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", ep.BindAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", ep.BindAddr, err)
	}
	if ep.TLSConfig != nil {
		ln = tls.NewListener(ln, ep.TLSConfig)
	}
	srv := &http.Server{Handler: gw.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()

	if *rootMode {
		fmt.Fprintf(os.Stdout, "Started root-of-trust GatePass enrollment server on %s (%s)\n", ep.BindAddr, ep.Mode)
		fmt.Fprintf(os.Stdout, "Authoritative RPID=%s Origin=%s Target=%s\n", ep.RPID, ep.RPOrigin, credsPath)
	} else {
		fmt.Fprintf(os.Stdout, "Started ephemeral GatePass enrollment server on %s (%s)\n", ep.BindAddr, ep.Mode)
	}
	printEnrollBanner(resp.EnrollURL, resp.ExpiresAt)
	fmt.Fprintln(os.Stdout, "Waiting for phone Passkey enrollment (press Ctrl+C to cancel)...")

	timer := time.NewTimer(*ttlFlag)
	defer timer.Stop()
	select {
	case c := <-enrolledCh:
		fmt.Fprintf(os.Stdout, "\nEnrolled passkey %q (prefix %s). Saved to %s\n", c.Label, auth.CredentialIDPrefix(c.Credential.ID), credsPath)
		time.Sleep(300 * time.Millisecond)
		return nil
	case <-timer.C:
		return errors.New("enrollment timed out before a passkey was registered")
	case <-ctx.Done():
		return nil
	}
}

func printEnrollBanner(enrollURL string, expiresAt time.Time) {
	fmt.Fprintln(os.Stdout, "")
	fmt.Fprintln(os.Stdout, "=== GatePass Phone Fingerprint / Passkey Enrollment ===")
	fmt.Fprintf(os.Stdout, "URL (valid until %s):\n  %s\n\n", expiresAt.Local().Format(time.RFC3339), enrollURL)
	if qr, err := qrcode.New(enrollURL, qrcode.Medium); err == nil {
		fmt.Fprintln(os.Stdout, qr.ToSmallString(false))
	}
}

func runHelper(args []string) error {
	fs := flag.NewFlagSet("helper", flag.ContinueOnError)
	cfgPath := fs.String("config", config.SystemActionsFile(), "Path to root-owned actions.yaml")
	credsPath := fs.String("credentials", config.SystemCredentialsFile(), "Path to root-owned credentials.json")
	stateDir := fs.String("state-dir", config.SystemHelperStateDir(), "Path to root-only helper challenge state directory")
	stagingDir := fs.String("staging-dir", config.SystemStagingDir(), "Path to root-only anti-TOCTOU staging directory")
	allowNonRoot := fs.Bool("allow-non-root-config", false, "Allow non-root actions.yaml/credentials.json (development/testing only)")
	allowedUID := fs.Int("allowed-uid", -1, "Optional peer UID allowed to connect to helper socket in addition to root (-1 disables peer UID filtering)")
	inetdMode := fs.Bool("inetd", false, "Run single v0.4 signed request over stdin/stdout (LaunchDaemon socket activation)")
	sockPath := fs.String("socket", "", "Serve v0.4 signed helper protocol on a Unix socket and auto-exit when idle")
	idleTimeout := fs.Duration("idle-timeout", 30*time.Second, "Idle auto-exit timeout in --socket mode")
	actionID := fs.String("action", "", "Removed in v0.4 (unauthenticated sudo -n bypass is disabled)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *actionID != "" {
		return errors.New("unauthenticated `gatepass helper --action` bypass was removed in GatePass v0.4; use signed LaunchDaemon socket protocol (mint_challenge/execute_signed)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	verifier := helper.NewPrivilegedVerifier(helper.VerifierConfig{
		ActionsPath:     *cfgPath,
		CredentialsPath: *credsPath,
		StateDir:        *stateDir,
		StagingDir:      *stagingDir,
		AllowNonRoot:    *allowNonRoot,
	})

	if *inetdMode {
		return helper.RunHelperInetdWithVerifier(ctx, verifier, *allowedUID)
	}
	if *sockPath != "" {
		var uidPtr *int
		if *allowedUID >= 0 {
			v := *allowedUID
			uidPtr = &v
		}
		return helper.ServeHelperSocket(ctx, helper.HelperServerOptions{
			SocketPath:         *sockPath,
			ConfigPath:         *cfgPath,
			CredentialsPath:    *credsPath,
			StateDir:           *stateDir,
			StagingDir:         *stagingDir,
			IdleTimeout:        *idleTimeout,
			AllowNonRootConfig: *allowNonRoot,
			AllowedUID:         uidPtr,
		})
	}
	return errors.New("specify one of --inetd or --socket <path>")
}

func runSecDeskService(args []string) error {
	fs := flag.NewFlagSet("secdesk-service", flag.ContinueOnError)
	cfgPath := fs.String("config", config.SystemActionsFile(), "Path to admin-owned actions.yaml")
	credsPath := fs.String("credentials", config.SystemCredentialsFile(), "Path to admin-owned credentials.json")
	stateDir := fs.String("state-dir", config.SystemHelperStateDir(), "Path to SYSTEM-only helper state directory")
	stagingDir := fs.String("staging-dir", config.SystemStagingDir(), "Path to SYSTEM-only anti-TOCTOU staging directory")
	allowNonRoot := fs.Bool("allow-non-root-config", false, "Allow non-admin config files (development/testing only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	verifier := helper.NewPrivilegedVerifier(helper.VerifierConfig{
		ActionsPath:     *cfgPath,
		CredentialsPath: *credsPath,
		StateDir:        *stateDir,
		StagingDir:      *stagingDir,
		AllowNonRoot:    *allowNonRoot,
	})
	return secdesk.RunServiceWithHandler(*cfgPath, verifier)
}

func runAuditVerify() error {
	paths, err := config.DefaultPaths()
	if err != nil {
		return err
	}
	count, err := audit.VerifyChain(paths.AuditLogFile())
	if err != nil {
		return err
	}
	fmt.Printf("Audit log OK: %d verified entries (%s)\n", count, paths.AuditLogFile())
	return nil
}
