//go:build !windows

package helper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"

	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/config"
	"golang.org/x/sys/unix"
)

const (
	DefaultDarwinHelperSocket = "/var/run/gatepass-helper.sock"
	DefaultDarwinHelperBin    = "/usr/local/libexec/gatepass-helper"
)

// HelperServerOptions configures the on-demand Unix privileged helper server.
type HelperServerOptions struct {
	SocketPath         string
	ConfigPath         string
	IdleTimeout        time.Duration
	AllowNonRootConfig bool
	AllowedUID         *int // if non-nil, only peer UID 0 (root) or *AllowedUID may connect
}

// RunHelperOnce executes a single helper operation (exec_action, exec_adhoc, or add_action)
// verified against the root-owned actions.yaml policy.
func RunHelperOnce(ctx context.Context, configPath string, allowNonRoot bool, req ExecRequest) approval.ExecutionResult {
	start := time.Now()
	cfg, err := loadVerifiedHelperConfig(configPath, allowNonRoot)
	if err != nil {
		return approval.ExecutionResult{ExitCode: 1, Error: err.Error(), DurationMS: time.Since(start).Milliseconds()}
	}
	switch req.Op {
	case "", OpExecAction:
		return RunAllowlistedWithArtifacts(ctx, cfg, req.ActionID, req.Args, req.ExpectedArtifacts)
	case OpExecAdhoc:
		if !cfg.AllowAdhoc {
			return approval.ExecutionResult{
				ExitCode:   1,
				Error:      "elevated ad-hoc commands are disabled in actions.yaml (set allow_adhoc: true)",
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		return RunAdhocWithArtifacts(ctx, req.Command, req.Argv, req.WorkingDir, req.TimeoutSeconds, req.ExpectedArtifacts)
	case OpAddAction:
		if !cfg.AllowAddAction {
			return approval.ExecutionResult{
				ExitCode:   1,
				Error:      "adding new allowlist actions is disabled in actions.yaml (set allow_add_action: true)",
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		if req.ProposedAction == nil {
			return approval.ExecutionResult{ExitCode: 1, Error: "missing proposed_action", DurationMS: time.Since(start).Milliseconds()}
		}
		if _, err := config.AppendActionAtomic(configPath, *req.ProposedAction); err != nil {
			return approval.ExecutionResult{ExitCode: 1, Error: err.Error(), DurationMS: time.Since(start).Milliseconds()}
		}
		return approval.ExecutionResult{
			Stdout:     fmt.Sprintf("Added allowlist action %q to %s", req.ProposedAction.ID, configPath),
			ExitCode:   0,
			DurationMS: time.Since(start).Milliseconds(),
		}
	default:
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      fmt.Sprintf("unknown helper op %q", req.Op),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
}

// RunHelperInetd reads one newline-delimited JSON ExecRequest from stdin, executes it
// against the verified root-owned allowlist, and writes the JSON result to stdout.
// Used by macOS LaunchDaemon socket activation (inetdCompatibility) with zero persistent daemon.
// When allowedUID >= 0, the kernel-authenticated peer UID of stdin (the accepted Unix socket)
// must be 0 (root) or allowedUID.
func RunHelperInetd(ctx context.Context, configPath string, allowNonRoot bool, allowedUID int) error {
	return runHelperInetdIO(ctx, os.Stdin, os.Stdout, configPath, allowNonRoot, allowedUID)
}

func runHelperInetdIO(ctx context.Context, in *os.File, out *os.File, configPath string, allowNonRoot bool, allowedUID int) error {
	if allowedUID >= 0 {
		if err := verifyPeerUID(int(in.Fd()), allowedUID); err != nil {
			raw, _ := json.Marshal(approval.ExecutionResult{ExitCode: 1, Error: err.Error()})
			_, _ = out.Write(append(raw, '\n'))
			return err
		}
	}
	line, err := bufio.NewReader(in).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return err
	}
	var req ExecRequest
	if err := json.Unmarshal(bytes.TrimSpace(line), &req); err != nil {
		raw, _ := json.Marshal(approval.ExecutionResult{ExitCode: 1, Error: "invalid helper request json"})
		_, _ = out.Write(append(raw, '\n'))
		return nil
	}
	res := RunHelperOnce(ctx, configPath, allowNonRoot, req)
	raw, _ := json.Marshal(res)
	_, err = out.Write(append(raw, '\n'))
	return err
}

func verifyPeerUID(fd int, allowedUID int) error {
	if allowedUID < 0 {
		return nil
	}
	uid, err := getPeerUID(fd)
	if err != nil {
		return fmt.Errorf("verify helper peer uid: %w", err)
	}
	if uid != 0 && int(uid) != allowedUID {
		return fmt.Errorf("unauthorized helper client uid %d (allowed: 0 or %d)", uid, allowedUID)
	}
	return nil
}

func verifyUnixConnPeerUID(conn net.Conn, allowedUID *int) error {
	if allowedUID == nil || *allowedUID < 0 {
		return nil
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("expected unix domain socket connection for peer uid check")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("access raw unix socket: %w", err)
	}
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peerErr = verifyPeerUID(int(fd), *allowedUID)
	}); err != nil {
		return fmt.Errorf("inspect unix socket peer: %w", err)
	}
	return peerErr
}

// ServeHelperSocket serves allowlisted actions over a Unix socket and exits automatically
// once idle for IdleTimeout (zero persistent daemon when idle).
func ServeHelperSocket(ctx context.Context, opts HelperServerOptions) error {
	if opts.ConfigPath == "" {
		opts.ConfigPath = config.SystemActionsFile()
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 30 * time.Second
	}
	if opts.SocketPath == "" {
		opts.SocketPath = DefaultDarwinHelperSocket
	}

	// Validate config upfront so misconfiguration fails fast.
	if _, err := loadVerifiedHelperConfig(opts.ConfigPath, opts.AllowNonRootConfig); err != nil {
		return err
	}

	_ = os.Remove(opts.SocketPath)
	ln, err := net.Listen("unix", opts.SocketPath)
	if err != nil {
		return fmt.Errorf("listen helper socket %s: %w", opts.SocketPath, err)
	}
	defer func() {
		ln.Close()
		_ = os.Remove(opts.SocketPath)
	}()
	// Restrict socket access to root/staff or owner; install-macos.sh sets proper group/perms.
	_ = os.Chmod(opts.SocketPath, 0o660)

	return serveUnixListener(ctx, ln.(*net.UnixListener), opts)
}

func serveUnixListener(ctx context.Context, ln *net.UnixListener, opts HelperServerOptions) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = ln.SetDeadline(time.Now().Add(opts.IdleTimeout))
		conn, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				// Idle auto-exit: zero persistent daemon when idle!
				return nil
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		handleHelperConn(ctx, conn, opts)
	}
}

func handleHelperConn(ctx context.Context, conn net.Conn, opts HelperServerOptions) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))

	if err := verifyUnixConnPeerUID(conn, opts.AllowedUID); err != nil {
		_ = writeJSONLine(conn, approval.ExecutionResult{ExitCode: 1, Error: err.Error()})
		return
	}

	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	var req ExecRequest
	if err := json.Unmarshal(bytes.TrimSpace(line), &req); err != nil {
		_ = writeJSONLine(conn, approval.ExecutionResult{ExitCode: 1, Error: "invalid helper request json"})
		return
	}
	res := RunHelperOnce(ctx, opts.ConfigPath, opts.AllowNonRootConfig, req)
	_ = writeJSONLine(conn, res)
}

func writeJSONLine(conn net.Conn, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = conn.Write(append(raw, '\n'))
	return err
}

func loadVerifiedHelperConfig(path string, allowNonRoot bool) (*config.ActionsConfig, error) {
	if !allowNonRoot {
		if err := config.VerifyRootOwned(path); err != nil {
			return nil, fmt.Errorf("refusing untrusted helper config: %w", err)
		}
	}
	return config.LoadActions(path)
}

// CallHelperSocket sends a single allowlisted action request to the on-demand helper Unix socket.
func CallHelperSocket(ctx context.Context, socketPath string, req ExecRequest) (approval.ExecutionResult, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return approval.ExecutionResult{}, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if writeErr := writeJSONLine(conn, req); writeErr != nil {
		// Server may have rejected peer credentials immediately upon accept, written an
		// error JSON response, and closed the socket before our write completed.
		if line, rerr := bufio.NewReader(conn).ReadBytes('\n'); len(line) > 0 && (rerr == nil || len(bytes.TrimSpace(line)) > 0) {
			var res approval.ExecutionResult
			if json.Unmarshal(bytes.TrimSpace(line), &res) == nil && res.Error != "" {
				return res, nil
			}
		}
		return approval.ExecutionResult{}, writeErr
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return approval.ExecutionResult{}, err
	}
	var res approval.ExecutionResult
	if err := json.Unmarshal(bytes.TrimSpace(line), &res); err != nil {
		return approval.ExecutionResult{}, err
	}
	return res, nil
}

func socketAccessible(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	return unix.Access(path, unix.R_OK|unix.W_OK) == nil
}

// HelperAvailable reports whether the macOS LaunchDaemon socket or sudo helper is available.
func (e *DefaultExecutor) HelperAvailable() (bool, string) {
	if socketAccessible(e.HelperSocket) {
		return true, "launchd-socket:" + e.HelperSocket
	}
	if e.HelperBin != "" {
		if _, err := os.Stat(e.HelperBin); err == nil {
			return true, "sudo-helper:" + e.HelperBin
		}
	}
	return false, "direct-unprivileged"
}

func (e *DefaultExecutor) tryPrivilegedHelper(ctx context.Context, req *approval.Request) (approval.ExecutionResult, bool) {
	if socketAccessible(e.HelperSocket) {
		res, err := CallHelperSocket(ctx, e.HelperSocket, ExecRequest{
			Op:                OpExecAction,
			ActionID:          req.Payload.ActionID,
			Args:              req.Payload.Args,
			ExpectedArtifacts: req.Payload.Artifacts,
		})
		if err == nil {
			return res, true
		}
		return approval.ExecutionResult{ExitCode: 1, Error: fmt.Sprintf("helper socket error: %v", err)}, true
	}
	if e.HelperBin != "" {
		if _, err := os.Stat(e.HelperBin); err == nil {
			argsJSON, _ := json.Marshal(req.Payload.Args)
			cmdArgs := []string{"-n", e.HelperBin, "--action", req.Payload.ActionID, "--args-json", string(argsJSON)}
			if len(req.Payload.Artifacts) > 0 {
				artJSON, _ := json.Marshal(req.Payload.Artifacts)
				cmdArgs = append(cmdArgs, "--artifacts-json", string(artJSON))
			}
			cmd := exec.CommandContext(ctx, "sudo", cmdArgs...)
			out, err := cmd.Output()
			if len(out) > 0 {
				var res approval.ExecutionResult
				if json.Unmarshal(bytes.TrimSpace(out), &res) == nil {
					return res, true
				}
			}
			if err != nil {
				return approval.ExecutionResult{ExitCode: 1, Error: fmt.Sprintf("sudo helper failed: %v", err)}, true
			}
		}
	}
	return approval.ExecutionResult{}, false
}

func (e *DefaultExecutor) tryPrivilegedAdhoc(ctx context.Context, req *approval.Request) (approval.ExecutionResult, bool) {
	if socketAccessible(e.HelperSocket) {
		res, err := CallHelperSocket(ctx, e.HelperSocket, ExecRequest{
			Op:                OpExecAdhoc,
			Command:           req.Payload.Command,
			Argv:              req.Payload.Argv,
			WorkingDir:        req.Payload.WorkingDir,
			TimeoutSeconds:    req.Payload.TimeoutSeconds,
			ExpectedArtifacts: req.Payload.Artifacts,
		})
		if err == nil {
			return res, true
		}
		return approval.ExecutionResult{ExitCode: 1, Error: fmt.Sprintf("helper socket error: %v", err)}, true
	}
	return approval.ExecutionResult{}, false
}

func (e *DefaultExecutor) tryPrivilegedAddAction(ctx context.Context, spec config.ActionSpec) (approval.ExecutionResult, bool) {
	if socketAccessible(e.HelperSocket) {
		specCopy := spec
		res, err := CallHelperSocket(ctx, e.HelperSocket, ExecRequest{
			Op:             OpAddAction,
			ProposedAction: &specCopy,
		})
		if err == nil {
			return res, true
		}
		return approval.ExecutionResult{ExitCode: 1, Error: fmt.Sprintf("helper socket error: %v", err)}, true
	}
	return approval.ExecutionResult{}, false
}
