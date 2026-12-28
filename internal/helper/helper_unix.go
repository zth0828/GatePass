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
	CredentialsPath    string
	StateDir           string
	StagingDir         string
	IdleTimeout        time.Duration
	AllowNonRootConfig bool
	AllowedUID         *int // if non-nil, only peer UID 0 (root) or *AllowedUID may connect
}

// RunHelperOnce rejects legacy unauthenticated helper ops (exec_action, exec_adhoc, add_action)
// in GatePass v0.4. Privileged operations MUST authenticate with WebAuthn via
// PrivilegedVerifier (op: "mint_challenge" -> op: "execute_signed").
func RunHelperOnce(_ context.Context, _ string, _ bool, req ExecRequest) approval.ExecutionResult {
	op := req.Op
	if op == "" {
		op = OpExecAction
	}
	return approval.ExecutionResult{
		ExitCode: 1,
		Error:    fmt.Sprintf("%s (rejected op %q)", ErrUnauthenticatedHelperOpDisabled.Error(), op),
	}
}

// HandleHelperRawJSON dispatches one v0.4 newline-delimited JSON helper request strictly to
// OpMintChallenge or OpExecuteSigned. Any unauthenticated legacy op is rejected fail-closed.
func HandleHelperRawJSON(ctx context.Context, verifier *PrivilegedVerifier, rawLine []byte) []byte {
	var env struct {
		Op string `json:"op"`
	}
	trimmed := bytes.TrimSpace(rawLine)
	if err := json.Unmarshal(trimmed, &env); err != nil {
		out, _ := json.Marshal(map[string]any{
			"ok":        false,
			"exit_code": 1,
			"error":     "invalid helper request json",
		})
		return out
	}

	switch env.Op {
	case OpMintChallenge:
		var req MintChallengeRequest
		if err := json.Unmarshal(trimmed, &req); err != nil {
			out, _ := json.Marshal(MintChallengeResponse{OK: false, Error: "invalid mint_challenge json: " + err.Error()})
			return out
		}
		out, _ := json.Marshal(verifier.MintChallenge(ctx, req))
		return out

	case OpExecuteSigned:
		var req ExecuteSignedRequest
		if err := json.Unmarshal(trimmed, &req); err != nil {
			out, _ := json.Marshal(ExecuteSignedResponse{
				OK:     false,
				Error:  "invalid execute_signed json: " + err.Error(),
				Result: approval.ExecutionResult{ExitCode: 1, Error: "invalid execute_signed json: " + err.Error()},
			})
			return out
		}
		out, _ := json.Marshal(verifier.ExecuteSigned(ctx, req))
		return out

	default:
		opName := env.Op
		if opName == "" {
			opName = OpExecAction
		}
		msg := fmt.Sprintf("%s (rejected op %q)", ErrUnauthenticatedHelperOpDisabled.Error(), opName)
		out, _ := json.Marshal(map[string]any{
			"ok":        false,
			"exit_code": 1,
			"error":     msg,
			"result":    approval.ExecutionResult{ExitCode: 1, Error: msg},
		})
		return out
	}
}

// RunHelperInetd reads one newline-delimited JSON v0.4 signed helper request from stdin,
// processes it via PrivilegedVerifier, and writes the JSON response to stdout.
// Used by macOS LaunchDaemon socket activation (inetdCompatibility) with zero persistent daemon.
// When allowedUID >= 0, LOCAL_PEERCRED verifies peer UID is 0 or allowedUID as defense-in-depth.
func RunHelperInetd(ctx context.Context, configPath string, allowNonRoot bool, allowedUID int) error {
	v := NewPrivilegedVerifier(VerifierConfig{
		ActionsPath:  configPath,
		AllowNonRoot: allowNonRoot,
	})
	return runHelperInetdIO(ctx, os.Stdin, os.Stdout, v, allowedUID)
}

// RunHelperInetdWithVerifier runs inetd mode using an explicit PrivilegedVerifier configuration.
func RunHelperInetdWithVerifier(ctx context.Context, v *PrivilegedVerifier, allowedUID int) error {
	return runHelperInetdIO(ctx, os.Stdin, os.Stdout, v, allowedUID)
}

func runHelperInetdIO(ctx context.Context, in *os.File, out *os.File, v *PrivilegedVerifier, allowedUID int) error {
	if allowedUID >= 0 {
		if err := verifyPeerUID(int(in.Fd()), allowedUID); err != nil {
			raw, _ := json.Marshal(map[string]any{
				"ok":        false,
				"exit_code": 1,
				"error":     err.Error(),
			})
			_, _ = out.Write(append(raw, '\n'))
			return err
		}
	}
	line, err := bufio.NewReader(in).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return err
	}
	resp := HandleHelperRawJSON(ctx, v, line)
	_, err = out.Write(append(resp, '\n'))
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

// ServeHelperSocket serves v0.4 signed helper operations over a Unix socket and exits
// automatically once idle for IdleTimeout (zero persistent daemon when idle).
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

	verifier := NewPrivilegedVerifier(VerifierConfig{
		ActionsPath:     opts.ConfigPath,
		CredentialsPath: opts.CredentialsPath,
		StateDir:        opts.StateDir,
		StagingDir:      opts.StagingDir,
		AllowNonRoot:    opts.AllowNonRootConfig,
	})

	_ = os.Remove(opts.SocketPath)
	ln, err := net.Listen("unix", opts.SocketPath)
	if err != nil {
		return fmt.Errorf("listen helper socket %s: %w", opts.SocketPath, err)
	}
	defer func() {
		ln.Close()
		_ = os.Remove(opts.SocketPath)
	}()
	_ = os.Chmod(opts.SocketPath, 0o660)

	return serveUnixListener(ctx, ln.(*net.UnixListener), opts, verifier)
}

func serveUnixListener(ctx context.Context, ln *net.UnixListener, opts HelperServerOptions, verifier *PrivilegedVerifier) error {
	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = ln.SetDeadline(time.Now().Add(opts.IdleTimeout))
		conn, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		handleHelperConn(ctx, conn, opts, verifier)
	}
}

func handleHelperConn(ctx context.Context, conn net.Conn, opts HelperServerOptions, verifier *PrivilegedVerifier) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))

	if err := verifyUnixConnPeerUID(conn, opts.AllowedUID); err != nil {
		_ = writeJSONLine(conn, map[string]any{
			"ok":        false,
			"exit_code": 1,
			"error":     err.Error(),
		})
		return
	}

	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	resp := HandleHelperRawJSON(ctx, verifier, line)
	_, _ = conn.Write(append(resp, '\n'))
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

func callHelperSocketRaw(ctx context.Context, socketPath string, req any) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if writeErr := writeJSONLine(conn, req); writeErr != nil {
		if line, rerr := bufio.NewReader(conn).ReadBytes('\n'); len(line) > 0 && (rerr == nil || len(bytes.TrimSpace(line)) > 0) {
			return bytes.TrimSpace(line), nil
		}
		return nil, writeErr
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, err
	}
	return bytes.TrimSpace(line), nil
}

// CallHelperSocket sends a legacy ExecRequest over the Unix socket (rejected by v0.4 helper).
func CallHelperSocket(ctx context.Context, socketPath string, req ExecRequest) (approval.ExecutionResult, error) {
	raw, err := callHelperSocketRaw(ctx, socketPath, req)
	if err != nil {
		return approval.ExecutionResult{}, err
	}
	var res approval.ExecutionResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return approval.ExecutionResult{}, err
	}
	return res, nil
}

// CallHelperMintChallenge requests a v0.4 WebAuthn challenge from the Unix privileged helper.
func CallHelperMintChallenge(ctx context.Context, socketPath string, req MintChallengeRequest) (MintChallengeResponse, error) {
	req.Op = OpMintChallenge
	raw, err := callHelperSocketRaw(ctx, socketPath, req)
	if err != nil {
		return MintChallengeResponse{}, err
	}
	var resp MintChallengeResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return MintChallengeResponse{}, fmt.Errorf("decode mint_challenge response: %w", err)
	}
	return resp, nil
}

// CallHelperExecuteSigned forwards a signed WebAuthn assertion to the Unix privileged helper.
func CallHelperExecuteSigned(ctx context.Context, socketPath string, req ExecuteSignedRequest) (ExecuteSignedResponse, error) {
	req.Op = OpExecuteSigned
	raw, err := callHelperSocketRaw(ctx, socketPath, req)
	if err != nil {
		return ExecuteSignedResponse{}, err
	}
	var resp ExecuteSignedResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return ExecuteSignedResponse{}, fmt.Errorf("decode execute_signed response: %w", err)
	}
	return resp, nil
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

// HelperAvailable reports whether the macOS LaunchDaemon socket is available.
// Note: the unauthenticated `sudo -n` bypass was removed in GatePass v0.4.
func (e *DefaultExecutor) HelperAvailable() (bool, string) {
	if socketAccessible(e.HelperSocket) {
		return true, "launchd-socket:" + e.HelperSocket
	}
	return false, "direct-unprivileged"
}

// MintPrivilegedChallenge mints a helper-authoritative v0.4 WebAuthn challenge over the Unix socket.
func (e *DefaultExecutor) MintPrivilegedChallenge(ctx context.Context, req MintChallengeRequest) (MintChallengeResponse, error) {
	if !socketAccessible(e.HelperSocket) {
		return MintChallengeResponse{}, errors.New(helperInstallHint())
	}
	return CallHelperMintChallenge(ctx, e.HelperSocket, req)
}

// ExecutePrivilegedSigned forwards a signed WebAuthn assertion over the Unix socket for execution.
func (e *DefaultExecutor) ExecutePrivilegedSigned(ctx context.Context, req ExecuteSignedRequest) (ExecuteSignedResponse, error) {
	if !socketAccessible(e.HelperSocket) {
		return ExecuteSignedResponse{}, errors.New(helperInstallHint())
	}
	return CallHelperExecuteSigned(ctx, e.HelperSocket, req)
}

func (e *DefaultExecutor) tryPrivilegedHelper(_ context.Context, _ *approval.Request) (approval.ExecutionResult, bool) {
	if socketAccessible(e.HelperSocket) {
		return approval.ExecutionResult{
			ExitCode: 1,
			Error:    ErrUnauthenticatedHelperOpDisabled.Error(),
		}, true
	}
	return approval.ExecutionResult{}, false
}

func (e *DefaultExecutor) tryPrivilegedAdhoc(_ context.Context, _ *approval.Request) (approval.ExecutionResult, bool) {
	if socketAccessible(e.HelperSocket) {
		return approval.ExecutionResult{
			ExitCode: 1,
			Error:    ErrUnauthenticatedHelperOpDisabled.Error(),
		}, true
	}
	return approval.ExecutionResult{}, false
}

func (e *DefaultExecutor) tryPrivilegedAddAction(_ context.Context, _ config.ActionSpec) (approval.ExecutionResult, bool) {
	if socketAccessible(e.HelperSocket) {
		return approval.ExecutionResult{
			ExitCode: 1,
			Error:    ErrUnauthenticatedHelperOpDisabled.Error(),
		}, true
	}
	return approval.ExecutionResult{}, false
}
