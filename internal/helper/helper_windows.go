//go:build windows

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/config"
	"github.com/zth0828/gatepass/internal/secdesk"
)

const (
	DefaultDarwinHelperSocket = ""
	DefaultDarwinHelperBin    = ""
)

// HelperServerOptions is unused on Windows (Windows uses secdesk-service).
type HelperServerOptions struct {
	SocketPath         string
	ConfigPath         string
	CredentialsPath    string
	StateDir           string
	StagingDir         string
	IdleTimeout        time.Duration
	AllowNonRootConfig bool
	AllowedUID         *int
}

// RunHelperOnce rejects unauthenticated direct execution on Windows.
func RunHelperOnce(_ context.Context, _ string, _ bool, _ ExecRequest) approval.ExecutionResult {
	return approval.ExecutionResult{
		ExitCode: 1,
		Error:    "on Windows, use `gatepass secdesk-service` with v0.4 signed OpMintChallenge/OpExecuteSigned",
	}
}

// RunHelperInetd is only used on Unix/macOS LaunchDaemon socket activation.
func RunHelperInetd(_ context.Context, _ string, _ bool, _ int) error {
	return fmt.Errorf("inetd helper is not supported on Windows; use `gatepass secdesk-service`")
}

// RunHelperInetdWithVerifier is only used on Unix/macOS.
func RunHelperInetdWithVerifier(_ context.Context, _ *PrivilegedVerifier, _ int) error {
	return fmt.Errorf("inetd helper is not supported on Windows; use `gatepass secdesk-service`")
}

// ServeHelperSocket is only used on Unix/macOS.
func ServeHelperSocket(_ context.Context, _ HelperServerOptions) error {
	return fmt.Errorf("unix helper socket is not supported on Windows; use `gatepass secdesk-service`")
}

// HelperAvailable reports whether the GatePassSecDesk Windows service is running.
func (e *DefaultExecutor) HelperAvailable() (bool, string) {
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	if e.SecDesk.Available() {
		return true, "windows-secdesk:" + secdesk.PipeName
	}
	return false, "windows-secdesk-not-running"
}

// MintPrivilegedChallenge mints a helper-authoritative v0.4 WebAuthn challenge via GatePassSecDesk.
func (e *DefaultExecutor) MintPrivilegedChallenge(_ context.Context, req MintChallengeRequest) (MintChallengeResponse, error) {
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	if !e.SecDesk.Available() {
		return MintChallengeResponse{}, errors.New(helperInstallHint())
	}
	req.Op = OpMintChallenge
	rawReq, err := json.Marshal(req)
	if err != nil {
		return MintChallengeResponse{}, err
	}
	reply, err := e.SecDesk.MintChallenge(rawReq)
	if err != nil {
		return MintChallengeResponse{}, fmt.Errorf("secdesk mint_challenge failed: %w", err)
	}
	var resp MintChallengeResponse
	if err := json.Unmarshal(reply, &resp); err != nil {
		return MintChallengeResponse{}, fmt.Errorf("decode secdesk mint_challenge response: %w", err)
	}
	return resp, nil
}

// ExecutePrivilegedSigned forwards a signed WebAuthn assertion to GatePassSecDesk for verification and execution.
func (e *DefaultExecutor) ExecutePrivilegedSigned(_ context.Context, req ExecuteSignedRequest) (ExecuteSignedResponse, error) {
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	if !e.SecDesk.Available() {
		return ExecuteSignedResponse{}, errors.New(helperInstallHint())
	}
	req.Op = OpExecuteSigned
	rawReq, err := json.Marshal(req)
	if err != nil {
		return ExecuteSignedResponse{}, err
	}
	reply, err := e.SecDesk.ExecuteSigned(rawReq)
	if err != nil {
		return ExecuteSignedResponse{}, fmt.Errorf("secdesk execute_signed failed: %w", err)
	}
	var resp ExecuteSignedResponse
	if err := json.Unmarshal(reply, &resp); err != nil {
		return ExecuteSignedResponse{}, fmt.Errorf("decode secdesk execute_signed response: %w", err)
	}
	return resp, nil
}

func (e *DefaultExecutor) tryPrivilegedHelper(_ context.Context, _ *approval.Request) (approval.ExecutionResult, bool) {
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	if e.SecDesk.Available() {
		return approval.ExecutionResult{
			ExitCode: 1,
			Error:    ErrUnauthenticatedHelperOpDisabled.Error(),
		}, true
	}
	return approval.ExecutionResult{}, false
}

func (e *DefaultExecutor) tryPrivilegedAdhoc(_ context.Context, _ *approval.Request) (approval.ExecutionResult, bool) {
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	if e.SecDesk.Available() {
		return approval.ExecutionResult{
			ExitCode: 1,
			Error:    ErrUnauthenticatedHelperOpDisabled.Error(),
		}, true
	}
	return approval.ExecutionResult{}, false
}

func (e *DefaultExecutor) tryPrivilegedAddAction(_ context.Context, _ config.ActionSpec) (approval.ExecutionResult, bool) {
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	if e.SecDesk.Available() {
		return approval.ExecutionResult{
			ExitCode: 1,
			Error:    ErrUnauthenticatedHelperOpDisabled.Error(),
		}, true
	}
	return approval.ExecutionResult{}, false
}
