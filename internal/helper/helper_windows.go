//go:build windows

package helper

import (
	"context"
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
	IdleTimeout        time.Duration
	AllowNonRootConfig bool
	AllowedUID         *int
}

// RunHelperOnce executes an allowlisted action directly on Windows.
func RunHelperOnce(ctx context.Context, configPath string, _ bool, req ExecRequest) approval.ExecutionResult {
	return approval.ExecutionResult{
		ExitCode: 1,
		Error:    "on Windows, use `gatepass secdesk-service` for privileged execution",
	}
}

// RunHelperInetd is only used on Unix/macOS LaunchDaemon socket activation.
func RunHelperInetd(_ context.Context, _ string, _ bool, _ int) error {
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

func (e *DefaultExecutor) tryPrivilegedHelper(_ context.Context, req *approval.Request) (approval.ExecutionResult, bool) {
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	if !e.SecDesk.Available() {
		return approval.ExecutionResult{}, false
	}
	resp, err := e.SecDesk.ExecAction(secdesk.ExecActionRequest{
		ActionID:          req.Payload.ActionID,
		Args:              req.Payload.Args,
		ExpectedArtifacts: req.Payload.Artifacts,
	})
	if err != nil {
		return approval.ExecutionResult{ExitCode: 1, Error: fmt.Sprintf("secdesk exec failed: %v", err)}, true
	}
	return approval.ExecutionResult{
		Stdout:     resp.Stdout,
		Stderr:     resp.Stderr,
		ExitCode:   resp.ExitCode,
		Error:      resp.Error,
		DurationMS: resp.DurationMS,
	}, true
}

func (e *DefaultExecutor) tryPrivilegedAdhoc(_ context.Context, req *approval.Request) (approval.ExecutionResult, bool) {
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	if !e.SecDesk.Available() {
		return approval.ExecutionResult{}, false
	}
	resp, err := e.SecDesk.ExecAdhoc(secdesk.ExecAdhocRequest{
		Command:           req.Payload.Command,
		Argv:              req.Payload.Argv,
		WorkingDir:        req.Payload.WorkingDir,
		TimeoutSeconds:    req.Payload.TimeoutSeconds,
		ExpectedArtifacts: req.Payload.Artifacts,
	})
	if err != nil {
		return approval.ExecutionResult{ExitCode: 1, Error: fmt.Sprintf("secdesk adhoc exec failed: %v", err)}, true
	}
	return approval.ExecutionResult{
		Stdout:     resp.Stdout,
		Stderr:     resp.Stderr,
		ExitCode:   resp.ExitCode,
		Error:      resp.Error,
		DurationMS: resp.DurationMS,
	}, true
}

func (e *DefaultExecutor) tryPrivilegedAddAction(_ context.Context, spec config.ActionSpec) (approval.ExecutionResult, bool) {
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	if !e.SecDesk.Available() {
		return approval.ExecutionResult{}, false
	}
	resp, err := e.SecDesk.AddAction(secdesk.AddActionRequest{Action: spec})
	if err != nil {
		return approval.ExecutionResult{ExitCode: 1, Error: fmt.Sprintf("secdesk add_action failed: %v", err)}, true
	}
	return approval.ExecutionResult{
		Stdout:     resp.Stdout,
		Stderr:     resp.Stderr,
		ExitCode:   resp.ExitCode,
		Error:      resp.Error,
		DurationMS: resp.DurationMS,
	}, true
}
