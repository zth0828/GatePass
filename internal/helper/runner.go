package helper

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/artifact"
	"github.com/zth0828/gatepass/internal/config"
	"github.com/zth0828/gatepass/internal/secdesk"
)

const (
	OpExecAction = "exec_action"
	OpExecAdhoc  = "exec_adhoc"
	OpAddAction  = "add_action"
)

const maxCommandOutputBytes = 16 * 1024

// ErrUnauthenticatedHelperOpDisabled is returned when a caller attempts to invoke legacy
// unauthenticated exec_action, exec_adhoc, or add_action ops on the privileged helper in v0.4.
var ErrUnauthenticatedHelperOpDisabled = errors.New("unauthenticated privileged helper op is disabled in GatePass v0.4; use signed mint_challenge/execute_signed")

// ExecRequest is the wire payload sent to an on-demand privileged helper.
type ExecRequest struct {
	Op                string             `json:"op,omitempty"` // "" / "exec_action" | "exec_adhoc" | "add_action"
	ActionID          string             `json:"action_id,omitempty"`
	Args              map[string]string  `json:"args,omitempty"`
	Command           string             `json:"command,omitempty"`
	Argv              []string           `json:"argv,omitempty"`
	WorkingDir        string             `json:"working_dir,omitempty"`
	TimeoutSeconds    int                `json:"timeout_seconds,omitempty"`
	ExpectedArtifacts []artifact.Binding `json:"expected_artifacts,omitempty"`
	ProposedAction    *config.ActionSpec `json:"proposed_action,omitempty"`
}

// Executor executes approved GatePass requests (allowlisted commands, ad-hoc commands,
// allowlist rule additions, or Windows UAC).
type Executor interface {
	Execute(ctx context.Context, req *approval.Request) approval.ExecutionResult
	HelperAvailable() (bool, string)
	CaptureUACScreenshot(ctx context.Context) (png []byte, desktop string, secure bool, err error)
}

// SignedExecutor is an optional v0.4 interface implemented by privileged executors that
// delegate WebAuthn challenge minting and signed execution to a root/SYSTEM helper.
type SignedExecutor interface {
	MintPrivilegedChallenge(ctx context.Context, req MintChallengeRequest) (MintChallengeResponse, error)
	ExecutePrivilegedSigned(ctx context.Context, req ExecuteSignedRequest) (ExecuteSignedResponse, error)
}

// DefaultExecutor executes allowlisted actions, ad-hoc commands, allowlist additions,
// and platform-specific privileged operations.
type DefaultExecutor struct {
	mu                sync.RWMutex
	ActionsPath       string
	Actions           *config.ActionsConfig
	HelperSocket      string // macOS LaunchDaemon socket (e.g. /var/run/gatepass-helper.sock)
	HelperBin         string // optional sudo -n wrapper path (e.g. /usr/local/libexec/gatepass-helper)
	SecDesk           *secdesk.Client
	OnActionsReloaded func(*config.ActionsConfig)
}

// NewDefaultExecutor builds a cross-platform executor.
func NewDefaultExecutor(actionsPath string, actions *config.ActionsConfig) *DefaultExecutor {
	return &DefaultExecutor{
		ActionsPath:  actionsPath,
		Actions:      actions,
		HelperSocket: DefaultDarwinHelperSocket,
		HelperBin:    DefaultDarwinHelperBin,
		SecDesk:      secdesk.NewClient(),
	}
}

// SetActions updates the in-memory actions configuration safely.
func (e *DefaultExecutor) SetActions(cfg *config.ActionsConfig) {
	e.mu.Lock()
	e.Actions = cfg
	e.mu.Unlock()
}

// GetActions returns the current in-memory actions configuration safely.
func (e *DefaultExecutor) GetActions() *config.ActionsConfig {
	e.mu.RLock()
	cfg := e.Actions
	e.mu.RUnlock()
	return cfg
}

// RunAllowlisted validates and executes a single allowlisted action directly without a shell.
func RunAllowlisted(ctx context.Context, cfg *config.ActionsConfig, actionID string, args map[string]string) approval.ExecutionResult {
	return RunAllowlistedWithArtifacts(ctx, cfg, actionID, args, nil)
}

// RunAllowlistedWithArtifacts validates an allowlisted action, re-verifies all bound artifact
// SHA-256 digests immediately prior to execution (anti-TOCTOU), and executes directly without a shell.
func RunAllowlistedWithArtifacts(ctx context.Context, cfg *config.ActionsConfig, actionID string, args map[string]string, expectedArtifacts []artifact.Binding) approval.ExecutionResult {
	start := time.Now()
	if cfg == nil {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      "no actions allowlist loaded",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	spec, ok := cfg.Find(actionID)
	if !ok {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      fmt.Sprintf("action %q is not in allowlist", actionID),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if spec.Platform != "any" && spec.Platform != runtime.GOOS {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      fmt.Sprintf("action %q is restricted to platform %q (current: %s)", actionID, spec.Platform, runtime.GOOS),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if spec.BinarySHA256 != "" {
		if err := config.VerifyFileSHA256(spec.Command, spec.BinarySHA256); err != nil {
			return approval.ExecutionResult{
				ExitCode:   1,
				Error:      fmt.Sprintf("binary SHA-256 verification failed: %v", err),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
	}
	argv, _, err := spec.ResolveArgs(args)
	if err != nil {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if len(expectedArtifacts) > 0 {
		stageRoot, err := os.MkdirTemp("", "gp-local-stage-*")
		if err != nil {
			return approval.ExecutionResult{
				ExitCode:   1,
				Error:      fmt.Sprintf("%v: create local stage dir: %v", artifact.ErrTamperDetected, err),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		defer os.RemoveAll(stageRoot)
		staged, err := artifact.StageAndVerifyBindingsWithWorkDir(stageRoot, randomStageID(), expectedArtifacts, spec.Command, argv, spec.WorkingDir)
		if err != nil {
			return approval.ExecutionResult{
				ExitCode:   1,
				Error:      err.Error(),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		defer staged.Cleanup()
		return runCommandDirect(ctx, staged.Command, staged.Argv, spec.WorkingDir, spec.TimeoutSeconds, start)
	}

	return runCommandDirect(ctx, spec.Command, argv, spec.WorkingDir, spec.TimeoutSeconds, start)
}

// RunAdhoc re-validates a one-time ad-hoc command against the safety seatbelt and executes it
// directly via exec.CommandContext (strictly NO shell interpolation).
func RunAdhoc(ctx context.Context, command string, argv []string, workingDir string, timeoutSeconds int) approval.ExecutionResult {
	return RunAdhocWithArtifacts(ctx, command, argv, workingDir, timeoutSeconds, nil)
}

// RunAdhocWithArtifacts validates a one-time ad-hoc command, re-verifies all bound artifact
// SHA-256 digests immediately before execution (anti-TOCTOU staging), and executes directly without a shell.
func RunAdhocWithArtifacts(ctx context.Context, command string, argv []string, workingDir string, timeoutSeconds int, expectedArtifacts []artifact.Binding) approval.ExecutionResult {
	start := time.Now()
	if err := config.ValidateAdhocCommand(command, argv, workingDir); err != nil {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if len(expectedArtifacts) > 0 {
		stageRoot, err := os.MkdirTemp("", "gp-local-stage-*")
		if err != nil {
			return approval.ExecutionResult{
				ExitCode:   1,
				Error:      fmt.Sprintf("%v: create local stage dir: %v", artifact.ErrTamperDetected, err),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		defer os.RemoveAll(stageRoot)
		staged, err := artifact.StageAndVerifyBindingsWithWorkDir(stageRoot, randomStageID(), expectedArtifacts, command, argv, workingDir)
		if err != nil {
			return approval.ExecutionResult{
				ExitCode:   1,
				Error:      err.Error(),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		defer staged.Cleanup()
		return runCommandDirect(ctx, staged.Command, staged.Argv, workingDir, timeoutSeconds, start)
	}
	return runCommandDirect(ctx, command, argv, workingDir, timeoutSeconds, start)
}

func randomStageID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "local_" + hex.EncodeToString(b)
}

type limitedOutputBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedOutputBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	remain := b.limit - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			p = p[:remain]
			b.truncated = true
		}
		_, _ = b.buf.Write(p)
	} else if origLen > 0 {
		b.truncated = true
	}
	return origLen, nil
}

func (b *limitedOutputBuffer) String() string {
	s := secdesk.DecodeOutput(b.buf.Bytes())
	if b.truncated {
		return s + "\n...(output truncated)"
	}
	return s
}

func runCommandDirect(ctx context.Context, command string, argv []string, workingDir string, timeoutSeconds int, start time.Time) approval.ExecutionResult {
	timeout := time.Duration(timeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = config.DefaultActionTimout * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, command, argv...)
	if workingDir != "" {
		cmd.Dir = workingDir
	}
	stdout := &limitedOutputBuffer{limit: maxCommandOutputBytes}
	stderr := &limitedOutputBuffer{limit: maxCommandOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()

	res := approval.ExecutionResult{
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMS: time.Since(start).Milliseconds(),
	}
	if runErr != nil {
		res.Error = runErr.Error()
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = 1
		}
	}
	return res
}

// Execute runs an approved request (action, uac, adhoc, or add_action).
func (e *DefaultExecutor) Execute(ctx context.Context, req *approval.Request) approval.ExecutionResult {
	start := time.Now()
	if req == nil {
		return approval.ExecutionResult{ExitCode: 1, Error: "nil request"}
	}
	switch req.Payload.Kind {
	case "uac":
		return e.executeUAC(req, start)
	case "adhoc":
		return e.executeAdhoc(ctx, req, start)
	case "add_action":
		return e.executeAddAction(ctx, req, start)
	}

	cfg := e.loadActionsSnapshot()
	if cfg == nil {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      "no actions allowlist loaded",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	spec, ok := cfg.Find(req.Payload.ActionID)
	if !ok {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      fmt.Sprintf("action %q not found in allowlist", req.Payload.ActionID),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	if spec.RequiresHelper {
		if res, handled := e.tryPrivilegedHelper(ctx, req); handled {
			return res
		}
	}
	return RunAllowlistedWithArtifacts(ctx, cfg, req.Payload.ActionID, req.Payload.Args, req.Payload.Artifacts)
}

func (e *DefaultExecutor) loadActionsSnapshot() *config.ActionsConfig {
	cfg := e.GetActions()
	if cfg != nil {
		return cfg
	}
	e.mu.RLock()
	path := e.ActionsPath
	e.mu.RUnlock()
	if path != "" {
		if loaded, err := config.LoadActions(path); err == nil {
			e.SetActions(loaded)
			return loaded
		}
	}
	return nil
}

func (e *DefaultExecutor) executeAdhoc(ctx context.Context, req *approval.Request, start time.Time) approval.ExecutionResult {
	if err := config.ValidateAdhocCommand(req.Payload.Command, req.Payload.Argv, req.Payload.WorkingDir); err != nil {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if !req.Payload.Elevated {
		return RunAdhocWithArtifacts(ctx, req.Payload.Command, req.Payload.Argv, req.Payload.WorkingDir, req.Payload.TimeoutSeconds, req.Payload.Artifacts)
	}

	cfg := e.loadActionsSnapshot()
	if cfg == nil || !cfg.AllowAdhoc {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      "elevated ad-hoc commands are disabled in actions.yaml (set allow_adhoc: true to permit)",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if res, handled := e.tryPrivilegedAdhoc(ctx, req); handled {
		return res
	}
	return approval.ExecutionResult{
		ExitCode:   1,
		Error:      helperInstallHint(),
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func (e *DefaultExecutor) executeAddAction(ctx context.Context, req *approval.Request, start time.Time) approval.ExecutionResult {
	if req.Payload.ProposedAction == nil {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      "missing proposed_action payload",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	spec := *req.Payload.ProposedAction
	if err := config.ValidateActionSpec(&spec); err != nil {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	e.mu.RLock()
	actionsPath := e.ActionsPath
	cfg := e.Actions
	onReload := e.OnActionsReloaded
	e.mu.RUnlock()

	if cfg != nil && !cfg.AllowAddAction {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      "adding new allowlist actions is disabled in actions.yaml (set allow_add_action: true to permit)",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	if actionsPath == "" {
		if paths, err := config.DefaultPaths(); err == nil {
			actionsPath = paths.ActionsFile()
		}
	}

	// If managing the root/admin-owned system allowlist, delegate atomic write to the privileged helper.
	if actionsPath == config.SystemActionsFile() {
		if res, handled := e.tryPrivilegedAddAction(ctx, spec); handled {
			if res.ExitCode == 0 && res.Error == "" {
				if reloaded, err := config.LoadActions(actionsPath); err == nil {
					e.SetActions(reloaded)
					if onReload != nil {
						onReload(reloaded)
					}
				}
			}
			return res
		}
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      helperInstallHint(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	reloaded, err := config.AppendActionAtomic(actionsPath, spec)
	if err != nil {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	e.mu.Lock()
	e.ActionsPath = actionsPath
	e.Actions = reloaded
	e.mu.Unlock()
	if onReload != nil {
		onReload(reloaded)
	}
	return approval.ExecutionResult{
		Stdout:     fmt.Sprintf("Added allowlist action %q (%s) to %s and hot-reloaded registry.", spec.ID, spec.Command, actionsPath),
		ExitCode:   0,
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func helperInstallHint() string {
	if runtime.GOOS == "windows" {
		return `privileged helper is not running; run ".\scripts\install-windows.ps1" as Administrator once to install GatePassSecDesk`
	}
	return `privileged helper is not installed; run "sudo bash scripts/install-macos.sh" once to enable root ad-hoc commands and system allowlist updates`
}

func (e *DefaultExecutor) executeUAC(req *approval.Request, start time.Time) approval.ExecutionResult {
	if runtime.GOOS != "windows" {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      secdesk.ErrUnsupported.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	var err error
	switch req.Payload.UACMode {
	case "yes", "":
		err = e.SecDesk.ApproveUACYes()
	case "click":
		if req.Payload.UACX == nil || req.Payload.UACY == nil {
			err = errors.New("uac click mode requires x and y coordinates")
		} else {
			err = e.SecDesk.ApproveUACClick(*req.Payload.UACX, *req.Payload.UACY)
		}
	default:
		err = fmt.Errorf("unsupported uac mode %q", req.Payload.UACMode)
	}
	res := approval.ExecutionResult{DurationMS: time.Since(start).Milliseconds()}
	if err != nil {
		res.ExitCode = 1
		res.Error = err.Error()
		return res
	}
	res.Stdout = fmt.Sprintf("UAC action %q executed on secure desktop", req.Payload.UACMode)
	return res
}

// CaptureUACScreenshot captures the Windows Winlogon/UAC secure desktop screenshot.
func (e *DefaultExecutor) CaptureUACScreenshot(_ context.Context) ([]byte, string, bool, error) {
	if runtime.GOOS != "windows" {
		return nil, "", false, secdesk.ErrUnsupported
	}
	if e.SecDesk == nil {
		e.SecDesk = secdesk.NewClient()
	}
	png, st, err := e.SecDesk.CapturePNG(1280)
	if err != nil {
		return nil, "", false, err
	}
	return png, st.Desktop, st.Secure, nil
}
