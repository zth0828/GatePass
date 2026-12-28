package helper

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/artifact"
	"github.com/zth0828/gatepass/internal/auth"
	"github.com/zth0828/gatepass/internal/config"
)

// VerifierConfig configures the shared v0.4 PrivilegedVerifier engine used by both
// macOS `gatepass-helper` and Windows `GatePassSecDesk`.
type VerifierConfig struct {
	ActionsPath     string
	CredentialsPath string
	StateDir        string
	StagingDir      string
	AllowNonRoot    bool
	Host            string
	Now             func() time.Time
	ExecUAC         func(mode string, x, y *float64) error
}

// PrivilegedVerifier enforces GatePass v0.4 root-of-trust WebAuthn verification,
// atomic single-use challenge tracking, independent artifact discovery, and anti-TOCTOU staging.
type PrivilegedVerifier struct {
	cfg VerifierConfig
}

// NewPrivilegedVerifier constructs a shared cross-platform privileged verifier.
func NewPrivilegedVerifier(cfg VerifierConfig) *PrivilegedVerifier {
	if strings.TrimSpace(cfg.ActionsPath) == "" {
		cfg.ActionsPath = config.SystemActionsFile()
	}
	if strings.TrimSpace(cfg.CredentialsPath) == "" {
		cfg.CredentialsPath = config.SystemCredentialsFile()
	}
	if strings.TrimSpace(cfg.StateDir) == "" {
		cfg.StateDir = config.SystemHelperStateDir()
	}
	if strings.TrimSpace(cfg.StagingDir) == "" {
		cfg.StagingDir = config.SystemStagingDir()
	}
	if strings.TrimSpace(cfg.Host) == "" {
		h, _ := os.Hostname()
		if h == "" {
			h = "unknown"
		}
		cfg.Host = h
	}
	return &PrivilegedVerifier{cfg: cfg}
}

func (v *PrivilegedVerifier) currentTime() time.Time {
	if v.cfg.Now != nil {
		return v.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func (v *PrivilegedVerifier) loadActions() (*config.ActionsConfig, error) {
	if !v.cfg.AllowNonRoot {
		if err := config.VerifyRootOwned(v.cfg.ActionsPath); err != nil {
			return nil, fmt.Errorf("refusing untrusted helper actions config: %w", err)
		}
	}
	return config.LoadActions(v.cfg.ActionsPath)
}

func (v *PrivilegedVerifier) loadCredentials() (*auth.Store, *webauthn.WebAuthn, error) {
	if !v.cfg.AllowNonRoot {
		if err := config.VerifyRootOwned(v.cfg.CredentialsPath); err != nil {
			return nil, nil, fmt.Errorf("refusing untrusted helper credentials file: %w", err)
		}
	}
	if _, err := os.Stat(v.cfg.CredentialsPath); err != nil {
		return nil, nil, fmt.Errorf("credentials file %s unavailable (run `gatepass enroll --root`): %w", v.cfg.CredentialsPath, err)
	}
	store, err := auth.NewStore(v.cfg.CredentialsPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load credentials %s: %w", v.cfg.CredentialsPath, err)
	}
	if store.Count() == 0 {
		return nil, nil, auth.ErrNoCredentials
	}
	wa, err := auth.NewWebAuthnForStore(store)
	if err != nil {
		return nil, nil, err
	}
	return store, wa, nil
}

func (v *PrivilegedVerifier) openChallengeStore() (*auth.ChallengeStore, error) {
	if err := os.MkdirAll(v.cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create helper state dir %s: %w", v.cfg.StateDir, err)
	}
	if !v.cfg.AllowNonRoot {
		if err := config.VerifyRootOwnedDir(v.cfg.StateDir, true); err != nil {
			return nil, fmt.Errorf("refusing insecure helper state dir: %w", err)
		}
	}
	cs, err := auth.NewChallengeStore(v.cfg.StateDir)
	if err != nil {
		return nil, err
	}
	if v.cfg.Now != nil {
		cs.SetClock(v.cfg.Now)
	}
	return cs, nil
}

// MintChallenge validates policy inside the privileged helper, independently discovers and hashes
// all referenced file artifacts, builds the authoritative canonical payload, mints a single-use
// payload-bound WebAuthn challenge, and persists it atomically via ChallengeStore.
func (v *PrivilegedVerifier) MintChallenge(_ context.Context, req MintChallengeRequest) MintChallengeResponse {
	fail := func(err error) MintChallengeResponse {
		return MintChallengeResponse{OK: false, Error: err.Error()}
	}

	reqID := strings.TrimSpace(req.RequestID)
	if reqID == "" {
		return fail(errors.New("request_id is required"))
	}
	summary := strings.TrimSpace(req.Summary)
	reason := strings.TrimSpace(req.Reason)
	if summary == "" || reason == "" {
		return fail(errors.New("summary and reason are required"))
	}

	store, wa, err := v.loadCredentials()
	if err != nil {
		return fail(err)
	}

	var cfg *config.ActionsConfig
	if req.Kind == "uac" {
		// UAC approvals do not require an action rule; load actions.yaml if present.
		if _, statErr := os.Stat(v.cfg.ActionsPath); statErr == nil {
			cfg, err = v.loadActions()
			if err != nil {
				return fail(err)
			}
		}
	} else {
		cfg, err = v.loadActions()
		if err != nil {
			return fail(err)
		}
	}

	var (
		canonical approval.ActionPayload
		bindings  []artifact.Binding
	)

	switch req.Kind {
	case "action":
		spec, ok := cfg.Find(req.ActionID)
		if !ok {
			return fail(fmt.Errorf("action %q is not in allowlist", req.ActionID))
		}
		if spec.Platform != "any" && spec.Platform != runtime.GOOS {
			return fail(fmt.Errorf("action %q is restricted to platform %q (current: %s)", spec.ID, spec.Platform, runtime.GOOS))
		}
		if runtime.GOOS == "windows" && !filepath.IsAbs(spec.Command) {
			return fail(fmt.Errorf("action %q command %q is not a valid Windows absolute path", spec.ID, spec.Command))
		}
		if spec.BinarySHA256 != "" {
			if err := config.VerifyFileSHA256(spec.Command, spec.BinarySHA256); err != nil {
				return fail(fmt.Errorf("binary SHA-256 verification failed: %w", err))
			}
		}
		argv, resolvedArgs, err := spec.ResolveArgs(req.Args)
		if err != nil {
			return fail(err)
		}
		if err := verifyConfiguredPathParamHashes(spec, resolvedArgs); err != nil {
			return fail(err)
		}
		paramPaths := collectPathParamValues(spec, resolvedArgs)
		_, bindings, err = artifact.DiscoverAndSnapshot(artifact.DiscoverInput{
			Command:      spec.Command,
			Argv:         argv,
			WorkingDir:   spec.WorkingDir,
			ParamPaths:   paramPaths,
			InspectFiles: req.InspectFiles,
		})
		if err != nil {
			return fail(fmt.Errorf("inspect artifacts: %w", err))
		}
		canonical = approval.ActionPayload{
			RequestID:      reqID,
			Kind:           "action",
			ActionID:       spec.ID,
			Title:          spec.Title,
			Summary:        summary,
			Risk:           spec.Risk,
			Command:        spec.Command,
			Argv:           argv,
			Args:           resolvedArgs,
			Elevated:       spec.RequiresHelper,
			WorkingDir:     spec.WorkingDir,
			TimeoutSeconds: spec.TimeoutSeconds,
			Reason:         reason,
			Artifacts:      bindings,
			Host:           v.cfg.Host,
			OS:             runtime.GOOS,
		}

	case "adhoc":
		if !cfg.AllowAdhoc {
			return fail(errors.New("elevated ad-hoc commands are disabled in actions.yaml (set allow_adhoc: true)"))
		}
		cmdPath := strings.TrimSpace(req.Command)
		workDir := strings.TrimSpace(req.WorkingDir)
		if runtime.GOOS == "windows" && !filepath.IsAbs(cmdPath) {
			return fail(fmt.Errorf("command %q is not a valid Windows absolute path", cmdPath))
		}
		if err := config.ValidateAdhocCommand(cmdPath, req.Argv, workDir); err != nil {
			return fail(err)
		}
		_, bindings, err = artifact.DiscoverAndSnapshot(artifact.DiscoverInput{
			Command:      cmdPath,
			Argv:         req.Argv,
			WorkingDir:   workDir,
			InspectFiles: req.InspectFiles,
		})
		if err != nil {
			return fail(fmt.Errorf("inspect artifacts: %w", err))
		}
		timeoutSec := req.TimeoutSeconds
		if timeoutSec <= 0 {
			timeoutSec = config.DefaultActionTimout
		}
		canonical = approval.ActionPayload{
			RequestID:      reqID,
			Kind:           "adhoc",
			ActionID:       "adhoc_root",
			Title:          "执行临时单次提权命令（root）",
			Summary:        summary,
			Risk:           "critical",
			Command:        cmdPath,
			Argv:           append([]string(nil), req.Argv...),
			Elevated:       true,
			WorkingDir:     workDir,
			TimeoutSeconds: timeoutSec,
			Reason:         reason,
			Artifacts:      bindings,
			Host:           v.cfg.Host,
			OS:             runtime.GOOS,
		}

	case "add_action":
		if !cfg.AllowAddAction {
			return fail(errors.New("adding new allowlist actions is disabled in actions.yaml (set allow_add_action: true)"))
		}
		if req.ProposedAction == nil {
			return fail(errors.New("missing proposed_action"))
		}
		spec := *req.ProposedAction
		if err := config.ValidateActionSpec(&spec); err != nil {
			return fail(err)
		}
		if _, exists := cfg.Find(spec.ID); exists {
			return fail(fmt.Errorf("action %q already exists in allowlist", spec.ID))
		}
		_, bindings, err = artifact.DiscoverAndSnapshot(artifact.DiscoverInput{
			Command:      spec.Command,
			Argv:         spec.FixedArgs,
			WorkingDir:   spec.WorkingDir,
			InspectFiles: req.InspectFiles,
		})
		if err != nil {
			return fail(fmt.Errorf("inspect artifacts: %w", err))
		}
		risk := "high"
		if spec.RequiresHelper {
			risk = "critical"
		}
		specCopy := spec
		canonical = approval.ActionPayload{
			RequestID:      reqID,
			Kind:           "add_action",
			ActionID:       "add_action:" + spec.ID,
			Title:          fmt.Sprintf("新增白名单规则：%s", spec.Title),
			Summary:        summary,
			Risk:           risk,
			Command:        spec.Command,
			Argv:           append([]string(nil), spec.FixedArgs...),
			Elevated:       spec.RequiresHelper,
			WorkingDir:     spec.WorkingDir,
			TimeoutSeconds: spec.TimeoutSeconds,
			ProposedAction: &specCopy,
			Reason:         reason,
			Artifacts:      bindings,
			Host:           v.cfg.Host,
			OS:             runtime.GOOS,
		}

	case "uac":
		mode := strings.ToLower(strings.TrimSpace(req.UACMode))
		if mode == "" {
			mode = "yes"
		}
		if mode != "yes" && mode != "click" {
			return fail(fmt.Errorf("invalid uac_mode %q (expected \"yes\" or \"click\")", mode))
		}
		title := "Approve Windows UAC Prompt (Alt+Y)"
		if mode == "click" {
			if req.UACX == nil || req.UACY == nil || *req.UACX < 0 || *req.UACX > 1 || *req.UACY < 0 || *req.UACY > 1 {
				return fail(errors.New("uac click mode requires normalized uac_x and uac_y in [0.0, 1.0]"))
			}
			title = fmt.Sprintf("Click Windows UAC Secure Desktop (%.2f, %.2f)", *req.UACX, *req.UACY)
		}
		_, bindings, err = artifact.DiscoverAndSnapshot(artifact.DiscoverInput{
			InspectFiles: req.InspectFiles,
		})
		if err != nil {
			return fail(fmt.Errorf("inspect artifacts: %w", err))
		}
		canonical = approval.ActionPayload{
			RequestID: reqID,
			Kind:      "uac",
			ActionID:  "uac_" + mode,
			Title:     title,
			Summary:   summary,
			Risk:      "critical",
			Elevated:  true,
			UACMode:   mode,
			UACX:      req.UACX,
			UACY:      req.UACY,
			Reason:    reason,
			Artifacts: bindings,
			Host:      v.cfg.Host,
			OS:        runtime.GOOS,
		}

	default:
		return fail(fmt.Errorf("unsupported privileged challenge kind %q", req.Kind))
	}

	canonicalBytes, err := canonical.CanonicalBytes()
	if err != nil {
		return fail(fmt.Errorf("encode canonical payload: %w", err))
	}
	payloadSum := sha256.Sum256(canonicalBytes)
	payloadSHA := hex.EncodeToString(payloadSum[:])

	chgRand := make([]byte, 16)
	if _, err := rand.Read(chgRand); err != nil {
		return fail(fmt.Errorf("generate challenge_id: %w", err))
	}
	challengeID := "chg_" + hex.EncodeToString(chgRand)

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return fail(fmt.Errorf("generate nonce: %w", err))
	}
	challenge := auth.ComputePrivilegedBoundChallenge(reqID, challengeID, payloadSHA, nonce)
	challengeB64 := base64.RawURLEncoding.EncodeToString(challenge)

	user := store.User()
	_, sessionData, err := wa.BeginLogin(
		user,
		webauthn.WithChallenge(challenge),
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return fail(fmt.Errorf("begin webauthn challenge: %w", err))
	}

	now := v.currentTime()
	ttl := auth.ClampChallengeTTL(time.Duration(req.TTLSeconds) * time.Second)
	expiresAt := now.Add(ttl)

	var artifactsRaw json.RawMessage
	if len(bindings) > 0 {
		artifactsRaw, _ = json.Marshal(bindings)
	}

	cs, err := v.openChallengeStore()
	if err != nil {
		return fail(err)
	}
	if err := cs.Put(auth.PendingChallenge{
		ChallengeID:      challengeID,
		RequestID:        reqID,
		ChallengeB64URL:  challengeB64,
		NonceB64URL:      base64.RawURLEncoding.EncodeToString(nonce),
		SessionData:      *sessionData,
		PayloadSHA256:    payloadSHA,
		CanonicalPayload: json.RawMessage(canonicalBytes),
		CanonicalBytes:   canonicalBytes,
		Artifacts:        artifactsRaw,
		CreatedAt:        now,
		ExpiresAt:        expiresAt,
		Used:             false,
	}); err != nil {
		return fail(err)
	}

	allowedCreds := make([]string, 0, len(user.Credentials))
	var allowedTransports map[string][]string
	for _, c := range user.Credentials {
		cid := base64.RawURLEncoding.EncodeToString(c.ID)
		allowedCreds = append(allowedCreds, cid)
		if len(c.Transport) > 0 {
			if allowedTransports == nil {
				allowedTransports = make(map[string][]string, len(user.Credentials))
			}
			tr := make([]string, len(c.Transport))
			for i, t := range c.Transport {
				tr[i] = string(t)
			}
			allowedTransports[cid] = tr
		}
	}

	return MintChallengeResponse{
		OK:                          true,
		ChallengeID:                 challengeID,
		ChallengeB64URL:             challengeB64,
		RPID:                        store.RPID(),
		AllowedCredentialIDs:        allowedCreds,
		AllowedCredentialTransports: allowedTransports,
		UserVerification:            string(protocol.VerificationRequired),
		PayloadSHA256:               payloadSHA,
		CanonicalPayload:            canonical,
		Artifacts:                   bindings,
		ExpiresAt:                   expiresAt,
	}
}

// ExecuteSigned consumes challenge_id atomically, independently verifies the WebAuthn assertion
// against root/SYSTEM-owned credentials.json, re-checks policy, stages & re-hashes all bound
// artifacts into the privileged-only staging dir, and executes ONLY the stored canonical payload.
func (v *PrivilegedVerifier) ExecuteSigned(ctx context.Context, req ExecuteSignedRequest) ExecuteSignedResponse {
	return v.ExecuteSignedWithUAC(ctx, req, v.cfg.ExecUAC)
}

// ExecuteSignedWithUAC runs ExecuteSigned with an explicit UAC execution callback.
func (v *PrivilegedVerifier) ExecuteSignedWithUAC(ctx context.Context, req ExecuteSignedRequest, execUAC func(mode string, x, y *float64) error) ExecuteSignedResponse {
	start := time.Now()
	authFail := func(err error) ExecuteSignedResponse {
		msg := err.Error()
		return ExecuteSignedResponse{
			OK:    false,
			Error: msg,
			Result: approval.ExecutionResult{
				ExitCode:   1,
				Error:      msg,
				DurationMS: time.Since(start).Milliseconds(),
			},
		}
	}

	challengeID := strings.TrimSpace(req.ChallengeID)
	if challengeID == "" {
		return authFail(errors.New("challenge_id is required"))
	}
	if len(req.WebAuthnAssertion) == 0 {
		return authFail(errors.New("webauthn_assertion is required"))
	}

	// 1. Atomic single-use consume BEFORE signature verification or execution.
	cs, err := v.openChallengeStore()
	if err != nil {
		return authFail(err)
	}
	stored, err := cs.Consume(challengeID)
	if err != nil {
		return authFail(err)
	}

	// 2. Load authoritative root/SYSTEM-owned credentials.json and verify WebAuthn assertion.
	store, _, err := v.loadCredentials()
	if err != nil {
		return authFail(err)
	}

	sum := sha256.Sum256(stored.CanonicalBytes)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(stored.PayloadSHA256)) != 1 {
		return authFail(auth.ErrPayloadTampered)
	}
	nonce, err := base64.RawURLEncoding.DecodeString(stored.NonceB64URL)
	if err != nil {
		return authFail(fmt.Errorf("corrupt stored challenge nonce: %w", err))
	}
	expectedChallenge := auth.ComputePrivilegedBoundChallenge(stored.RequestID, stored.ChallengeID, stored.PayloadSHA256, nonce)
	storedChallengeBytes, err := base64.RawURLEncoding.DecodeString(stored.ChallengeB64URL)
	if err != nil || subtle.ConstantTimeCompare(expectedChallenge, storedChallengeBytes) != 1 {
		return authFail(auth.ErrPayloadTampered)
	}

	verified, err := auth.VerifyAssertionBytes(store, stored.SessionData, expectedChallenge, req.WebAuthnAssertion)
	if err != nil {
		return authFail(err)
	}

	// 3. Parse ONLY the helper-stored canonical payload (never trusting caller parameters).
	var payload approval.ActionPayload
	if err := json.Unmarshal(stored.CanonicalBytes, &payload); err != nil {
		return ExecuteSignedResponse{
			OK:                 true,
			CredentialIDPrefix: verified.CredentialIDPrefix,
			ApprovedBy:         verified.DeviceLabel,
			Result: approval.ExecutionResult{
				ExitCode:   1,
				Error:      fmt.Sprintf("decode stored canonical payload: %v", err),
				DurationMS: time.Since(start).Milliseconds(),
			},
		}
	}

	// 4. Re-check policy, stage & verify artifacts, and execute ONLY stored payload.
	execRes := v.executeVerifiedPayload(ctx, stored.ChallengeID, payload, execUAC, start)
	return ExecuteSignedResponse{
		OK:                 true,
		CredentialIDPrefix: verified.CredentialIDPrefix,
		ApprovedBy:         verified.DeviceLabel,
		Result:             execRes,
	}
}

func (v *PrivilegedVerifier) executeVerifiedPayload(
	ctx context.Context,
	challengeID string,
	payload approval.ActionPayload,
	execUAC func(mode string, x, y *float64) error,
	start time.Time,
) approval.ExecutionResult {
	execFail := func(err error) approval.ExecutionResult {
		return approval.ExecutionResult{
			ExitCode:   1,
			Error:      err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	switch payload.Kind {
	case "action":
		cfg, err := v.loadActions()
		if err != nil {
			return execFail(err)
		}
		spec, ok := cfg.Find(payload.ActionID)
		if !ok {
			return execFail(fmt.Errorf("action %q is no longer in allowlist", payload.ActionID))
		}
		if spec.Platform != "any" && spec.Platform != runtime.GOOS {
			return execFail(fmt.Errorf("action %q is restricted to platform %q (current: %s)", spec.ID, spec.Platform, runtime.GOOS))
		}
		if runtime.GOOS == "windows" && !filepath.IsAbs(spec.Command) {
			return execFail(fmt.Errorf("action %q command %q is not a valid Windows absolute path", spec.ID, spec.Command))
		}
		if spec.BinarySHA256 != "" {
			if err := config.VerifyFileSHA256(spec.Command, spec.BinarySHA256); err != nil {
				return execFail(fmt.Errorf("binary SHA-256 verification failed: %w", err))
			}
		}
		argv, resolvedArgs, err := spec.ResolveArgs(payload.Args)
		if err != nil {
			return execFail(err)
		}
		if err := verifyConfiguredPathParamHashes(spec, resolvedArgs); err != nil {
			return execFail(err)
		}
		if err := v.prepareStagingRoot(); err != nil {
			return execFail(err)
		}
		staged, err := artifact.StageAndVerifyBindingsWithWorkDir(v.cfg.StagingDir, challengeID, payload.Artifacts, spec.Command, argv, spec.WorkingDir)
		if err != nil {
			return execFail(err)
		}
		defer staged.Cleanup()
		return runCommandDirect(ctx, staged.Command, staged.Argv, spec.WorkingDir, spec.TimeoutSeconds, start)

	case "adhoc":
		cfg, err := v.loadActions()
		if err != nil {
			return execFail(err)
		}
		if !cfg.AllowAdhoc {
			return execFail(errors.New("elevated ad-hoc commands are disabled in actions.yaml (set allow_adhoc: true)"))
		}
		if runtime.GOOS == "windows" && !filepath.IsAbs(payload.Command) {
			return execFail(fmt.Errorf("command %q is not a valid Windows absolute path", payload.Command))
		}
		if err := config.ValidateAdhocCommand(payload.Command, payload.Argv, payload.WorkingDir); err != nil {
			return execFail(err)
		}
		if err := v.prepareStagingRoot(); err != nil {
			return execFail(err)
		}
		staged, err := artifact.StageAndVerifyBindingsWithWorkDir(v.cfg.StagingDir, challengeID, payload.Artifacts, payload.Command, payload.Argv, payload.WorkingDir)
		if err != nil {
			return execFail(err)
		}
		defer staged.Cleanup()
		return runCommandDirect(ctx, staged.Command, staged.Argv, payload.WorkingDir, payload.TimeoutSeconds, start)

	case "add_action":
		cfg, err := v.loadActions()
		if err != nil {
			return execFail(err)
		}
		if !cfg.AllowAddAction {
			return execFail(errors.New("adding new allowlist actions is disabled in actions.yaml (set allow_add_action: true)"))
		}
		if payload.ProposedAction == nil {
			return execFail(errors.New("missing proposed_action in stored payload"))
		}
		if len(payload.Artifacts) > 0 {
			if err := artifact.VerifyBindings(payload.Artifacts); err != nil {
				return execFail(err)
			}
		}
		if _, err := config.AppendActionAtomic(v.cfg.ActionsPath, *payload.ProposedAction); err != nil {
			return execFail(err)
		}
		return approval.ExecutionResult{
			Stdout:     fmt.Sprintf("Added allowlist action %q to %s", payload.ProposedAction.ID, v.cfg.ActionsPath),
			ExitCode:   0,
			DurationMS: time.Since(start).Milliseconds(),
		}

	case "uac":
		if len(payload.Artifacts) > 0 {
			if err := artifact.VerifyBindings(payload.Artifacts); err != nil {
				return execFail(err)
			}
		}
		if execUAC == nil {
			execUAC = v.cfg.ExecUAC
		}
		if execUAC == nil {
			return execFail(errors.New("uac secure execution callback is not configured"))
		}
		if err := execUAC(payload.UACMode, payload.UACX, payload.UACY); err != nil {
			return execFail(err)
		}
		return approval.ExecutionResult{
			Stdout:     fmt.Sprintf("UAC action %q executed on secure desktop", payload.UACMode),
			ExitCode:   0,
			DurationMS: time.Since(start).Milliseconds(),
		}

	default:
		return execFail(fmt.Errorf("unsupported stored payload kind %q", payload.Kind))
	}
}

func (v *PrivilegedVerifier) prepareStagingRoot() error {
	if err := os.MkdirAll(v.cfg.StagingDir, 0o700); err != nil {
		return fmt.Errorf("create staging dir %s: %w", v.cfg.StagingDir, err)
	}
	if !v.cfg.AllowNonRoot {
		if err := config.VerifyRootOwnedDir(v.cfg.StagingDir, true); err != nil {
			return fmt.Errorf("refusing insecure staging dir: %w", err)
		}
	}
	return nil
}

// MintChallengeJSON implements secdesk.SignedHandler.
func (v *PrivilegedVerifier) MintChallengeJSON(ctx context.Context, reqJSON []byte) ([]byte, error) {
	var req MintChallengeRequest
	if err := json.Unmarshal(reqJSON, &req); err != nil {
		return nil, fmt.Errorf("invalid mint_challenge request json: %w", err)
	}
	resp := v.MintChallenge(ctx, req)
	return json.Marshal(resp)
}

// ExecuteSignedJSON implements secdesk.SignedHandler.
func (v *PrivilegedVerifier) ExecuteSignedJSON(ctx context.Context, reqJSON []byte, execUAC func(mode string, x, y *float64) error) ([]byte, error) {
	var req ExecuteSignedRequest
	if err := json.Unmarshal(reqJSON, &req); err != nil {
		return nil, fmt.Errorf("invalid execute_signed request json: %w", err)
	}
	resp := v.ExecuteSignedWithUAC(ctx, req, execUAC)
	return json.Marshal(resp)
}

func collectPathParamValues(spec config.ActionSpec, resolvedArgs map[string]string) []string {
	var pathKeys []string
	for k, pspec := range spec.Params {
		if pspec.Type == "path" {
			if _, ok := resolvedArgs[k]; ok {
				pathKeys = append(pathKeys, k)
			}
		}
	}
	sort.Strings(pathKeys)
	out := make([]string, 0, len(pathKeys))
	for _, k := range pathKeys {
		out = append(out, resolvedArgs[k])
	}
	return out
}

func verifyConfiguredPathParamHashes(spec config.ActionSpec, resolvedArgs map[string]string) error {
	for pname, pspec := range spec.Params {
		if pspec.Type == "path" && pspec.SHA256 != "" {
			if val, ok := resolvedArgs[pname]; ok {
				if err := config.VerifyFileSHA256(val, pspec.SHA256); err != nil {
					return fmt.Errorf("param %q integrity check failed: %w", pname, err)
				}
			}
		}
	}
	return nil
}
