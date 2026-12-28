package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/artifact"
	"github.com/zth0828/gatepass/internal/audit"
	"github.com/zth0828/gatepass/internal/auth"
	"github.com/zth0828/gatepass/internal/config"
	"github.com/zth0828/gatepass/internal/helper"
	"github.com/zth0828/gatepass/internal/ipc"
)

const assetVersion = "0.4.0"

// Gateway coordinates the Phone Approval Web UI, WebAuthn verification,
// ephemeral approval state machine, allowlisted/ad-hoc execution, webhook
// callbacks, idle tracking, and audit logging.
type Gateway struct {
	PublicBaseURL string
	TLSMode       string
	GatewayMode   string // "on-demand" | "persistent"
	RPID          string
	Host          string
	ActionsPath   string
	Auth          *auth.Service
	Approvals     *approval.Manager
	Executor      helper.Executor
	Audit         *audit.Logger
	Idle          *IdleTracker
	OnEnrolled    func(*auth.StoredCredential) // optional hook for standalone `gatepass enroll`

	actionsMu         sync.RWMutex
	actions           *config.ActionsConfig
	callbacksWG       sync.WaitGroup
	inFlightCallbacks atomic.Int64
	enrollTmpl        *template.Template
	approveTmpl       *template.Template
}

// GatewayConfig supplies dependencies to NewGateway.
type GatewayConfig struct {
	PublicBaseURL string
	TLSMode       string
	GatewayMode   string
	RPID          string
	ActionsPath   string
	Actions       *config.ActionsConfig
	Auth          *auth.Service
	Approvals     *approval.Manager
	Executor      helper.Executor
	Audit         *audit.Logger
	Idle          *IdleTracker
}

// NewGateway constructs a GatePass approval gateway.
func NewGateway(cfg GatewayConfig) (*Gateway, error) {
	enrollBytes, err := staticFS.ReadFile("static/enroll.html")
	if err != nil {
		return nil, err
	}
	approveBytes, err := staticFS.ReadFile("static/approve.html")
	if err != nil {
		return nil, err
	}
	enrollTmpl, err := template.New("enroll").Parse(string(enrollBytes))
	if err != nil {
		return nil, err
	}
	approveTmpl, err := template.New("approve").Parse(string(approveBytes))
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	mode := cfg.GatewayMode
	if mode == "" {
		mode = "persistent"
	}
	g := &Gateway{
		PublicBaseURL: strings.TrimRight(cfg.PublicBaseURL, "/"),
		TLSMode:       cfg.TLSMode,
		GatewayMode:   mode,
		RPID:          cfg.RPID,
		Host:          host,
		ActionsPath:   cfg.ActionsPath,
		actions:       cfg.Actions,
		Auth:          cfg.Auth,
		Approvals:     cfg.Approvals,
		Executor:      cfg.Executor,
		Audit:         cfg.Audit,
		Idle:          cfg.Idle,
		enrollTmpl:    enrollTmpl,
		approveTmpl:   approveTmpl,
	}

	if defExec, ok := cfg.Executor.(*helper.DefaultExecutor); ok {
		defExec.OnActionsReloaded = g.SetActions
	}

	if g.Idle != nil {
		g.Idle.AddActiveCounter(g.InFlightCallbacks)
	}

	if g.Approvals != nil {
		if g.Audit != nil {
			g.Approvals.SetOnExpire(func(req *approval.Request) {
				_ = g.Audit.Log(audit.Entry{
					RequestID:     req.ID,
					ActionID:      req.Payload.ActionID,
					PayloadSHA256: req.PayloadSHA256,
					Decision:      "expired",
					Detail:        "approval TTL elapsed",
				})
			})
		}
		g.Approvals.SetOnActivity(func() {
			if g.Idle != nil {
				g.Idle.NotifyActivity()
			}
		})
		g.Approvals.SetOnSettle(func(req *approval.Request) {
			if req != nil && req.CallbackURL != "" {
				resp := g.toIPCResponse(req, false)
				cbURL := req.CallbackURL
				g.inFlightCallbacks.Add(1)
				g.callbacksWG.Add(1)
				if g.Idle != nil {
					g.Idle.NotifyActivity()
				}
				go func() {
					defer func() {
						g.inFlightCallbacks.Add(-1)
						g.callbacksWG.Done()
						if g.Idle != nil {
							g.Idle.NotifySettled()
						}
					}()
					if err := DeliverCallback(context.Background(), cbURL, resp); err != nil {
						log.Printf("gatepass callback delivery to %s failed for %s: %v", cbURL, req.ID, err)
					}
				}()
				return
			}
			if g.Idle != nil {
				g.Idle.NotifySettled()
			}
		})
	}
	return g, nil
}

// InFlightCallbacks returns the number of webhook callback deliveries currently in flight.
func (g *Gateway) InFlightCallbacks() int {
	return int(g.inFlightCallbacks.Load())
}

// WaitCallbacks blocks until all in-flight webhook callback deliveries finish or ctx is cancelled.
func (g *Gateway) WaitCallbacks(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		g.callbacksWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// SetActions atomically replaces the live in-memory action allowlist (used on hot-reload).
func (g *Gateway) SetActions(cfg *config.ActionsConfig) {
	g.actionsMu.Lock()
	g.actions = cfg
	g.actionsMu.Unlock()
}

func (g *Gateway) currentActions() *config.ActionsConfig {
	g.actionsMu.RLock()
	cfg := g.actions
	g.actionsMu.RUnlock()
	return cfg
}

// Handler returns the HTTP handler for the Tailscale/Phone Approval server.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", g.handleHealthz)
	mux.Handle("GET /static/", http.FileServer(http.FS(staticFS)))

	// Phone Enrollment (requires valid short-lived one-time enroll token)
	mux.HandleFunc("GET /enroll/{token}", g.handleEnrollPage)
	mux.HandleFunc("POST /api/enroll/{token}/begin", g.handleEnrollBegin)
	mux.HandleFunc("POST /api/enroll/{token}/finish", g.handleEnrollFinish)

	// Phone Approval (requires valid request view token `?t=<token>` + WebAuthn UV assertion)
	mux.HandleFunc("GET /approve/{id}", g.handleApprovePage)
	mux.HandleFunc("GET /api/approve/{id}", g.handleApproveGet)
	mux.HandleFunc("GET /api/approve/{id}/artifact/{index}", g.handleApproveArtifact)
	mux.HandleFunc("GET /api/approve/{id}/screenshot", g.handleApproveScreenshot)
	mux.HandleFunc("GET /api/requests/{id}", g.handleApproveGet)
	mux.HandleFunc("GET /api/requests/{id}/artifact/{index}", g.handleApproveArtifact)
	mux.HandleFunc("POST /api/approve/{id}/begin", g.handleApproveBegin)
	mux.HandleFunc("POST /api/approve/{id}/finish", g.handleApproveFinish)
	mux.HandleFunc("POST /api/approve/{id}/deny", g.handleApproveDeny)

	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (g *Gateway) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (g *Gateway) handleEnrollPage(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if _, err := g.Auth.ValidateEnrollToken(token); err != nil {
		http.Error(w, "Invalid or expired enrollment link. Run `gatepass enroll` to generate a new link.", http.StatusGone)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = g.enrollTmpl.Execute(w, map[string]string{
		"Token": token,
		"Host":  g.Host,
		"OS":    runtime.GOOS,
		"RPID":  g.RPID,
	})
}

func (g *Gateway) handleEnrollBegin(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	var body struct {
		Label string `json:"label"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body)
	creation, err := g.Auth.BeginEnrollment(token, strings.TrimSpace(body.Label))
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, auth.ErrInvalidEnrollToken) {
			code = http.StatusGone
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, creation)
}

func (g *Gateway) handleEnrollFinish(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	parsed, err := protocol.ParseCredentialCreationResponse(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid webauthn registration payload: "+err.Error())
		return
	}
	stored, err := g.Auth.FinishEnrollment(token, parsed)
	if err != nil {
		code := http.StatusForbidden
		if errors.Is(err, auth.ErrInvalidEnrollToken) {
			code = http.StatusGone
		}
		writeErr(w, code, err.Error())
		return
	}
	prefix := auth.CredentialIDPrefix(stored.Credential.ID)
	if g.Audit != nil {
		_ = g.Audit.Log(audit.Entry{
			RequestID:          "enroll",
			ActionID:           "enroll_passkey",
			Decision:           "enrolled",
			CredentialIDPrefix: prefix,
			Detail:             "enrolled passkey device: " + stored.Label,
		})
	}
	if g.Idle != nil {
		g.Idle.NotifySettled()
	}
	if g.OnEnrolled != nil {
		g.OnEnrolled(stored)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"label":                stored.Label,
		"credential_id_prefix": prefix,
	})
}

type approveArtifactView struct {
	Index             int
	Name              string
	Path              string
	ResolvedPath      string
	DifferentResolved bool
	SizeLabel         string
	Mode              string
	SHA256            string
	ShortSHA256       string
	IsText            bool
	Truncated         bool
	SignatureInfo     string
}

type approvePageData struct {
	RequestID     string
	ViewToken     string
	AssetVersion  string
	HostLabel     string
	Kind          string
	KindLabel     string
	Risk          string
	RiskLabel     string
	Elevated      bool
	ElevatedLabel string
	ActionID      string
	Title         string
	ShowSubTitle  bool
	Summary       string
	Reason        string
	CommandLine   string
	CommandBinary string
	Argv          []string
	WorkingDir    string
	Artifacts     []approveArtifactView
	HasArtifacts  bool
	IsAddAction   bool
	IsUAC         bool
	PayloadSHA256 string
}

func buildApprovePageData(req *approval.Request, viewTok string) approvePageData {
	p := req.Payload
	hostLabel := p.Host
	if p.OS != "" {
		if hostLabel != "" {
			hostLabel += " · " + p.OS
		} else {
			hostLabel = p.OS
		}
	}
	if hostLabel == "" {
		hostLabel = "host"
	}

	risk := strings.ToLower(strings.TrimSpace(p.Risk))
	if risk == "" {
		risk = "high"
	}
	riskLabel := "高风险 · HIGH"
	switch risk {
	case "low":
		riskLabel = "低风险 · LOW"
	case "medium":
		riskLabel = "中风险 · MEDIUM"
	case "critical":
		riskLabel = "极高风险 · CRITICAL"
	}

	kindLabel := "白名单操作"
	switch p.Kind {
	case "adhoc":
		kindLabel = "临时单次命令"
	case "add_action":
		kindLabel = "新增白名单规则"
	case "uac":
		kindLabel = "Windows UAC"
	}

	elevated := p.Elevated || p.Kind == "uac"
	elevLabel := "root"
	if p.OS == "windows" {
		elevLabel = "SYSTEM"
	}
	if p.Kind == "uac" {
		elevLabel = "UAC 提权"
	}

	summary := strings.TrimSpace(p.Summary)
	if summary == "" {
		summary = strings.TrimSpace(p.Title)
	}
	if summary == "" {
		summary = p.ActionID
	}
	title := strings.TrimSpace(p.Title)
	showSubTitle := title != "" && title != summary

	cmdBinary := p.Command
	argv := p.Argv
	if p.Kind == "add_action" && p.ProposedAction != nil {
		if cmdBinary == "" {
			cmdBinary = p.ProposedAction.Command
		}
		if len(argv) == 0 {
			argv = p.ProposedAction.FixedArgs
		}
	}

	var cmdLine string
	if p.Kind == "uac" {
		mode := p.UACMode
		if mode == "" {
			mode = "yes"
		}
		if mode == "click" && p.UACX != nil && p.UACY != nil {
			cmdBinary = fmt.Sprintf("Windows UAC · 点击安全桌面坐标 (%.3f, %.3f)", *p.UACX, *p.UACY)
		} else {
			cmdBinary = "Windows UAC · 发送确认快捷键 Alt+Y"
		}
		cmdLine = cmdBinary
		if req.DesktopName != "" {
			cmdLine += "\nActive Desktop: " + req.DesktopName
		}
	} else {
		cmdLine = formatDisplayCommand(cmdBinary, argv)
	}

	arts := make([]approveArtifactView, 0, len(req.Artifacts))
	for i, a := range req.Artifacts {
		short := a.SHA256
		if len(short) > 20 {
			short = short[:12] + "…" + short[len(short)-8:]
		}
		arts = append(arts, approveArtifactView{
			Index:             i,
			Name:              filepath.Base(a.Path),
			Path:              a.Path,
			ResolvedPath:      a.ResolvedPath,
			DifferentResolved: a.ResolvedPath != "" && a.ResolvedPath != a.Path,
			SizeLabel:         formatByteSize(a.SizeBytes),
			Mode:              a.Mode,
			SHA256:            a.SHA256,
			ShortSHA256:       short,
			IsText:            a.IsText,
			Truncated:         a.Truncated,
			SignatureInfo:     a.SignatureInfo,
		})
	}

	reason := strings.TrimSpace(p.Reason)
	if reason == "" {
		reason = "(未提供原因)"
	}

	return approvePageData{
		RequestID:     req.ID,
		ViewToken:     viewTok,
		AssetVersion:  assetVersion,
		HostLabel:     hostLabel,
		Kind:          p.Kind,
		KindLabel:     kindLabel,
		Risk:          risk,
		RiskLabel:     riskLabel,
		Elevated:      elevated,
		ElevatedLabel: elevLabel,
		ActionID:      p.ActionID,
		Title:         title,
		ShowSubTitle:  showSubTitle,
		Summary:       summary,
		Reason:        reason,
		CommandLine:   cmdLine,
		CommandBinary: cmdBinary,
		Argv:          argv,
		WorkingDir:    p.WorkingDir,
		Artifacts:     arts,
		HasArtifacts:  len(arts) > 0,
		IsAddAction:   p.Kind == "add_action",
		IsUAC:         p.Kind == "uac",
		PayloadSHA256: req.PayloadSHA256,
	}
}

func formatDisplayCommand(binary string, argv []string) string {
	parts := make([]string, 0, 1+len(argv))
	if binary != "" {
		parts = append(parts, quoteDisplayArg(binary))
	}
	for _, a := range argv {
		parts = append(parts, quoteDisplayArg(a))
	}
	if len(parts) == 0 {
		return "(无命令)"
	}
	return strings.Join(parts, " ")
}

func quoteDisplayArg(s string) string {
	if s == "" {
		return `""`
	}
	if strings.ContainsAny(s, " \t\n'\"\\$") {
		return strconv.Quote(s)
	}
	return s
}

func formatByteSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024.0)
	default:
		return fmt.Sprintf("%.2f MB", float64(n)/(1024.0*1024.0))
	}
}

func (g *Gateway) handleApprovePage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tok := r.URL.Query().Get("t")
	req, err := g.Approvals.GetWithViewToken(id, tok)
	if err != nil {
		code := http.StatusForbidden
		if errors.Is(err, approval.ErrNotFound) {
			code = http.StatusNotFound
		}
		http.Error(w, "Invalid or unknown approval link.", code)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = g.approveTmpl.Execute(w, buildApprovePageData(req, tok))
}

func (g *Gateway) handleApproveGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tok := r.URL.Query().Get("t")
	req, err := g.Approvals.GetWithViewToken(id, tok)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (g *Gateway) handleApproveArtifact(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tok := r.URL.Query().Get("t")
	req, err := g.Approvals.GetWithViewToken(id, tok)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 || idx >= len(req.Artifacts) {
		writeErr(w, http.StatusNotFound, "artifact not found")
		return
	}
	snap := req.Artifacts[idx]
	writeJSON(w, http.StatusOK, struct {
		Index int `json:"index"`
		artifact.Snapshot
		Content string `json:"content,omitempty"`
	}{
		Index:    idx,
		Snapshot: snap,
		Content:  snap.Content,
	})
}

func (g *Gateway) handleApproveScreenshot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tok := r.URL.Query().Get("t")
	req, err := g.Approvals.GetWithViewToken(id, tok)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	if len(req.ScreenshotPNG) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(req.ScreenshotPNG)
}

func (g *Gateway) handleApproveBegin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tok := r.URL.Query().Get("t")
	req, err := g.Approvals.GetWithViewToken(id, tok)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	if req.Status != approval.StatusPending {
		writeErr(w, http.StatusConflict, fmt.Sprintf("request is already %s", req.Status))
		return
	}
	remain := time.Until(req.ExpiresAt)
	if remain <= 0 {
		writeErr(w, http.StatusGone, approval.ErrExpired.Error())
		return
	}

	if req.HelperSigned {
		chBytes, err := base64.RawURLEncoding.DecodeString(req.HelperChallengeB64)
		if err != nil || len(chBytes) == 0 {
			writeErr(w, http.StatusInternalServerError, "corrupt helper challenge")
			return
		}
		allowCreds := make([]protocol.CredentialDescriptor, 0, len(req.HelperAllowedCreds))
		for _, cidB64 := range req.HelperAllowedCreds {
			cidBytes, err := base64.RawURLEncoding.DecodeString(cidB64)
			if err != nil || len(cidBytes) == 0 {
				continue
			}
			var transports []protocol.AuthenticatorTransport
			if rawList := req.HelperAllowedTransports[cidB64]; len(rawList) > 0 {
				transports = make([]protocol.AuthenticatorTransport, 0, len(rawList))
				for _, tr := range rawList {
					if tr != "" {
						transports = append(transports, protocol.AuthenticatorTransport(tr))
					}
				}
			}
			if len(transports) == 0 {
				// Backward-compatible fallback when older helper/secdesk omits transports.
				transports = []protocol.AuthenticatorTransport{protocol.Hybrid, protocol.Internal}
			}
			allowCreds = append(allowCreds, protocol.CredentialDescriptor{
				Type:         protocol.PublicKeyCredentialType,
				CredentialID: protocol.URLEncodedBase64(cidBytes),
				Transport:    transports,
			})
		}
		timeoutMS := int(remain.Milliseconds())
		if timeoutMS < 1000 {
			timeoutMS = 1000
		}
		assertion := &protocol.CredentialAssertion{
			Response: protocol.PublicKeyCredentialRequestOptions{
				Challenge:          protocol.URLEncodedBase64(chBytes),
				Timeout:            timeoutMS,
				RelyingPartyID:     req.HelperRPID,
				AllowedCredentials: allowCreds,
				UserVerification:   protocol.VerificationRequired,
			},
		}
		writeJSON(w, http.StatusOK, assertion)
		return
	}

	// Reload store in case owner enrolled a new passkey via standalone CLI.
	_ = g.Auth.Store().Reload()

	assertion, err := g.Auth.BeginApprovalAssertion(req.ID, req.CanonicalPayload, remain)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (g *Gateway) handleApproveFinish(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tok := r.URL.Query().Get("t")
	req, err := g.Approvals.GetWithViewToken(id, tok)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	if req.Status != approval.StatusPending {
		writeErr(w, http.StatusConflict, fmt.Sprintf("request is already %s", req.Status))
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 256<<10))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read webauthn assertion body: "+err.Error())
		return
	}

	if req.HelperSigned {
		g.handleApproveFinishHelperSigned(w, req, rawBody)
		return
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(rawBody)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid webauthn assertion payload: "+err.Error())
		return
	}

	verified, err := g.Auth.FinishApprovalAssertion(req.ID, req.CanonicalPayload, parsed)
	if err != nil {
		if g.Audit != nil {
			_ = g.Audit.Log(audit.Entry{
				RequestID:     req.ID,
				ActionID:      req.Payload.ActionID,
				PayloadSHA256: req.PayloadSHA256,
				Decision:      "verify_failed",
				Detail:        err.Error(),
			})
		}
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}

	approvedReq, err := g.Approvals.Approve(req.ID, verified.CredentialIDPrefix, verified.DeviceLabel)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}

	if g.Audit != nil {
		_ = g.Audit.Log(audit.Entry{
			RequestID:          approvedReq.ID,
			ActionID:           approvedReq.Payload.ActionID,
			PayloadSHA256:      approvedReq.PayloadSHA256,
			Decision:           "approved",
			CredentialIDPrefix: verified.CredentialIDPrefix,
			Detail:             "approved by " + verified.DeviceLabel,
		})
	}

	execReq, err := g.Approvals.MarkExecuting(approvedReq.ID)
	if err == nil {
		approvedReq = execReq
		go g.executeApproved(execReq, verified.CredentialIDPrefix)
	}
	writeJSON(w, http.StatusOK, approvedReq)
}

func (g *Gateway) handleApproveFinishHelperSigned(w http.ResponseWriter, req *approval.Request, rawAssertion []byte) {
	se, ok := g.Executor.(helper.SignedExecutor)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "privileged signed executor not configured")
		return
	}
	if !json.Valid(rawAssertion) {
		writeErr(w, http.StatusBadRequest, "invalid webauthn assertion json")
		return
	}

	execCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	execResp, err := se.ExecutePrivilegedSigned(execCtx, helper.ExecuteSignedRequest{
		Op:                helper.OpExecuteSigned,
		ChallengeID:       req.HelperChallengeID,
		WebAuthnAssertion: json.RawMessage(rawAssertion),
	})
	if err != nil {
		if g.Audit != nil {
			_ = g.Audit.Log(audit.Entry{
				RequestID:     req.ID,
				ActionID:      req.Payload.ActionID,
				PayloadSHA256: req.PayloadSHA256,
				Decision:      "verify_failed",
				Detail:        err.Error(),
			})
		}
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if !execResp.OK {
		msg := execResp.Error
		if msg == "" {
			msg = execResp.Result.Error
		}
		if msg == "" {
			msg = "privileged helper rejected WebAuthn assertion"
		}
		if g.Audit != nil {
			_ = g.Audit.Log(audit.Entry{
				RequestID:     req.ID,
				ActionID:      req.Payload.ActionID,
				PayloadSHA256: req.PayloadSHA256,
				Decision:      "verify_failed",
				Detail:        msg,
			})
		}
		writeErr(w, http.StatusForbidden, msg)
		return
	}

	approvedReq, err := g.Approvals.Approve(req.ID, execResp.CredentialIDPrefix, execResp.ApprovedBy)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	if g.Audit != nil {
		_ = g.Audit.Log(audit.Entry{
			RequestID:          approvedReq.ID,
			ActionID:           approvedReq.Payload.ActionID,
			PayloadSHA256:      approvedReq.PayloadSHA256,
			Decision:           "approved",
			CredentialIDPrefix: execResp.CredentialIDPrefix,
			Detail:             "helper-verified approval by " + execResp.ApprovedBy,
		})
	}
	_, _ = g.Approvals.MarkExecuting(approvedReq.ID)

	res := execResp.Result
	if req.Payload.Kind == "add_action" && res.ExitCode == 0 && res.Error == "" && g.ActionsPath != "" {
		if reloaded, rerr := config.LoadActions(g.ActionsPath); rerr == nil {
			g.SetActions(reloaded)
			if defExec, ok := g.Executor.(*helper.DefaultExecutor); ok {
				defExec.SetActions(reloaded)
			}
		}
	}

	g.logExecutionAudit(req, execResp.CredentialIDPrefix, res)
	completedReq, err := g.Approvals.Complete(req.ID, res)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, completedReq)
}

func (g *Gateway) logExecutionAudit(req *approval.Request, credPrefix string, res approval.ExecutionResult) {
	if g.Audit == nil {
		return
	}
	code := res.ExitCode
	decision := "completed"
	if strings.Contains(res.Error, artifact.ErrTamperDetected.Error()) {
		decision = "tamper_blocked"
	} else if res.Error != "" || res.ExitCode != 0 {
		decision = "failed"
	}
	detail := res.Error
	if detail == "" && req.Payload.Kind == "add_action" && req.Payload.ProposedAction != nil {
		detail = fmt.Sprintf("added allowlist rule %s (%s)", req.Payload.ProposedAction.ID, req.Payload.ProposedAction.Command)
	}
	_ = g.Audit.Log(audit.Entry{
		RequestID:          req.ID,
		ActionID:           req.Payload.ActionID,
		PayloadSHA256:      req.PayloadSHA256,
		Decision:           decision,
		CredentialIDPrefix: credPrefix,
		ExitCode:           &code,
		DurationMS:         res.DurationMS,
		Detail:             detail,
	})
}

func (g *Gateway) executeApproved(req *approval.Request, credPrefix string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	var res approval.ExecutionResult
	if g.Executor != nil {
		res = g.Executor.Execute(ctx, req)
	} else {
		res = approval.ExecutionResult{ExitCode: 1, Error: "no executor configured"}
	}
	g.logExecutionAudit(req, credPrefix, res)
	_, _ = g.Approvals.Complete(req.ID, res)
}

func (g *Gateway) handleApproveDeny(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tok := r.URL.Query().Get("t")
	if _, err := g.Approvals.GetWithViewToken(id, tok); err != nil {
		writeApprovalErr(w, err)
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body)
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = "Denied by owner"
	}
	denied, err := g.Approvals.Deny(id, reason)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	if g.Audit != nil {
		_ = g.Audit.Log(audit.Entry{
			RequestID:     denied.ID,
			ActionID:      denied.Payload.ActionID,
			PayloadSHA256: denied.PayloadSHA256,
			Decision:      "denied",
			Detail:        reason,
		})
	}
	writeJSON(w, http.StatusOK, denied)
}

// ---- ipc.Handler implementation (read/submit/wait ONLY; strictly NO approve/enroll!) ----

func (g *Gateway) signedExecutor() (helper.SignedExecutor, bool) {
	if g.Executor == nil {
		return nil, false
	}
	se, ok := g.Executor.(helper.SignedExecutor)
	if !ok {
		return nil, false
	}
	avail, _ := g.Executor.HelperAvailable()
	return se, avail
}

// alignSnapshotsToAuthoritative keeps only UI preview snapshots whose SHA-256 matches
// the privileged helper's authoritative artifact bindings.
func alignSnapshotsToAuthoritative(snaps []artifact.Snapshot, authBindings []artifact.Binding) []artifact.Snapshot {
	if len(authBindings) == 0 {
		return nil
	}
	byHash := make(map[string]artifact.Snapshot, len(snaps))
	for _, s := range snaps {
		byHash[s.SHA256] = s
	}
	out := make([]artifact.Snapshot, 0, len(authBindings))
	for _, b := range authBindings {
		if s, ok := byHash[b.SHA256]; ok {
			s.Path = b.Path
			s.ResolvedPath = b.ResolvedPath
			s.SizeBytes = b.SizeBytes
			out = append(out, s)
		} else {
			out = append(out, artifact.Snapshot{
				Path:         b.Path,
				ResolvedPath: b.ResolvedPath,
				SHA256:       b.SHA256,
				SizeBytes:    b.SizeBytes,
			})
		}
	}
	return out
}

func (g *Gateway) Status(_ context.Context) ipc.StatusResponse {
	helperOK, helperMode := false, "none"
	if g.Executor != nil {
		helperOK, helperMode = g.Executor.HelperAvailable()
	}
	actionsCount := 0
	if cfg := g.currentActions(); cfg != nil {
		actionsCount = len(cfg.ForPlatform(runtime.GOOS))
	}
	passkeys := g.Auth.Store().Count()
	sysCreds := config.SystemCredentialsFile()
	if _, err := os.Stat(sysCreds); err == nil {
		if sysStore, err := auth.NewStore(sysCreds); err == nil && sysStore.Count() > passkeys {
			passkeys = sysStore.Count()
		}
	}
	return ipc.StatusResponse{
		OK:               true,
		GatewayRunning:   true,
		GatewayMode:      g.GatewayMode,
		Host:             g.Host,
		OS:               runtime.GOOS,
		TLSMode:          g.TLSMode,
		PublicBaseURL:    g.PublicBaseURL,
		RPID:             g.RPID,
		EnrolledPasskeys: passkeys,
		HelperAvailable:  helperOK,
		HelperMode:       helperMode,
		ActionsLoaded:    actionsCount,
		ActionsPath:      g.ActionsPath,
	}
}

func (g *Gateway) ListActions(_ context.Context) []ipc.ActionSummary {
	cfg := g.currentActions()
	if cfg == nil {
		return []ipc.ActionSummary{}
	}
	specs := cfg.ForPlatform(runtime.GOOS)
	out := make([]ipc.ActionSummary, 0, len(specs))
	for _, s := range specs {
		out = append(out, ipc.ActionSummary{
			ID:             s.ID,
			Title:          s.Title,
			Description:    s.Description,
			Risk:           s.Risk,
			Platform:       s.Platform,
			RequiresHelper: s.RequiresHelper,
			Params:         s.Params,
		})
	}
	return out
}

func validateRequiredContext(summary, reason string) (string, string, error) {
	s := strings.TrimSpace(summary)
	r := strings.TrimSpace(reason)
	if s == "" {
		return "", "", errors.New(`summary is required: provide both summary ("做什么") and reason ("为什么")`)
	}
	if r == "" {
		return "", "", errors.New(`reason is required: provide both summary ("做什么") and reason ("为什么")`)
	}
	return s, r, nil
}

func (g *Gateway) SubmitAction(ctx context.Context, req ipc.SubmitActionRequest) (*ipc.RequestResponse, error) {
	if err := ValidateCallbackURL(req.CallbackURL); err != nil {
		return nil, err
	}
	summary, reason, err := validateRequiredContext(req.Summary, req.Reason)
	if err != nil {
		return nil, err
	}
	cfg := g.currentActions()
	if cfg == nil {
		return nil, errors.New("no actions.yaml configured on gateway")
	}
	spec, ok := cfg.Find(req.ActionID)
	if !ok {
		return nil, fmt.Errorf("action %q is not in allowlist", req.ActionID)
	}
	if spec.Platform != "any" && spec.Platform != runtime.GOOS {
		return nil, fmt.Errorf("action %q is for platform %q (this host is %s)", req.ActionID, spec.Platform, runtime.GOOS)
	}
	argv, resolvedArgs, err := spec.ResolveArgs(req.Args)
	if err != nil {
		return nil, err
	}

	// Collect path-typed parameters in deterministic order for automatic artifact snapshotting.
	var pathKeys []string
	for k, pspec := range spec.Params {
		if pspec.Type == "path" {
			if _, ok := resolvedArgs[k]; ok {
				pathKeys = append(pathKeys, k)
			}
		}
	}
	sort.Strings(pathKeys)
	paramPaths := make([]string, 0, len(pathKeys))
	for _, k := range pathKeys {
		paramPaths = append(paramPaths, resolvedArgs[k])
	}

	snaps, _, err := artifact.DiscoverAndSnapshot(artifact.DiscoverInput{
		Command:      spec.Command,
		Argv:         argv,
		WorkingDir:   spec.WorkingDir,
		ParamPaths:   paramPaths,
		InspectFiles: req.InspectFiles,
	})
	if err != nil {
		return nil, fmt.Errorf("inspect artifacts: %w", err)
	}

	params := approval.CreateParams{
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
		Artifacts:      snaps,
		CallbackURL:    strings.TrimSpace(req.CallbackURL),
	}

	if spec.RequiresHelper {
		if se, ok := g.signedExecutor(); ok {
			reqID, err := approval.NewRequestID()
			if err != nil {
				return nil, err
			}
			mintResp, err := se.MintPrivilegedChallenge(ctx, helper.MintChallengeRequest{
				Op:           helper.OpMintChallenge,
				RequestID:    reqID,
				Kind:         "action",
				ActionID:     spec.ID,
				Args:         req.Args,
				InspectFiles: req.InspectFiles,
				Summary:      summary,
				Reason:       reason,
				TTLSeconds:   int(g.Approvals.DefaultTTL().Seconds()),
			})
			if err != nil {
				return nil, fmt.Errorf("privileged helper mint_challenge: %w", err)
			}
			if !mintResp.OK {
				return nil, fmt.Errorf("privileged helper rejected request: %s", mintResp.Error)
			}
			authPayload := mintResp.CanonicalPayload
			expAt := mintResp.ExpiresAt
			params.RequestID = reqID
			params.HelperSigned = true
			params.HelperChallengeID = mintResp.ChallengeID
			params.HelperChallengeB64 = mintResp.ChallengeB64URL
			params.HelperRPID = mintResp.RPID
			params.HelperAllowedCreds = mintResp.AllowedCredentialIDs
			params.HelperAllowedTransports = mintResp.AllowedCredentialTransports
			params.AuthoritativePayload = &authPayload
			params.PayloadSHA256 = mintResp.PayloadSHA256
			params.ExpiresAt = &expAt
			params.Artifacts = alignSnapshotsToAuthoritative(snaps, mintResp.Artifacts)
		}
	}

	created, err := g.Approvals.Create(params)
	if err != nil {
		return nil, err
	}
	if g.Audit != nil {
		_ = g.Audit.Log(audit.Entry{
			RequestID:     created.ID,
			ActionID:      created.Payload.ActionID,
			PayloadSHA256: created.PayloadSHA256,
			Decision:      "pending",
			Detail:        fmt.Sprintf("summary=%s reason=%s artifacts=%d", created.Payload.Summary, created.Payload.Reason, len(snaps)),
		})
	}
	return g.maybeWaitAndRespond(ctx, created, req.WaitSeconds)
}

func (g *Gateway) SubmitUAC(ctx context.Context, req ipc.SubmitUACRequest) (*ipc.RequestResponse, error) {
	if err := ValidateCallbackURL(req.CallbackURL); err != nil {
		return nil, err
	}
	summary, reason, err := validateRequiredContext(req.Summary, req.Reason)
	if err != nil {
		return nil, err
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "yes"
	}
	if mode != "yes" && mode != "click" {
		return nil, fmt.Errorf("invalid uac mode %q (expected \"yes\" or \"click\")", mode)
	}
	if mode == "click" {
		if req.X == nil || req.Y == nil || *req.X < 0 || *req.X > 1 || *req.Y < 0 || *req.Y > 1 {
			return nil, errors.New("uac click mode requires normalized x and y in [0.0, 1.0]")
		}
	}
	snaps, _, err := artifact.DiscoverAndSnapshot(artifact.DiscoverInput{
		InspectFiles: req.InspectFiles,
	})
	if err != nil {
		return nil, fmt.Errorf("inspect artifacts: %w", err)
	}
	if g.Executor == nil {
		return nil, errors.New("no executor configured")
	}
	pngBytes, desktop, _, err := g.Executor.CaptureUACScreenshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("capture Windows UAC secure desktop failed: %w", err)
	}
	title := "Approve Windows UAC Prompt (Alt+Y)"
	if mode == "click" {
		title = fmt.Sprintf("Click Windows UAC Secure Desktop (%.2f, %.2f)", *req.X, *req.Y)
	}
	params := approval.CreateParams{
		Kind:          "uac",
		ActionID:      "uac_" + mode,
		Title:         title,
		Summary:       summary,
		Risk:          "critical",
		Elevated:      true,
		UACMode:       mode,
		UACX:          req.X,
		UACY:          req.Y,
		Reason:        reason,
		Artifacts:     snaps,
		CallbackURL:   strings.TrimSpace(req.CallbackURL),
		DesktopName:   desktop,
		ScreenshotPNG: pngBytes,
	}
	if se, ok := g.signedExecutor(); ok {
		reqID, err := approval.NewRequestID()
		if err != nil {
			return nil, err
		}
		mintResp, err := se.MintPrivilegedChallenge(ctx, helper.MintChallengeRequest{
			Op:           helper.OpMintChallenge,
			RequestID:    reqID,
			Kind:         "uac",
			UACMode:      mode,
			UACX:         req.X,
			UACY:         req.Y,
			InspectFiles: req.InspectFiles,
			Summary:      summary,
			Reason:       reason,
			TTLSeconds:   int(g.Approvals.DefaultTTL().Seconds()),
		})
		if err != nil {
			return nil, fmt.Errorf("privileged helper mint_challenge (uac): %w", err)
		}
		if !mintResp.OK {
			return nil, fmt.Errorf("privileged helper rejected uac request: %s", mintResp.Error)
		}
		authPayload := mintResp.CanonicalPayload
		expAt := mintResp.ExpiresAt
		params.RequestID = reqID
		params.HelperSigned = true
		params.HelperChallengeID = mintResp.ChallengeID
		params.HelperChallengeB64 = mintResp.ChallengeB64URL
		params.HelperRPID = mintResp.RPID
		params.HelperAllowedCreds = mintResp.AllowedCredentialIDs
		params.HelperAllowedTransports = mintResp.AllowedCredentialTransports
		params.AuthoritativePayload = &authPayload
		params.PayloadSHA256 = mintResp.PayloadSHA256
		params.ExpiresAt = &expAt
		params.Artifacts = alignSnapshotsToAuthoritative(snaps, mintResp.Artifacts)
	}
	created, err := g.Approvals.Create(params)
	if err != nil {
		return nil, err
	}
	if g.Audit != nil {
		_ = g.Audit.Log(audit.Entry{
			RequestID:     created.ID,
			ActionID:      created.Payload.ActionID,
			PayloadSHA256: created.PayloadSHA256,
			Decision:      "pending",
			Detail:        fmt.Sprintf("desktop=%s summary=%s reason=%s", desktop, created.Payload.Summary, created.Payload.Reason),
		})
	}
	return g.maybeWaitAndRespond(ctx, created, req.WaitSeconds)
}

func (g *Gateway) SubmitAdhoc(ctx context.Context, req ipc.SubmitAdhocRequest) (*ipc.RequestResponse, error) {
	if err := ValidateCallbackURL(req.CallbackURL); err != nil {
		return nil, err
	}
	summary, reason, err := validateRequiredContext(req.Summary, req.Reason)
	if err != nil {
		return nil, err
	}
	cmdPath := strings.TrimSpace(req.Command)
	workDir := strings.TrimSpace(req.WorkingDir)
	if err := config.ValidateAdhocCommand(cmdPath, req.Args, workDir); err != nil {
		return nil, err
	}
	if req.Elevated {
		cfg := g.currentActions()
		if cfg == nil || !cfg.AllowAdhoc {
			return nil, errors.New("elevated ad-hoc commands are disabled in actions.yaml (set allow_adhoc: true)")
		}
	}
	snaps, _, err := artifact.DiscoverAndSnapshot(artifact.DiscoverInput{
		Command:      cmdPath,
		Argv:         req.Args,
		WorkingDir:   workDir,
		InspectFiles: req.InspectFiles,
	})
	if err != nil {
		return nil, fmt.Errorf("inspect artifacts: %w", err)
	}
	risk := "high"
	title := "执行临时单次命令"
	actionID := "adhoc_cmd"
	if req.Elevated {
		risk = "critical"
		title = "执行临时单次提权命令（root）"
		actionID = "adhoc_root"
	}
	timeoutSec := req.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = config.DefaultActionTimout
	}

	params := approval.CreateParams{
		Kind:           "adhoc",
		ActionID:       actionID,
		Title:          title,
		Summary:        summary,
		Risk:           risk,
		Command:        cmdPath,
		Argv:           append([]string(nil), req.Args...),
		Elevated:       req.Elevated,
		WorkingDir:     workDir,
		TimeoutSeconds: timeoutSec,
		Reason:         reason,
		Artifacts:      snaps,
		CallbackURL:    strings.TrimSpace(req.CallbackURL),
	}
	if req.Elevated {
		if se, ok := g.signedExecutor(); ok {
			reqID, err := approval.NewRequestID()
			if err != nil {
				return nil, err
			}
			mintResp, err := se.MintPrivilegedChallenge(ctx, helper.MintChallengeRequest{
				Op:             helper.OpMintChallenge,
				RequestID:      reqID,
				Kind:           "adhoc",
				Command:        cmdPath,
				Argv:           append([]string(nil), req.Args...),
				WorkingDir:     workDir,
				TimeoutSeconds: timeoutSec,
				InspectFiles:   req.InspectFiles,
				Summary:        summary,
				Reason:         reason,
				TTLSeconds:     int(g.Approvals.DefaultTTL().Seconds()),
			})
			if err != nil {
				return nil, fmt.Errorf("privileged helper mint_challenge (adhoc): %w", err)
			}
			if !mintResp.OK {
				return nil, fmt.Errorf("privileged helper rejected adhoc request: %s", mintResp.Error)
			}
			authPayload := mintResp.CanonicalPayload
			expAt := mintResp.ExpiresAt
			params.RequestID = reqID
			params.HelperSigned = true
			params.HelperChallengeID = mintResp.ChallengeID
			params.HelperChallengeB64 = mintResp.ChallengeB64URL
			params.HelperRPID = mintResp.RPID
			params.HelperAllowedCreds = mintResp.AllowedCredentialIDs
			params.HelperAllowedTransports = mintResp.AllowedCredentialTransports
			params.AuthoritativePayload = &authPayload
			params.PayloadSHA256 = mintResp.PayloadSHA256
			params.ExpiresAt = &expAt
			params.Artifacts = alignSnapshotsToAuthoritative(snaps, mintResp.Artifacts)
		}
	}

	created, err := g.Approvals.Create(params)
	if err != nil {
		return nil, err
	}
	if g.Audit != nil {
		_ = g.Audit.Log(audit.Entry{
			RequestID:     created.ID,
			ActionID:      created.Payload.ActionID,
			PayloadSHA256: created.PayloadSHA256,
			Decision:      "pending",
			Detail:        fmt.Sprintf("adhoc elevated=%v cmd=%s summary=%s reason=%s artifacts=%d", req.Elevated, cmdPath, created.Payload.Summary, created.Payload.Reason, len(snaps)),
		})
	}
	return g.maybeWaitAndRespond(ctx, created, req.WaitSeconds)
}

func (g *Gateway) SubmitAddAction(ctx context.Context, req ipc.SubmitAddActionRequest) (*ipc.RequestResponse, error) {
	if err := ValidateCallbackURL(req.CallbackURL); err != nil {
		return nil, err
	}
	summary, reason, err := validateRequiredContext(req.Summary, req.Reason)
	if err != nil {
		return nil, err
	}
	cfg := g.currentActions()
	if cfg != nil && !cfg.AllowAddAction {
		return nil, errors.New("adding new allowlist actions is disabled in actions.yaml (set allow_add_action: true)")
	}
	platform := strings.TrimSpace(req.Platform)
	if platform == "" {
		platform = runtime.GOOS
	}
	risk := strings.TrimSpace(req.Risk)
	if risk == "" {
		if req.RequiresHelper {
			risk = "high"
		} else {
			risk = "medium"
		}
	}
	spec := config.ActionSpec{
		ID:             strings.TrimSpace(req.ID),
		Title:          strings.TrimSpace(req.Title),
		Description:    strings.TrimSpace(req.Description),
		Platform:       platform,
		Risk:           risk,
		Command:        strings.TrimSpace(req.Command),
		FixedArgs:      append([]string(nil), req.FixedArgs...),
		WorkingDir:     strings.TrimSpace(req.WorkingDir),
		TimeoutSeconds: req.TimeoutSeconds,
		RequiresHelper: req.RequiresHelper,
		Params:         req.Params,
	}
	if err := config.ValidateActionSpec(&spec); err != nil {
		return nil, err
	}
	if cfg != nil {
		if _, exists := cfg.Find(spec.ID); exists {
			return nil, fmt.Errorf("action %q already exists in allowlist", spec.ID)
		}
	}

	snaps, _, err := artifact.DiscoverAndSnapshot(artifact.DiscoverInput{
		Command:      spec.Command,
		Argv:         spec.FixedArgs,
		WorkingDir:   spec.WorkingDir,
		InspectFiles: req.InspectFiles,
	})
	if err != nil {
		return nil, fmt.Errorf("inspect artifacts: %w", err)
	}

	approvalRisk := "high"
	if spec.RequiresHelper {
		approvalRisk = "critical"
	}
	specCopy := spec
	params := approval.CreateParams{
		Kind:           "add_action",
		ActionID:       "add_action:" + spec.ID,
		Title:          fmt.Sprintf("新增白名单规则：%s", spec.Title),
		Summary:        summary,
		Risk:           approvalRisk,
		Command:        spec.Command,
		Argv:           append([]string(nil), spec.FixedArgs...),
		Elevated:       spec.RequiresHelper,
		WorkingDir:     spec.WorkingDir,
		TimeoutSeconds: spec.TimeoutSeconds,
		ProposedAction: &specCopy,
		Reason:         reason,
		Artifacts:      snaps,
		CallbackURL:    strings.TrimSpace(req.CallbackURL),
	}
	if g.ActionsPath == config.SystemActionsFile() {
		if se, ok := g.signedExecutor(); ok {
			reqID, err := approval.NewRequestID()
			if err != nil {
				return nil, err
			}
			mintSpec := spec
			mintResp, err := se.MintPrivilegedChallenge(ctx, helper.MintChallengeRequest{
				Op:             helper.OpMintChallenge,
				RequestID:      reqID,
				Kind:           "add_action",
				ProposedAction: &mintSpec,
				InspectFiles:   req.InspectFiles,
				Summary:        summary,
				Reason:         reason,
				TTLSeconds:     int(g.Approvals.DefaultTTL().Seconds()),
			})
			if err != nil {
				return nil, fmt.Errorf("privileged helper mint_challenge (add_action): %w", err)
			}
			if !mintResp.OK {
				return nil, fmt.Errorf("privileged helper rejected add_action request: %s", mintResp.Error)
			}
			authPayload := mintResp.CanonicalPayload
			expAt := mintResp.ExpiresAt
			params.RequestID = reqID
			params.HelperSigned = true
			params.HelperChallengeID = mintResp.ChallengeID
			params.HelperChallengeB64 = mintResp.ChallengeB64URL
			params.HelperRPID = mintResp.RPID
			params.HelperAllowedCreds = mintResp.AllowedCredentialIDs
			params.HelperAllowedTransports = mintResp.AllowedCredentialTransports
			params.AuthoritativePayload = &authPayload
			params.PayloadSHA256 = mintResp.PayloadSHA256
			params.ExpiresAt = &expAt
			params.Artifacts = alignSnapshotsToAuthoritative(snaps, mintResp.Artifacts)
		}
	}
	created, err := g.Approvals.Create(params)
	if err != nil {
		return nil, err
	}
	if g.Audit != nil {
		_ = g.Audit.Log(audit.Entry{
			RequestID:     created.ID,
			ActionID:      created.Payload.ActionID,
			PayloadSHA256: created.PayloadSHA256,
			Decision:      "pending",
			Detail:        fmt.Sprintf("propose add_action id=%s cmd=%s requires_helper=%v summary=%s", spec.ID, spec.Command, spec.RequiresHelper, created.Payload.Summary),
		})
	}
	return g.maybeWaitAndRespond(ctx, created, req.WaitSeconds)
}

func (g *Gateway) CheckRequest(_ context.Context, requestID string) (*ipc.RequestResponse, error) {
	req, err := g.Approvals.Get(requestID)
	if err != nil {
		return nil, err
	}
	return g.toIPCResponse(req, false), nil
}

func (g *Gateway) WaitRequest(ctx context.Context, requestID string, timeout time.Duration) (*ipc.RequestResponse, error) {
	if timeout <= 0 {
		timeout = time.Duration(ipc.DefaultWaitSeconds) * time.Second
	}
	if max := time.Duration(ipc.MaxWaitSeconds) * time.Second; timeout > max {
		timeout = max
	}
	req, err := g.Approvals.WaitTimeout(ctx, requestID, timeout)
	if err != nil {
		return nil, err
	}
	return g.toIPCResponse(req, false), nil
}

// CreateEnrollToken implements ipc.AdminHandler (exposed ONLY on separate Admin IPC).
func (g *Gateway) CreateEnrollToken(_ context.Context, ttl time.Duration) (*ipc.EnrollTokenResponse, error) {
	et, err := g.Auth.CreateEnrollToken(ttl)
	if err != nil {
		return nil, err
	}
	if g.Idle != nil {
		g.Idle.NotifyActivity()
	}
	return &ipc.EnrollTokenResponse{
		Token:     et.Token,
		EnrollURL: fmt.Sprintf("%s/enroll/%s", g.PublicBaseURL, url.PathEscape(et.Token)),
		ExpiresAt: et.ExpiresAt,
	}, nil
}

func (g *Gateway) maybeWaitAndRespond(ctx context.Context, req *approval.Request, waitSeconds int) (*ipc.RequestResponse, error) {
	if waitSeconds > ipc.MaxWaitSeconds {
		waitSeconds = ipc.MaxWaitSeconds
	}
	if waitSeconds > 0 {
		waited, err := g.Approvals.WaitTimeout(ctx, req.ID, time.Duration(waitSeconds)*time.Second)
		if err == nil && waited != nil {
			req = waited
		}
	}
	return g.toIPCResponse(req, true), nil
}

func (g *Gateway) toIPCResponse(req *approval.Request, includeURL bool) *ipc.RequestResponse {
	resp := &ipc.RequestResponse{
		RequestID:          req.ID,
		Kind:               req.Payload.Kind,
		Status:             req.Status,
		ActionID:           req.Payload.ActionID,
		Title:              req.Payload.Title,
		Summary:            req.Payload.Summary,
		Risk:               req.Payload.Risk,
		PayloadSHA256:      req.PayloadSHA256,
		Artifacts:          append([]artifact.Binding(nil), req.Payload.Artifacts...),
		DesktopName:        req.DesktopName,
		HasScreenshot:      req.HasScreenshot,
		ExpiresAt:          req.ExpiresAt,
		ApprovedBy:         req.ApprovedBy,
		CredentialIDPrefix: req.CredentialIDPrefix,
		DenyReason:         req.DenyReason,
		Result:             req.Result,
	}
	if includeURL && req.ViewToken != "" {
		resp.ApprovalURL = fmt.Sprintf("%s/approve/%s?t=%s", g.PublicBaseURL, url.PathEscape(req.ID), url.QueryEscape(req.ViewToken))
	}
	return resp
}

func writeApprovalErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, approval.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, approval.ErrInvalidViewToken):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, approval.ErrExpired):
		writeErr(w, http.StatusGone, err.Error())
	case errors.Is(err, approval.ErrAlreadyDecided):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
