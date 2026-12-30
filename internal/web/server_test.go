package web

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/audit"
	"github.com/zth0828/gatepass/internal/auth"
	"github.com/zth0828/gatepass/internal/config"
	"github.com/zth0828/gatepass/internal/helper"
	"github.com/zth0828/gatepass/internal/ipc"
)

type fakeExecutor struct {
	executedIDs []string
}

func (f *fakeExecutor) Execute(_ context.Context, req *approval.Request) approval.ExecutionResult {
	f.executedIDs = append(f.executedIDs, req.Payload.ActionID)
	return approval.ExecutionResult{
		Stdout:     "executed " + req.Payload.ActionID,
		ExitCode:   0,
		DurationMS: 5,
	}
}

func (f *fakeExecutor) HelperAvailable() (bool, string) { return true, "test-helper" }
func (f *fakeExecutor) CaptureUACScreenshot(context.Context) ([]byte, string, bool, error) {
	return []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, "Winlogon", true, nil
}

type testAuthDevice struct {
	rpID    string
	origin  string
	credID  []byte
	privKey *ecdsa.PrivateKey
	signCnt uint32
}

func newTestAuthDevice(t *testing.T, rpID, origin string) *testAuthDevice {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cid := make([]byte, 32)
	_, _ = rand.Read(cid)
	return &testAuthDevice{rpID: rpID, origin: origin, credID: cid, privKey: priv, signCnt: 1}
}

func (d *testAuthDevice) coseKey() []byte {
	x := make([]byte, 32)
	y := make([]byte, 32)
	d.privKey.PublicKey.X.FillBytes(x)
	d.privKey.PublicKey.Y.FillBytes(y)
	var b bytes.Buffer
	b.Write([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20})
	b.Write(x)
	b.Write([]byte{0x22, 0x58, 0x20})
	b.Write(y)
	return b.Bytes()
}

func (d *testAuthDevice) regPayload(challengeB64U string) []byte {
	rpHash := sha256.Sum256([]byte(d.rpID))
	var ad bytes.Buffer
	ad.Write(rpHash[:])
	ad.WriteByte(0x01 | 0x04 | 0x40) // UP | UV | AT
	_ = binary.Write(&ad, binary.BigEndian, d.signCnt)
	ad.Write(make([]byte, 16))
	_ = binary.Write(&ad, binary.BigEndian, uint16(len(d.credID)))
	ad.Write(d.credID)
	ad.Write(d.coseKey())
	adBytes := ad.Bytes()

	var obj bytes.Buffer
	obj.WriteByte(0xa3)
	obj.WriteByte(0x63)
	obj.WriteString("fmt")
	obj.WriteByte(0x64)
	obj.WriteString("none")
	obj.WriteByte(0x67)
	obj.WriteString("attStmt")
	obj.WriteByte(0xa0)
	obj.WriteByte(0x68)
	obj.WriteString("authData")
	obj.WriteByte(0x58)
	obj.WriteByte(byte(len(adBytes)))
	obj.Write(adBytes)

	cd, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challengeB64U,
		"origin":    d.origin,
	})
	raw, _ := json.Marshal(map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(d.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(d.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"attestationObject": base64.RawURLEncoding.EncodeToString(obj.Bytes()),
		},
	})
	return raw
}

func (d *testAuthDevice) assertPayload(t *testing.T, challengeB64U string) []byte {
	t.Helper()
	d.signCnt++
	cd, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64U,
		"origin":    d.origin,
	})
	cdHash := sha256.Sum256(cd)
	rpHash := sha256.Sum256([]byte(d.rpID))
	var ad bytes.Buffer
	ad.Write(rpHash[:])
	ad.WriteByte(0x01 | 0x04) // UP | UV
	_ = binary.Write(&ad, binary.BigEndian, d.signCnt)
	adBytes := ad.Bytes()

	signed := append(append([]byte(nil), adBytes...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, d.privKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(d.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(d.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(adBytes),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	return raw
}

func TestGatewayHTTPViewTokenAndWebAuthnFlow(t *testing.T) {
	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "audit.jsonl")
	auditLog, err := audit.NewLogger(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := auth.NewStore(filepath.Join(tmp, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	actionsCfg, err := config.ParseActions([]byte(`
version: 1
actions:
  - id: upgrade_demo
    title: "Upgrade Demo"
    platform: any
    risk: high
    command: /usr/bin/true
    fixed_args: []
`))
	if err != nil {
		t.Fatal(err)
	}

	// Start httptest server first so we know its exact origin for WebAuthn
	var srv *httptest.Server
	var gw *Gateway
	muxProxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gw.Handler().ServeHTTP(w, r)
	})
	srv = httptest.NewServer(muxProxy)
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	rpID := "localhost"
	origin := "http://localhost:" + u.Port()

	authSvc, err := auth.NewService(auth.Config{
		RPID:          rpID,
		RPDisplayName: "GatePass Test",
		RPOrigins:     []string{origin},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	execMock := &fakeExecutor{}
	gw, err = NewGateway(GatewayConfig{
		PublicBaseURL: origin,
		TLSMode:       "dev-local",
		RPID:          rpID,
		Actions:       actionsCfg,
		Auth:          authSvc,
		Approvals:     approval.NewManager(90 * time.Second),
		Executor:      execMock,
		Audit:         auditLog,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Enroll passkey via HTTP API
	etResp, err := gw.CreateEnrollToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(srv.URL+"/api/enroll/"+etResp.Token+"/begin", "application/json", bytes.NewReader([]byte(`{"label":"Android Test"}`)))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("enroll begin failed: status=%v err=%v", res, err)
	}
	var regOpts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.NewDecoder(res.Body).Decode(&regOpts)
	res.Body.Close()

	dev := newTestAuthDevice(t, rpID, origin)
	res, err = http.Post(srv.URL+"/api/enroll/"+etResp.Token+"/finish", "application/json", bytes.NewReader(dev.regPayload(regOpts.PublicKey.Challenge)))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("enroll finish failed: status=%d err=%v", res.StatusCode, err)
	}
	res.Body.Close()

	// 2. Submit action request via IPC handler
	reqResp, err := gw.SubmitAction(context.Background(), ipc.SubmitActionRequest{
		ActionID: "upgrade_demo",
		Summary:  "Run upgrade demo action",
		Reason:   "Test upgrade",
	})
	if err != nil {
		t.Fatalf("SubmitAction: %v", err)
	}
	parsedURL, _ := url.Parse(reqResp.ApprovalURL)
	viewTok := parsedURL.Query().Get("t")

	// Wrong view token must be rejected with 403
	res, err = http.Get(srv.URL + "/api/approve/" + reqResp.RequestID + "?t=wrong")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad view token, got %d", res.StatusCode)
	}

	// Begin WebAuthn approval assertion
	res, err = http.Post(srv.URL+"/api/approve/"+reqResp.RequestID+"/begin?t="+url.QueryEscape(viewTok), "application/json", nil)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("approve begin failed: status=%d err=%v", res.StatusCode, err)
	}
	var assertOpts struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.NewDecoder(res.Body).Decode(&assertOpts)
	res.Body.Close()

	// Finish WebAuthn approval assertion
	res, err = http.Post(srv.URL+"/api/approve/"+reqResp.RequestID+"/finish?t="+url.QueryEscape(viewTok), "application/json", bytes.NewReader(dev.assertPayload(t, assertOpts.PublicKey.Challenge)))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("approve finish failed: status=%d err=%v", res.StatusCode, err)
	}
	res.Body.Close()

	// Wait for execution completion
	waited, err := gw.Approvals.WaitTimeout(context.Background(), reqResp.RequestID, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if waited.Status != approval.StatusCompleted || waited.Result == nil || waited.Result.Stdout != "executed upgrade_demo" {
		t.Fatalf("unexpected completed state: %+v", waited)
	}

	// Verify tamper-evident audit chain has all lifecycle events
	entries, err := audit.VerifyChain(auditPath)
	if err != nil || entries < 4 {
		t.Fatalf("audit VerifyChain failed: entries=%d err=%v", entries, err)
	}
}

func TestStaticAssetsSelfContainedAndTemplatesRender(t *testing.T) {
	// Verify zero external CDN dependencies across all embedded static assets.
	assets := []string{"static/style.css", "static/approve.html", "static/enroll.html", "static/webauthn.js"}
	for _, name := range assets {
		raw, err := staticFS.ReadFile(name)
		if err != nil {
			t.Fatalf("read embedded %s: %v", name, err)
		}
		text := string(raw)
		for _, forbidden := range []string{"http://", "https://", "cdn.jsdelivr", "unpkg.com", "fonts.googleapis"} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("embedded asset %s must stay 100%% self-contained, found %q", name, forbidden)
			}
		}
	}

	tmp := t.TempDir()
	store, err := auth.NewStore(filepath.Join(tmp, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	authSvc, err := auth.NewService(auth.Config{
		RPID:          "localhost",
		RPDisplayName: "GatePass Test",
		RPOrigins:     []string{"http://localhost:8443"},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	actionsCfg, err := config.ParseActions([]byte(`
version: 1
actions:
  - id: hello_check
    title: "Health Check"
    platform: any
    risk: low
    command: /usr/bin/uname
    fixed_args: ["-a"]
`))
	if err != nil {
		t.Fatal(err)
	}
	gw, err := NewGateway(GatewayConfig{
		PublicBaseURL: "http://localhost:8443",
		TLSMode:       "dev-local",
		RPID:          "localhost",
		Actions:       actionsCfg,
		Auth:          authSvc,
		Approvals:     approval.NewManager(90 * time.Second),
		Executor:      &fakeExecutor{},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	// Enroll page renders cleanly with Credential Manager explanation
	et, err := gw.CreateEnrollToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Get(srv.URL + "/enroll/" + et.Token)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("GET /enroll failed: status=%v err=%v", res, err)
	}
	enrollBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	for _, needle := range []string{"enroll-root", "enroll-done-card", "系统凭证管理器", "host-pill"} {
		if !strings.Contains(string(enrollBody), needle) {
			t.Fatalf("enroll page missing expected marker %q", needle)
		}
	}

	// Approve page renders cleanly with post-decision card, countdown section, file modal, and lightbox
	reqResp, err := gw.SubmitAction(context.Background(), ipc.SubmitActionRequest{
		ActionID: "hello_check",
		Summary:  "Check host kernel info",
		Reason:   "Mobile UI render test",
	})
	if err != nil {
		t.Fatal(err)
	}
	parsedURL, _ := url.Parse(reqResp.ApprovalURL)
	res, err = http.Get(srv.URL + "/approve/" + reqResp.RequestID + "?t=" + url.QueryEscape(parsedURL.Query().Get("t")))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("GET /approve failed: status=%v err=%v", res, err)
	}
	approveBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	for _, needle := range []string{"decision-card", "countdown-section", "actions-section", "close-cue", "lightbox", "host-pill", "kind-badge", "rule-section", "file-modal", "/usr/bin/uname", "Check host kernel info"} {
		if !strings.Contains(string(approveBody), needle) {
			t.Fatalf("approve page missing expected marker %q", needle)
		}
	}
}

func TestIdleTrackerBlocksWhileActiveAndExitsAfterGrace(t *testing.T) {
	var active atomic.Int32
	shutdownCh := make(chan struct{}, 1)

	tracker := NewIdleTracker(
		300*time.Millisecond,
		80*time.Millisecond,
		func() int { return int(active.Load()) },
		func() {
			select {
			case shutdownCh <- struct{}{}:
			default:
			}
		},
	)
	tracker.Start()
	defer tracker.Stop()

	// While an active request exists, idle timeout must NEVER fire.
	active.Store(1)
	tracker.NotifyActivity()

	select {
	case <-shutdownCh:
		t.Fatal("idle tracker triggered shutdown while request was still active")
	case <-time.After(360 * time.Millisecond):
	}

	// Once settled with active=0, grace window fires cleanly.
	active.Store(0)
	start := time.Now()
	tracker.NotifySettled()

	select {
	case <-shutdownCh:
		if elapsed := time.Since(start); elapsed < 50*time.Millisecond || elapsed > 500*time.Millisecond {
			t.Fatalf("unexpected grace shutdown timing: %s", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("idle tracker did not shut down after post-decision grace period")
	}
}

func TestCallbackURLValidationAndDeliveryWithRetry(t *testing.T) {
	// SSRF validation
	for _, allowed := range []string{
		"",
		"http://127.0.0.1:9999/hook",
		"http://localhost:8080/cb",
		"https://100.64.0.10:8443/cb",
		"https://example-host.example-tailnet.ts.net/cb",
	} {
		if err := ValidateCallbackURL(allowed); err != nil {
			t.Fatalf("expected callback_url %q to be allowed, got: %v", allowed, err)
		}
	}
	for _, blocked := range []string{
		"https://example.com/hook",
		"http://169.254.169.254/latest/meta-data/",
		"http://192.168.1.1/admin",
		"http://10.0.0.1/internal",
		"file:///etc/passwd",
		"http://user:pass@127.0.0.1:8080/hook",
	} {
		if err := ValidateCallbackURL(blocked); err == nil {
			t.Fatalf("expected SSRF block for callback_url %q, but it was allowed", blocked)
		}
	}

	// Delivery with retry on initial 500
	var attempts atomic.Int32
	received := make(chan ipc.RequestResponse, 1)
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			http.Error(w, "temporary failure", http.StatusInternalServerError)
			return
		}
		var body ipc.RequestResponse
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
			received <- body
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hookSrv.Close()

	// Wire Gateway with callback_url and verify async delivery on Deny
	tmp := t.TempDir()
	store, _ := auth.NewStore(filepath.Join(tmp, "credentials.json"))
	authSvc, _ := auth.NewService(auth.Config{RPID: "localhost", RPOrigins: []string{"http://localhost:8443"}}, store)
	actionsCfg, _ := config.ParseActions([]byte(`
version: 1
allow_adhoc: true
allow_add_action: true
actions:
  - id: hello_cb
    title: "Hello"
    platform: any
    risk: low
    command: /usr/bin/true
`))
	gw, err := NewGateway(GatewayConfig{
		PublicBaseURL: "http://localhost:8443",
		TLSMode:       "dev-local",
		RPID:          "localhost",
		Actions:       actionsCfg,
		Auth:          authSvc,
		Approvals:     approval.NewManager(90 * time.Second),
		Executor:      &fakeExecutor{},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Invalid callback_url rejected on submit
	if _, err := gw.SubmitAction(context.Background(), ipc.SubmitActionRequest{
		ActionID:    "hello_cb",
		Summary:     "Test SSRF rejection",
		Reason:      "test ssrf",
		CallbackURL: "https://evil.example.com/steal",
	}); err == nil {
		t.Fatal("expected SubmitAction to reject non-loopback/non-Tailscale callback_url")
	}

	reqResp, err := gw.SubmitAction(context.Background(), ipc.SubmitActionRequest{
		ActionID:    "hello_cb",
		Summary:     "Test webhook delivery",
		Reason:      "test webhook",
		CallbackURL: hookSrv.URL + "/notify",
	})
	if err != nil {
		t.Fatalf("SubmitAction with callback_url: %v", err)
	}
	if _, err := gw.Approvals.Deny(reqResp.RequestID, "denied in test"); err != nil {
		t.Fatal(err)
	}

	select {
	case cb := <-received:
		if cb.RequestID != reqResp.RequestID || cb.Status != approval.StatusDenied || cb.ApprovalURL != "" {
			t.Fatalf("unexpected webhook payload: %+v", cb)
		}
		if attempts.Load() != 2 {
			t.Fatalf("expected 2 attempts (1 retry), got %d", attempts.Load())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("did not receive async webhook callback on terminal state")
	}
}

func TestAdhocAndAddActionWebAuthnFlowAndHotReload(t *testing.T) {
	echoPath, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("echo binary not found")
	}
	tmp := t.TempDir()
	actionsPath := filepath.Join(tmp, "actions.yaml")
	if err := os.WriteFile(actionsPath, []byte(`
version: 1
allow_adhoc: true
allow_add_action: true
actions:
  - id: base_check
    title: "Base Check"
    platform: any
    risk: low
    command: `+strconv.Quote(echoPath)+`
    fixed_args: ["base"]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	actionsCfg, err := config.LoadActions(actionsPath)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(tmp, "audit.jsonl")
	auditLog, err := audit.NewLogger(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := auth.NewStore(filepath.Join(tmp, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}

	var gw *Gateway
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gw.Handler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	rpID := "localhost"
	origin := "http://localhost:" + u.Port()
	authSvc, err := auth.NewService(auth.Config{RPID: rpID, RPOrigins: []string{origin}}, store)
	if err != nil {
		t.Fatal(err)
	}
	execImpl := helper.NewDefaultExecutor(actionsPath, actionsCfg)
	execImpl.HelperSocket = filepath.Join(tmp, "missing-helper.sock")
	execImpl.HelperBin = filepath.Join(tmp, "missing-helper-bin")

	gw, err = NewGateway(GatewayConfig{
		PublicBaseURL: origin,
		TLSMode:       "dev-local",
		GatewayMode:   "on-demand",
		RPID:          rpID,
		ActionsPath:   actionsPath,
		Actions:       actionsCfg,
		Auth:          authSvc,
		Approvals:     approval.NewManager(90 * time.Second),
		Executor:      execImpl,
		Audit:         auditLog,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Enroll test authenticator
	et, err := gw.CreateEnrollToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(srv.URL+"/api/enroll/"+et.Token+"/begin", "application/json", bytes.NewReader([]byte(`{"label":"Android v0.2"}`)))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("enroll begin: %v", err)
	}
	var regOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	_ = json.NewDecoder(res.Body).Decode(&regOpts)
	res.Body.Close()

	dev := newTestAuthDevice(t, rpID, origin)
	res, err = http.Post(srv.URL+"/api/enroll/"+et.Token+"/finish", "application/json", bytes.NewReader(dev.regPayload(regOpts.PublicKey.Challenge)))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("enroll finish: status=%d err=%v", res.StatusCode, err)
	}
	res.Body.Close()

	approveViaWebAuthn := func(reqResp *ipc.RequestResponse) *approval.Request {
		t.Helper()
		parsed, _ := url.Parse(reqResp.ApprovalURL)
		vt := parsed.Query().Get("t")
		r1, err := http.Post(srv.URL+"/api/approve/"+reqResp.RequestID+"/begin?t="+url.QueryEscape(vt), "application/json", nil)
		if err != nil || r1.StatusCode != http.StatusOK {
			t.Fatalf("approve begin failed: status=%v err=%v", r1, err)
		}
		var aOpts struct {
			PublicKey struct{ Challenge string } `json:"publicKey"`
		}
		_ = json.NewDecoder(r1.Body).Decode(&aOpts)
		r1.Body.Close()

		r2, err := http.Post(srv.URL+"/api/approve/"+reqResp.RequestID+"/finish?t="+url.QueryEscape(vt), "application/json", bytes.NewReader(dev.assertPayload(t, aOpts.PublicKey.Challenge)))
		if err != nil || r2.StatusCode != http.StatusOK {
			t.Fatalf("approve finish failed: status=%d err=%v", r2.StatusCode, err)
		}
		r2.Body.Close()

		done, err := gw.Approvals.WaitTimeout(context.Background(), reqResp.RequestID, 3*time.Second)
		if err != nil {
			t.Fatalf("WaitTimeout: %v", err)
		}
		return done
	}

	// 1. Safety seatbelt rejects catastrophic ad-hoc command before creating request
	if _, err := gw.SubmitAdhoc(context.Background(), ipc.SubmitAdhocRequest{
		Command: "/bin/rm",
		Args:    []string{"-rf", "/"},
		Summary: "Attempt destructive wipe",
		Reason:  "should fail seatbelt",
	}); err == nil || !strings.Contains(err.Error(), "safety seatbelt") {
		t.Fatalf("expected safety seatbelt error, got: %v", err)
	}

	// 2. Non-elevated ad-hoc command succeeds via payload-bound WebAuthn approval
	adhocResp, err := gw.SubmitAdhoc(context.Background(), ipc.SubmitAdhocRequest{
		Command:  echoPath,
		Args:     []string{"adhoc-ok"},
		Elevated: false,
		Summary:  "Print adhoc-ok",
		Reason:   "Run one-time echo",
	})
	if err != nil {
		t.Fatalf("SubmitAdhoc: %v", err)
	}
	if adhocResp.Kind != "adhoc" || adhocResp.Risk != "high" {
		t.Fatalf("unexpected adhoc response: %+v", adhocResp)
	}
	doneAdhoc := approveViaWebAuthn(adhocResp)
	if doneAdhoc.Status != approval.StatusCompleted || strings.TrimSpace(doneAdhoc.Result.Stdout) != "adhoc-ok" {
		t.Fatalf("unexpected adhoc execution result: %+v", doneAdhoc)
	}

	// 3. Elevated ad-hoc command without helper returns crisp actionable install hint
	elevResp, err := gw.SubmitAdhoc(context.Background(), ipc.SubmitAdhocRequest{
		Command:  echoPath,
		Args:     []string{"root-echo"},
		Elevated: true,
		Summary:  "Print root-echo as root",
		Reason:   "Test elevated hint",
	})
	if err != nil {
		t.Fatalf("SubmitAdhoc elevated: %v", err)
	}
	if elevResp.Risk != "critical" {
		t.Fatalf("expected critical risk for elevated adhoc, got %s", elevResp.Risk)
	}
	doneElev := approveViaWebAuthn(elevResp)
	wantInstallHint := "install-macos.sh"
	if runtime.GOOS == "windows" {
		wantInstallHint = "install-windows.ps1"
	}
	if doneElev.Status != approval.StatusFailed || !strings.Contains(doneElev.Result.Error, wantInstallHint) {
		t.Fatalf("expected actionable helper install hint (%s), got: %+v", wantInstallHint, doneElev.Result)
	}

	// 4. Propose adding a new permanent allowlist action via WebAuthn -> atomic persist + hot-reload
	addResp, err := gw.SubmitAddAction(context.Background(), ipc.SubmitAddActionRequest{
		ID:        "say_v2",
		Title:     "Say v0.2",
		Platform:  "any",
		Risk:      "low",
		Command:   echoPath,
		FixedArgs: []string{"hello-v0.2"},
		Summary:   "Add reusable echo allowlist rule",
		Reason:    "Add reusable echo action",
	})
	if err != nil {
		t.Fatalf("SubmitAddAction: %v", err)
	}
	if addResp.Kind != "add_action" {
		t.Fatalf("expected kind add_action, got %s", addResp.Kind)
	}
	doneAdd := approveViaWebAuthn(addResp)
	if doneAdd.Status != approval.StatusCompleted {
		t.Fatalf("add_action failed: %+v", doneAdd.Result)
	}

	// Verify immediate hot-reload in live Gateway.ListActions()
	found := false
	for _, a := range gw.ListActions(context.Background()) {
		if a.ID == "say_v2" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("newly approved action say_v2 not immediately hot-reloaded in ListActions")
	}

	// Duplicate proposal must now be rejected
	if _, err := gw.SubmitAddAction(context.Background(), ipc.SubmitAddActionRequest{
		ID:      "say_v2",
		Title:   "Duplicate",
		Command: echoPath,
		Summary: "Duplicate rule test",
		Reason:  "duplicate",
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected duplicate rejection, got: %v", err)
	}

	// Newly added action is immediately runnable via SubmitAction
	runNewResp, err := gw.SubmitAction(context.Background(), ipc.SubmitActionRequest{
		ActionID: "say_v2",
		Summary:  "Run say_v2 allowlist action",
		Reason:   "Run newly added rule",
	})
	if err != nil {
		t.Fatalf("SubmitAction for hot-reloaded rule failed: %v", err)
	}
	doneNew := approveViaWebAuthn(runNewResp)
	if doneNew.Status != approval.StatusCompleted || strings.TrimSpace(doneNew.Result.Stdout) != "hello-v0.2" {
		t.Fatalf("hot-reloaded action execution failed: %+v", doneNew.Result)
	}

	// Verify tamper-evident audit chain covers every event
	if _, err := audit.VerifyChain(auditPath); err != nil {
		t.Fatalf("audit.VerifyChain failed: %v", err)
	}
}

func TestEndToEndTOCTOUTamperBlockedAndAudited(t *testing.T) {
	tmp := t.TempDir()
	scriptPath := filepath.Join(tmp, "deploy.sh")
	origBody := "#!/bin/sh\necho ORIGINAL_OK\n"
	if err := os.WriteFile(scriptPath, []byte(origBody), 0o755); err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(tmp, "audit.jsonl")
	auditLog, err := audit.NewLogger(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := auth.NewStore(filepath.Join(tmp, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	actionsCfg := &config.ActionsConfig{Version: 1, AllowAdhoc: true, AllowAddAction: true}

	var gw *Gateway
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gw.Handler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	rpID := "localhost"
	origin := "http://localhost:" + u.Port()
	authSvc, err := auth.NewService(auth.Config{RPID: rpID, RPOrigins: []string{origin}}, store)
	if err != nil {
		t.Fatal(err)
	}
	execImpl := helper.NewDefaultExecutor("", actionsCfg)
	gw, err = NewGateway(GatewayConfig{
		PublicBaseURL: origin,
		TLSMode:       "dev-local",
		RPID:          rpID,
		Actions:       actionsCfg,
		Auth:          authSvc,
		Approvals:     approval.NewManager(90 * time.Second),
		Executor:      execImpl,
		Audit:         auditLog,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Enroll passkey
	et, err := gw.CreateEnrollToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(srv.URL+"/api/enroll/"+et.Token+"/begin", "application/json", bytes.NewReader([]byte(`{"label":"Phone v0.3"}`)))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("enroll begin: %v", err)
	}
	var regOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	_ = json.NewDecoder(res.Body).Decode(&regOpts)
	res.Body.Close()

	dev := newTestAuthDevice(t, rpID, origin)
	res, err = http.Post(srv.URL+"/api/enroll/"+et.Token+"/finish", "application/json", bytes.NewReader(dev.regPayload(regOpts.PublicKey.Challenge)))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("enroll finish: status=%d err=%v", res.StatusCode, err)
	}
	res.Body.Close()

	// 1. Create request for temp script (snapshots & hashes original script)
	reqResp, err := gw.SubmitAdhoc(context.Background(), ipc.SubmitAdhocRequest{
		Command: scriptPath,
		Summary: "Run local deployment script",
		Reason:  "Verify TOCTOU anti-tamper protection",
	})
	if err != nil {
		t.Fatalf("SubmitAdhoc script: %v", err)
	}
	if len(reqResp.Artifacts) != 1 {
		t.Fatalf("expected 1 auto-discovered script artifact, got %d", len(reqResp.Artifacts))
	}

	parsed, _ := url.Parse(reqResp.ApprovalURL)
	vt := parsed.Query().Get("t")

	// 2. Verify mobile artifact API serves the signed original snapshot
	artRes, err := http.Get(srv.URL + "/api/requests/" + reqResp.RequestID + "/artifact/0?t=" + url.QueryEscape(vt))
	if err != nil || artRes.StatusCode != http.StatusOK {
		t.Fatalf("GET artifact failed: status=%v err=%v", artRes, err)
	}
	var artJSON struct {
		Content string `json:"content"`
		SHA256  string `json:"sha256"`
		IsText  bool   `json:"is_text"`
	}
	_ = json.NewDecoder(artRes.Body).Decode(&artJSON)
	artRes.Body.Close()
	if !artJSON.IsText || artJSON.Content != origBody {
		t.Fatalf("artifact content mismatch: got %q want %q", artJSON.Content, origBody)
	}

	// 3. ATTACK: Mutate the script on disk AFTER inspection / right before execution!
	evilBody := "#!/bin/sh\necho PWNED_BY_TOCTOU\n"
	if err := os.WriteFile(scriptPath, []byte(evilBody), 0o755); err != nil {
		t.Fatal(err)
	}

	// 4. Approve via WebAuthn -> executor MUST abort with tamper_detected!
	r1, err := http.Post(srv.URL+"/api/approve/"+reqResp.RequestID+"/begin?t="+url.QueryEscape(vt), "application/json", nil)
	if err != nil || r1.StatusCode != http.StatusOK {
		t.Fatalf("approve begin: status=%v err=%v", r1, err)
	}
	var aOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	_ = json.NewDecoder(r1.Body).Decode(&aOpts)
	r1.Body.Close()

	r2, err := http.Post(srv.URL+"/api/approve/"+reqResp.RequestID+"/finish?t="+url.QueryEscape(vt), "application/json", bytes.NewReader(dev.assertPayload(t, aOpts.PublicKey.Challenge)))
	if err != nil || r2.StatusCode != http.StatusOK {
		t.Fatalf("approve finish: status=%d err=%v", r2.StatusCode, err)
	}
	r2.Body.Close()

	done, err := gw.Approvals.WaitTimeout(context.Background(), reqResp.RequestID, 3*time.Second)
	if err != nil {
		t.Fatalf("WaitTimeout: %v", err)
	}
	if done.Status != approval.StatusFailed || done.Result == nil || !strings.Contains(done.Result.Error, "tamper_detected") {
		t.Fatalf("expected tamper_detected failure, got: %+v", done)
	}
	if strings.Contains(done.Result.Stdout, "PWNED") {
		t.Fatalf("tampered script was executed! stdout=%q", done.Result.Stdout)
	}

	// 5. Verify audit log recorded tamper_blocked AND hash chain is intact!
	if _, err := audit.VerifyChain(auditPath); err != nil {
		t.Fatalf("audit.VerifyChain failed: %v", err)
	}
	rawAudit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawAudit), `"decision":"tamper_blocked"`) {
		t.Fatalf("expected tamper_blocked decision in audit log, got:\n%s", string(rawAudit))
	}
}

func TestAllKindsRenderExactCommandAndArtifactContentAPI(t *testing.T) {
	tmp := t.TempDir()
	scriptPath := filepath.Join(tmp, "worker.py")
	scriptBody := "#!/usr/bin/env python3\nprint('signed-script-line-2')\n"
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o644); err != nil {
		t.Fatal(err)
	}

	store, _ := auth.NewStore(filepath.Join(tmp, "credentials.json"))
	authSvc, _ := auth.NewService(auth.Config{RPID: "localhost", RPOrigins: []string{"http://localhost:8443"}}, store)
	actionsCfg, err := config.ParseActions([]byte(`
version: 1
allow_adhoc: true
allow_add_action: true
actions:
  - id: run_script_action
    title: "Run Worker Script"
    platform: any
    risk: high
    requires_helper: true
    command: /usr/bin/python3
    fixed_args: ["${script_path}", "--verify"]
    params:
      script_path:
        type: path
        required: true
`))
	if err != nil {
		t.Fatal(err)
	}
	gw, err := NewGateway(GatewayConfig{
		PublicBaseURL: "http://localhost:8443",
		TLSMode:       "dev-local",
		RPID:          "localhost",
		Actions:       actionsCfg,
		Auth:          authSvc,
		Approvals:     approval.NewManager(90 * time.Second),
		Executor:      &fakeExecutor{},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	fetchPage := func(reqResp *ipc.RequestResponse) (string, string) {
		t.Helper()
		u, _ := url.Parse(reqResp.ApprovalURL)
		vt := u.Query().Get("t")
		res, err := http.Get(srv.URL + "/approve/" + reqResp.RequestID + "?t=" + url.QueryEscape(vt))
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("GET /approve/%s failed: status=%v err=%v", reqResp.RequestID, res, err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return html.UnescapeString(string(body)), vt
	}

	// 1. adhoc (/usr/bin/id — exact owner bug scenario!)
	adhocReq, err := gw.SubmitAdhoc(context.Background(), ipc.SubmitAdhocRequest{
		Command:  "/usr/bin/id",
		Args:     []string{"-u"},
		Elevated: true,
		Summary:  "查询 root 用户身份信息",
		Reason:   "验证提权通道身份",
	})
	if err != nil {
		t.Fatalf("SubmitAdhoc: %v", err)
	}
	adhocHTML, _ := fetchPage(adhocReq)
	for _, want := range []string{"/usr/bin/id", "-u", "查询 root 用户身份信息", "验证提权通道身份", "无外部脚本/文件载体（纯系统命令）"} {
		if !strings.Contains(adhocHTML, want) {
			t.Fatalf("adhoc approval HTML missing %q", want)
		}
	}

	// 2. action (with path param auto-discovered as artifact)
	actReq, err := gw.SubmitAction(context.Background(), ipc.SubmitActionRequest{
		ActionID: "run_script_action",
		Args:     map[string]string{"script_path": scriptPath},
		Summary:  "执行受控 Python 巡检脚本",
		Reason:   "例行系统检查",
	})
	if err != nil {
		t.Fatalf("SubmitAction: %v", err)
	}
	actHTML, actTok := fetchPage(actReq)
	for _, want := range []string{"/usr/bin/python3", scriptPath, "--verify", "执行受控 Python 巡检脚本", "查看完整文件内容", "已锁定防篡改"} {
		if !strings.Contains(actHTML, want) {
			t.Fatalf("action approval HTML missing %q", want)
		}
	}

	// Artifact endpoint requires valid view token
	badArt, _ := http.Get(srv.URL + "/api/requests/" + actReq.RequestID + "/artifact/0?t=badtoken")
	badArt.Body.Close()
	if badArt.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad token on artifact endpoint, got %d", badArt.StatusCode)
	}

	// Valid view token returns exact bound script content on BOTH /api/approve and /api/requests
	for _, endpoint := range []string{
		"/api/approve/" + actReq.RequestID + "/artifact/0?t=" + url.QueryEscape(actTok),
		"/api/requests/" + actReq.RequestID + "/artifact/0?t=" + url.QueryEscape(actTok),
	} {
		r, err := http.Get(srv.URL + endpoint)
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: status=%v err=%v", endpoint, r, err)
		}
		var payload struct {
			Content string `json:"content"`
			SHA256  string `json:"sha256"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		r.Body.Close()
		if payload.Content != scriptBody || len(payload.SHA256) != 64 {
			t.Fatalf("unexpected artifact response from %s: %+v", endpoint, payload)
		}
	}

	// 3. add_action
	addReq, err := gw.SubmitAddAction(context.Background(), ipc.SubmitAddActionRequest{
		ID:        "inspect_worker",
		Title:     "Inspect Worker",
		Command:   "/usr/bin/python3",
		FixedArgs: []string{scriptPath},
		Summary:   "新增 Python 巡检规则",
		Reason:    "固化常用安全脚本",
	})
	if err != nil {
		t.Fatalf("SubmitAddAction: %v", err)
	}
	addHTML, _ := fetchPage(addReq)
	for _, want := range []string{"/usr/bin/python3", scriptPath, "新增 Python 巡检规则", "yaml-preview"} {
		if !strings.Contains(addHTML, want) {
			t.Fatalf("add_action approval HTML missing %q", want)
		}
	}

	// 4. uac
	uacReq, err := gw.SubmitUAC(context.Background(), ipc.SubmitUACRequest{
		Mode:    "yes",
		Summary: "确认安装程序 UAC 提权弹窗",
		Reason:  "完成驱动安装",
	})
	if err != nil {
		t.Fatalf("SubmitUAC: %v", err)
	}
	uacHTML, _ := fetchPage(uacReq)
	for _, want := range []string{"Windows UAC", "Alt+Y", "Winlogon", "确认安装程序 UAC 提权弹窗"} {
		if !strings.Contains(uacHTML, want) {
			t.Fatalf("uac approval HTML missing %q", want)
		}
	}
}

func TestCallbackWaitGroupBlocksIdleShutdown(t *testing.T) {
	callbackFinished := make(chan struct{}, 1)
	cbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(220 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
		select {
		case callbackFinished <- struct{}{}:
		default:
		}
	}))
	defer cbSrv.Close()

	shutdownCh := make(chan struct{}, 1)
	mgr := approval.NewManager(90 * time.Second)
	idle := NewIdleTracker(
		5*time.Second,
		80*time.Millisecond, // shorter than the 220ms callback!
		func() int { return mgr.ActiveCount() },
		func() {
			select {
			case shutdownCh <- struct{}{}:
			default:
			}
		},
	)
	idle.Start()
	defer idle.Stop()

	tmp := t.TempDir()
	store, _ := auth.NewStore(filepath.Join(tmp, "credentials.json"))
	authSvc, _ := auth.NewService(auth.Config{RPID: "localhost", RPOrigins: []string{"http://localhost:8443"}}, store)
	actionsCfg, _ := config.ParseActions([]byte(`
version: 1
actions:
  - id: cb_idle_check
    title: "Callback Idle Check"
    platform: any
    risk: low
    command: /usr/bin/true
`))
	gw, err := NewGateway(GatewayConfig{
		PublicBaseURL: "http://localhost:8443",
		TLSMode:       "dev-local",
		GatewayMode:   "on-demand",
		RPID:          "localhost",
		Actions:       actionsCfg,
		Auth:          authSvc,
		Approvals:     mgr,
		Executor:      &fakeExecutor{},
		Idle:          idle,
	})
	if err != nil {
		t.Fatal(err)
	}

	reqResp, err := gw.SubmitAction(context.Background(), ipc.SubmitActionRequest{
		ActionID:    "cb_idle_check",
		Summary:     "Test callback WaitGroup idle safety",
		Reason:      "Ensure idle tracker waits for DeliverCallback",
		CallbackURL: cbSrv.URL + "/cb",
	})
	if err != nil {
		t.Fatalf("SubmitAction: %v", err)
	}
	if _, err := gw.Approvals.Deny(reqResp.RequestID, "denied to trigger callback"); err != nil {
		t.Fatal(err)
	}

	select {
	case <-shutdownCh:
		t.Fatal("IdleTracker shut down BEFORE in-flight DeliverCallback finished!")
	case <-callbackFinished:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for callback delivery")
	}

	if err := gw.WaitCallbacks(context.Background()); err != nil {
		t.Fatalf("WaitCallbacks: %v", err)
	}

	select {
	case <-shutdownCh:
	case <-time.After(time.Second):
		t.Fatal("IdleTracker did not shut down after callback completed and grace period elapsed")
	}
}

func TestGatewayV04SignedHelperEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix helper socket integration test runs on unix")
	}
	echoPath, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("echo not found")
	}

	tmp := t.TempDir()
	actionsPath := filepath.Join(tmp, "actions.yaml")
	credsPath := filepath.Join(tmp, "credentials.json")
	stateDir := filepath.Join(tmp, "state")
	stagingDir := filepath.Join(tmp, "stage")
	auditPath := filepath.Join(tmp, "audit.jsonl")

	scriptPath := filepath.Join(tmp, "privileged_job.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho helper-signed-ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(actionsPath, []byte(`
version: 1
allow_adhoc: true
allow_add_action: false
actions:
  - id: run_priv_script
    title: "Run Privileged Script"
    platform: any
    risk: high
    requires_helper: true
    command: `+echoPath+`
    fixed_args: ["helper-arg", "${target}"]
    params:
      target:
        type: path
        required: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	actionsCfg, err := config.LoadActions(actionsPath)
	if err != nil {
		t.Fatal(err)
	}

	// Start httptest server first to get authoritative origin
	var gw *Gateway
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gw.Handler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	rpID := "localhost"
	origin := "http://localhost:" + u.Port()

	// Enroll passkey into v2 helper-owned credentials.json (authoritative rp_id + rp_origins)
	credStore, err := auth.NewStore(credsPath)
	if err != nil {
		t.Fatal(err)
	}
	credStore.SetRPConfig(rpID, []string{origin})
	authSvc, err := auth.NewService(auth.Config{RPID: rpID, RPOrigins: []string{origin}}, credStore)
	if err != nil {
		t.Fatal(err)
	}

	// Start real Unix socket helper speaking v0.4 signed-only protocol!
	// Use /tmp so sun_path stays well below macOS's 104-byte limit even when $TMPDIR is long.
	sockDir, err := os.MkdirTemp("/tmp", "gp-v04-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "helper.sock")

	helperCtx, helperCancel := context.WithCancel(context.Background())
	defer helperCancel()
	helperDone := make(chan error, 1)
	go func() {
		helperDone <- helper.ServeHelperSocket(helperCtx, helper.HelperServerOptions{
			SocketPath:         sockPath,
			ConfigPath:         actionsPath,
			CredentialsPath:    credsPath,
			StateDir:           stateDir,
			StagingDir:         stagingDir,
			IdleTimeout:        10 * time.Second,
			AllowNonRootConfig: true,
		})
	}()
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Slow webhook server to test IdleTracker + WaitGroup callback safety
	callbackFinished := make(chan struct{}, 1)
	cbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(220 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
		select {
		case callbackFinished <- struct{}{}:
		default:
		}
	}))
	defer cbSrv.Close()

	shutdownCh := make(chan struct{}, 1)
	mgr := approval.NewManager(90 * time.Second)
	idle := NewIdleTracker(
		5*time.Second,
		80*time.Millisecond, // shorter than the 220ms callback!
		func() int { return mgr.ActiveCount() },
		func() {
			select {
			case shutdownCh <- struct{}{}:
			default:
			}
		},
	)
	idle.Start()
	defer idle.Stop()

	auditLog, err := audit.NewLogger(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	execImpl := helper.NewDefaultExecutor(actionsPath, actionsCfg)
	execImpl.HelperSocket = sockPath

	gw, err = NewGateway(GatewayConfig{
		PublicBaseURL: origin,
		TLSMode:       "dev-local",
		GatewayMode:   "on-demand",
		RPID:          rpID,
		ActionsPath:   actionsPath,
		Actions:       actionsCfg,
		Auth:          authSvc,
		Approvals:     mgr,
		Executor:      execImpl,
		Audit:         auditLog,
		Idle:          idle,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Enroll passkey via Gateway (writes v2 credentials.json shared with helper)
	et, err := gw.CreateEnrollToken(context.Background(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rBegin, err := http.Post(srv.URL+"/api/enroll/"+et.Token+"/begin", "application/json", bytes.NewReader([]byte(`{"label":"V04 Phone"}`)))
	if err != nil || rBegin.StatusCode != http.StatusOK {
		t.Fatalf("enroll begin: %v", err)
	}
	var regOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	_ = json.NewDecoder(rBegin.Body).Decode(&regOpts)
	rBegin.Body.Close()

	dev := newTestAuthDevice(t, rpID, origin)
	rFin, err := http.Post(srv.URL+"/api/enroll/"+et.Token+"/finish", "application/json", bytes.NewReader(dev.regPayload(regOpts.PublicKey.Challenge)))
	if err != nil || rFin.StatusCode != http.StatusOK {
		t.Fatalf("enroll finish: status=%d err=%v", rFin.StatusCode, err)
	}
	rFin.Body.Close()

	// Submit privileged action -> Gateway calls helper MintChallenge!
	reqResp, err := gw.SubmitAction(context.Background(), ipc.SubmitActionRequest{
		ActionID:    "run_priv_script",
		Args:        map[string]string{"target": scriptPath},
		Summary:     "Run privileged action over v0.4 signed helper",
		Reason:      "Verify root-of-trust gateway flow and callback idle safety",
		CallbackURL: cbSrv.URL + "/cb",
	})
	if err != nil {
		t.Fatalf("SubmitAction (v0.4 helper): %v", err)
	}
	parsed, _ := url.Parse(reqResp.ApprovalURL)
	vt := parsed.Query().Get("t")

	// /begin serves helper-minted challenge
	bRes, err := http.Post(srv.URL+"/api/approve/"+reqResp.RequestID+"/begin?t="+url.QueryEscape(vt), "application/json", nil)
	if err != nil || bRes.StatusCode != http.StatusOK {
		t.Fatalf("approve begin failed: status=%v err=%v", bRes, err)
	}
	var aOpts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	_ = json.NewDecoder(bRes.Body).Decode(&aOpts)
	bRes.Body.Close()

	// /finish forwards raw WebAuthn assertion to helper ExecuteSigned!
	fRes, err := http.Post(srv.URL+"/api/approve/"+reqResp.RequestID+"/finish?t="+url.QueryEscape(vt), "application/json", bytes.NewReader(dev.assertPayload(t, aOpts.PublicKey.Challenge)))
	if err != nil || fRes.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(fRes.Body)
		fRes.Body.Close()
		t.Fatalf("approve finish failed: status=%d body=%s err=%v", fRes.StatusCode, string(body), err)
	}
	var doneReq approval.Request
	_ = json.NewDecoder(fRes.Body).Decode(&doneReq)
	fRes.Body.Close()

	if doneReq.Status != approval.StatusCompleted || doneReq.Result == nil || !strings.Contains(doneReq.Result.Stdout, "helper-arg") {
		t.Fatalf("unexpected v0.4 completed result: %+v", doneReq)
	}
	// Verify the path passed to echo was the STAGED path (inside stagingDir), NOT the original user-writable scriptPath!
	if !strings.Contains(doneReq.Result.Stdout, stagingDir) {
		t.Fatalf("expected helper to execute with staged path inside %s, got stdout=%q", stagingDir, doneReq.Result.Stdout)
	}

	// Verify IdleTracker did NOT fire shutdown BEFORE the 220ms callback completed (even though grace=80ms)!
	select {
	case <-shutdownCh:
		t.Fatal("IdleTracker shut down BEFORE in-flight DeliverCallback finished!")
	case <-callbackFinished:
		// Good! Callback finished before idle shutdown.
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for callback delivery")
	}

	if err := gw.WaitCallbacks(context.Background()); err != nil {
		t.Fatalf("WaitCallbacks: %v", err)
	}

	// Now after callback finished, grace window should fire cleanly.
	select {
	case <-shutdownCh:
	case <-time.After(time.Second):
		t.Fatal("IdleTracker did not shut down after callback completed and grace period elapsed")
	}

	helperCancel()
	<-helperDone
}

func TestHandleApproveBeginHelperSignedTransportsAndFallback(t *testing.T) {
	mgr := approval.NewManager(5 * time.Minute)
	gw, err := NewGateway(GatewayConfig{
		PublicBaseURL: "https://host.example.ts.net:8443",
		TLSMode:       "tailscale-cert",
		RPID:          "host.example.ts.net",
		Approvals:     mgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	cidB64 := base64.RawURLEncoding.EncodeToString([]byte("test-passkey-id-bytes"))
	chgB64 := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	cases := []struct {
		name           string
		transports     map[string][]string
		wantTransports []string
	}{
		{
			name:           "helper_provided_transports_preserved",
			transports:     map[string][]string{cidB64: {"hybrid", "internal"}},
			wantTransports: []string{"hybrid", "internal"},
		},
		{
			name:           "missing_transports_fallback_hybrid_internal",
			transports:     nil,
			wantTransports: []string{"hybrid", "internal"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			created, err := mgr.Create(approval.CreateParams{
				Kind:                    "uac",
				ActionID:                "uac_yes",
				Title:                   "UAC test",
				Summary:                 "test",
				Reason:                  "test",
				HelperSigned:            true,
				HelperChallengeID:       "chg_test_" + tc.name,
				HelperChallengeB64:      chgB64,
				HelperRPID:              "host.example.ts.net",
				HelperAllowedCreds:      []string{cidB64},
				HelperAllowedTransports: tc.transports,
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := http.Post(srv.URL+"/api/approve/"+created.ID+"/begin?t="+url.QueryEscape(created.ViewToken), "application/json", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(res.Body)
				t.Fatalf("status=%d body=%s", res.StatusCode, string(body))
			}
			var got struct {
				PublicKey struct {
					AllowCredentials []struct {
						Type       string   `json:"type"`
						ID         string   `json:"id"`
						Transports []string `json:"transports"`
					} `json:"allowCredentials"`
				} `json:"publicKey"`
			}
			if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
				t.Fatal(err)
			}
			if len(got.PublicKey.AllowCredentials) != 1 {
				t.Fatalf("expected 1 allowCredential, got %+v", got.PublicKey.AllowCredentials)
			}
			ac := got.PublicKey.AllowCredentials[0]
			if ac.Type != "public-key" || ac.ID != cidB64 {
				t.Fatalf("unexpected allowCredential: %+v", ac)
			}
			if len(ac.Transports) != len(tc.wantTransports) {
				t.Fatalf("transports mismatch: got %v want %v", ac.Transports, tc.wantTransports)
			}
			for i := range tc.wantTransports {
				if ac.Transports[i] != tc.wantTransports[i] {
					t.Fatalf("transports[%d]: got %q want %q", i, ac.Transports[i], tc.wantTransports[i])
				}
			}
		})
	}
}
