package ipc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/config"
)

// shortSocketDir returns a short temporary directory on Unix so Unix domain
// socket paths stay well below macOS's 104-byte sun_path limit even when
// $TMPDIR is long (e.g. GitHub Actions macos-latest runners).
func shortSocketDir(t *testing.T, prefix string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatalf("MkdirTemp(/tmp, %q): %v", prefix, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type stubHandler struct{}

func (stubHandler) Status(context.Context) StatusResponse {
	return StatusResponse{OK: true, GatewayRunning: true, GatewayMode: "on-demand", Host: "test-host", OS: "darwin", EnrolledPasskeys: 1}
}
func (stubHandler) ListActions(context.Context) []ActionSummary {
	return []ActionSummary{{ID: "restart_service", Title: "Restart", Risk: "medium", Platform: "darwin"}}
}
func (stubHandler) SubmitAction(_ context.Context, req SubmitActionRequest) (*RequestResponse, error) {
	return &RequestResponse{RequestID: "req_123", Kind: "action", Status: approval.StatusPending, ActionID: req.ActionID, ApprovalURL: "https://host/approve/req_123?t=tok"}, nil
}
func (stubHandler) SubmitUAC(_ context.Context, req SubmitUACRequest) (*RequestResponse, error) {
	return &RequestResponse{RequestID: "req_uac", Kind: "uac", Status: approval.StatusPending, ActionID: "uac_" + req.Mode, HasScreenshot: true}, nil
}
func (stubHandler) SubmitAdhoc(_ context.Context, req SubmitAdhocRequest) (*RequestResponse, error) {
	return &RequestResponse{RequestID: "req_adhoc", Kind: "adhoc", Status: approval.StatusPending, ActionID: "adhoc_cmd", Risk: "high"}, nil
}
func (stubHandler) SubmitAddAction(_ context.Context, req SubmitAddActionRequest) (*RequestResponse, error) {
	return &RequestResponse{RequestID: "req_add", Kind: "add_action", Status: approval.StatusPending, ActionID: "add_action:" + req.ID, Risk: "high"}, nil
}
func (stubHandler) CheckRequest(_ context.Context, id string) (*RequestResponse, error) {
	return &RequestResponse{RequestID: id, Status: approval.StatusCompleted}, nil
}
func (stubHandler) WaitRequest(_ context.Context, id string, _ time.Duration) (*RequestResponse, error) {
	return &RequestResponse{RequestID: id, Status: approval.StatusCompleted}, nil
}

func TestIPCAuthAndStrictNonApprovalIsolation(t *testing.T) {
	token := "secret-ipc-token-123"
	srv := httptest.NewServer(NewMCPHTTPHandler(token, stubHandler{}))
	defer srv.Close()

	// Missing bearer token -> 401
	res, err := http.Get(srv.URL + "/ipc/status")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", res.StatusCode)
	}

	// Wrong bearer token -> 401
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/ipc/status", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", res.StatusCode)
	}

	// Valid bearer token cannot approve or enroll (routes do not exist -> 404)
	for _, forbiddenPath := range []string{
		"/api/approve/req_123/finish",
		"/ipc/approve/req_123",
		"/admin/enroll-token",
		"/enroll/tok",
	} {
		r, _ := http.NewRequest(http.MethodPost, srv.URL+forbiddenPath, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for forbidden route %s on MCP IPC, got %d", forbiddenPath, resp.StatusCode)
		}
	}

	// Unix/loopback end-to-end ListenMCP + DialMCP
	paths := config.Paths{ConfigDir: shortSocketDir(t, "gp-ipc-")}
	ep, err := ListenMCP(paths)
	if err != nil {
		t.Fatalf("ListenMCP: %v", err)
	}
	defer ep.Cleanup()

	httpSrv := &http.Server{Handler: NewMCPHTTPHandler(ep.Token, stubHandler{})}
	go func() { _ = httpSrv.Serve(ep.Listener) }()
	defer httpSrv.Close()

	client, err := DialMCP(paths)
	if err != nil {
		t.Fatalf("DialMCP: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	st, err := client.Status(ctx)
	if err != nil || !st.OK || st.EnrolledPasskeys != 1 {
		t.Fatalf("Status: %+v err=%v", st, err)
	}
	acts, err := client.ListActions(ctx)
	if err != nil || len(acts) != 1 || acts[0].ID != "restart_service" {
		t.Fatalf("ListActions: %+v err=%v", acts, err)
	}
	adhocResp, err := client.SubmitAdhoc(ctx, SubmitAdhocRequest{Command: "/usr/bin/uname", Args: []string{"-a"}, Reason: "test"})
	if err != nil || adhocResp.Kind != "adhoc" {
		t.Fatalf("SubmitAdhoc: %+v err=%v", adhocResp, err)
	}
	addResp, err := client.SubmitAddAction(ctx, SubmitAddActionRequest{ID: "demo_new", Title: "Demo", Command: "/usr/bin/uname", Reason: "test"})
	if err != nil || addResp.Kind != "add_action" {
		t.Fatalf("SubmitAddAction: %+v err=%v", addResp, err)
	}
	waitResp, err := client.WaitRequest(ctx, "req_123", 5*time.Second)
	if err != nil || waitResp.Status != approval.StatusCompleted {
		t.Fatalf("WaitRequest: %+v err=%v", waitResp, err)
	}
}
