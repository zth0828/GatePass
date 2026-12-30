package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/audit"
	"github.com/zth0828/gatepass/internal/auth"
	"github.com/zth0828/gatepass/internal/config"
	"github.com/zth0828/gatepass/internal/ipc"
	"github.com/zth0828/gatepass/internal/web"
)

type stubExec struct{}

func (stubExec) Execute(_ context.Context, req *approval.Request) approval.ExecutionResult {
	return approval.ExecutionResult{Stdout: "ran " + req.Payload.ActionID, ExitCode: 0}
}
func (stubExec) HelperAvailable() (bool, string) { return true, "stub" }
func (stubExec) CaptureUACScreenshot(context.Context) ([]byte, string, bool, error) {
	return []byte{0x89, 'P', 'N', 'G'}, "Winlogon", true, nil
}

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

func TestMCPStdioEndToEndAgainstInProcessGateway(t *testing.T) {
	tmp := shortSocketDir(t, "gp-mcp-")
	paths := config.Paths{ConfigDir: tmp}
	store, err := auth.NewStore(paths.CredentialsFile())
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.NewLogger(paths.AuditLogFile())
	if err != nil {
		t.Fatal(err)
	}
	authSvc, err := auth.NewService(auth.Config{
		RPID:      "localhost",
		RPOrigins: []string{"http://localhost:8443"},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	actionsCfg, err := config.ParseActions([]byte(`
version: 1
allow_adhoc: true
allow_add_action: true
actions:
  - id: restart_demo
    title: "Restart Demo Service"
    description: "Restart demo daemon"
    platform: any
    risk: medium
    command: /usr/bin/true
    fixed_args: []
`))
	if err != nil {
		t.Fatal(err)
	}

	gw, err := web.NewGateway(web.GatewayConfig{
		PublicBaseURL: "https://example-host.example-tailnet.ts.net:8443",
		TLSMode:       "tailscale-cert",
		RPID:          "example-host.example-tailnet.ts.net",
		Actions:       actionsCfg,
		Auth:          authSvc,
		Approvals:     approval.NewManager(90 * time.Second),
		Executor:      stubExec{},
		Audit:         auditLog,
	})
	if err != nil {
		t.Fatal(err)
	}

	ep, err := ipc.ListenMCP(paths)
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Cleanup()
	httpSrv := &http.Server{Handler: ipc.NewMCPHTTPHandler(ep.Token, gw)}
	go func() { _ = httpSrv.Serve(ep.Listener) }()
	defer httpSrv.Close()

	client, err := ipc.DialMCP(paths)
	if err != nil {
		t.Fatal(err)
	}
	mcpSrv := NewServer(client)

	inputLines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"gatepass_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"gatepass_list_actions","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"gatepass_request_action","arguments":{"action_id":"restart_demo","summary":"Restart demo daemon","reason":"Restart after config change"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"gatepass_uac_request","arguments":{"mode":"yes","summary":"Approve Windows installer UAC","reason":"Approve installer UAC"}}}`,
	}

	var out bytes.Buffer
	err = mcpSrv.ServeStdio(context.Background(), strings.NewReader(strings.Join(inputLines, "\n")+"\n"), &out)
	if err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	respLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// Expect 7 responses (notification produces no output)
	if len(respLines) != 7 {
		t.Fatalf("expected 7 JSON-RPC responses, got %d:\n%s", len(respLines), out.String())
	}

	// Parse tools/list (id 3 -> index 2)
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(respLines[2]), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Result.Tools) != 8 {
		t.Fatalf("expected 8 MCP tools, got %d", len(listResp.Result.Tools))
	}

	// Extract request_id from gatepass_request_action (id 6 -> index 5) and test gatepass_check_request
	var reqToolResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(respLines[5]), &reqToolResp); err != nil {
		t.Fatal(err)
	}
	if reqToolResp.Result.IsError || len(reqToolResp.Result.Content) == 0 {
		t.Fatalf("gatepass_request_action failed: %s", respLines[5])
	}
	var submitted ipc.RequestResponse
	if err := json.Unmarshal([]byte(reqToolResp.Result.Content[0].Text), &submitted); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(submitted.ApprovalURL, "https://example-host.example-tailnet.ts.net:8443/approve/req_") {
		t.Fatalf("unexpected approval URL: %s", submitted.ApprovalURL)
	}

	// Verify gatepass_uac_request succeeded with screenshot attached (id 7 -> index 6)
	var uacToolResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(respLines[6]), &uacToolResp); err != nil {
		t.Fatal(err)
	}
	if uacToolResp.Result.IsError || len(uacToolResp.Result.Content) == 0 {
		t.Fatalf("gatepass_uac_request failed: %s", respLines[6])
	}
	var uacResp ipc.RequestResponse
	if err := json.Unmarshal([]byte(uacToolResp.Result.Content[0].Text), &uacResp); err != nil {
		t.Fatal(err)
	}
	if !uacResp.HasScreenshot || uacResp.DesktopName != "Winlogon" {
		t.Fatalf("unexpected uac response: %+v", uacResp)
	}

	// Now check request via gatepass_check_request
	var out2 bytes.Buffer
	checkLine := `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"gatepass_check_request","arguments":{"request_id":"` + submitted.RequestID + `"}}}` + "\n"
	if err := mcpSrv.ServeStdio(context.Background(), strings.NewReader(checkLine), &out2); err != nil {
		t.Fatal(err)
	}
	var checkToolResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out2.Bytes()), &checkToolResp); err != nil {
		t.Fatal(err)
	}
	var checked ipc.RequestResponse
	if err := json.Unmarshal([]byte(checkToolResp.Result.Content[0].Text), &checked); err != nil {
		t.Fatal(err)
	}
	if checked.Status != approval.StatusPending {
		t.Fatalf("expected pending status in gatepass_check_request, got: %+v", checked)
	}

	// Test gatepass_request_adhoc, gatepass_request_add_action, and event-driven gatepass_wait_request
	go func() {
		time.Sleep(40 * time.Millisecond)
		_, _ = gw.Approvals.Deny(submitted.RequestID, "denied during mcp wait")
	}()
	v2Lines := []string{
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"gatepass_wait_request","arguments":{"request_id":"` + submitted.RequestID + `","timeout_seconds":5}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"gatepass_request_adhoc","arguments":{"command":"/usr/bin/uname","args":["-a"],"summary":"Inspect OS kernel version","reason":"Check uname"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"gatepass_request_add_action","arguments":{"id":"new_rule","title":"New Rule","command":"/usr/bin/uname","fixed_args":["-a"],"summary":"Register uname allowlist rule","reason":"Add uname rule"}}}`,
	}
	var out3 bytes.Buffer
	if err := mcpSrv.ServeStdio(context.Background(), strings.NewReader(strings.Join(v2Lines, "\n")+"\n"), &out3); err != nil {
		t.Fatalf("ServeStdio v2 tools: %v", err)
	}
	v2Resps := strings.Split(strings.TrimSpace(out3.String()), "\n")
	if len(v2Resps) != 3 {
		t.Fatalf("expected 3 v2 responses, got %d:\n%s", len(v2Resps), out3.String())
	}
	parseToolReq := func(line string) ipc.RequestResponse {
		t.Helper()
		var wrap struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &wrap); err != nil {
			t.Fatal(err)
		}
		if wrap.Result.IsError || len(wrap.Result.Content) == 0 {
			t.Fatalf("tool call returned error: %s", line)
		}
		var rr ipc.RequestResponse
		if err := json.Unmarshal([]byte(wrap.Result.Content[0].Text), &rr); err != nil {
			t.Fatal(err)
		}
		return rr
	}
	if waited := parseToolReq(v2Resps[0]); waited.Status != approval.StatusDenied {
		t.Fatalf("expected gatepass_wait_request denied, got %+v", waited)
	}
	if adhoc := parseToolReq(v2Resps[1]); adhoc.Kind != "adhoc" || adhoc.Status != approval.StatusPending {
		t.Fatalf("unexpected gatepass_request_adhoc response: %+v", adhoc)
	}
	if added := parseToolReq(v2Resps[2]); added.Kind != "add_action" || added.Status != approval.StatusPending {
		t.Fatalf("unexpected gatepass_request_add_action response: %+v", added)
	}

	// Verify audit file exists and is valid
	if _, err := audit.VerifyChain(filepath.Join(tmp, "audit.jsonl")); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
}

func TestOnDemandBackendZeroProcessReadOnlyAndAutoSpawn(t *testing.T) {
	// Use short temp dir under /tmp on Unix so sun_path stays well under macOS 104-byte limit even with long $TMPDIR.
	cfgDir := shortSocketDir(t, "gp-od-")
	paths := config.Paths{ConfigDir: cfgDir}
	t.Setenv("GATEPASS_ACTIONS_FILE", paths.ActionsFile())

	if err := os.WriteFile(paths.ActionsFile(), []byte(`
version: 1
allow_adhoc: true
allow_add_action: true
actions:
  - id: zero_proc_check
    title: "Zero Process Check"
    platform: any
    risk: low
    command: /usr/bin/true
`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build real gatepass binary into cfgDir to test true on-demand detached spawn + idle auto-exit.
	binName := "gatepass-test-bin"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(cfgDir, binName)
	buildCmd := exec.Command("go", "build", "-o", binPath, "../../cmd/gatepass")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build gatepass test binary: %v\n%s", err, string(out))
	}

	// Pick an unused local port for --dev-local
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	backend := NewOnDemandBackend(paths, ipc.LaunchOptions{
		Executable: binPath,
		ServeArgs: []string{
			"serve",
			"--dev-local",
			"--port", strconv.Itoa(port),
			"--actions", paths.ActionsFile(),
			"--ttl", "1s",
			"--idle-timeout", "1500ms",
			"--post-decision-grace", "300ms",
		},
		ReadyTimeout: 8 * time.Second,
	})

	ctx := context.Background()

	// 1. Read-only calls work with ZERO background processes!
	st, err := backend.Status(ctx)
	if err != nil {
		t.Fatalf("Status (0-proc): %v", err)
	}
	if !st.OK || st.GatewayRunning || st.GatewayMode != "on-demand" || st.ActionsLoaded != 1 {
		t.Fatalf("unexpected 0-process status: %+v", st)
	}
	acts, err := backend.ListActions(ctx)
	if err != nil || len(acts) != 1 || acts[0].ID != "zero_proc_check" {
		t.Fatalf("unexpected 0-process ListActions: %+v err=%v", acts, err)
	}
	if _, err := os.Stat(paths.IPCSocketPath()); err == nil {
		t.Fatal("read-only Status/ListActions unexpectedly spawned gateway (ipc.sock exists)")
	}

	// 2. Write tool transparently spawns detached `gatepass serve` on demand!
	reqResp, err := backend.SubmitAction(ctx, ipc.SubmitActionRequest{
		ActionID: "zero_proc_check",
		Summary:  "Run zero-process check action",
		Reason:   "Test on-demand spawn",
	})
	if err != nil {
		t.Fatalf("SubmitAction on-demand spawn failed: %v", err)
	}
	if reqResp.Status != approval.StatusPending || reqResp.RequestID == "" {
		t.Fatalf("unexpected submitted response: %+v", reqResp)
	}

	// Status now reports gateway_running=true, gateway_mode="on-demand"
	stLive, err := backend.Status(ctx)
	if err != nil || !stLive.GatewayRunning || stLive.GatewayMode != "on-demand" {
		t.Fatalf("expected live on-demand status, got: %+v err=%v", stLive, err)
	}

	// 3. Wait for the 1s request TTL to expire via event-driven WaitRequest
	waited, err := backend.WaitRequest(ctx, reqResp.RequestID, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitRequest: %v", err)
	}
	if waited.Status != approval.StatusExpired {
		t.Fatalf("expected expired status after 1s TTL, got %+v", waited)
	}

	// 4. After 300ms post-decision grace window, `gatepass serve` auto-exits and cleans up IPC artifacts!
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, alive := ipc.TryDialRunning(ctx, paths); !alive {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, _, alive := ipc.TryDialRunning(ctx, paths); alive {
		t.Fatal("on-demand gatepass serve did not auto-exit after post-decision grace period")
	}
	if _, err := os.Stat(paths.IPCSocketPath()); !os.IsNotExist(err) {
		t.Fatalf("expected ipc.sock to be cleaned up on idle exit, stat err=%v", err)
	}
}

func TestMCPRejectsMissingSummaryOrReason(t *testing.T) {
	srv := NewServer(nil)
	cases := []struct {
		name    string
		tool    string
		args    string
		wantSub string
	}{
		{"action_missing_summary", "gatepass_request_action", `{"action_id":"demo","reason":"why"}`, "summary is required"},
		{"action_missing_reason", "gatepass_request_action", `{"action_id":"demo","summary":"what"}`, "reason is required"},
		{"adhoc_missing_summary", "gatepass_request_adhoc", `{"command":"/usr/bin/id","reason":"why"}`, "summary is required"},
		{"adhoc_missing_reason", "gatepass_request_adhoc", `{"command":"/usr/bin/id","summary":"what"}`, "reason is required"},
		{"add_action_missing_summary", "gatepass_request_add_action", `{"id":"demo","title":"Demo","command":"/usr/bin/id","reason":"why"}`, "summary is required"},
		{"add_action_missing_reason", "gatepass_request_add_action", `{"id":"demo","title":"Demo","command":"/usr/bin/id","summary":"what"}`, "reason is required"},
		{"uac_missing_summary", "gatepass_uac_request", `{"mode":"yes","reason":"why"}`, "summary is required"},
		{"uac_missing_reason", "gatepass_uac_request", `{"mode":"yes","summary":"what"}`, "reason is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text, isErr := srv.callTool(context.Background(), tc.tool, json.RawMessage(tc.args))
			if !isErr {
				t.Fatalf("expected MCP error for %s, got success: %s", tc.name, text)
			}
			if !strings.Contains(text, tc.wantSub) {
				t.Fatalf("expected error containing %q, got: %s", tc.wantSub, text)
			}
		})
	}
}

func TestOnDemandBackendSurfacesActionsLoadError(t *testing.T) {
	paths := config.Paths{ConfigDir: t.TempDir()}
	badActions := filepath.Join(paths.ConfigDir, "actions.yaml")
	if err := os.WriteFile(badActions, []byte("version: 99\nactions: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEPASS_ACTIONS_FILE", badActions)

	st, err := NewOnDemandBackend(paths, ipc.LaunchOptions{}).Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.ActionsLoaded != 0 || st.ActionsError == "" {
		t.Fatalf("expected actions_error surfaced when actions.yaml is invalid, got %+v", st)
	}
}
