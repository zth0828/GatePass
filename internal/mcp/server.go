package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/zth0828/gatepass/internal/ipc"
)

const (
	ProtocolVersion = "2024-11-05"
	ServerName      = "gatepass"
)

// ServerVersion is reported in MCP initialize serverInfo.version and may be
// overridden at link time via -ldflags "-X github.com/zth0828/gatepass/internal/mcp.ServerVersion=...".
var ServerVersion = "0.4.0"

// Backend is the read/submit/wait-only IPC interface consumed by the MCP server.
type Backend interface {
	Status(ctx context.Context) (*ipc.StatusResponse, error)
	ListActions(ctx context.Context) ([]ipc.ActionSummary, error)
	SubmitAction(ctx context.Context, req ipc.SubmitActionRequest) (*ipc.RequestResponse, error)
	SubmitUAC(ctx context.Context, req ipc.SubmitUACRequest) (*ipc.RequestResponse, error)
	SubmitAdhoc(ctx context.Context, req ipc.SubmitAdhocRequest) (*ipc.RequestResponse, error)
	SubmitAddAction(ctx context.Context, req ipc.SubmitAddActionRequest) (*ipc.RequestResponse, error)
	CheckRequest(ctx context.Context, requestID string) (*ipc.RequestResponse, error)
	WaitRequest(ctx context.Context, requestID string, timeout time.Duration) (*ipc.RequestResponse, error)
}

// Server implements an MCP JSON-RPC 2.0 server over stdio (newline-delimited JSON).
type Server struct {
	backend Backend
}

// NewServer constructs a GatePass MCP stdio server.
func NewServer(backend Backend) *Server {
	return &Server{backend: backend}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServeStdio reads JSON-RPC 2.0 messages line-by-line from r and writes responses to w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		resp := s.handleRequest(ctx, req)
		if resp == nil {
			continue // notification
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) *rpcResponse {
	isNotification := len(req.ID) == 0 || string(bytes.TrimSpace(req.ID)) == "null"
	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]string{
					"name":    ServerName,
					"version": ServerVersion,
				},
			},
		}
	case "notifications/initialized":
		return nil
	case "ping":
		if isNotification {
			return nil
		}
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolDefinitions()},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			}
		}
		result, isErr := s.callTool(ctx, params.Name, params.Arguments)
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": result},
				},
				"isError": isErr,
			},
		}
	default:
		if isNotification {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, bool) {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = []byte("{}")
	}
	switch name {
	case "gatepass_status":
		st, err := s.backend.Status(ctx)
		if err != nil {
			return marshalErr(err), true
		}
		return marshalJSON(st), false

	case "gatepass_list_actions":
		acts, err := s.backend.ListActions(ctx)
		if err != nil {
			return marshalErr(err), true
		}
		return marshalJSON(map[string]any{"actions": acts}), false

	case "gatepass_request_action":
		var p ipc.SubmitActionRequest
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return marshalErr(fmt.Errorf("invalid arguments: %w", err)), true
		}
		if strings.TrimSpace(p.ActionID) == "" {
			return marshalErr(errors.New("action_id is required")), true
		}
		if err := validateSummaryAndReason(p.Summary, p.Reason); err != nil {
			return marshalErr(err), true
		}
		resp, err := s.backend.SubmitAction(ctx, p)
		if err != nil {
			return marshalErr(err), true
		}
		return marshalJSON(resp), false

	case "gatepass_uac_request":
		var p ipc.SubmitUACRequest
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return marshalErr(fmt.Errorf("invalid arguments: %w", err)), true
		}
		if err := validateSummaryAndReason(p.Summary, p.Reason); err != nil {
			return marshalErr(err), true
		}
		resp, err := s.backend.SubmitUAC(ctx, p)
		if err != nil {
			return marshalErr(err), true
		}
		return marshalJSON(resp), false

	case "gatepass_request_adhoc":
		var p ipc.SubmitAdhocRequest
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return marshalErr(fmt.Errorf("invalid arguments: %w", err)), true
		}
		if strings.TrimSpace(p.Command) == "" {
			return marshalErr(errors.New("command is required")), true
		}
		if err := validateSummaryAndReason(p.Summary, p.Reason); err != nil {
			return marshalErr(err), true
		}
		resp, err := s.backend.SubmitAdhoc(ctx, p)
		if err != nil {
			return marshalErr(err), true
		}
		return marshalJSON(resp), false

	case "gatepass_request_add_action":
		var p ipc.SubmitAddActionRequest
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return marshalErr(fmt.Errorf("invalid arguments: %w", err)), true
		}
		if strings.TrimSpace(p.ID) == "" {
			return marshalErr(errors.New("id is required")), true
		}
		if strings.TrimSpace(p.Title) == "" {
			return marshalErr(errors.New("title is required")), true
		}
		if strings.TrimSpace(p.Command) == "" {
			return marshalErr(errors.New("command is required")), true
		}
		if err := validateSummaryAndReason(p.Summary, p.Reason); err != nil {
			return marshalErr(err), true
		}
		resp, err := s.backend.SubmitAddAction(ctx, p)
		if err != nil {
			return marshalErr(err), true
		}
		return marshalJSON(resp), false

	case "gatepass_check_request":
		var p struct {
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return marshalErr(fmt.Errorf("invalid arguments: %w", err)), true
		}
		if p.RequestID == "" {
			return marshalErr(errors.New("request_id is required")), true
		}
		resp, err := s.backend.CheckRequest(ctx, p.RequestID)
		if err != nil {
			return marshalErr(err), true
		}
		return marshalJSON(resp), false

	case "gatepass_wait_request":
		var p struct {
			RequestID      string `json:"request_id"`
			TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
		}
		if err := json.Unmarshal(rawArgs, &p); err != nil {
			return marshalErr(fmt.Errorf("invalid arguments: %w", err)), true
		}
		if p.RequestID == "" {
			return marshalErr(errors.New("request_id is required")), true
		}
		sec := p.TimeoutSeconds
		if sec <= 0 {
			sec = ipc.DefaultWaitSeconds
		}
		if sec > ipc.MaxWaitSeconds {
			sec = ipc.MaxWaitSeconds
		}
		resp, err := s.backend.WaitRequest(ctx, p.RequestID, time.Duration(sec)*time.Second)
		if err != nil {
			return marshalErr(err), true
		}
		return marshalJSON(resp), false

	default:
		return marshalErr(fmt.Errorf("unknown tool: %s", name)), true
	}
}

func validateSummaryAndReason(summary, reason string) error {
	if strings.TrimSpace(summary) == "" {
		return errors.New(`summary is required: provide both summary ("做什么" — concise description of what this operation does) and reason ("为什么" — why this privileged action is needed)`)
	}
	if strings.TrimSpace(reason) == "" {
		return errors.New(`reason is required: provide both summary ("做什么" — concise description of what this operation does) and reason ("为什么" — why this privileged action is needed)`)
	}
	return nil
}

func marshalJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func marshalErr(err error) string {
	b, _ := json.Marshal(map[string]string{"error": err.Error()})
	return string(b)
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "gatepass_status",
			"description": "Read-only GatePass gateway health, Tailscale HTTPS URL, enrolled Passkey count, and privileged helper availability. Works with zero background processes when the gateway is idle.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "gatepass_list_actions",
			"description": "List allowlisted privileged actions configured for this host (read-only; works with zero background processes).",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "gatepass_request_action",
			"description": "Submit a single-use phone fingerprint (WebAuthn) approval request for an allowlisted action. Auto-spawns the gateway on demand if idle, binds summary/reason/command/args and SHA-256 hashes of all referenced file artifacts into the WebAuthn challenge, and returns a Tailscale mobile approval URL immediately (or waits via event-driven channel up to wait_seconds).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"action_id", "summary", "reason"},
				"properties": map[string]any{
					"action_id": map[string]any{
						"type":        "string",
						"description": "Allowlisted action ID from gatepass_list_actions.",
					},
					"args": map[string]any{
						"type":                 "object",
						"description":          "Optional key-value string parameters matching the action's param schema.",
						"additionalProperties": map[string]any{"type": "string"},
					},
					"summary": map[string]any{
						"type":        "string",
						"description": "Required concise description of WHAT this operation does (\"做什么\"), displayed prominently on the owner's phone and cryptographically bound into the WebAuthn challenge.",
					},
					"reason": map[string]any{
						"type":        "string",
						"description": "Required explanation of WHY this privileged/sensitive action is needed (\"为什么\"), displayed on the owner's phone and bound into the WebAuthn challenge.",
					},
					"inspect_files": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional additional absolute file paths to snapshot, display on mobile, and SHA-256 lock against TOCTOU tampering before execution (referenced script/file args and path params are auto-discovered).",
					},
					"wait_seconds": map[string]any{
						"type":        "integer",
						"description": "Optional seconds (0-600) to block on event-driven settlement before returning. Default 0 returns the approval URL immediately.",
						"minimum":     0,
						"maximum":     600,
					},
					"callback_url": map[string]any{
						"type":        "string",
						"description": "Optional loopback or Tailscale webhook URL to receive an async JSON receipt POST upon terminal state.",
					},
				},
			},
		},
		{
			"name":        "gatepass_uac_request",
			"description": "Windows only: capture the current Winlogon/UAC secure desktop screenshot via GatePassSecDesk and submit a phone fingerprint approval request to approve UAC (Alt+Y) or click at normalized coordinates.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"mode", "summary", "reason"},
				"properties": map[string]any{
					"mode": map[string]any{
						"type":        "string",
						"enum":        []string{"yes", "click"},
						"description": "\"yes\" sends Alt+Y on the secure desktop; \"click\" clicks normalized (x, y) coordinates.",
					},
					"x": map[string]any{
						"type":        "number",
						"description": "Normalized horizontal coordinate in [0.0, 1.0] (required when mode is \"click\").",
						"minimum":     0,
						"maximum":     1,
					},
					"y": map[string]any{
						"type":        "number",
						"description": "Normalized vertical coordinate in [0.0, 1.0] (required when mode is \"click\").",
						"minimum":     0,
						"maximum":     1,
					},
					"summary": map[string]any{
						"type":        "string",
						"description": "Required concise description of WHAT this UAC approval does (\"做什么\"), displayed prominently on the owner's phone.",
					},
					"reason": map[string]any{
						"type":        "string",
						"description": "Required explanation of WHY this UAC elevation is needed (\"为什么\"), shown alongside the UAC screenshot on the owner's phone.",
					},
					"inspect_files": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional absolute paths of installer/script files related to this UAC prompt to snapshot and SHA-256 bind for mobile review.",
					},
					"wait_seconds": map[string]any{
						"type":        "integer",
						"description": "Optional seconds (0-600) to block on event-driven settlement.",
						"minimum":     0,
						"maximum":     600,
					},
					"callback_url": map[string]any{
						"type":        "string",
						"description": "Optional loopback or Tailscale webhook URL for async terminal receipt POST.",
					},
				},
			},
		},
		{
			"name":        "gatepass_request_adhoc",
			"description": "Submit a one-time ad-hoc command (normal or elevated root) for phone fingerprint approval. Command must be an absolute path with explicit argv (no shell interpolation), passes a built-in safety seatbelt, auto-discovers and SHA-256 locks referenced scripts/files against TOCTOU tampering, and requires explicit summary (what) and reason (why).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"command", "summary", "reason"},
				"properties": map[string]any{
					"command": map[string]any{
						"type":        "string",
						"description": "Absolute executable path (e.g. /sbin/pfctl, /usr/bin/pmset, /usr/sbin/installer). Shell interpreters are disallowed.",
					},
					"args": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Explicit argv array passed directly to exec.Command (no shell interpolation).",
					},
					"elevated": map[string]any{
						"type":        "boolean",
						"description": "If true, executes as root/LocalSystem via the privileged helper (gated by allow_adhoc: true in actions.yaml).",
					},
					"working_dir": map[string]any{
						"type":        "string",
						"description": "Optional absolute working directory.",
					},
					"timeout_seconds": map[string]any{
						"type":        "integer",
						"description": "Optional command timeout in seconds (default 120).",
						"minimum":     1,
						"maximum":     600,
					},
					"summary": map[string]any{
						"type":        "string",
						"description": "Required concise description of WHAT this command does (\"做什么\"), displayed prominently above the exact command on the owner's phone.",
					},
					"reason": map[string]any{
						"type":        "string",
						"description": "Required explanation of WHY this command is needed (\"为什么\"), displayed on the owner's phone and bound into the WebAuthn challenge.",
					},
					"inspect_files": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional additional absolute file paths to snapshot, display on mobile, and SHA-256 lock against TOCTOU tampering before execution.",
					},
					"wait_seconds": map[string]any{
						"type":        "integer",
						"description": "Optional seconds (0-600) to block on event-driven settlement.",
						"minimum":     0,
						"maximum":     600,
					},
					"callback_url": map[string]any{
						"type":        "string",
						"description": "Optional loopback or Tailscale webhook URL for async terminal receipt POST.",
					},
				},
			},
		},
		{
			"name":        "gatepass_request_add_action",
			"description": "Propose adding a new permanent allowlist action rule to actions.yaml. Never applied silently; requires owner phone fingerprint approval and atomically persists + hot-reloads on approval.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"id", "title", "command", "summary", "reason"},
				"properties": map[string]any{
					"id": map[string]any{
						"type":        "string",
						"description": "Unique action ID matching ^[a-z0-9][a-z0-9_-]{1,63}$.",
					},
					"title": map[string]any{
						"type":        "string",
						"description": "Human-readable action title.",
					},
					"description": map[string]any{
						"type":        "string",
						"description": "Optional detailed description.",
					},
					"platform": map[string]any{
						"type":        "string",
						"enum":        []string{"darwin", "windows", "linux", "any"},
						"description": "Target platform (defaults to current host OS).",
					},
					"command": map[string]any{
						"type":        "string",
						"description": "Absolute executable path (no shell interpreters or shell metacharacters).",
					},
					"fixed_args": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Fixed argv templates (may reference declared params via ${param}).",
					},
					"risk": map[string]any{
						"type":        "string",
						"enum":        []string{"low", "medium", "high", "critical"},
						"description": "Risk level displayed on future approvals.",
					},
					"requires_helper": map[string]any{
						"type":        "boolean",
						"description": "Whether this action requires root/LocalSystem privileged helper execution.",
					},
					"timeout_seconds": map[string]any{
						"type":        "integer",
						"description": "Optional execution timeout in seconds (default 120).",
						"minimum":     1,
						"maximum":     600,
					},
					"summary": map[string]any{
						"type":        "string",
						"description": "Required concise description of WHAT this proposed allowlist rule does (\"做什么\").",
					},
					"reason": map[string]any{
						"type":        "string",
						"description": "Required explanation of WHY this new permanent rule should be added (\"为什么\").",
					},
					"inspect_files": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional additional absolute file paths (e.g. target script) to snapshot and SHA-256 bind for mobile review.",
					},
					"wait_seconds": map[string]any{
						"type":        "integer",
						"description": "Optional seconds (0-600) to block on event-driven settlement.",
						"minimum":     0,
						"maximum":     600,
					},
					"callback_url": map[string]any{
						"type":        "string",
						"description": "Optional loopback or Tailscale webhook URL for async terminal receipt POST.",
					},
				},
			},
		},
		{
			"name":        "gatepass_check_request",
			"description": "Check the current status (pending, approved, executing, completed, denied, expired, failed) and execution output of a previously submitted GatePass approval request.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"request_id"},
				"properties": map[string]any{
					"request_id": map[string]any{
						"type":        "string",
						"description": "The request_id returned by a gatepass_request_* tool.",
					},
				},
			},
		},
		{
			"name":        "gatepass_wait_request",
			"description": "Block with zero polling on an event-driven channel until the specified GatePass approval request reaches a terminal state (completed, denied, expired, failed) or timeout_seconds elapses.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"request_id"},
				"properties": map[string]any{
					"request_id": map[string]any{
						"type":        "string",
						"description": "The request_id to wait on.",
					},
					"timeout_seconds": map[string]any{
						"type":        "integer",
						"description": "Maximum seconds to wait (1-600, default 300).",
						"minimum":     1,
						"maximum":     600,
					},
				},
			},
		},
	}
}
