package ipc

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/artifact"
	"github.com/zth0828/gatepass/internal/config"
)

const (
	DefaultWaitSeconds = 300
	MaxWaitSeconds     = 600
)

// StatusResponse is returned by gatepass_status over local IPC or 0-process local inspection.
type StatusResponse struct {
	OK               bool   `json:"ok"`
	GatewayRunning   bool   `json:"gateway_running"`
	GatewayMode      string `json:"gateway_mode"` // "on-demand" | "persistent"
	Host             string `json:"host"`
	OS               string `json:"os"`
	TLSMode          string `json:"tls_mode"`
	PublicBaseURL    string `json:"public_base_url"`
	RPID             string `json:"rp_id"`
	EnrolledPasskeys int    `json:"enrolled_passkeys"`
	HelperAvailable  bool   `json:"helper_available"`
	HelperMode       string `json:"helper_mode"`
	ActionsLoaded    int    `json:"actions_loaded"`
	ActionsPath      string `json:"actions_path,omitempty"`
	ActionsError     string `json:"actions_error,omitempty"`
}

// ActionSummary describes one allowlisted action (read-only).
type ActionSummary struct {
	ID             string                      `json:"id"`
	Title          string                      `json:"title"`
	Description    string                      `json:"description"`
	Risk           string                      `json:"risk"`
	Platform       string                      `json:"platform"`
	RequiresHelper bool                        `json:"requires_helper,omitempty"`
	Params         map[string]config.ParamSpec `json:"params,omitempty"`
}

// SubmitActionRequest is sent by `gatepass mcp` to create a pending action approval.
type SubmitActionRequest struct {
	ActionID     string            `json:"action_id"`
	Args         map[string]string `json:"args,omitempty"`
	Summary      string            `json:"summary"`
	Reason       string            `json:"reason"`
	InspectFiles []string          `json:"inspect_files,omitempty"`
	WaitSeconds  int               `json:"wait_seconds,omitempty"`
	CallbackURL  string            `json:"callback_url,omitempty"`
}

// SubmitUACRequest is sent by `gatepass mcp` to capture Windows UAC and create an approval request.
type SubmitUACRequest struct {
	Mode         string   `json:"mode"` // "yes" | "click"
	X            *float64 `json:"x,omitempty"`
	Y            *float64 `json:"y,omitempty"`
	Summary      string   `json:"summary"`
	Reason       string   `json:"reason"`
	InspectFiles []string `json:"inspect_files,omitempty"`
	WaitSeconds  int      `json:"wait_seconds,omitempty"`
	CallbackURL  string   `json:"callback_url,omitempty"`
}

// SubmitAdhocRequest submits a single-use ad-hoc command (normal or elevated) for phone approval.
type SubmitAdhocRequest struct {
	Command        string   `json:"command"`
	Args           []string `json:"args,omitempty"`
	Elevated       bool     `json:"elevated,omitempty"`
	WorkingDir     string   `json:"working_dir,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	Summary        string   `json:"summary"`
	Reason         string   `json:"reason"`
	InspectFiles   []string `json:"inspect_files,omitempty"`
	WaitSeconds    int      `json:"wait_seconds,omitempty"`
	CallbackURL    string   `json:"callback_url,omitempty"`
}

// SubmitAddActionRequest proposes adding a new permanent allowlist action via phone approval.
type SubmitAddActionRequest struct {
	ID             string                      `json:"id"`
	Title          string                      `json:"title"`
	Description    string                      `json:"description,omitempty"`
	Platform       string                      `json:"platform,omitempty"`
	Command        string                      `json:"command"`
	FixedArgs      []string                    `json:"fixed_args,omitempty"`
	Risk           string                      `json:"risk,omitempty"`
	RequiresHelper bool                        `json:"requires_helper,omitempty"`
	WorkingDir     string                      `json:"working_dir,omitempty"`
	TimeoutSeconds int                         `json:"timeout_seconds,omitempty"`
	Params         map[string]config.ParamSpec `json:"params,omitempty"`
	Summary        string                      `json:"summary"`
	Reason         string                      `json:"reason"`
	InspectFiles   []string                    `json:"inspect_files,omitempty"`
	WaitSeconds    int                         `json:"wait_seconds,omitempty"`
	CallbackURL    string                      `json:"callback_url,omitempty"`
}

// RequestResponse is returned for submit, check, and wait operations.
type RequestResponse struct {
	RequestID          string                    `json:"request_id"`
	Kind               string                    `json:"kind,omitempty"`
	Status             approval.Status           `json:"status"`
	ApprovalURL        string                    `json:"approval_url,omitempty"`
	ActionID           string                    `json:"action_id"`
	Title              string                    `json:"title"`
	Summary            string                    `json:"summary,omitempty"`
	Risk               string                    `json:"risk"`
	PayloadSHA256      string                    `json:"payload_sha256"`
	Artifacts          []artifact.Binding        `json:"artifacts,omitempty"`
	DesktopName        string                    `json:"desktop_name,omitempty"`
	HasScreenshot      bool                      `json:"has_screenshot"`
	ExpiresAt          time.Time                 `json:"expires_at"`
	ApprovedBy         string                    `json:"approved_by,omitempty"`
	CredentialIDPrefix string                    `json:"credential_id_prefix,omitempty"`
	DenyReason         string                    `json:"deny_reason,omitempty"`
	Result             *approval.ExecutionResult `json:"result,omitempty"`
}

// EnrollTokenResponse is returned ONLY over the separate Admin IPC channel.
type EnrollTokenResponse struct {
	Token     string    `json:"token"`
	EnrollURL string    `json:"enroll_url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Handler defines the strict read/submit/wait-only capabilities exposed to `gatepass mcp`.
// Notice: there are NO approve, deny, or enroll methods here by design.
type Handler interface {
	Status(ctx context.Context) StatusResponse
	ListActions(ctx context.Context) []ActionSummary
	SubmitAction(ctx context.Context, req SubmitActionRequest) (*RequestResponse, error)
	SubmitUAC(ctx context.Context, req SubmitUACRequest) (*RequestResponse, error)
	SubmitAdhoc(ctx context.Context, req SubmitAdhocRequest) (*RequestResponse, error)
	SubmitAddAction(ctx context.Context, req SubmitAddActionRequest) (*RequestResponse, error)
	CheckRequest(ctx context.Context, requestID string) (*RequestResponse, error)
	WaitRequest(ctx context.Context, requestID string, timeout time.Duration) (*RequestResponse, error)
}

// AdminHandler is exposed ONLY on the separate Admin IPC channel for `gatepass enroll`.
type AdminHandler interface {
	CreateEnrollToken(ctx context.Context, ttl time.Duration) (*EnrollTokenResponse, error)
}

// NewMCPHTTPHandler builds the authenticated HTTP mux for `gatepass mcp` and `gatepass wait`.
func NewMCPHTTPHandler(token string, h Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ipc/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, h.Status(r.Context()))
	})
	mux.HandleFunc("GET /ipc/actions", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"actions": h.ListActions(r.Context())})
	})
	mux.HandleFunc("POST /ipc/requests/action", func(w http.ResponseWriter, r *http.Request) {
		var req SubmitActionRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
			return
		}
		resp, err := h.SubmitAction(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("POST /ipc/requests/uac", func(w http.ResponseWriter, r *http.Request) {
		var req SubmitUACRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
			return
		}
		resp, err := h.SubmitUAC(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("POST /ipc/requests/adhoc", func(w http.ResponseWriter, r *http.Request) {
		var req SubmitAdhocRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
			return
		}
		resp, err := h.SubmitAdhoc(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("POST /ipc/requests/add-action", func(w http.ResponseWriter, r *http.Request) {
		var req SubmitAddActionRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
			return
		}
		resp, err := h.SubmitAddAction(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("GET /ipc/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		resp, err := h.CheckRequest(r.Context(), id)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, approval.ErrNotFound) {
				code = http.StatusNotFound
			}
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("GET /ipc/requests/{id}/wait", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		sec := DefaultWaitSeconds
		if raw := strings.TrimSpace(r.URL.Query().Get("timeout")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 {
				writeErr(w, http.StatusBadRequest, "invalid timeout query parameter")
				return
			}
			sec = n
		}
		if sec <= 0 {
			sec = DefaultWaitSeconds
		}
		if sec > MaxWaitSeconds {
			sec = MaxWaitSeconds
		}
		resp, err := h.WaitRequest(r.Context(), id, time.Duration(sec)*time.Second)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, approval.ErrNotFound) {
				code = http.StatusNotFound
			} else if errors.Is(err, context.Canceled) {
				code = http.StatusRequestTimeout
			}
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	return requireBearer(token, mux)
}

// NewAdminHTTPHandler builds the authenticated HTTP mux for `gatepass enroll`.
func NewAdminHTTPHandler(token string, h AdminHandler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/enroll-token", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TTLSeconds int `json:"ttl_seconds"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body)
		ttl := time.Duration(body.TTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		resp, err := h.CreateEnrollToken(r.Context(), ttl)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
	return requireBearer(token, mux)
}

func requireBearer(expected string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(authz, prefix) {
			writeErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		got := authz[len(prefix):]
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			writeErr(w, http.StatusUnauthorized, "invalid bearer token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// Client is the authenticated IPC client used by `gatepass mcp`, `gatepass wait`, and `gatepass enroll`.
type Client struct {
	httpClient *http.Client
	baseURL    string
	token      string
}

// NewClientWithDialer builds an IPC client over a custom dialer (Unix socket or loopback).
// Timeouts are driven by per-call contexts so long event-driven /wait calls (up to 600s) succeed.
func NewClientWithDialer(baseURL, token string, dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) *Client {
	tr := &http.Transport{
		DialContext: dialFn,
	}
	return &Client{
		httpClient: &http.Client{Transport: tr},
		baseURL:    strings.TrimRight(baseURL, "/"),
		token:      token,
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, in any, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("gatepass IPC call %s %s failed (is `gatepass serve` running?): %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return errors.New(errObj.Error)
		}
		return fmt.Errorf("IPC error %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (c *Client) Status(ctx context.Context) (*StatusResponse, error) {
	var resp StatusResponse
	if err := c.doJSON(ctx, http.MethodGet, "/ipc/status", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) ListActions(ctx context.Context) ([]ActionSummary, error) {
	var wrap struct {
		Actions []ActionSummary `json:"actions"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/ipc/actions", nil, &wrap); err != nil {
		return nil, err
	}
	return wrap.Actions, nil
}

func (c *Client) SubmitAction(ctx context.Context, req SubmitActionRequest) (*RequestResponse, error) {
	var resp RequestResponse
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/requests/action", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) SubmitUAC(ctx context.Context, req SubmitUACRequest) (*RequestResponse, error) {
	var resp RequestResponse
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/requests/uac", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) SubmitAdhoc(ctx context.Context, req SubmitAdhocRequest) (*RequestResponse, error) {
	var resp RequestResponse
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/requests/adhoc", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) SubmitAddAction(ctx context.Context, req SubmitAddActionRequest) (*RequestResponse, error) {
	var resp RequestResponse
	if err := c.doJSON(ctx, http.MethodPost, "/ipc/requests/add-action", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) CheckRequest(ctx context.Context, requestID string) (*RequestResponse, error) {
	var resp RequestResponse
	if err := c.doJSON(ctx, http.MethodGet, "/ipc/requests/"+requestID, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) WaitRequest(ctx context.Context, requestID string, timeout time.Duration) (*RequestResponse, error) {
	sec := int(timeout.Seconds())
	if sec <= 0 {
		sec = DefaultWaitSeconds
	}
	if sec > MaxWaitSeconds {
		sec = MaxWaitSeconds
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Duration(sec+15)*time.Second)
	defer cancel()
	var resp RequestResponse
	path := fmt.Sprintf("/ipc/requests/%s/wait?timeout=%d", requestID, sec)
	if err := c.doJSON(callCtx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// CreateEnrollToken calls the Admin IPC channel (only used by `gatepass enroll` CLI).
func (c *Client) CreateEnrollToken(ctx context.Context, ttl time.Duration) (*EnrollTokenResponse, error) {
	var resp EnrollTokenResponse
	body := map[string]int{"ttl_seconds": int(ttl.Seconds())}
	if err := c.doJSON(ctx, http.MethodPost, "/admin/enroll-token", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
