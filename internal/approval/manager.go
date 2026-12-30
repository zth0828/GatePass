package approval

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
	"runtime"
	"sync"
	"time"

	"github.com/zth0828/gatepass/internal/artifact"
	"github.com/zth0828/gatepass/internal/config"
)

// Status represents the lifecycle state of an approval request.
type Status string

const (
	StatusPending   Status = "pending"
	StatusApproved  Status = "approved"
	StatusExecuting Status = "executing"
	StatusCompleted Status = "completed"
	StatusDenied    Status = "denied"
	StatusExpired   Status = "expired"
	StatusFailed    Status = "failed"
)

// IsTerminal reports whether no further state transitions can occur.
func (s Status) IsTerminal() bool {
	switch s {
	case StatusCompleted, StatusDenied, StatusExpired, StatusFailed:
		return true
	default:
		return false
	}
}

var (
	ErrNotFound         = errors.New("approval request not found")
	ErrInvalidViewToken = errors.New("invalid request view token")
	ErrAlreadyDecided   = errors.New("approval request has already been decided")
	ErrExpired          = errors.New("approval request has expired")
	ErrInvalidState     = errors.New("invalid request state transition")
)

// ActionPayload is the canonical, immutable payload bound into the WebAuthn challenge.
type ActionPayload struct {
	RequestID      string             `json:"request_id"`
	Kind           string             `json:"kind"` // "action" | "uac" | "adhoc" | "add_action"
	ActionID       string             `json:"action_id"`
	Title          string             `json:"title"`
	Summary        string             `json:"summary"`
	Risk           string             `json:"risk"`
	Command        string             `json:"command,omitempty"`
	Argv           []string           `json:"argv,omitempty"`
	Args           map[string]string  `json:"args,omitempty"`
	Elevated       bool               `json:"elevated,omitempty"`
	WorkingDir     string             `json:"working_dir,omitempty"`
	TimeoutSeconds int                `json:"timeout_seconds,omitempty"`
	ProposedAction *config.ActionSpec `json:"proposed_action,omitempty"`
	UACMode        string             `json:"uac_mode,omitempty"` // "yes" | "click"
	UACX           *float64           `json:"uac_x,omitempty"`
	UACY           *float64           `json:"uac_y,omitempty"`
	Reason         string             `json:"reason"`
	Artifacts      []artifact.Binding `json:"artifacts,omitempty"`
	Host           string             `json:"host"`
	OS             string             `json:"os"`
}

// CanonicalBytes serializes ActionPayload deterministically for hashing and WebAuthn binding.
func (p ActionPayload) CanonicalBytes() ([]byte, error) {
	return json.Marshal(p)
}

// ExecutionResult holds the output of an approved privileged action or UAC step.
type ExecutionResult struct {
	Stdout     string `json:"stdout,omitempty"`
	Stderr     string `json:"stderr,omitempty"`
	ExitCode   int    `json:"exit_code"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// Request represents an ephemeral in-memory approval request.
type Request struct {
	ID                      string              `json:"id"`
	ViewToken               string              `json:"-"` // never exposed in unauthenticated JSON
	CallbackURL             string              `json:"-"` // never exposed to phone browser
	HelperSigned            bool                `json:"-"` // true when privileged helper owns WebAuthn challenge & execution
	HelperChallengeID       string              `json:"-"`
	HelperChallengeB64      string              `json:"-"`
	HelperRPID              string              `json:"-"`
	HelperAllowedCreds      []string            `json:"-"`
	HelperAllowedTransports map[string][]string `json:"-"`
	Status                  Status              `json:"status"`
	Payload                 ActionPayload       `json:"payload"`
	CanonicalPayload        []byte              `json:"-"`
	PayloadSHA256           string              `json:"payload_sha256"`
	CreatedAt               time.Time           `json:"created_at"`
	ExpiresAt               time.Time           `json:"expires_at"`
	DecidedAt               *time.Time          `json:"decided_at,omitempty"`
	ApprovedBy              string              `json:"approved_by,omitempty"`
	CredentialIDPrefix      string              `json:"credential_id_prefix,omitempty"`
	DenyReason              string              `json:"deny_reason,omitempty"`
	DesktopName             string              `json:"desktop_name,omitempty"`
	HasScreenshot           bool                `json:"has_screenshot"`
	ScreenshotPNG           []byte              `json:"-"`
	Artifacts               []artifact.Snapshot `json:"artifacts,omitempty"`
	Result                  *ExecutionResult    `json:"result,omitempty"`

	done       chan struct{}
	doneClosed bool
}

// CreateParams holds inputs for creating a new pending approval request.
type CreateParams struct {
	RequestID               string
	Kind                    string
	ActionID                string
	Title                   string
	Summary                 string
	Risk                    string
	Command                 string
	Argv                    []string
	Args                    map[string]string
	Elevated                bool
	WorkingDir              string
	TimeoutSeconds          int
	ProposedAction          *config.ActionSpec
	UACMode                 string
	UACX                    *float64
	UACY                    *float64
	Reason                  string
	Artifacts               []artifact.Snapshot
	CallbackURL             string
	DesktopName             string
	ScreenshotPNG           []byte
	TTL                     time.Duration
	HelperSigned            bool
	HelperChallengeID       string
	HelperChallengeB64      string
	HelperRPID              string
	HelperAllowedCreds      []string
	HelperAllowedTransports map[string][]string
	AuthoritativePayload    *ActionPayload
	PayloadSHA256           string
	ExpiresAt               *time.Time
}

// NewRequestID generates a cryptographically random request ID (req_<16-hex>).
func NewRequestID() (string, error) {
	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return "", err
	}
	return "req_" + hex.EncodeToString(idBytes), nil
}

// Manager holds ephemeral in-memory approval requests. All state is cleared on restart.
type Manager struct {
	mu         sync.Mutex
	requests   map[string]*Request
	defaultTTL time.Duration
	host       string
	now        func() time.Time
	onExpire   func(*Request)
	onSettle   func(*Request)
	onActivity func()
}

// NewManager creates an in-memory approval manager.
func NewManager(defaultTTL time.Duration) *Manager {
	if defaultTTL <= 0 {
		defaultTTL = 90 * time.Second
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	return &Manager{
		requests:   make(map[string]*Request),
		defaultTTL: defaultTTL,
		host:       host,
		now:        time.Now,
	}
}

// DefaultTTL returns the manager's configured default approval request TTL.
func (m *Manager) DefaultTTL() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.defaultTTL
}

// SetClock overrides the clock for deterministic tests.
func (m *Manager) SetClock(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = fn
}

// SetOnExpire registers an optional callback invoked when a pending request expires.
func (m *Manager) SetOnExpire(fn func(*Request)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onExpire = fn
}

// SetOnSettle registers an optional callback invoked whenever a request transitions
// to any terminal state (completed, denied, expired, or failed).
func (m *Manager) SetOnSettle(fn func(*Request)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onSettle = fn
}

// SetOnActivity registers an optional callback invoked whenever a request is created
// or changes state (used by idle auto-exit tracking).
func (m *Manager) SetOnActivity(fn func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onActivity = fn
}

// ActiveCount reports how many requests are currently non-terminal (pending, approved, or executing).
func (m *Manager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, req := range m.requests {
		if !req.Status.IsTerminal() {
			n++
		}
	}
	return n
}

// Create creates a new pending approval request with an immutable canonical payload.
func (m *Manager) Create(p CreateParams) (*Request, error) {
	reqID := p.RequestID
	if reqID == "" {
		var err error
		reqID, err = NewRequestID()
		if err != nil {
			return nil, err
		}
	}

	tokBytes := make([]byte, 24)
	if _, err := rand.Read(tokBytes); err != nil {
		return nil, err
	}
	viewTok := base64.RawURLEncoding.EncodeToString(tokBytes)

	ttl := p.TTL
	if ttl <= 0 {
		ttl = m.defaultTTL
	}
	if p.Kind == "" {
		p.Kind = "action"
	}
	if p.Risk == "" {
		p.Risk = "high"
	}

	var argsCopy map[string]string
	if len(p.Args) > 0 {
		argsCopy = make(map[string]string, len(p.Args))
		for k, v := range p.Args {
			argsCopy[k] = v
		}
	}
	argvCopy := append([]string(nil), p.Argv...)
	proposedCopy := cloneActionSpec(p.ProposedAction)

	var snapsCopy []artifact.Snapshot
	var bindings []artifact.Binding
	if len(p.Artifacts) > 0 {
		snapsCopy = make([]artifact.Snapshot, len(p.Artifacts))
		bindings = make([]artifact.Binding, len(p.Artifacts))
		for i, s := range p.Artifacts {
			snapsCopy[i] = s
			bindings[i] = s.Binding()
		}
	}

	var payload ActionPayload
	if p.AuthoritativePayload != nil {
		payload = *p.AuthoritativePayload
		payload.RequestID = reqID
		if payload.Argv != nil {
			payload.Argv = append([]string(nil), payload.Argv...)
		}
		if payload.Artifacts != nil {
			payload.Artifacts = append([]artifact.Binding(nil), payload.Artifacts...)
		}
		if payload.Args != nil {
			mCopy := make(map[string]string, len(payload.Args))
			for k, v := range payload.Args {
				mCopy[k] = v
			}
			payload.Args = mCopy
		}
		payload.ProposedAction = cloneActionSpec(payload.ProposedAction)
	} else {
		payload = ActionPayload{
			RequestID:      reqID,
			Kind:           p.Kind,
			ActionID:       p.ActionID,
			Title:          p.Title,
			Summary:        p.Summary,
			Risk:           p.Risk,
			Command:        p.Command,
			Argv:           argvCopy,
			Args:           argsCopy,
			Elevated:       p.Elevated,
			WorkingDir:     p.WorkingDir,
			TimeoutSeconds: p.TimeoutSeconds,
			ProposedAction: proposedCopy,
			UACMode:        p.UACMode,
			UACX:           p.UACX,
			UACY:           p.UACY,
			Reason:         p.Reason,
			Artifacts:      bindings,
			Host:           m.host,
			OS:             runtime.GOOS,
		}
	}
	canon, err := payload.CanonicalBytes()
	if err != nil {
		return nil, fmt.Errorf("encode canonical payload: %w", err)
	}
	sum := sha256.Sum256(canon)
	hashHex := hex.EncodeToString(sum[:])
	if p.PayloadSHA256 != "" {
		hashHex = p.PayloadSHA256
	}

	m.mu.Lock()
	now := m.now().UTC()
	expiresAt := now.Add(ttl)
	if p.ExpiresAt != nil && !p.ExpiresAt.IsZero() {
		expiresAt = p.ExpiresAt.UTC()
	}
	req := &Request{
		ID:                      reqID,
		ViewToken:               viewTok,
		CallbackURL:             p.CallbackURL,
		HelperSigned:            p.HelperSigned,
		HelperChallengeID:       p.HelperChallengeID,
		HelperChallengeB64:      p.HelperChallengeB64,
		HelperRPID:              p.HelperRPID,
		HelperAllowedCreds:      append([]string(nil), p.HelperAllowedCreds...),
		HelperAllowedTransports: cloneStringSliceMap(p.HelperAllowedTransports),
		Status:                  StatusPending,
		Payload:                 payload,
		CanonicalPayload:        canon,
		PayloadSHA256:           hashHex,
		CreatedAt:               now,
		ExpiresAt:               expiresAt,
		DesktopName:             p.DesktopName,
		HasScreenshot:           len(p.ScreenshotPNG) > 0,
		ScreenshotPNG:           append([]byte(nil), p.ScreenshotPNG...),
		Artifacts:               snapsCopy,
		done:                    make(chan struct{}),
	}
	m.requests[reqID] = req
	snap := cloneRequest(req)
	actCb := m.onActivity
	m.mu.Unlock()

	if actCb != nil {
		actCb()
	}
	return snap, nil
}

// Get returns a snapshot of a request by ID (refreshing expiration if overdue).
func (m *Manager) Get(id string) (*Request, error) {
	m.mu.Lock()
	req, ok := m.requests[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrNotFound
	}
	expiredReq := m.checkExpireLocked(req)
	snap := cloneRequest(req)
	expCb := m.onExpire
	settleCb := m.onSettle
	actCb := m.onActivity
	m.mu.Unlock()

	if expiredReq != nil {
		if expCb != nil {
			expCb(expiredReq)
		}
		if settleCb != nil {
			settleCb(expiredReq)
		}
		if actCb != nil {
			actCb()
		}
	}
	return snap, nil
}

// GetWithViewToken verifies the request's secret view token in constant time before returning it.
func (m *Manager) GetWithViewToken(id, token string) (*Request, error) {
	m.mu.Lock()
	req, ok := m.requests[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrNotFound
	}
	if subtle.ConstantTimeCompare([]byte(req.ViewToken), []byte(token)) != 1 {
		m.mu.Unlock()
		return nil, ErrInvalidViewToken
	}
	expiredReq := m.checkExpireLocked(req)
	snap := cloneRequest(req)
	expCb := m.onExpire
	settleCb := m.onSettle
	actCb := m.onActivity
	m.mu.Unlock()

	if expiredReq != nil {
		if expCb != nil {
			expCb(expiredReq)
		}
		if settleCb != nil {
			settleCb(expiredReq)
		}
		if actCb != nil {
			actCb()
		}
	}
	return snap, nil
}

// Approve atomically transitions a pending, unexpired request to StatusApproved.
// Single-use guarantee: any subsequent Approve or Deny call returns ErrAlreadyDecided or ErrExpired.
func (m *Manager) Approve(id, credPrefix, deviceLabel string) (*Request, error) {
	m.mu.Lock()
	req, ok := m.requests[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrNotFound
	}
	if expiredReq := m.checkExpireLocked(req); expiredReq != nil {
		expCb := m.onExpire
		settleCb := m.onSettle
		actCb := m.onActivity
		m.mu.Unlock()
		if expCb != nil {
			expCb(expiredReq)
		}
		if settleCb != nil {
			settleCb(expiredReq)
		}
		if actCb != nil {
			actCb()
		}
		return nil, ErrExpired
	}
	if req.Status != StatusPending {
		m.mu.Unlock()
		return nil, ErrAlreadyDecided
	}
	now := m.now().UTC()
	req.Status = StatusApproved
	req.DecidedAt = &now
	req.ApprovedBy = deviceLabel
	req.CredentialIDPrefix = credPrefix
	snap := cloneRequest(req)
	actCb := m.onActivity
	m.mu.Unlock()

	if actCb != nil {
		actCb()
	}
	return snap, nil
}

// Deny atomically transitions a pending, unexpired request to StatusDenied and broadcasts settlement.
func (m *Manager) Deny(id, reason string) (*Request, error) {
	m.mu.Lock()
	req, ok := m.requests[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrNotFound
	}
	if expiredReq := m.checkExpireLocked(req); expiredReq != nil {
		expCb := m.onExpire
		settleCb := m.onSettle
		actCb := m.onActivity
		m.mu.Unlock()
		if expCb != nil {
			expCb(expiredReq)
		}
		if settleCb != nil {
			settleCb(expiredReq)
		}
		if actCb != nil {
			actCb()
		}
		return nil, ErrExpired
	}
	if req.Status != StatusPending {
		m.mu.Unlock()
		return nil, ErrAlreadyDecided
	}
	now := m.now().UTC()
	req.Status = StatusDenied
	req.DecidedAt = &now
	req.DenyReason = reason
	m.closeDoneLocked(req)
	snap := cloneRequest(req)
	settleCb := m.onSettle
	actCb := m.onActivity
	m.mu.Unlock()

	if settleCb != nil {
		settleCb(snap)
	}
	if actCb != nil {
		actCb()
	}
	return snap, nil
}

// MarkExecuting transitions an approved request to StatusExecuting.
func (m *Manager) MarkExecuting(id string) (*Request, error) {
	m.mu.Lock()
	req, ok := m.requests[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrNotFound
	}
	if req.Status != StatusApproved {
		st := req.Status
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: cannot execute request in state %s", ErrInvalidState, st)
	}
	req.Status = StatusExecuting
	snap := cloneRequest(req)
	actCb := m.onActivity
	m.mu.Unlock()

	if actCb != nil {
		actCb()
	}
	return snap, nil
}

// Complete stores the execution result, transitions to StatusCompleted or StatusFailed,
// and broadcasts settlement on req.done.
func (m *Manager) Complete(id string, res ExecutionResult) (*Request, error) {
	m.mu.Lock()
	req, ok := m.requests[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrNotFound
	}
	if req.Status != StatusExecuting && req.Status != StatusApproved {
		st := req.Status
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: cannot complete request in state %s", ErrInvalidState, st)
	}
	resCopy := res
	req.Result = &resCopy
	if res.Error != "" || res.ExitCode != 0 {
		req.Status = StatusFailed
	} else {
		req.Status = StatusCompleted
	}
	m.closeDoneLocked(req)
	snap := cloneRequest(req)
	settleCb := m.onSettle
	actCb := m.onActivity
	m.mu.Unlock()

	if settleCb != nil {
		settleCb(snap)
	}
	if actCb != nil {
		actCb()
	}
	return snap, nil
}

// ExpireOverdue scans all pending requests and transitions expired ones to StatusExpired.
func (m *Manager) ExpireOverdue() int {
	m.mu.Lock()
	var expired []*Request
	for _, req := range m.requests {
		if ex := m.checkExpireLocked(req); ex != nil {
			expired = append(expired, ex)
		}
	}
	expCb := m.onExpire
	settleCb := m.onSettle
	actCb := m.onActivity
	m.mu.Unlock()

	for _, ex := range expired {
		if expCb != nil {
			expCb(ex)
		}
		if settleCb != nil {
			settleCb(ex)
		}
	}
	if len(expired) > 0 && actCb != nil {
		actCb()
	}
	return len(expired)
}

// StartReaper periodically expires overdue pending requests until ctx is cancelled.
func (m *Manager) StartReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.ExpireOverdue()
			}
		}
	}()
}

// Wait blocks purely on event-driven channels until request id reaches a terminal
// state (completed | denied | expired | failed) or ctx is cancelled. Zero polling.
func (m *Manager) Wait(ctx context.Context, id string) (*Request, error) {
	for {
		m.mu.Lock()
		req, ok := m.requests[id]
		if !ok {
			m.mu.Unlock()
			return nil, ErrNotFound
		}
		expiredReq := m.checkExpireLocked(req)
		snap := cloneRequest(req)
		doneCh := req.done
		status := req.Status
		expiresAt := req.ExpiresAt
		expCb := m.onExpire
		settleCb := m.onSettle
		actCb := m.onActivity
		m.mu.Unlock()

		if expiredReq != nil {
			if expCb != nil {
				expCb(expiredReq)
			}
			if settleCb != nil {
				settleCb(expiredReq)
			}
			if actCb != nil {
				actCb()
			}
		}
		if snap.Status.IsTerminal() {
			return snap, nil
		}

		var expTimer *time.Timer
		var expC <-chan time.Time
		if status == StatusPending {
			remain := time.Until(expiresAt)
			if remain <= 0 {
				remain = 10 * time.Millisecond
			}
			expTimer = time.NewTimer(remain)
			expC = expTimer.C
		}

		select {
		case <-doneCh:
			if expTimer != nil {
				expTimer.Stop()
			}
			return m.Get(id)
		case <-ctx.Done():
			if expTimer != nil {
				expTimer.Stop()
			}
			cur, _ := m.Get(id)
			return cur, ctx.Err()
		case <-expC:
			// Request TTL elapsed; loop once to transition to StatusExpired via checkExpireLocked.
		}
	}
}

// WaitTimeout waits up to timeout for request id to reach a terminal state.
// If timeout elapses before settlement (and parent ctx is not done), returns the
// latest non-terminal snapshot with a nil error.
func (m *Manager) WaitTimeout(ctx context.Context, id string, timeout time.Duration) (*Request, error) {
	if timeout <= 0 {
		return m.Get(id)
	}
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	snap, err := m.Wait(wctx, id)
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		return snap, nil
	}
	return snap, err
}

func (m *Manager) checkExpireLocked(req *Request) *Request {
	if req.Status == StatusPending && !m.now().UTC().Before(req.ExpiresAt) {
		now := m.now().UTC()
		req.Status = StatusExpired
		req.DecidedAt = &now
		m.closeDoneLocked(req)
		return cloneRequest(req)
	}
	return nil
}

func (m *Manager) closeDoneLocked(req *Request) {
	if !req.doneClosed {
		req.doneClosed = true
		close(req.done)
	}
}

func cloneActionSpec(spec *config.ActionSpec) *config.ActionSpec {
	if spec == nil {
		return nil
	}
	cp := *spec
	if spec.FixedArgs != nil {
		cp.FixedArgs = append([]string(nil), spec.FixedArgs...)
	}
	if spec.Params != nil {
		cp.Params = make(map[string]config.ParamSpec, len(spec.Params))
		for k, v := range spec.Params {
			vp := v
			if v.AllowedValues != nil {
				vp.AllowedValues = append([]string(nil), v.AllowedValues...)
			}
			if v.AllowedPrefixes != nil {
				vp.AllowedPrefixes = append([]string(nil), v.AllowedPrefixes...)
			}
			if v.AllowedSuffixes != nil {
				vp.AllowedSuffixes = append([]string(nil), v.AllowedSuffixes...)
			}
			cp.Params[k] = vp
		}
	}
	return &cp
}

func cloneStringSliceMap(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string][]string, len(src))
	for k, v := range src {
		dst[k] = append([]string(nil), v...)
	}
	return dst
}

func cloneRequest(r *Request) *Request {
	cp := *r
	cp.done = nil
	cp.doneClosed = false
	cp.HelperAllowedCreds = append([]string(nil), r.HelperAllowedCreds...)
	cp.HelperAllowedTransports = cloneStringSliceMap(r.HelperAllowedTransports)
	cp.CanonicalPayload = append([]byte(nil), r.CanonicalPayload...)
	cp.ScreenshotPNG = append([]byte(nil), r.ScreenshotPNG...)
	cp.Artifacts = append([]artifact.Snapshot(nil), r.Artifacts...)
	cp.Payload.Argv = append([]string(nil), r.Payload.Argv...)
	cp.Payload.Artifacts = append([]artifact.Binding(nil), r.Payload.Artifacts...)
	if r.Payload.Args != nil {
		cp.Payload.Args = make(map[string]string, len(r.Payload.Args))
		for k, v := range r.Payload.Args {
			cp.Payload.Args[k] = v
		}
	}
	cp.Payload.ProposedAction = cloneActionSpec(r.Payload.ProposedAction)
	if r.DecidedAt != nil {
		t := *r.DecidedAt
		cp.DecidedAt = &t
	}
	if r.Result != nil {
		res := *r.Result
		cp.Result = &res
	}
	return &cp
}
