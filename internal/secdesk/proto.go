// Package secdesk implements Windows secure-desktop (Winlogon / UAC) capture
// and input injection using a LocalSystem Windows Service + Console-Session
// SYSTEM agent communicating over a console-restricted Named Pipe.
//
// Architectural pattern and binary framing protocol adapted from yetone/alma
// (MIT License; see THIRD_PARTY_NOTICES.md).
package secdesk

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/zth0828/gatepass/internal/artifact"
	"github.com/zth0828/gatepass/internal/config"
)

// Version is the wire protocol version verified via OpHello.
// Version 2 enforces v0.4 root-of-trust signed WebAuthn operations (OpMintChallenge / OpExecuteSigned).
const Version = 2

// PipeName is the GatePass Windows service Named Pipe.
const PipeName = `\\.\pipe\GatePassSecDesk`

// ServiceName is the Windows service name.
const ServiceName = "GatePassSecDesk"

// Protocol opcodes.
const (
	OpHello         byte = 1  // -> u32 version, u32 console session
	OpState         byte = 2  // -> u8 locked, u8 secure (input desktop != Default), string desktop
	OpGrab          byte = 3  // i32 l,t,r,b, u32 w,h, u8 cursor -> u8 same, [w*h*4 BGRA top-down]
	OpInput         byte = 4  // legacy unauthenticated input (REJECTED on Named Pipe in v0.4)
	OpSAS           byte = 5  // legacy unauthenticated SAS (REJECTED on Named Pipe in v0.4)
	OpInputSecure   byte = 6  // internal agent-only secure input (REJECTED on Named Pipe in v0.4)
	OpExecAction    byte = 7  // legacy unauthenticated action (REJECTED on Named Pipe in v0.4)
	OpExecAdhoc     byte = 8  // legacy unauthenticated adhoc (REJECTED on Named Pipe in v0.4)
	OpAddAction     byte = 9  // legacy unauthenticated add_action (REJECTED on Named Pipe in v0.4)
	OpMintChallenge byte = 10 // JSON MintChallengeRequest -> JSON MintChallengeResponse
	OpExecuteSigned byte = 11 // JSON ExecuteSignedRequest -> JSON ExecuteSignedResponse
)

// ErrUnauthenticatedOpDisabled indicates a legacy unauthenticated write/exec opcode was rejected in v0.4.
var ErrUnauthenticatedOpDisabled = errors.New("unauthenticated privileged op is disabled in GatePass v0.4; use OpMintChallenge/OpExecuteSigned")

// SignedHandler processes v0.4 root-of-trust WebAuthn challenge minting and signed execution.
type SignedHandler interface {
	MintChallengeJSON(ctx context.Context, reqJSON []byte) ([]byte, error)
	ExecuteSignedJSON(ctx context.Context, reqJSON []byte, execUAC func(mode string, x, y *float64) error) ([]byte, error)
}

// DispatchPipeOp enforces the GatePass v0.4 Named Pipe security boundary:
//   - Only read-only OpHello, OpState, and OpGrab are permitted unauthenticated (for UAC preview capture).
//   - Privileged operations MUST go through OpMintChallenge (10) -> OpExecuteSigned (11).
//   - Legacy unauthenticated write/exec ops (OpInput, OpSAS, OpInputSecure, OpExecAction, OpExecAdhoc, OpAddAction)
//     are strictly rejected.
func DispatchPipeOp(
	ctx context.Context,
	op byte,
	body []byte,
	handler SignedHandler,
	forwardReadOnly func(op byte, body []byte) ([]byte, error),
	execUAC func(mode string, x, y *float64) error,
) ([]byte, error) {
	switch op {
	case OpHello, OpState, OpGrab:
		if forwardReadOnly == nil {
			return nil, errors.New("secdesk: read-only forwarder not configured")
		}
		return forwardReadOnly(op, body)
	case OpMintChallenge:
		if handler == nil {
			return nil, errors.New("secdesk: signed verifier not configured")
		}
		return handler.MintChallengeJSON(ctx, body)
	case OpExecuteSigned:
		if handler == nil {
			return nil, errors.New("secdesk: signed verifier not configured")
		}
		return handler.ExecuteSignedJSON(ctx, body, execUAC)
	case OpInput, OpSAS, OpInputSecure, OpExecAction, OpExecAdhoc, OpAddAction:
		return nil, fmt.Errorf("%w (op=%d)", ErrUnauthenticatedOpDisabled, op)
	default:
		return nil, fmt.Errorf("secdesk: unknown op %d", op)
	}
}

const (
	statusOK  byte = 0
	statusErr byte = 1
)

// maxFrame bounds one frame (~8K BGRA capture with headroom).
const maxFrame = 7680 * 4320 * 4 * 2

// ErrNotSecure indicates OpInputSecure refused input because the user's Default desktop is active.
var ErrNotSecure = errors.New("secure desktop (Winlogon/UAC) is not currently active")

// ErrUnsupported is returned on non-Windows platforms.
var ErrUnsupported = errors.New("secdesk is only supported on Windows")

// ErrRemote wraps an error message sent by the remote end of the pipe.
type ErrRemote struct{ Msg string }

func (e *ErrRemote) Error() string { return e.Msg }

// writeFrame writes [u32 len][tag][body] in a single Write call.
func writeFrame(w io.Writer, tag byte, body []byte) error {
	hdr := make([]byte, 5, 5+len(body))
	binary.LittleEndian.PutUint32(hdr, uint32(1+len(body)))
	hdr[4] = tag
	_, err := w.Write(append(hdr, body...))
	return err
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 || n > maxFrame {
		return 0, nil, fmt.Errorf("secdesk: bad frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

// WriteRequest and ReadRequest frame an opcode request.
func WriteRequest(w io.Writer, op byte, body []byte) error { return writeFrame(w, op, body) }
func ReadRequest(r io.Reader) (byte, []byte, error)        { return readFrame(r) }

// WriteReply frames either an OK body or an error string.
func WriteReply(w io.Writer, body []byte, err error) error {
	if err != nil {
		return writeFrame(w, statusErr, []byte(err.Error()))
	}
	return writeFrame(w, statusOK, body)
}

// ReadReply reads a framed reply.
func ReadReply(r io.Reader) ([]byte, error) {
	tag, body, err := readFrame(r)
	if err != nil {
		return nil, err
	}
	switch tag {
	case statusOK:
		return body, nil
	case statusErr:
		return nil, &ErrRemote{Msg: string(body)}
	default:
		return nil, fmt.Errorf("secdesk: bad reply status %d", tag)
	}
}

// Rect is a screen rectangle in physical virtual-screen pixels.
type Rect struct{ Left, Top, Right, Bottom int32 }

// GrabRequest asks for Rect scaled to W x H.
type GrabRequest struct {
	Rect   Rect
	W, H   int
	Cursor bool
}

func (g GrabRequest) Encode() []byte {
	b := make([]byte, 25)
	binary.LittleEndian.PutUint32(b[0:], uint32(g.Rect.Left))
	binary.LittleEndian.PutUint32(b[4:], uint32(g.Rect.Top))
	binary.LittleEndian.PutUint32(b[8:], uint32(g.Rect.Right))
	binary.LittleEndian.PutUint32(b[12:], uint32(g.Rect.Bottom))
	binary.LittleEndian.PutUint32(b[16:], uint32(g.W))
	binary.LittleEndian.PutUint32(b[20:], uint32(g.H))
	if g.Cursor {
		b[24] = 1
	}
	return b
}

func DecodeGrab(b []byte) (GrabRequest, error) {
	if len(b) != 25 {
		return GrabRequest{}, errors.New("secdesk: bad grab request length")
	}
	u := func(i int) uint32 { return binary.LittleEndian.Uint32(b[i:]) }
	g := GrabRequest{
		Rect:   Rect{int32(u(0)), int32(u(4)), int32(u(8)), int32(u(12))},
		W:      int(u(16)),
		H:      int(u(20)),
		Cursor: b[24] == 1,
	}
	if g.W <= 0 || g.H <= 0 || g.W*g.H*4 > maxFrame/2 || g.Rect.Right <= g.Rect.Left || g.Rect.Bottom <= g.Rect.Top {
		return GrabRequest{}, errors.New("secdesk: bad grab dimensions")
	}
	return g, nil
}

// State reports the active input desktop and lock state of the console session.
type State struct {
	Locked  bool   `json:"locked"`
	Secure  bool   `json:"secure"`
	Desktop string `json:"desktop"`
}

func (s State) Encode() []byte {
	b := []byte{0, 0}
	if s.Locked {
		b[0] = 1
	}
	if s.Secure {
		b[1] = 1
	}
	return append(b, s.Desktop...)
}

func DecodeState(b []byte) (State, error) {
	if len(b) < 2 {
		return State{}, errors.New("secdesk: bad state payload")
	}
	return State{
		Locked:  b[0] == 1,
		Secure:  b[1] == 1,
		Desktop: string(b[2:]),
	}, nil
}

// InputSize is sizeof(INPUT) on 64-bit Windows.
const InputSize = 40

// EncodeInput frames n raw 64-bit Windows INPUT structs.
func EncodeInput(raw []byte, n int) []byte {
	b := make([]byte, 8, 8+len(raw))
	binary.LittleEndian.PutUint32(b[0:], uint32(n))
	binary.LittleEndian.PutUint32(b[4:], InputSize)
	return append(b, raw...)
}

// DecodeInput unpacks framed INPUT structs.
func DecodeInput(b []byte) ([]byte, int, error) {
	if len(b) < 8 {
		return nil, 0, errors.New("secdesk: bad input header")
	}
	n := int(binary.LittleEndian.Uint32(b[0:]))
	size := int(binary.LittleEndian.Uint32(b[4:]))
	if size != InputSize || n <= 0 || n > 4096 || len(b)-8 != n*size {
		return nil, 0, errors.New("secdesk: bad input payload")
	}
	return b[8:], n, nil
}

// ExecActionRequest asks the LocalSystem service to run an allowlisted action
// verified against C:\ProgramData\GatePass\actions.yaml.
type ExecActionRequest struct {
	ActionID          string             `json:"action_id"`
	Args              map[string]string  `json:"args,omitempty"`
	ExpectedArtifacts []artifact.Binding `json:"expected_artifacts,omitempty"`
}

// ExecActionResponse returns execution output from OpExecAction.
type ExecActionResponse struct {
	Stdout     string `json:"stdout,omitempty"`
	Stderr     string `json:"stderr,omitempty"`
	ExitCode   int    `json:"exit_code"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

func (r ExecActionRequest) Encode() ([]byte, error)  { return json.Marshal(r) }
func (r ExecActionResponse) Encode() ([]byte, error) { return json.Marshal(r) }

func DecodeExecActionRequest(b []byte) (ExecActionRequest, error) {
	var req ExecActionRequest
	if err := json.Unmarshal(b, &req); err != nil {
		return ExecActionRequest{}, fmt.Errorf("secdesk: bad exec request: %w", err)
	}
	if req.ActionID == "" {
		return ExecActionRequest{}, errors.New("secdesk: missing action_id")
	}
	return req, nil
}

func DecodeExecActionResponse(b []byte) (ExecActionResponse, error) {
	var resp ExecActionResponse
	if err := json.Unmarshal(b, &resp); err != nil {
		return ExecActionResponse{}, fmt.Errorf("secdesk: bad exec response: %w", err)
	}
	return resp, nil
}

// ExecAdhocRequest asks the LocalSystem service to run a one-time ad-hoc command
// (gated by allow_adhoc: true and ValidateAdhocCommand seatbelt).
type ExecAdhocRequest struct {
	Command           string             `json:"command"`
	Argv              []string           `json:"argv,omitempty"`
	WorkingDir        string             `json:"working_dir,omitempty"`
	TimeoutSeconds    int                `json:"timeout_seconds,omitempty"`
	ExpectedArtifacts []artifact.Binding `json:"expected_artifacts,omitempty"`
}

func (r ExecAdhocRequest) Encode() ([]byte, error) { return json.Marshal(r) }

func DecodeExecAdhocRequest(b []byte) (ExecAdhocRequest, error) {
	var req ExecAdhocRequest
	if err := json.Unmarshal(b, &req); err != nil {
		return ExecAdhocRequest{}, fmt.Errorf("secdesk: bad adhoc request: %w", err)
	}
	if req.Command == "" {
		return ExecAdhocRequest{}, errors.New("secdesk: missing command")
	}
	return req, nil
}

// AddActionRequest asks the LocalSystem service to atomically append a validated
// ActionSpec to C:\ProgramData\GatePass\actions.yaml.
type AddActionRequest struct {
	Action config.ActionSpec `json:"action"`
}

func (r AddActionRequest) Encode() ([]byte, error) { return json.Marshal(r) }

func DecodeAddActionRequest(b []byte) (AddActionRequest, error) {
	var req AddActionRequest
	if err := json.Unmarshal(b, &req); err != nil {
		return AddActionRequest{}, fmt.Errorf("secdesk: bad add_action request: %w", err)
	}
	return req, nil
}
