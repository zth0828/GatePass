//go:build windows

package secdesk

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/windows"
)

// Client communicates with the GatePassSecDesk LocalSystem Windows service over Named Pipe.
type Client struct {
	mu sync.Mutex
	f  *os.File
	r  *bufio.Reader
	w  *bufio.Writer
}

// NewClient constructs a lazy-connecting secdesk pipe client.
func NewClient() *Client { return &Client{} }

var (
	ErrNoService  = errors.New("GatePassSecDesk Windows service is not running")
	ErrOldService = errors.New("GatePassSecDesk Windows service speaks an incompatible protocol version")
)

func (c *Client) dialLocked() error {
	if c.f != nil {
		return nil
	}
	wantPID := servicePID()
	if wantPID == 0 {
		return ErrNoService
	}
	const fileReadData, fileWriteData = 0x1, 0x2
	h, err := windows.CreateFile(
		windows.StringToUTF16Ptr(PipeName),
		fileReadData|fileWriteData|windows.SYNCHRONIZE,
		0, nil,
		windows.OPEN_EXISTING,
		windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION,
		0,
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoService, err)
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(h, &pid); err != nil || pid != wantPID {
		windows.CloseHandle(h)
		return fmt.Errorf("%w: pipe server PID mismatch", ErrNoService)
	}
	f := os.NewFile(uintptr(h), PipeName)
	c.f, c.r, c.w = f, bufio.NewReaderSize(f, 1<<20), bufio.NewWriterSize(f, 64<<10)
	reply, err := c.callLocked(OpHello, nil)
	if err == nil && (len(reply) < 8 || binary.LittleEndian.Uint32(reply) != Version) {
		err = ErrOldService
	}
	if err != nil {
		c.closeLocked()
		return err
	}
	return nil
}

func (c *Client) closeLocked() {
	if c.f != nil {
		c.f.Close()
	}
	c.f, c.r, c.w = nil, nil, nil
}

// Close closes the underlying pipe handle.
func (c *Client) Close() {
	c.mu.Lock()
	c.closeLocked()
	c.mu.Unlock()
}

func (c *Client) callLocked(op byte, body []byte) ([]byte, error) {
	if err := WriteRequest(c.w, op, body); err != nil {
		return nil, err
	}
	if err := c.w.Flush(); err != nil {
		return nil, err
	}
	return ReadReply(c.r)
}

// Call executes one framed RPC against GatePassSecDesk, reconnecting once on broken pipe.
func (c *Client) Call(op byte, body []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for try := 0; ; try++ {
		if err := c.dialLocked(); err != nil {
			return nil, err
		}
		reply, err := c.callLocked(op, body)
		var remote *ErrRemote
		if err == nil || errors.As(err, &remote) {
			return reply, err
		}
		c.closeLocked()
		if try > 0 {
			return nil, err
		}
	}
}

// Available reports whether the GatePassSecDesk service is running and reachable.
func (c *Client) Available() bool {
	return servicePID() != 0
}

// State queries the active input desktop (Winlogon vs Default) and lock state.
func (c *Client) State() (State, error) {
	b, err := c.Call(OpState, nil)
	if err != nil {
		return State{}, err
	}
	return DecodeState(b)
}

// CapturePNG captures the active input desktop (including Winlogon UAC) as PNG bytes.
func (c *Client) CapturePNG(maxWidth int) ([]byte, State, error) {
	st, err := c.State()
	if err != nil {
		return nil, State{}, err
	}
	rect := PrimaryRect()
	w := int(rect.Right - rect.Left)
	h := int(rect.Bottom - rect.Top)
	if w <= 0 || h <= 0 {
		return nil, st, errors.New("secdesk: invalid primary monitor dimensions")
	}
	outW, outH := w, h
	if maxWidth > 0 && outW > maxWidth {
		outH = int(float64(h) * float64(maxWidth) / float64(w))
		outW = maxWidth
		if outH < 1 {
			outH = 1
		}
	}
	b, err := c.Call(OpGrab, GrabRequest{Rect: rect, W: outW, H: outH, Cursor: true}.Encode())
	if err != nil {
		return nil, st, err
	}
	if len(b) != 1+outW*outH*4 {
		return nil, st, errors.New("secdesk: short grab response")
	}
	pngBytes, err := EncodeBGRAToPNG(b[1:], outW, outH)
	if err != nil {
		return nil, st, err
	}
	return pngBytes, st, nil
}

// ApproveUACYes sends Alt+Y strictly on a secure desktop (Winlogon).
func (c *Client) ApproveUACYes() error {
	raw, n := EncodeUACYes()
	return c.inputSecure(raw, n)
}

// ApproveUACClick clicks at normalized coordinates (x, y) within the captured
// primary monitor strictly on a secure desktop (Winlogon).
func (c *Client) ApproveUACClick(normX, normY float64) error {
	raw, n, err := EncodeRectMouseClick(normX, normY, PrimaryRect(), VirtualRect())
	if err != nil {
		return err
	}
	return c.inputSecure(raw, n)
}

func (c *Client) inputSecure(raw []byte, n int) error {
	_, err := c.Call(OpInputSecure, EncodeInput(raw, n))
	var remote *ErrRemote
	if errors.As(err, &remote) && remote.Msg == ErrNotSecure.Error() {
		return ErrNotSecure
	}
	return err
}

// ExecAction executes a configured allowlisted action via the LocalSystem service.
func (c *Client) ExecAction(req ExecActionRequest) (ExecActionResponse, error) {
	body, err := req.Encode()
	if err != nil {
		return ExecActionResponse{}, err
	}
	reply, err := c.Call(OpExecAction, body)
	if err != nil {
		return ExecActionResponse{}, err
	}
	return DecodeExecActionResponse(reply)
}

// ExecAdhoc executes a one-time ad-hoc elevated command via the LocalSystem service.
func (c *Client) ExecAdhoc(req ExecAdhocRequest) (ExecActionResponse, error) {
	body, err := req.Encode()
	if err != nil {
		return ExecActionResponse{}, err
	}
	reply, err := c.Call(OpExecAdhoc, body)
	if err != nil {
		return ExecActionResponse{}, err
	}
	return DecodeExecActionResponse(reply)
}

// AddAction atomically appends a validated action rule into the admin-owned actions.yaml.
func (c *Client) AddAction(req AddActionRequest) (ExecActionResponse, error) {
	body, err := req.Encode()
	if err != nil {
		return ExecActionResponse{}, err
	}
	reply, err := c.Call(OpAddAction, body)
	if err != nil {
		return ExecActionResponse{}, err
	}
	return DecodeExecActionResponse(reply)
}

// MintChallenge requests a v0.4 WebAuthn challenge from GatePassSecDesk (OpMintChallenge).
func (c *Client) MintChallenge(reqJSON []byte) ([]byte, error) {
	return c.Call(OpMintChallenge, reqJSON)
}

// ExecuteSigned forwards a WebAuthn assertion to GatePassSecDesk for verification and execution (OpExecuteSigned).
func (c *Client) ExecuteSigned(reqJSON []byte) ([]byte, error) {
	return c.Call(OpExecuteSigned, reqJSON)
}

// PrimaryRect returns the primary monitor's physical pixel rectangle.
func PrimaryRect() Rect {
	setDPIAware()
	gsm := user32.NewProc("GetSystemMetrics")
	w, _, _ := gsm.Call(0)
	h, _, _ := gsm.Call(1)
	return Rect{0, 0, int32(w), int32(h)}
}

// VirtualRect returns the full virtual desktop physical pixel rectangle.
func VirtualRect() Rect {
	setDPIAware()
	gsm := user32.NewProc("GetSystemMetrics")
	const (
		smXVirtualScreen  = 76
		smYVirtualScreen  = 77
		smCXVirtualScreen = 78
		smCYVirtualScreen = 79
	)
	x, _, _ := gsm.Call(smXVirtualScreen)
	y, _, _ := gsm.Call(smYVirtualScreen)
	w, _, _ := gsm.Call(smCXVirtualScreen)
	h, _, _ := gsm.Call(smCYVirtualScreen)
	return Rect{int32(x), int32(y), int32(x) + int32(w), int32(y) + int32(h)}
}

func setDPIAware() {
	if pSetDpiAwarenessContext.Find() == nil {
		pSetDpiAwarenessContext.Call(^uintptr(3)) // PER_MONITOR_AWARE_V2
	}
}
