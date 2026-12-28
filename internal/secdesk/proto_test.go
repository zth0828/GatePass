package secdesk

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image/png"
	"testing"

	"github.com/zth0828/gatepass/internal/artifact"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteRequest(&buf, OpState, []byte("ping")); err != nil {
		t.Fatalf("WriteRequest: %v", err)
	}
	op, body, err := ReadRequest(&buf)
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	if op != OpState || string(body) != "ping" {
		t.Fatalf("got op=%d body=%q", op, body)
	}

	// OK reply
	buf.Reset()
	if err := WriteReply(&buf, []byte("ok-body"), nil); err != nil {
		t.Fatal(err)
	}
	got, err := ReadReply(&buf)
	if err != nil || string(got) != "ok-body" {
		t.Fatalf("ReadReply ok: got=%q err=%v", got, err)
	}

	// Error reply
	buf.Reset()
	if err := WriteReply(&buf, nil, ErrNotSecure); err != nil {
		t.Fatal(err)
	}
	_, err = ReadReply(&buf)
	var remote *ErrRemote
	if !errors.As(err, &remote) || remote.Msg != ErrNotSecure.Error() {
		t.Fatalf("expected ErrRemote(%q), got %v", ErrNotSecure.Error(), err)
	}
}

func TestGrabStateAndExecCodecs(t *testing.T) {
	g := GrabRequest{Rect: Rect{0, 0, 1920, 1080}, W: 1280, H: 720, Cursor: true}
	dec, err := DecodeGrab(g.Encode())
	if err != nil {
		t.Fatalf("DecodeGrab: %v", err)
	}
	if dec != g {
		t.Fatalf("grab mismatch: got %+v want %+v", dec, g)
	}

	st := State{Locked: false, Secure: true, Desktop: "Winlogon"}
	decSt, err := DecodeState(st.Encode())
	if err != nil || decSt != st {
		t.Fatalf("state mismatch: got %+v err=%v", decSt, err)
	}

	exReq := ExecActionRequest{
		ActionID: "install_msi",
		Args:     map[string]string{"msi_path": `C:\Temp\a.msi`},
		ExpectedArtifacts: []artifact.Binding{
			{Path: `C:\Temp\a.msi`, ResolvedPath: `C:\Temp\a.msi`, SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", SizeBytes: 1024},
		},
	}
	raw, err := exReq.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decEx, err := DecodeExecActionRequest(raw)
	if err != nil || decEx.ActionID != "install_msi" || decEx.Args["msi_path"] != `C:\Temp\a.msi` || len(decEx.ExpectedArtifacts) != 1 {
		t.Fatalf("exec request mismatch: %+v err=%v", decEx, err)
	}

	adhocReq := ExecAdhocRequest{
		Command:           `C:\Windows\System32\msiexec.exe`,
		Argv:              []string{"/i", `C:\Temp\a.msi`},
		ExpectedArtifacts: exReq.ExpectedArtifacts,
	}
	adhocRaw, err := adhocReq.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decAdhoc, err := DecodeExecAdhocRequest(adhocRaw)
	if err != nil || decAdhoc.Command != adhocReq.Command || len(decAdhoc.ExpectedArtifacts) != 1 {
		t.Fatalf("adhoc request mismatch: %+v err=%v", decAdhoc, err)
	}
}

func TestInputEncoders(t *testing.T) {
	raw, n := EncodeUACYes()
	if n != 4 || len(raw) != 4*InputSize {
		t.Fatalf("EncodeUACYes: n=%d len=%d", n, len(raw))
	}
	framed := EncodeInput(raw, n)
	unpacked, count, err := DecodeInput(framed)
	if err != nil || count != 4 || !bytes.Equal(unpacked, raw) {
		t.Fatalf("DecodeInput failed: count=%d err=%v", count, err)
	}
	// Check first key is Alt down (vkMenu = 0x12)
	if vk := binary.LittleEndian.Uint16(unpacked[8:10]); vk != vkMenu {
		t.Fatalf("expected vkMenu=0x12, got 0x%x", vk)
	}

	clickRaw, cn, err := EncodeNormalizedMouseClick(0.5, 0.75)
	if err != nil || cn != 3 || len(clickRaw) != 3*InputSize {
		t.Fatalf("EncodeNormalizedMouseClick: cn=%d len=%d err=%v", cn, len(clickRaw), err)
	}
	if flags := binary.LittleEndian.Uint32(clickRaw[20:24]); flags&mouseEventVirtualDesk != 0 {
		t.Fatalf("expected primary-monitor click without MOUSEEVENTF_VIRTUALDESK, got flags=0x%x", flags)
	}
	if _, _, err := EncodeNormalizedMouseClick(1.2, 0.5); err == nil {
		t.Fatal("expected error for out-of-range coordinate")
	}

	// Single monitor matches primary mode (no virtual desktop flag)
	single, _, err := EncodeRectMouseClick(0.5, 0.5, Rect{0, 0, 1920, 1080}, Rect{0, 0, 1920, 1080})
	if err != nil {
		t.Fatal(err)
	}
	if flags := binary.LittleEndian.Uint32(single[20:24]); flags&mouseEventVirtualDesk != 0 {
		t.Fatalf("expected single-monitor click without MOUSEEVENTF_VIRTUALDESK, got flags=0x%x", flags)
	}

	// Multi-monitor with secondary monitor left of primary (virtual starts at -1920)
	multi, _, err := EncodeRectMouseClick(0.5, 0.5, Rect{0, 0, 1920, 1080}, Rect{-1920, 0, 1920, 1080})
	if err != nil {
		t.Fatal(err)
	}
	if flags := binary.LittleEndian.Uint32(multi[20:24]); flags&mouseEventVirtualDesk == 0 {
		t.Fatalf("expected multi-monitor click with MOUSEEVENTF_VIRTUALDESK, got flags=0x%x", flags)
	}
	absX := int32(binary.LittleEndian.Uint32(multi[8:12]))
	// Center of primary [0..1919] is ~959.5, which in [-1920..1919] (span 3839) is ~0.75 * 65535 = 49151
	if absX < 48500 || absX > 49800 {
		t.Fatalf("unexpected multi-monitor virtual absX=%d (expected ~49151)", absX)
	}
}

func TestEncodeBGRAToPNG(t *testing.T) {
	// 2x2 BGRA image (blue, green, red, white)
	bgra := []byte{
		255, 0, 0, 0,
		0, 255, 0, 0,
		0, 0, 255, 0,
		255, 255, 255, 0,
	}
	pngBytes, err := EncodeBGRAToPNG(bgra, 2, 2)
	if err != nil {
		t.Fatalf("EncodeBGRAToPNG: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("png.Decode: %v", err)
	}
	if img.Bounds().Dx() != 2 || img.Bounds().Dy() != 2 {
		t.Fatalf("unexpected bounds: %v", img.Bounds())
	}
}

type fakeSignedHandler struct {
	mintCalled bool
	execCalled bool
	uacMode    string
}

func (f *fakeSignedHandler) MintChallengeJSON(_ context.Context, reqJSON []byte) ([]byte, error) {
	f.mintCalled = true
	return append([]byte("mint:"), reqJSON...), nil
}

func (f *fakeSignedHandler) ExecuteSignedJSON(_ context.Context, reqJSON []byte, execUAC func(mode string, x, y *float64) error) ([]byte, error) {
	f.execCalled = true
	if execUAC != nil {
		if err := execUAC("yes", nil, nil); err != nil {
			return nil, err
		}
	}
	return append([]byte("exec:"), reqJSON...), nil
}

func TestVersion2SignedProtocolAndRejectUnauthenticatedOps(t *testing.T) {
	if Version != 2 {
		t.Fatalf("expected Version=2, got %d", Version)
	}
	if OpMintChallenge != 10 || OpExecuteSigned != 11 {
		t.Fatalf("unexpected v0.4 opcodes: mint=%d exec=%d", OpMintChallenge, OpExecuteSigned)
	}

	handler := &fakeSignedHandler{}
	var readOnlyOps []byte
	forwardRO := func(op byte, body []byte) ([]byte, error) {
		readOnlyOps = append(readOnlyOps, op)
		return []byte("ro-ok"), nil
	}
	uacInvoked := false
	execUAC := func(mode string, x, y *float64) error {
		uacInvoked = true
		handler.uacMode = mode
		return nil
	}

	// 1. Read-only ops (OpHello, OpState, OpGrab) are allowed unauthenticated for UAC preview capture.
	for _, op := range []byte{OpHello, OpState, OpGrab} {
		out, err := DispatchPipeOp(context.Background(), op, nil, handler, forwardRO, execUAC)
		if err != nil || string(out) != "ro-ok" {
			t.Fatalf("expected read-only op %d allowed, got out=%q err=%v", op, string(out), err)
		}
	}
	if len(readOnlyOps) != 3 {
		t.Fatalf("expected 3 read-only forwards, got %d", len(readOnlyOps))
	}

	// 2. ALL legacy unauthenticated write/exec ops MUST be strictly rejected!
	for _, op := range []byte{OpInput, OpSAS, OpInputSecure, OpExecAction, OpExecAdhoc, OpAddAction} {
		_, err := DispatchPipeOp(context.Background(), op, []byte(`{}`), handler, forwardRO, execUAC)
		if !errors.Is(err, ErrUnauthenticatedOpDisabled) {
			t.Fatalf("expected ErrUnauthenticatedOpDisabled for legacy op %d, got: %v", op, err)
		}
	}

	// 3. OpMintChallenge (10) & OpExecuteSigned (11) route cleanly to SignedHandler + execUAC callback.
	mintReply, err := DispatchPipeOp(context.Background(), OpMintChallenge, []byte(`{"kind":"uac"}`), handler, forwardRO, execUAC)
	if err != nil || !handler.mintCalled || string(mintReply) != `mint:{"kind":"uac"}` {
		t.Fatalf("OpMintChallenge failed: reply=%q err=%v", string(mintReply), err)
	}
	execReply, err := DispatchPipeOp(context.Background(), OpExecuteSigned, []byte(`{"challenge_id":"chg_1"}`), handler, forwardRO, execUAC)
	if err != nil || !handler.execCalled || !uacInvoked || handler.uacMode != "yes" || string(execReply) != `exec:{"challenge_id":"chg_1"}` {
		t.Fatalf("OpExecuteSigned failed: reply=%q uac=%v err=%v", string(execReply), uacInvoked, err)
	}

	// 4. Missing SignedHandler fails closed.
	if _, err := DispatchPipeOp(context.Background(), OpMintChallenge, []byte(`{}`), nil, forwardRO, execUAC); err == nil {
		t.Fatal("expected error when SignedHandler is nil")
	}
}
