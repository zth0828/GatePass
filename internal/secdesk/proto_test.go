package secdesk

import (
	"bytes"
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
	if _, _, err := EncodeNormalizedMouseClick(1.2, 0.5); err == nil {
		t.Fatal("expected error for out-of-range coordinate")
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
