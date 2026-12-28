package secdesk

import (
	"encoding/binary"
	"errors"
	"math"
)

// Windows SendInput constants (64-bit INPUT layout, sizeof(INPUT) == 40).
const (
	inputMouse    uint32 = 0
	inputKeyboard uint32 = 1

	vkMenu   uint16 = 0x12 // Alt
	vkKeyY   uint16 = 'Y'
	vkEscape uint16 = 0x1B

	keyEventKeyUp uint32 = 0x0002

	mouseEventMove        uint32 = 0x0001
	mouseEventLeftDown    uint32 = 0x0002
	mouseEventLeftUp      uint32 = 0x0004
	mouseEventAbsolute    uint32 = 0x8000
	mouseEventVirtualDesk uint32 = 0x4000
)

// KeyEvent represents a single virtual-key press or release.
type KeyEvent struct {
	VK uint16
	Up bool
}

// EncodeKeyboardInputs encodes a slice of KeyEvents into raw 64-bit Windows INPUT structs.
func EncodeKeyboardInputs(events []KeyEvent) []byte {
	raw := make([]byte, len(events)*InputSize)
	for i, ev := range events {
		e := raw[i*InputSize:]
		binary.LittleEndian.PutUint32(e[0:], inputKeyboard)
		binary.LittleEndian.PutUint16(e[8:], ev.VK)
		if ev.Up {
			binary.LittleEndian.PutUint32(e[12:], keyEventKeyUp)
		}
	}
	return raw
}

// EncodeUACYes returns the raw INPUT sequence for Alt+Y (standard Windows UAC "Yes" shortcut).
func EncodeUACYes() ([]byte, int) {
	events := []KeyEvent{
		{VK: vkMenu, Up: false},
		{VK: vkKeyY, Up: false},
		{VK: vkKeyY, Up: true},
		{VK: vkMenu, Up: true},
	}
	return EncodeKeyboardInputs(events), len(events)
}

// EncodeUACNo returns the raw INPUT sequence for Escape (dismiss UAC prompt).
func EncodeUACNo() ([]byte, int) {
	events := []KeyEvent{
		{VK: vkEscape, Up: false},
		{VK: vkEscape, Up: true},
	}
	return EncodeKeyboardInputs(events), len(events)
}

// EncodeNormalizedMouseClick encodes an absolute move + left-button click at normalized
// coordinates normX, normY in [0.0, 1.0] mapped strictly to the primary monitor
// (matching CapturePNG / PrimaryRect without MOUSEEVENTF_VIRTUALDESK skew).
func EncodeNormalizedMouseClick(normX, normY float64) ([]byte, int, error) {
	return encodeMouseClick(normX, normY, false)
}

// EncodeRectMouseClick maps normalized coordinates (normX, normY) in [0.0, 1.0]
// within target (e.g. PrimaryRect) into the full virtual desktop coordinate space
// when virtual spans multiple monitors, or onto the primary monitor otherwise.
func EncodeRectMouseClick(normX, normY float64, target, virtual Rect) ([]byte, int, error) {
	if math.IsNaN(normX) || math.IsNaN(normY) || normX < 0 || normX > 1 || normY < 0 || normY > 1 {
		return nil, 0, errors.New("secdesk: normalized click coordinates must be in [0.0, 1.0]")
	}
	tw, th := float64(target.Right-target.Left), float64(target.Bottom-target.Top)
	vw, vh := float64(virtual.Right-virtual.Left), float64(virtual.Bottom-virtual.Top)
	if tw <= 1 || th <= 1 || vw <= 1 || vh <= 1 || (target == virtual && target.Left == 0 && target.Top == 0) {
		return encodeMouseClick(normX, normY, false)
	}
	px := float64(target.Left) + normX*(tw-1.0)
	py := float64(target.Top) + normY*(th-1.0)
	vx := clamp01((px - float64(virtual.Left)) / (vw - 1.0))
	vy := clamp01((py - float64(virtual.Top)) / (vh - 1.0))
	return encodeMouseClick(vx, vy, true)
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func encodeMouseClick(normX, normY float64, virtualDesk bool) ([]byte, int, error) {
	if math.IsNaN(normX) || math.IsNaN(normY) || normX < 0 || normX > 1 || normY < 0 || normY > 1 {
		return nil, 0, errors.New("secdesk: normalized click coordinates must be in [0.0, 1.0]")
	}
	absX := int32(math.Round(normX * 65535.0))
	absY := int32(math.Round(normY * 65535.0))

	const n = 3
	raw := make([]byte, n*InputSize)

	writeMouse := func(idx int, dx, dy int32, flags uint32) {
		e := raw[idx*InputSize:]
		binary.LittleEndian.PutUint32(e[0:], inputMouse)
		binary.LittleEndian.PutUint32(e[8:], uint32(dx))
		binary.LittleEndian.PutUint32(e[12:], uint32(dy))
		// e[16:20] mouseData = 0
		binary.LittleEndian.PutUint32(e[20:], flags)
	}

	moveFlags := mouseEventMove | mouseEventAbsolute
	if virtualDesk {
		moveFlags |= mouseEventVirtualDesk
	}
	writeMouse(0, absX, absY, moveFlags)
	writeMouse(1, absX, absY, moveFlags|mouseEventLeftDown)
	writeMouse(2, absX, absY, moveFlags|mouseEventLeftUp)
	return raw, n, nil
}
