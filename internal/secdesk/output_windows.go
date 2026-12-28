//go:build windows

package secdesk

import (
	"bytes"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	maxCommandOutputBytes = 16 * 1024
	cpACP                 = 0
	cpOEMCP               = 1
	mbErrInvalidChars     = 0x08
)

var (
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	pMultiByteToWideChar = kernel32.NewProc("MultiByteToWideChar")
)

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	if limit <= 0 {
		limit = maxCommandOutputBytes
	}
	return &limitedBuffer{limit: limit}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	remain := b.limit - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			p = p[:remain]
			b.truncated = true
		}
		_, _ = b.buf.Write(p)
	} else if origLen > 0 {
		b.truncated = true
	}
	// Always report full length consumed so child processes do not fail with ErrShortWrite.
	return origLen, nil
}

func (b *limitedBuffer) String() string {
	s := decodeWindowsBytes(b.buf.Bytes())
	if b.truncated {
		return s + "\n...(output truncated)"
	}
	return s
}

// DecodeOutput returns valid UTF-8 directly, or decodes legacy Windows OEM/ANSI code pages.
func DecodeOutput(raw []byte) string {
	return decodeWindowsBytes(raw)
}

// decodeWindowsBytes returns valid UTF-8 directly, or decodes legacy Windows
// OEM/ANSI code pages (e.g. CP936 GBK on Chinese Windows) using MultiByteToWideChar
// with zero external dependencies.
func decodeWindowsBytes(raw []byte) string {
	if len(raw) == 0 || utf8.Valid(raw) {
		return string(raw)
	}
	if s, ok := decodeCodePage(raw, cpOEMCP, mbErrInvalidChars); ok {
		return s
	}
	if s, ok := decodeCodePage(raw, cpACP, mbErrInvalidChars); ok {
		return s
	}
	// Fallback without strict flag so a truncated trailing multi-byte sequence
	// only replaces the final byte instead of corrupting the entire string.
	if s, ok := decodeCodePage(raw, cpOEMCP, 0); ok {
		return s
	}
	if s, ok := decodeCodePage(raw, cpACP, 0); ok {
		return s
	}
	return string(raw)
}

func decodeCodePage(raw []byte, codePage uint32, flags uint32) (string, bool) {
	if len(raw) == 0 || pMultiByteToWideChar.Find() != nil {
		return "", false
	}
	n, _, _ := pMultiByteToWideChar.Call(
		uintptr(codePage),
		uintptr(flags),
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		0,
		0,
	)
	if n == 0 {
		return "", false
	}
	wbuf := make([]uint16, n)
	written, _, _ := pMultiByteToWideChar.Call(
		uintptr(codePage),
		uintptr(flags),
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		uintptr(unsafe.Pointer(&wbuf[0])),
		n,
	)
	if written == 0 {
		return "", false
	}
	return string(utf16.Decode(wbuf[:written])), true
}
