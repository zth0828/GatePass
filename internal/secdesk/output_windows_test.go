//go:build windows

package secdesk

import (
	"bytes"
	"strings"
	"testing"
)

func TestLimitedBufferTruncation(t *testing.T) {
	lb := newLimitedBuffer(10)
	n, err := lb.Write([]byte("0123456789ABCDEF"))
	if err != nil || n != 16 {
		t.Fatalf("expected Write to consume all 16 bytes cleanly, got n=%d err=%v", n, err)
	}
	got := lb.String()
	if !strings.HasPrefix(got, "0123456789") || !strings.Contains(got, "output truncated") {
		t.Fatalf("unexpected truncated output: %q", got)
	}

	lb2 := newLimitedBuffer(16)
	_, _ = lb2.Write([]byte("hello"))
	if lb2.String() != "hello" {
		t.Fatalf("expected exact output without truncation marker, got %q", lb2.String())
	}
}

func TestDecodeWindowsBytes(t *testing.T) {
	utf8Text := "操作成功 UTF-8"
	if got := decodeWindowsBytes([]byte(utf8Text)); got != utf8Text {
		t.Fatalf("UTF-8 passthrough mismatch: got %q want %q", got, utf8Text)
	}

	// GBK (CP936) bytes for "成功" -> 0xB3 0xC9 0xB9 0xA6
	gbkBytes := []byte{0xB3, 0xC9, 0xB9, 0xA6}
	got := decodeWindowsBytes(gbkBytes)
	if bytes.Contains([]byte(got), []byte{0xEF, 0xBF, 0xBD}) || got == string(gbkBytes) {
		t.Fatalf("expected legacy Windows bytes to decode cleanly without replacement chars, got %q", got)
	}
	if cp, _, _ := kernel32.NewProc("GetOEMCP").Call(); cp == 936 && got != "成功" {
		t.Fatalf("on CP936 expected GBK decode \"成功\", got %q", got)
	}
}
