//go:build windows

package ipc

import (
	"os"
	"testing"

	"github.com/zth0828/gatepass/internal/config"
)

func TestValidateLoopbackAddr(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8443", "127.0.0.1:1", "[::1]:65535"} {
		if err := validateLoopbackAddr(ok); err != nil {
			t.Fatalf("expected valid loopback %q, got error: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"",
		"localhost:8443",
		"0.0.0.0:8443",
		"100.64.0.10:8443",
		"8.8.8.8:443",
		"evil.example.com:8443",
		"127.0.0.1:0",
		"127.0.0.1:70000",
		"127.0.0.1",
	} {
		if err := validateLoopbackAddr(bad); err == nil {
			t.Fatalf("expected non-loopback/invalid address %q to be rejected", bad)
		}
	}
}

func TestDialMCPRejectsTamperedNonLoopbackAddr(t *testing.T) {
	paths := config.Paths{ConfigDir: t.TempDir()}
	if err := os.WriteFile(paths.IPCAddrPath(), []byte("198.51.100.10:9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.IPCTokenPath(), []byte("dummy-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DialMCP(paths); err == nil {
		t.Fatal("expected DialMCP to reject tampered non-loopback IPC address")
	}
}
