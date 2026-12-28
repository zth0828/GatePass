//go:build windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/zth0828/gatepass/internal/auth"
	"github.com/zth0828/gatepass/internal/config"
)

// ListenerEndpoint holds an active local IPC listener and its secret token.
type ListenerEndpoint struct {
	Listener net.Listener
	Token    string
	Cleanup  func()
}

// ListenMCP creates an authenticated 127.0.0.1 ephemeral listener for `gatepass mcp` on Windows.
func ListenMCP(paths config.Paths) (*ListenerEndpoint, error) {
	return listenLoopback(paths.IPCAddrPath(), paths.IPCTokenPath())
}

// ListenAdmin creates a separate authenticated 127.0.0.1 ephemeral listener for `gatepass enroll` on Windows.
func ListenAdmin(paths config.Paths) (*ListenerEndpoint, error) {
	return listenLoopback(paths.AdminAddrPath(), paths.AdminTokenPath())
}

func listenLoopback(addrPath, tokenPath string) (*ListenerEndpoint, error) {
	if err := os.MkdirAll(filepath.Dir(addrPath), 0o700); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback ipc: %w", err)
	}
	tok, err := auth.RandomToken(32)
	if err != nil {
		ln.Close()
		return nil, err
	}
	if err := os.WriteFile(addrPath, []byte(ln.Addr().String()+"\n"), 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	if err := os.WriteFile(tokenPath, []byte(tok+"\n"), 0o600); err != nil {
		ln.Close()
		_ = os.Remove(addrPath)
		return nil, err
	}
	cleanup := func() {
		ln.Close()
		_ = os.Remove(addrPath)
		_ = os.Remove(tokenPath)
	}
	return &ListenerEndpoint{Listener: ln, Token: tok, Cleanup: cleanup}, nil
}

// DialMCP connects `gatepass mcp` to the running gateway on Windows.
func DialMCP(paths config.Paths) (*Client, error) {
	return dialLoopback(paths.IPCAddrPath(), paths.IPCTokenPath())
}

// DialAdmin connects `gatepass enroll` to the separate Admin IPC on Windows.
func DialAdmin(paths config.Paths) (*Client, error) {
	return dialLoopback(paths.AdminAddrPath(), paths.AdminTokenPath())
}

func dialLoopback(addrPath, tokenPath string) (*Client, error) {
	addrBytes, err := os.ReadFile(addrPath)
	if err != nil {
		return nil, fmt.Errorf("read IPC addr %s (is `gatepass serve` running?): %w", addrPath, err)
	}
	tokBytes, err := os.ReadFile(tokenPath)
	if err != nil {
		return nil, fmt.Errorf("read IPC token %s: %w", tokenPath, err)
	}
	addr := strings.TrimSpace(string(addrBytes))
	tok := strings.TrimSpace(string(tokBytes))
	return NewClientWithDialer("http://"+addr, tok, func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}), nil
}
