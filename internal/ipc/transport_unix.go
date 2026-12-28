//go:build !windows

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

// ListenMCP creates the 0600 Unix domain socket + 0600 bearer token for `gatepass mcp`.
func ListenMCP(paths config.Paths) (*ListenerEndpoint, error) {
	return listenUnix(paths.IPCSocketPath(), paths.IPCTokenPath())
}

// ListenAdmin creates the separate 0600 Unix domain socket + 0600 bearer token for `gatepass enroll`.
func ListenAdmin(paths config.Paths) (*ListenerEndpoint, error) {
	return listenUnix(paths.AdminSocketPath(), paths.AdminTokenPath())
}

func listenUnix(sockPath, tokenPath string) (*ListenerEndpoint, error) {
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	tok, err := auth.RandomToken(32)
	if err != nil {
		ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	if err := os.WriteFile(tokenPath, []byte(tok+"\n"), 0o600); err != nil {
		ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	cleanup := func() {
		ln.Close()
		_ = os.Remove(sockPath)
		_ = os.Remove(tokenPath)
	}
	return &ListenerEndpoint{Listener: ln, Token: tok, Cleanup: cleanup}, nil
}

// DialMCP connects `gatepass mcp` to the running gateway's Unix socket.
func DialMCP(paths config.Paths) (*Client, error) {
	return dialUnix(paths.IPCSocketPath(), paths.IPCTokenPath())
}

// DialAdmin connects `gatepass enroll` to the running gateway's separate Admin socket.
func DialAdmin(paths config.Paths) (*Client, error) {
	return dialUnix(paths.AdminSocketPath(), paths.AdminTokenPath())
}

func dialUnix(sockPath, tokenPath string) (*Client, error) {
	tokBytes, err := os.ReadFile(tokenPath)
	if err != nil {
		return nil, fmt.Errorf("read IPC token %s (is `gatepass serve` running?): %w", tokenPath, err)
	}
	tok := strings.TrimSpace(string(tokBytes))
	return NewClientWithDialer("http://gatepass.ipc", tok, func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sockPath)
	}), nil
}
