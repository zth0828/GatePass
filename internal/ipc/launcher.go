package ipc

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/zth0828/gatepass/internal/config"
)

// DefaultOnDemandServeArgs are passed when GatePass auto-spawns `gatepass serve` on demand.
var DefaultOnDemandServeArgs = []string{
	"serve",
	"--idle-timeout", "2m",
	"--post-decision-grace", "30s",
	"--ttl", "5m",
}

// LaunchOptions configures on-demand gateway spawning.
type LaunchOptions struct {
	Executable   string        // defaults to os.Executable()
	ServeArgs    []string      // defaults to DefaultOnDemandServeArgs
	ReadyTimeout time.Duration // defaults to 10s
	ExtraEnv     []string
}

// TryDialRunning attempts to connect to an already-running `gatepass serve` without spawning.
// Returns (client, status, true) if reachable, or (nil, nil, false) if not running.
func TryDialRunning(ctx context.Context, paths config.Paths) (*Client, *StatusResponse, bool) {
	client, err := DialMCP(paths)
	if err != nil {
		return nil, nil, false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	st, err := client.Status(probeCtx)
	if err != nil || st == nil || !st.OK {
		return nil, nil, false
	}
	return client, st, true
}

// EnsureRunning guarantees a `gatepass serve` instance is running and ready over local IPC.
// If not already running, it acquires an exclusive file lock (`serve.lock`), spawns a detached
// `gatepass serve` process with idle auto-exit, and waits up to ReadyTimeout (default 10s).
func EnsureRunning(ctx context.Context, paths config.Paths, opts LaunchOptions) (*Client, error) {
	if client, _, ok := TryDialRunning(ctx, paths); ok {
		return client, nil
	}

	if err := paths.EnsureDirs(); err != nil {
		return nil, fmt.Errorf("ensure gatepass config dir: %w", err)
	}

	readyTimeout := opts.ReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = 10 * time.Second
	}

	lockPath := paths.ServeLockPath()
	unlock, err := acquireFileLock(ctx, lockPath, readyTimeout)
	if err != nil {
		return nil, fmt.Errorf("acquire serve lock %s: %w", lockPath, err)
	}
	defer unlock()

	// Double-check after acquiring lock in case another process just started the gateway.
	if client, _, ok := TryDialRunning(ctx, paths); ok {
		return client, nil
	}

	// Clean up any stale IPC artifacts left by a crashed gateway before spawning.
	cleanupStaleIPCFiles(paths)

	exe := opts.Executable
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve current executable: %w", err)
		}
	}
	args := opts.ServeArgs
	if len(args) == 0 {
		args = DefaultOnDemandServeArgs
	}

	if err := spawnDetachedServe(paths, exe, args, opts.ExtraEnv); err != nil {
		return nil, fmt.Errorf("spawn on-demand gatepass serve: %w", err)
	}

	// Wait for the spawned gateway's IPC + HTTPS listener to become ready.
	deadline := time.Now().Add(readyTimeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if client, _, ok := TryDialRunning(ctx, paths); ok {
			return client, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}

	return nil, fmt.Errorf("timed out after %s waiting for on-demand `gatepass serve` to become ready (check %s)", readyTimeout, paths.ServeLogPath())
}

func spawnDetachedServe(paths config.Paths, exe string, args []string, extraEnv []string) error {
	logPath := paths.ServeLogPath()
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open serve log %s: %w", logPath, err)
	}
	defer logFile.Close()

	devNull, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	defer devNull.Close()

	cmd := exec.Command(exe, args...)
	cmd.Stdin = devNull
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = append(os.Environ(), "GATEPASS_CONFIG_DIR="+paths.ConfigDir)
	if len(extraEnv) > 0 {
		cmd.Env = append(cmd.Env, extraEnv...)
	}
	configureDetachedProc(cmd)

	if err := cmd.Start(); err != nil {
		return err
	}
	// Release child so it lives independently of this parent process.
	_ = cmd.Process.Release()
	return nil
}

func cleanupStaleIPCFiles(paths config.Paths) {
	for _, p := range []string{
		paths.IPCSocketPath(),
		paths.IPCAddrPath(),
		paths.IPCTokenPath(),
		paths.AdminSocketPath(),
		paths.AdminAddrPath(),
		paths.AdminTokenPath(),
	} {
		_ = os.Remove(p)
	}
}
