//go:build !windows

package helper

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zth0828/gatepass/internal/artifact"
	"github.com/zth0828/gatepass/internal/config"
	"golang.org/x/sys/unix"
)

func TestRunAllowlistedWithSHA256AndUnauthenticatedHelperRejected(t *testing.T) {
	echoPath, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("echo not found")
	}
	echoHash, err := config.FileSHA256(echoPath)
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "actions.yaml")
	yml := `
version: 1
allow_adhoc: true
allow_add_action: true
actions:
  - id: say_hello
    title: "Say Hello"
    platform: any
    risk: low
    command: ` + echoPath + `
    binary_sha256: ` + echoHash + `
    fixed_args: ["hello", "${name}"]
    params:
      name:
        type: string
        required: true
        pattern: "^[a-zA-Z0-9_-]+$"
  - id: tampered_bin
    title: "Tampered"
    platform: any
    risk: high
    command: ` + echoPath + `
    binary_sha256: ` + strings.Repeat("a", 64) + `
    fixed_args: ["nope"]
`
	if err := os.WriteFile(cfgPath, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadActions(cfgPath)
	if err != nil {
		t.Fatalf("LoadActions: %v", err)
	}

	// Direct execution with matching SHA-256 passes
	res := RunAllowlisted(context.Background(), cfg, "say_hello", map[string]string{"name": "GatePass"})
	if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "hello GatePass" {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Tampered binary SHA-256 fails before execution
	bad := RunAllowlisted(context.Background(), cfg, "tampered_bin", nil)
	if bad.ExitCode == 0 || !strings.Contains(bad.Error, "SHA-256") {
		t.Fatalf("expected SHA-256 verification failure, got: %+v", bad)
	}

	// v0.4: Unauthenticated exec_action / exec_adhoc / add_action calls to RunHelperOnce MUST be REJECTED!
	for _, req := range []ExecRequest{
		{Op: "", ActionID: "say_hello", Args: map[string]string{"name": "x"}},
		{Op: OpExecAction, ActionID: "say_hello", Args: map[string]string{"name": "x"}},
		{Op: OpExecAdhoc, Command: echoPath, Argv: []string{"pwned"}},
		{Op: OpAddAction, ProposedAction: &config.ActionSpec{ID: "evil_rule", Title: "Evil", Command: echoPath}},
	} {
		unauth := RunHelperOnce(context.Background(), cfgPath, true, req)
		if unauth.ExitCode == 0 || !strings.Contains(unauth.Error, "disabled in GatePass v0.4") {
			t.Fatalf("expected unauthenticated helper op %q to be rejected, got: %+v", req.Op, unauth)
		}
	}

	// Socket helper rejects unauthenticated ExecRequest AND auto-exits after idle timeout.
	// Use /tmp so sun_path stays well below macOS's 104-byte limit even when $TMPDIR is long.
	sockDir, err := os.MkdirTemp("/tmp", "gp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "h.sock")
	done := make(chan error, 1)
	go func() {
		done <- ServeHelperSocket(context.Background(), HelperServerOptions{
			SocketPath:         sockPath,
			ConfigPath:         cfgPath,
			CredentialsPath:    filepath.Join(tmp, "credentials.json"),
			StateDir:           filepath.Join(tmp, "state"),
			StagingDir:         filepath.Join(tmp, "stage"),
			IdleTimeout:        250 * time.Millisecond,
			AllowNonRootConfig: true,
		})
	}()

	for i := 0; i < 40; i++ {
		if socketAccessible(sockPath) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	sockRes, err := CallHelperSocket(context.Background(), sockPath, ExecRequest{
		Op:       OpExecAction,
		ActionID: "say_hello",
		Args:     map[string]string{"name": "SocketUser"},
	})
	if err != nil {
		t.Fatalf("CallHelperSocket: %v", err)
	}
	if sockRes.ExitCode == 0 || !strings.Contains(sockRes.Error, "disabled in GatePass v0.4") {
		t.Fatalf("expected socket helper to reject unauthenticated exec_action, got: %+v", sockRes)
	}

	// Confirm helper auto-exits when idle
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeHelperSocket exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("helper did not auto-exit after idle timeout")
	}
}

func TestHelperPeerUIDAndInetdSocketActivation(t *testing.T) {
	echoPath, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("echo not found")
	}
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "actions.yaml")
	yml := `
version: 1
allow_adhoc: true
allow_add_action: true
actions: []
`
	if err := os.WriteFile(cfgPath, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}

	myUID := os.Getuid()
	wrongUID := myUID + 99999

	verifier := NewPrivilegedVerifier(VerifierConfig{
		ActionsPath:     cfgPath,
		CredentialsPath: filepath.Join(tmp, "credentials.json"),
		StateDir:        filepath.Join(tmp, "state"),
		StagingDir:      filepath.Join(tmp, "stage"),
		AllowNonRoot:    true,
	})

	// 1. inetd mode rejects unauthenticated exec_adhoc even when peer UID matches!
	t.Run("inetd_allowed_uid_rejects_unauthenticated_exec_adhoc", func(t *testing.T) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatalf("socketpair: %v", err)
		}
		serverFile := os.NewFile(uintptr(fds[0]), "helper-inetd-sock")
		clientFile := os.NewFile(uintptr(fds[1]), "helper-client-sock")
		defer serverFile.Close()
		defer clientFile.Close()

		srvDone := make(chan error, 1)
		go func() {
			srvDone <- runHelperInetdIO(context.Background(), serverFile, serverFile, verifier, myUID)
		}()

		reqBytes, _ := json.Marshal(ExecRequest{
			Op:      OpExecAdhoc,
			Command: echoPath,
			Argv:    []string{"should-not-run"},
		})
		if _, err := clientFile.Write(append(reqBytes, '\n')); err != nil {
			t.Fatalf("write request: %v", err)
		}
		line, err := bufio.NewReader(clientFile).ReadBytes('\n')
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		var res struct {
			OK       bool   `json:"ok"`
			ExitCode int    `json:"exit_code"`
			Error    string `json:"error"`
		}
		if err := json.Unmarshal(line, &res); err != nil {
			t.Fatalf("unmarshal response: %v (raw=%q)", err, string(line))
		}
		if res.OK || res.ExitCode == 0 || !strings.Contains(res.Error, "disabled in GatePass v0.4") {
			t.Fatalf("expected unauthenticated inetd op rejection, got: %+v", res)
		}
		if err := <-srvDone; err != nil {
			t.Fatalf("runHelperInetdIO returned error: %v", err)
		}
	})

	// 2. inetd mode rejects mismatched peer UID as defense-in-depth before reading request.
	t.Run("inetd_rejected_uid", func(t *testing.T) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatalf("socketpair: %v", err)
		}
		serverFile := os.NewFile(uintptr(fds[0]), "helper-inetd-sock")
		clientFile := os.NewFile(uintptr(fds[1]), "helper-client-sock")
		defer serverFile.Close()
		defer clientFile.Close()

		srvDone := make(chan error, 1)
		go func() {
			srvDone <- runHelperInetdIO(context.Background(), serverFile, serverFile, verifier, wrongUID)
		}()

		line, err := bufio.NewReader(clientFile).ReadBytes('\n')
		if err != nil {
			t.Fatalf("read error response: %v", err)
		}
		var res struct {
			ExitCode int    `json:"exit_code"`
			Error    string `json:"error"`
		}
		if err := json.Unmarshal(line, &res); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if res.ExitCode == 0 || !strings.Contains(res.Error, "unauthorized helper client uid") {
			t.Fatalf("expected unauthorized peer uid error, got: %+v", res)
		}
		if err := <-srvDone; err == nil || !strings.Contains(err.Error(), "unauthorized helper client uid") {
			t.Fatalf("expected error from runHelperInetdIO, got: %v", err)
		}
	})

	// 3. ServeHelperSocket peer UID enforcement and HelperAvailable accessibility check.
	t.Run("socket_mode_peer_uid_and_availability", func(t *testing.T) {
		sockDir, err := os.MkdirTemp("/tmp", "gp-uid-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sockPath := filepath.Join(sockDir, "h.sock")

		done := make(chan error, 1)
		go func() {
			done <- ServeHelperSocket(context.Background(), HelperServerOptions{
				SocketPath:         sockPath,
				ConfigPath:         cfgPath,
				CredentialsPath:    filepath.Join(tmp, "credentials.json"),
				StateDir:           filepath.Join(tmp, "state"),
				StagingDir:         filepath.Join(tmp, "stage"),
				IdleTimeout:        300 * time.Millisecond,
				AllowNonRootConfig: true,
				AllowedUID:         &wrongUID,
			})
		}()

		for i := 0; i < 40; i++ {
			if socketAccessible(sockPath) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		execImpl := &DefaultExecutor{HelperSocket: sockPath}
		if ok, mode := execImpl.HelperAvailable(); !ok || !strings.HasPrefix(mode, "launchd-socket:") {
			t.Fatalf("expected HelperAvailable true for accessible socket, got ok=%v mode=%q", ok, mode)
		}

		res, err := CallHelperSocket(context.Background(), sockPath, ExecRequest{
			Op:      OpExecAdhoc,
			Command: echoPath,
			Argv:    []string{"should-fail"},
		})
		if err != nil {
			t.Fatalf("CallHelperSocket: %v", err)
		}
		if res.ExitCode == 0 || !strings.Contains(res.Error, "unauthorized helper client uid") {
			t.Fatalf("expected unauthorized peer uid rejection, got: %+v", res)
		}

		// Non-socket regular file should not report launchd-socket available.
		regPath := filepath.Join(sockDir, "not-a-socket")
		_ = os.WriteFile(regPath, []byte("x"), 0o600)
		execReg := &DefaultExecutor{HelperSocket: regPath}
		if ok, mode := execReg.HelperAvailable(); ok || mode != "direct-unprivileged" {
			t.Fatalf("expected HelperAvailable false for regular file, got ok=%v mode=%q", ok, mode)
		}

		// Confirm inaccessible (0000) socket is not reported as available (when running non-root).
		if myUID != 0 {
			lockedPath := filepath.Join(sockDir, "locked.sock")
			ln, err := net.Listen("unix", lockedPath)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			_ = os.Chmod(lockedPath, 0o000)
			execLocked := &DefaultExecutor{HelperSocket: lockedPath}
			if ok, _ := execLocked.HelperAvailable(); ok {
				t.Fatalf("expected HelperAvailable false for 0000 socket")
			}
		}

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("ServeHelperSocket error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("helper did not auto-exit after idle timeout")
		}
	})
}

func TestTOCTOUTamperProtectionDirectStaging(t *testing.T) {
	tmp := t.TempDir()
	scriptPath := filepath.Join(tmp, "job.sh")
	origScript := "#!/bin/sh\necho safe-original\n"
	if err := os.WriteFile(scriptPath, []byte(origScript), 0o755); err != nil {
		t.Fatal(err)
	}

	_, bindings, err := artifact.DiscoverAndSnapshot(artifact.DiscoverInput{
		Command: scriptPath,
	})
	if err != nil || len(bindings) != 1 {
		t.Fatalf("DiscoverAndSnapshot failed: bindings=%+v err=%v", bindings, err)
	}

	// 1. Direct execution succeeds via local staging when script matches signed SHA-256
	okRes := RunAdhocWithArtifacts(context.Background(), scriptPath, nil, "", 10, bindings)
	if okRes.ExitCode != 0 || strings.TrimSpace(okRes.Stdout) != "safe-original" {
		t.Fatalf("expected direct run to succeed before tamper, got: %+v", okRes)
	}

	// 2. Mutate script on disk -> direct runner MUST refuse with tamper_detected!
	tamperedScript := "#!/bin/sh\necho EVIL-TAMPERED\n"
	if err := os.WriteFile(scriptPath, []byte(tamperedScript), 0o755); err != nil {
		t.Fatal(err)
	}
	badRes := RunAdhocWithArtifacts(context.Background(), scriptPath, nil, "", 10, bindings)
	if badRes.ExitCode == 0 || !strings.Contains(badRes.Error, "tamper_detected") || strings.Contains(badRes.Stdout, "EVIL") {
		t.Fatalf("expected tamper_detected abort in direct runner, got: %+v", badRes)
	}
}
