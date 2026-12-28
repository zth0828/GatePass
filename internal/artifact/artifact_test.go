package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDiscoverAndSnapshotAllArtifactTypes(t *testing.T) {
	tmp := t.TempDir()

	// 1. Interpreter + script arg
	pyScript := filepath.Join(tmp, "deploy.py")
	pyBody := "#!/usr/bin/env python3\nprint('hello gatepass v0.3')\n"
	if err := os.WriteFile(pyScript, []byte(pyBody), 0o644); err != nil {
		t.Fatal(err)
	}
	snaps, bindings, err := DiscoverAndSnapshot(DiscoverInput{
		Command: "/usr/bin/python3",
		Argv:    []string{pyScript, "--dry-run"},
	})
	if err != nil {
		t.Fatalf("DiscoverAndSnapshot interpreter+script: %v", err)
	}
	if len(snaps) != 1 || len(bindings) != 1 {
		t.Fatalf("expected 1 artifact, got snaps=%d bindings=%d", len(snaps), len(bindings))
	}
	wantSum := sha256.Sum256([]byte(pyBody))
	if snaps[0].SHA256 != hex.EncodeToString(wantSum[:]) || !snaps[0].IsText || snaps[0].Content != pyBody {
		t.Fatalf("unexpected python script snapshot: %+v", snaps[0])
	}
	if err := VerifyBindings(bindings); err != nil {
		t.Fatalf("VerifyBindings valid script: %v", err)
	}

	// 2. Direct #! executable script
	shScript := filepath.Join(tmp, "run.sh")
	shBody := "#!/bin/sh\necho direct-script\n"
	if err := os.WriteFile(shScript, []byte(shBody), 0o755); err != nil {
		t.Fatal(err)
	}
	snaps2, bindings2, err := DiscoverAndSnapshot(DiscoverInput{
		Command: shScript,
	})
	if err != nil {
		t.Fatalf("DiscoverAndSnapshot direct #! script: %v", err)
	}
	if len(snaps2) != 1 || snaps2[0].Source != "executable" || !snaps2[0].IsText || snaps2[0].Content != shBody {
		t.Fatalf("unexpected direct script snapshot: %+v", snaps2)
	}
	if err := VerifyBindings(bindings2); err != nil {
		t.Fatalf("VerifyBindings direct script: %v", err)
	}

	// 3. Action param of type path + binary file
	binPath := filepath.Join(tmp, "update.pkg")
	binBody := []byte{0x78, 0x61, 0x72, 0x21, 0x00, 0x01, 0x02, 0xff, 0xfe}
	if err := os.WriteFile(binPath, binBody, 0o644); err != nil {
		t.Fatal(err)
	}
	snaps3, bindings3, err := DiscoverAndSnapshot(DiscoverInput{
		Command:    "/usr/sbin/installer",
		Argv:       []string{"-pkg", binPath, "-target", "/"},
		ParamPaths: []string{binPath},
	})
	if err != nil {
		t.Fatalf("DiscoverAndSnapshot param+binary: %v", err)
	}
	if len(snaps3) != 1 {
		t.Fatalf("expected deduplicated 1 binary artifact, got %d", len(snaps3))
	}
	if snaps3[0].IsText || snaps3[0].Content != "" || snaps3[0].SizeBytes != int64(len(binBody)) {
		t.Fatalf("expected binary snapshot with empty content, got: %+v", snaps3[0])
	}
	if err := VerifyBindings(bindings3); err != nil {
		t.Fatalf("VerifyBindings binary: %v", err)
	}

	// 4. Pure system command with no file args -> 0 artifacts
	if runtime.GOOS != "windows" {
		snaps4, bindings4, err := DiscoverAndSnapshot(DiscoverInput{
			Command: "/usr/bin/id",
			Argv:    []string{"-u"},
		})
		if err != nil {
			t.Fatalf("DiscoverAndSnapshot /usr/bin/id: %v", err)
		}
		if len(snaps4) != 0 || len(bindings4) != 0 {
			t.Fatalf("expected 0 artifacts for /usr/bin/id, got %+v", snaps4)
		}
	}
}

func TestLargeTextTruncationHashesFullFile(t *testing.T) {
	tmp := t.TempDir()
	bigPath := filepath.Join(tmp, "big.sh")
	// Construct a > 256 KiB valid UTF-8 script with multi-byte CJK characters at boundary.
	line := "# 注释测试行 hello gatepass\n"
	var sb strings.Builder
	for sb.Len() < MaxTextPreviewBytes+4096 {
		sb.WriteString(line)
	}
	fullBytes := []byte(sb.String())
	if err := os.WriteFile(bigPath, fullBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	snaps, bindings, err := DiscoverAndSnapshot(DiscoverInput{
		Command:      "/usr/bin/python3",
		InspectFiles: []string{bigPath},
	})
	if err != nil {
		t.Fatalf("DiscoverAndSnapshot large text: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("expected 1 snapshot, got %d", len(snaps))
	}
	wantFullHash := sha256.Sum256(fullBytes)
	if snaps[0].SHA256 != hex.EncodeToString(wantFullHash[:]) {
		t.Fatalf("SHA256 did not hash full file: got %s want %s", snaps[0].SHA256, hex.EncodeToString(wantFullHash[:]))
	}
	if !snaps[0].IsText || !snaps[0].Truncated || len(snaps[0].Content) > MaxTextPreviewBytes {
		t.Fatalf("expected truncated text preview <= %d bytes, got isText=%v truncated=%v len=%d",
			MaxTextPreviewBytes, snaps[0].IsText, snaps[0].Truncated, len(snaps[0].Content))
	}
	if err := VerifyBindings(bindings); err != nil {
		t.Fatalf("VerifyBindings large text: %v", err)
	}
}

func TestVerifyBindingsDetectsTamperDeleteAndSymlinkSwap(t *testing.T) {
	tmp := t.TempDir()
	scriptA := filepath.Join(tmp, "a.sh")
	scriptB := filepath.Join(tmp, "b.sh")
	linkPath := filepath.Join(tmp, "link.sh")

	body := "#!/bin/sh\necho original\n"
	if err := os.WriteFile(scriptA, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scriptB, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(scriptA, linkPath); err != nil {
		t.Skip("symlinks unsupported on this environment")
	}

	_, bindings, err := DiscoverAndSnapshot(DiscoverInput{
		Command: "/usr/bin/python3",
		Argv:    []string{linkPath},
	})
	if err != nil {
		t.Fatalf("DiscoverAndSnapshot symlink: %v", err)
	}

	// 1. Symlink swap to another file (even with IDENTICAL contents!) must be rejected via realpath check!
	_ = os.Remove(linkPath)
	if err := os.Symlink(scriptB, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBindings(bindings); !IsTamperError(err) {
		t.Fatalf("expected tamper_detected on symlink swap, got: %v", err)
	}

	// Restore symlink to scriptA -> passes again
	_ = os.Remove(linkPath)
	if err := os.Symlink(scriptA, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBindings(bindings); err != nil {
		t.Fatalf("expected restored symlink to pass, got: %v", err)
	}

	// 2. Content mutation of same length -> rejected via SHA-256 mismatch
	mutated := "#!/bin/sh\necho EVIL!!!!\n"
	if len(mutated) != len(body) {
		t.Fatalf("test setup error: lengths differ")
	}
	if err := os.WriteFile(scriptA, []byte(mutated), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBindings(bindings); !IsTamperError(err) {
		t.Fatalf("expected tamper_detected on content mutation, got: %v", err)
	}

	// 3. Deletion -> rejected
	_ = os.Remove(scriptA)
	if err := VerifyBindings(bindings); !IsTamperError(err) {
		t.Fatalf("expected tamper_detected on deletion, got: %v", err)
	}
}

func TestRejectSymlinkToDevice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix device test")
	}
	tmp := t.TempDir()
	devLink := filepath.Join(tmp, "sneaky.sh")
	if err := os.Symlink("/dev/zero", devLink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := DiscoverAndSnapshot(DiscoverInput{
		Command: "/usr/bin/python3",
		Argv:    []string{devLink},
	}); err == nil {
		t.Fatal("expected symlink pointing to /dev/zero to be rejected")
	}
}
