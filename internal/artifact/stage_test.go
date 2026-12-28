package artifact

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestStageAndVerifyBindingsRewritesPathsAndIsolatesTOCTOU(t *testing.T) {
	tmp := t.TempDir()
	stageRoot := filepath.Join(tmp, "stage")

	scriptPath := filepath.Join(tmp, "run me.sh")
	scriptBody := "#!/bin/sh\necho staged-script-ok\n"
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}
	dataPath := filepath.Join(tmp, "payload.pkg")
	dataBody := []byte("signed-package-bytes-12345")
	if err := os.WriteFile(dataPath, dataBody, 0o644); err != nil {
		t.Fatal(err)
	}

	_, bindings, err := DiscoverAndSnapshot(DiscoverInput{
		Command: scriptPath,
		Argv:    []string{"--pkg=" + dataPath, dataPath},
	})
	if err != nil || len(bindings) != 2 {
		t.Fatalf("DiscoverAndSnapshot failed: len=%d err=%v", len(bindings), err)
	}

	staged, err := StageAndVerifyBindings(stageRoot, "chg_stage_01", bindings, scriptPath, []string{"--pkg=" + dataPath, dataPath})
	if err != nil {
		t.Fatalf("StageAndVerifyBindings failed: %v", err)
	}
	defer staged.Cleanup()

	if !strings.HasPrefix(staged.Command, staged.StageDir) || !strings.HasSuffix(staged.Command, ".sh") {
		t.Fatalf("expected rewritten executable staged path preserving .sh, got %q", staged.Command)
	}
	if len(staged.Argv) != 2 || !strings.HasPrefix(staged.Argv[0], "--pkg="+staged.StageDir) || !strings.HasSuffix(staged.Argv[0], ".pkg") {
		t.Fatalf("expected --pkg= flag rewritten to staged .pkg, got %v", staged.Argv)
	}
	if !strings.HasPrefix(staged.Argv[1], staged.StageDir) || !strings.HasSuffix(staged.Argv[1], ".pkg") {
		t.Fatalf("expected bare path arg rewritten to staged .pkg, got %v", staged.Argv)
	}

	if runtime.GOOS != "windows" {
		fiExec, err := os.Stat(staged.Command)
		if err != nil {
			t.Fatal(err)
		}
		if fiExec.Mode().Perm() != 0o500 {
			t.Fatalf("expected executable staged file mode 0500, got %#o", fiExec.Mode().Perm())
		}
		fiData, err := os.Stat(staged.Argv[1])
		if err != nil {
			t.Fatal(err)
		}
		if fiData.Mode().Perm() != 0o400 {
			t.Fatalf("expected non-executable staged file mode 0400, got %#o", fiData.Mode().Perm())
		}
	}

	// Mutating the original file AFTER staging MUST NOT affect the staged copy!
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho EVIL_AFTER_STAGE\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		out, err := exec.Command(staged.Command).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "staged-script-ok" {
			t.Fatalf("expected staged script to run original bytes, got out=%q err=%v", string(out), err)
		}
	}

	// Cleanup removes per-execution stage directory completely.
	stageDir := staged.StageDir
	staged.Cleanup()
	if _, err := os.Stat(stageDir); !os.IsNotExist(err) {
		t.Fatalf("expected stageDir %s to be removed on Cleanup, stat err=%v", stageDir, err)
	}

	// Attempting to stage the now-tampered script MUST abort with ErrTamperDetected and leave no leftover dir!
	_, err = StageAndVerifyBindings(stageRoot, "chg_stage_02", bindings, scriptPath, []string{"--pkg=" + dataPath})
	if !IsTamperError(err) {
		t.Fatalf("expected ErrTamperDetected on tampered file, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(stageRoot, "chg_stage_02")); !os.IsNotExist(statErr) {
		t.Fatalf("expected failed stageDir to be cleaned up, statErr=%v", statErr)
	}
}
