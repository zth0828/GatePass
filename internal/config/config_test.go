package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestParseAndResolveArgs(t *testing.T) {
	tmp := t.TempDir()
	allowedDir := filepath.Join(tmp, "allowed")
	outsideDir := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(allowedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pkgFile := filepath.Join(allowedDir, "app.pkg")
	if err := os.WriteFile(pkgFile, []byte("fake pkg payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgHash, err := FileSHA256(pkgFile)
	if err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "evil.pkg")
	if err := os.WriteFile(outsideFile, []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(allowedDir, "escape.pkg")
	if err := os.Symlink(outsideFile, escapeLink); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("Windows requires privilege or Developer Mode for symlinks")
		}
		t.Fatal(err)
	}

	allowedPrefix := allowedDir + string(filepath.Separator)
	yml := `
version: 1
actions:
  - id: install_pkg
    title: "Install Package"
    description: "Install a signed pkg"
    platform: darwin
    risk: high
    command: /usr/sbin/installer
    fixed_args: ["-pkg", "${pkg_path}", "-target", "${target}"]
    params:
      pkg_path:
        type: path
        required: true
        allowed_prefixes: [` + strconv.Quote(allowedPrefix) + `]
        allowed_suffixes: [".pkg"]
        sha256: "` + pkgHash + `"
      target:
        type: enum
        default: "/"
        allowed_values: ["/"]
`
	cfg, err := ParseActions([]byte(yml))
	if err != nil {
		t.Fatalf("ParseActions failed: %v", err)
	}
	act, ok := cfg.Find("install_pkg")
	if !ok {
		t.Fatal("expected install_pkg action")
	}

	// Valid resolution
	argv, resolved, err := act.ResolveArgs(map[string]string{"pkg_path": pkgFile})
	if err != nil {
		t.Fatalf("ResolveArgs valid failed: %v", err)
	}
	if len(argv) != 4 || argv[1] != pkgFile || argv[3] != "/" {
		t.Fatalf("unexpected argv: %v", argv)
	}
	if resolved["target"] != "/" {
		t.Fatalf("expected default target /, got %q", resolved["target"])
	}

	// Reject unknown param
	if _, _, err := act.ResolveArgs(map[string]string{"pkg_path": pkgFile, "extra": "1"}); err == nil {
		t.Fatal("expected error for unknown param")
	}

	// Reject path traversal
	traversalPath := allowedDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "outside" + string(filepath.Separator) + "evil.pkg"
	if _, _, err := act.ResolveArgs(map[string]string{"pkg_path": traversalPath}); err == nil {
		t.Fatal("expected error for path traversal")
	}

	// Reject symlink escape
	if _, _, err := act.ResolveArgs(map[string]string{"pkg_path": escapeLink}); err == nil {
		t.Fatal("expected error for symlink escape")
	}

	// Reject wrong suffix
	if _, _, err := act.ResolveArgs(map[string]string{"pkg_path": filepath.Join(allowedDir, "app.sh")}); err == nil {
		t.Fatal("expected error for disallowed suffix")
	}

	// Reject control characters
	if _, _, err := act.ResolveArgs(map[string]string{"pkg_path": pkgFile + "\nrm -rf /"}); err == nil {
		t.Fatal("expected error for newline injection")
	}
}

func TestRejectShellCommandsAndBadSHA256(t *testing.T) {
	shellYAML := `
version: 1
actions:
  - id: bad_shell
    title: "Shell"
    command: /bin/bash
    fixed_args: ["-c", "id"]
`
	if _, err := ParseActions([]byte(shellYAML)); err == nil || !strings.Contains(err.Error(), "shell") {
		t.Fatalf("expected shell rejection, got: %v", err)
	}

	badHashYAML := `
version: 1
actions:
  - id: bad_hash
    title: "Hash"
    command: /usr/bin/true
    binary_sha256: "not-hex"
`
	if _, err := ParseActions([]byte(badHashYAML)); err == nil {
		t.Fatal("expected bad sha256 error")
	}
}

func TestVerifyFileSHA256(t *testing.T) {
	tmp := t.TempDir()
	f := filepath.Join(tmp, "bin")
	if err := os.WriteFile(f, []byte("hello gatepass"), 0o644); err != nil {
		t.Fatal(err)
	}
	h, err := FileSHA256(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyFileSHA256(f, h); err != nil {
		t.Fatalf("VerifyFileSHA256 failed: %v", err)
	}
	if err := VerifyFileSHA256(f, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected mismatch error")
	}
}

func TestExampleActionsYAMLValid(t *testing.T) {
	examplePath := filepath.Join("..", "..", "configs", "actions.example.yaml")
	cfg, err := LoadActions(examplePath)
	if err != nil {
		t.Fatalf("LoadActions(%s): %v", examplePath, err)
	}
	if cfg.AllowAdhoc || cfg.AllowAddAction {
		t.Fatalf("expected example config to default allow_adhoc=false and allow_add_action=false for safety")
	}
	if len(cfg.ForPlatform("darwin")) == 0 {
		t.Fatal("expected darwin example actions")
	}
	if len(cfg.ForPlatform("windows")) == 0 {
		t.Fatal("expected windows example actions")
	}
}

func TestValidateAdhocCommandSafetySeatbelt(t *testing.T) {
	allowed := []struct {
		cmd  string
		args []string
		dir  string
	}{
		{"/usr/bin/uname", []string{"-a"}, ""},
		{"/sbin/pfctl", []string{"-sr"}, "/tmp"},
		{"/bin/rm", []string{"-f", "/tmp/gatepass-temp-file.txt"}, ""},
		{"/usr/bin/pmset", []string{"-g", "batt"}, ""},
	}
	for _, tc := range allowed {
		if err := ValidateAdhocCommand(tc.cmd, tc.args, tc.dir); err != nil {
			t.Fatalf("expected allowed command %s %v, got error: %v", tc.cmd, tc.args, err)
		}
	}

	blocked := []struct {
		name string
		cmd  string
		args []string
		dir  string
	}{
		{"relative_cmd", "uname", []string{"-a"}, ""},
		{"shell_sh", "/bin/sh", []string{"-c", "id"}, ""},
		{"shell_bash", "/bin/bash", []string{"-c", "echo hi"}, ""},
		{"shell_powershell", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, []string{"-Command", "dir"}, ""},
		{"rm_root", "/bin/rm", []string{"-rf", "/"}, ""},
		{"rm_root_star", "/bin/rm", []string{"-rf", "/*"}, ""},
		{"rm_system", "/bin/rm", []string{"-rf", "/System"}, ""},
		{"rm_after_double_dash", "/bin/rm", []string{"-rf", "--", "/"}, ""},
		{"mkfs", "/sbin/mkfs.ext4", []string{"/dev/sda1"}, ""},
		{"dd_raw_disk", "/bin/dd", []string{"if=/dev/zero", "of=/dev/disk0"}, ""},
		{"shutdown", "/sbin/shutdown", []string{"-h", "now"}, ""},
		{"reboot", "/sbin/reboot", nil, ""},
		{"diskutil_erase", "/usr/sbin/diskutil", []string{"eraseDisk", "APFS", "Test", "disk2"}, ""},
		{"chmod_root_recursive", "/bin/chmod", []string{"-R", "777", "/"}, ""},
		{"bad_workdir", "/usr/bin/uname", nil, "/tmp/../etc"},
		{"newline_arg", "/usr/bin/uname", []string{"-a\nmalicious"}, ""},
	}
	for _, tc := range blocked {
		if err := ValidateAdhocCommand(tc.cmd, tc.args, tc.dir); err == nil {
			t.Fatalf("expected seatbelt to block case %s (%s %v), but it passed", tc.name, tc.cmd, tc.args)
		}
	}
}

func TestAppendActionAtomicAndDuplicateRejection(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "actions.yaml")
	initial := `
version: 1
allow_adhoc: true
allow_add_action: true
actions:
  - id: existing_act
    title: "Existing"
    platform: any
    risk: low
    command: /usr/bin/uname
    fixed_args: ["-a"]
`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	// Reject shell metacharacters in fixed_args
	if _, err := AppendActionAtomic(path, ActionSpec{
		ID:        "bad_meta",
		Title:     "Bad Meta",
		Command:   "/usr/bin/uname",
		FixedArgs: []string{"-a; id"},
	}); err == nil {
		t.Fatal("expected shell metacharacter rejection")
	}

	// Reject duplicate ID
	if _, err := AppendActionAtomic(path, ActionSpec{
		ID:      "existing_act",
		Title:   "Duplicate",
		Command: "/usr/bin/uname",
	}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected duplicate rejection, got: %v", err)
	}

	// Valid append persists atomically
	updated, err := AppendActionAtomic(path, ActionSpec{
		ID:             "check_date",
		Title:          "Check Date",
		Platform:       "any",
		Risk:           "low",
		Command:        "/bin/date",
		FixedArgs:      []string{"-u"},
		RequiresHelper: false,
	})
	if err != nil {
		t.Fatalf("AppendActionAtomic failed: %v", err)
	}
	if _, ok := updated.Find("check_date"); !ok {
		t.Fatal("expected check_date in returned config")
	}

	reloaded, err := LoadActions(path)
	if err != nil {
		t.Fatalf("LoadActions after append failed: %v", err)
	}
	if _, ok := reloaded.Find("check_date"); !ok {
		t.Fatal("expected check_date persisted on disk")
	}
	if !reloaded.AllowAdhoc || !reloaded.AllowAddAction {
		t.Fatal("expected policy flags preserved on atomic rewrite")
	}

	// Missing-file init must default allow_adhoc and allow_add_action to false (v0.4 secure-by-default).
	freshPath := filepath.Join(tmp, "fresh-actions.yaml")
	freshCfg, err := AppendActionAtomic(freshPath, ActionSpec{
		ID:        "fresh_check",
		Title:     "Fresh Check",
		Platform:  "any",
		Risk:      "low",
		Command:   "/bin/date",
		FixedArgs: []string{"-u"},
	})
	if err != nil {
		t.Fatalf("AppendActionAtomic fresh file: %v", err)
	}
	if freshCfg.AllowAdhoc || freshCfg.AllowAddAction {
		t.Fatalf("expected missing-file AppendActionAtomic defaults allow_adhoc=false allow_add_action=false, got adhoc=%v add=%v",
			freshCfg.AllowAdhoc, freshCfg.AllowAddAction)
	}
	if SystemCredentialsFile() == "" || SystemHelperStateDir() == "" || SystemStagingDir() == "" {
		t.Fatal("expected non-empty v0.4 system paths")
	}
}

func TestWindowsPrefixCaseInsensitive(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific case-insensitive prefix check")
	}
	spec := ParamSpec{
		Type:            "path",
		AllowedPrefixes: []string{`C:\Users\`, `C:\ProgramData\GatePass\staging\`},
		AllowedSuffixes: []string{".msi"},
	}
	if err := checkPathConstraints("msi_path", `c:\users\alice\downloads\app.msi`, spec); err != nil {
		t.Fatalf("expected lowercase Windows path to match C:\\Users\\ prefix, got: %v", err)
	}
	if err := checkPathConstraints("msi_path", `C:\Temp\evil.msi`, spec); err == nil {
		t.Fatal("expected path outside allowed_prefixes to be rejected")
	}
}
