package artifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxArtifacts bounds the number of file artifacts attached to a single request.
	MaxArtifacts = 10
	// MaxTextPreviewBytes caps the in-memory text preview stored for mobile display (256 KiB).
	// The full file is ALWAYS hashed regardless of size.
	MaxTextPreviewBytes = 256 * 1024
	// MaxHashFileBytes prevents hanging or OOM on multi-gigabyte or pseudo-infinite files (512 MiB).
	MaxHashFileBytes = 512 * 1024 * 1024
)

// ErrTamperDetected indicates a bound artifact was modified, deleted, or symlink-swapped
// between approval snapshot creation and command execution.
var ErrTamperDetected = errors.New("tamper_detected")

// IsTamperError reports whether err (or a serialized remote error message) represents a TOCTOU tamper abort.
func IsTamperError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrTamperDetected) || strings.Contains(err.Error(), ErrTamperDetected.Error())
}

// Binding is the canonical, immutable file identity cryptographically bound into payload_sha256
// and passed to executors for pre-execution TOCTOU re-verification.
type Binding struct {
	Path         string `json:"path"`
	ResolvedPath string `json:"resolved_path"`
	SHA256       string `json:"sha256"`
	SizeBytes    int64  `json:"size_bytes"`
}

// Snapshot holds immutable metadata and (for UTF-8 text/script files) an in-memory content
// snapshot captured at request-creation time.
type Snapshot struct {
	Path          string `json:"path"`
	ResolvedPath  string `json:"resolved_path"`
	SHA256        string `json:"sha256"`
	SizeBytes     int64  `json:"size_bytes"`
	Mode          string `json:"mode"`
	IsText        bool   `json:"is_text"`
	Truncated     bool   `json:"truncated,omitempty"`
	SignatureInfo string `json:"signature_info,omitempty"`
	Source        string `json:"source,omitempty"` // "inspect_files" | "executable" | "param" | "arg"
	Content       string `json:"-"`                // never included in status polling JSON; served via artifact endpoint
}

// Binding extracts the canonical Binding from a Snapshot.
func (s Snapshot) Binding() Binding {
	return Binding{
		Path:         s.Path,
		ResolvedPath: s.ResolvedPath,
		SHA256:       s.SHA256,
		SizeBytes:    s.SizeBytes,
	}
}

// DiscoverInput describes a request's command, arguments, parameters, and explicit file list
// for automatic artifact discovery and snapshotting.
type DiscoverInput struct {
	Command      string
	Argv         []string
	WorkingDir   string
	ParamPaths   []string
	InspectFiles []string
}

// DiscoverAndSnapshot inspects the request's executable, arguments, path parameters, and
// explicit inspect_files, reading and hashing every referenced regular file at request-creation
// time. Returns the immutable snapshots and their canonical bindings.
func DiscoverAndSnapshot(in DiscoverInput) ([]Snapshot, []Binding, error) {
	var snapshots []Snapshot
	seenResolved := make(map[string]bool)

	addFile := func(rawPath, source string, strict bool) error {
		if len(snapshots) >= MaxArtifacts {
			if strict {
				return fmt.Errorf("too many inspect_files artifacts (maximum %d)", MaxArtifacts)
			}
			return nil
		}
		snap, skip, err := inspectCandidate(rawPath, in.WorkingDir, source, strict)
		if err != nil {
			return err
		}
		if skip {
			return nil
		}
		if seenResolved[snap.ResolvedPath] {
			return nil
		}
		seenResolved[snap.ResolvedPath] = true
		snapshots = append(snapshots, snap)
		return nil
	}

	// 1. Explicit inspect_files (strict: must exist, be regular readable file)
	for _, p := range in.InspectFiles {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := addFile(p, "inspect_files", true); err != nil {
			return nil, nil, err
		}
	}

	// 2. Command executable itself: always snapshot if shebang script (#!) or outside standard system dirs.
	if cmdPath := strings.TrimSpace(in.Command); cmdPath != "" {
		if shouldInspectExecutable(cmdPath) {
			if err := addFile(cmdPath, "executable", false); err != nil {
				return nil, nil, err
			}
		}
	}

	// 3. Action parameters of type "path"
	for _, p := range in.ParamPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := addFile(p, "param", false); err != nil {
			return nil, nil, err
		}
	}

	// 4. Arguments passed in argv
	isInterp := isScriptInterpreter(in.Command)
	for _, arg := range in.Argv {
		for _, candidate := range extractPathCandidates(arg, in.WorkingDir, isInterp) {
			if err := addFile(candidate, "arg", false); err != nil {
				return nil, nil, err
			}
		}
	}

	if len(snapshots) == 0 {
		return nil, nil, nil
	}
	bindings := make([]Binding, len(snapshots))
	for i, s := range snapshots {
		bindings[i] = s.Binding()
	}
	return snapshots, bindings, nil
}

func shouldInspectExecutable(cmdPath string) bool {
	fi, err := os.Stat(cmdPath)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	// Always snapshot shebang scripts (#!) regardless of directory.
	if hasShebang(cmdPath) {
		return true
	}
	// Also snapshot executables outside standard OS system binary directories.
	if isStandardSystemBinPath(cmdPath) {
		return false
	}
	if rp, err := filepath.EvalSymlinks(cmdPath); err == nil && isStandardSystemBinPath(rp) {
		return false
	}
	return true
}

func hasShebang(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [2]byte
	n, err := io.ReadFull(f, magic[:])
	return err == nil && n == 2 && magic[0] == '#' && magic[1] == '!'
}

func isStandardSystemBinPath(p string) bool {
	cleaned := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		lower := strings.ToLower(strings.ReplaceAll(cleaned, "/", `\`))
		for _, pre := range []string{`c:\windows\system32\`, `c:\windows\syswow64\`, `c:\windows\`} {
			if strings.HasPrefix(lower, pre) {
				return true
			}
		}
		return false
	}
	dir := filepath.Dir(cleaned)
	switch dir {
	case "/usr/bin", "/bin", "/sbin", "/usr/sbin":
		return true
	default:
		return false
	}
}

func isScriptInterpreter(cmdPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(cmdPath), `\`, "/")))
	base = strings.TrimSuffix(base, ".exe")
	switch {
	case base == "sh" || base == "bash" || base == "zsh" || base == "dash" || base == "fish" || base == "ksh":
		return true
	case base == "python" || strings.HasPrefix(base, "python3") || strings.HasPrefix(base, "python2"):
		return true
	case base == "node" || base == "deno" || base == "bun":
		return true
	case base == "ruby" || base == "perl" || base == "php" || base == "lua" || base == "awk" || base == "osascript":
		return true
	case base == "powershell" || base == "pwsh" || base == "cscript" || base == "wscript":
		return true
	default:
		return false
	}
}

func extractPathCandidates(arg, workingDir string, isInterp bool) []string {
	a := strings.TrimSpace(arg)
	if a == "" || a == "-" || a == "--" {
		return nil
	}
	// Skip template placeholders (e.g. from add_action fixed_args like "${pkg_path}")
	if strings.Contains(a, "${") {
		return nil
	}
	// Handle --flag=/path/to/file or -f=/path/to/file
	if strings.HasPrefix(a, "-") {
		if eq := strings.IndexByte(a, '='); eq > 0 && eq+1 < len(a) {
			rhs := strings.TrimSpace(a[eq+1:])
			return extractPathCandidates(rhs, workingDir, isInterp)
		}
		return nil
	}

	if isAbsPath(a) {
		return []string{a}
	}

	// For relative paths when workingDir is known, check if it looks like a path or script file.
	if workingDir != "" && (strings.ContainsAny(a, `/\`) || isInterp || looksLikeFileName(a)) {
		joined := filepath.Join(workingDir, a)
		return []string{joined}
	}
	return nil
}

func looksLikeFileName(s string) bool {
	ext := strings.ToLower(filepath.Ext(s))
	switch ext {
	case ".sh", ".bash", ".zsh", ".py", ".rb", ".pl", ".js", ".mjs", ".cjs", ".ts",
		".ps1", ".bat", ".cmd", ".vbs", ".scpt", ".applescript",
		".pkg", ".dmg", ".msi", ".exe", ".deb", ".rpm", ".apk", ".zip", ".tar", ".gz",
		".yaml", ".yml", ".json", ".toml", ".conf", ".cfg", ".ini", ".plist", ".sql", ".xml":
		return true
	default:
		return false
	}
}

func isAbsPath(p string) bool {
	if filepath.IsAbs(p) {
		return true
	}
	if len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func inspectCandidate(rawPath, workingDir, source string, strict bool) (Snapshot, bool, error) {
	if strings.ContainsAny(rawPath, "\x00\r\n") {
		if strict {
			return Snapshot{}, false, fmt.Errorf("artifact path %q contains invalid control characters", rawPath)
		}
		return Snapshot{}, true, nil
	}

	target := rawPath
	if !isAbsPath(target) {
		if workingDir != "" {
			target = filepath.Join(workingDir, target)
		} else if strict {
			return Snapshot{}, false, fmt.Errorf("inspect_files path %q must be an absolute path", rawPath)
		} else {
			return Snapshot{}, true, nil
		}
	}
	cleaned := filepath.Clean(target)

	lfi, err := os.Lstat(cleaned)
	if err != nil {
		if strict {
			return Snapshot{}, false, fmt.Errorf("cannot inspect artifact %q: %w", rawPath, err)
		}
		// Non-existent path in argv (e.g., an output path or non-file string): ignore cleanly.
		return Snapshot{}, true, nil
	}

	isSymlink := lfi.Mode()&os.ModeSymlink != 0
	if !isSymlink && lfi.IsDir() {
		if strict {
			return Snapshot{}, false, fmt.Errorf("artifact %q is a directory, expected regular file", rawPath)
		}
		return Snapshot{}, true, nil
	}

	// Reject non-regular special files (FIFOs, sockets, device nodes) unless it is a harmless
	// auto-discovered /dev/null or /dev/stdout-style standard path.
	if !isSymlink && !lfi.Mode().IsRegular() {
		if !strict && isStandardNullDevice(cleaned) {
			return Snapshot{}, true, nil
		}
		return Snapshot{}, false, fmt.Errorf("artifact %q is not a regular file (mode=%s)", rawPath, lfi.Mode().String())
	}

	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return Snapshot{}, false, fmt.Errorf("cannot resolve symlink for artifact %q: %w", rawPath, err)
	}
	resolved = filepath.Clean(resolved)

	// Open the resolved path directly and inspect the open fd to avoid symlink races.
	f, err := os.Open(resolved)
	if err != nil {
		return Snapshot{}, false, fmt.Errorf("cannot open artifact %q (%s): %w", rawPath, resolved, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return Snapshot{}, false, fmt.Errorf("stat artifact %q: %w", rawPath, err)
	}
	if fi.IsDir() {
		if strict || isSymlink {
			return Snapshot{}, false, fmt.Errorf("artifact %q resolves to directory %q, expected regular file", rawPath, resolved)
		}
		return Snapshot{}, true, nil
	}
	if !fi.Mode().IsRegular() {
		return Snapshot{}, false, fmt.Errorf("artifact %q resolves to non-regular file %q (mode=%s)", rawPath, resolved, fi.Mode().String())
	}
	if fi.Size() > MaxHashFileBytes {
		return Snapshot{}, false, fmt.Errorf("artifact %q exceeds maximum safe size limit (%d > %d bytes)", rawPath, fi.Size(), MaxHashFileBytes)
	}

	snap, err := readAndHashFile(f, cleaned, resolved, fi, source)
	if err != nil {
		return Snapshot{}, false, err
	}
	return snap, false, nil
}

func isStandardNullDevice(cleaned string) bool {
	switch cleaned {
	case "/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr":
		return true
	default:
		return false
	}
}

func readAndHashFile(f *os.File, path, resolved string, fi os.FileInfo, source string) (Snapshot, error) {
	h := sha256.New()
	var preview bytes.Buffer
	previewCap := MaxTextPreviewBytes + 1

	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > MaxHashFileBytes {
				return Snapshot{}, fmt.Errorf("artifact %q grew past safe size limit (%d bytes)", path, MaxHashFileBytes)
			}
			_, _ = h.Write(buf[:n])
			if preview.Len() < previewCap {
				remain := previewCap - preview.Len()
				take := n
				if take > remain {
					take = remain
				}
				_, _ = preview.Write(buf[:take])
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return Snapshot{}, fmt.Errorf("read artifact %q: %w", path, rerr)
		}
	}

	if total != fi.Size() {
		return Snapshot{}, fmt.Errorf("artifact %q changed size while reading (%d != %d)", path, total, fi.Size())
	}

	sumHex := hex.EncodeToString(h.Sum(nil))
	rawPreview := preview.Bytes()
	truncated := total > MaxTextPreviewBytes
	if len(rawPreview) > MaxTextPreviewBytes {
		rawPreview = rawPreview[:MaxTextPreviewBytes]
	}

	isText, content := classifyTextPreview(rawPreview, truncated)
	snap := Snapshot{
		Path:         path,
		ResolvedPath: resolved,
		SHA256:       sumHex,
		SizeBytes:    total,
		Mode:         fmt.Sprintf("%04o", fi.Mode().Perm()),
		IsText:       isText,
		Truncated:    isText && truncated,
		Source:       source,
		Content:      content,
	}

	if !isText && runtime.GOOS == "darwin" {
		snap.SignatureInfo = inspectDarwinSignature(resolved, rawPreview)
	}
	return snap, nil
}

func classifyTextPreview(raw []byte, truncated bool) (bool, string) {
	if len(raw) == 0 {
		return true, ""
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return false, ""
	}
	check := raw
	if truncated {
		// Trim up to 3 trailing bytes in case truncation split a multi-byte UTF-8 rune.
		for trim := 0; trim < 4 && len(check) > 0 && !utf8.Valid(check); trim++ {
			check = check[:len(check)-1]
		}
	}
	if !utf8.Valid(check) {
		return false, ""
	}
	return true, string(check)
}

func inspectDarwinSignature(resolvedPath string, head []byte) string {
	lower := strings.ToLower(resolvedPath)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if strings.HasSuffix(lower, ".pkg") {
		cmd := exec.CommandContext(ctx, "/usr/sbin/pkgutil", "--check-signature", resolvedPath)
		out, _ := cmd.CombinedOutput()
		return summarizeSignatureLines(string(out), []string{"Status:", "1. ", "2. ", "SHA256"})
	}

	if isMachOHead(head) || strings.HasSuffix(lower, ".dylib") {
		cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "-dv", "--verbose=2", resolvedPath)
		out, _ := cmd.CombinedOutput()
		summary := summarizeSignatureLines(string(out), []string{"Identifier=", "Authority=", "TeamIdentifier=", "Signature=", "code object is not signed"})
		return summary
	}
	return ""
}

func isMachOHead(head []byte) bool {
	if len(head) < 4 {
		return false
	}
	// Mach-O 32/64 & universal fat magic headers
	b0, b1, b2, b3 := head[0], head[1], head[2], head[3]
	switch {
	case b0 == 0xfe && b1 == 0xed && b2 == 0xfa && (b3 == 0xce || b3 == 0xcf):
		return true
	case (b0 == 0xce || b0 == 0xcf) && b1 == 0xfa && b2 == 0xed && b3 == 0xfe:
		return true
	case b0 == 0xca && b1 == 0xfe && b2 == 0xba && b3 == 0xbe:
		return true
	case b0 == 0xbe && b1 == 0xba && b2 == 0xfe && b3 == 0xca:
		return true
	default:
		return false
	}
}

func summarizeSignatureLines(raw string, prefixes []string) string {
	var kept []string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		for _, pre := range prefixes {
			if strings.Contains(trimmed, pre) {
				kept = append(kept, trimmed)
				break
			}
		}
		if len(kept) >= 4 {
			break
		}
	}
	return strings.Join(kept, " | ")
}

// VerifyBindings performs pre-execution anti-TOCTOU verification on every signed artifact binding.
// It re-resolves realpath, checks regular-file type and exact byte size, and re-computes the full
// SHA-256 digest in constant time. Fails closed on ANY mismatch or filesystem error.
func VerifyBindings(bindings []Binding) error {
	for _, b := range bindings {
		if err := verifyOneBinding(b); err != nil {
			return err
		}
	}
	return nil
}

func verifyOneBinding(b Binding) error {
	if strings.TrimSpace(b.Path) == "" || strings.TrimSpace(b.ResolvedPath) == "" || len(strings.TrimSpace(b.SHA256)) != 64 {
		return fmt.Errorf("%w: file SHA-256 mismatch before execution (invalid artifact binding for %q)", ErrTamperDetected, b.Path)
	}

	resolvedNow, err := filepath.EvalSymlinks(b.Path)
	if err != nil {
		return fmt.Errorf("%w: file SHA-256 mismatch before execution (cannot resolve %s: %v)", ErrTamperDetected, b.Path, err)
	}
	resolvedNow = filepath.Clean(resolvedNow)
	if resolvedNow != filepath.Clean(b.ResolvedPath) {
		return fmt.Errorf("%w: file SHA-256 mismatch before execution (realpath changed for %s: got %s, signed %s)", ErrTamperDetected, b.Path, resolvedNow, b.ResolvedPath)
	}

	f, err := os.Open(resolvedNow)
	if err != nil {
		return fmt.Errorf("%w: file SHA-256 mismatch before execution (cannot open %s: %v)", ErrTamperDetected, resolvedNow, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%w: file SHA-256 mismatch before execution (cannot stat %s: %v)", ErrTamperDetected, resolvedNow, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: file SHA-256 mismatch before execution (%s is no longer a regular file: %s)", ErrTamperDetected, resolvedNow, fi.Mode().String())
	}
	if fi.Size() != b.SizeBytes {
		return fmt.Errorf("%w: file SHA-256 mismatch before execution (size changed for %s: got %d, signed %d)", ErrTamperDetected, b.Path, fi.Size(), b.SizeBytes)
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, b.SizeBytes+1))
	if err != nil {
		return fmt.Errorf("%w: file SHA-256 mismatch before execution (read error for %s: %v)", ErrTamperDetected, b.Path, err)
	}
	if n != b.SizeBytes {
		return fmt.Errorf("%w: file SHA-256 mismatch before execution (bytes read mismatch for %s: got %d, signed %d)", ErrTamperDetected, b.Path, n, b.SizeBytes)
	}

	actual := hex.EncodeToString(h.Sum(nil))
	want := strings.ToLower(strings.TrimSpace(b.SHA256))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(want)) != 1 {
		return fmt.Errorf("%w: file SHA-256 mismatch before execution (%s: got %s, signed %s)", ErrTamperDetected, b.Path, actual, want)
	}
	return nil
}
