package artifact

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

var safeChallengeIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)

// StagedExecution holds the rewritten command, argv, staged path mappings, and cleanup hook
// produced by StageAndVerifyBindings.
type StagedExecution struct {
	StageDir string
	Command  string
	Argv     []string
	Staged   map[string]string
	Cleanup  func()
}

// StageAndVerifyBindings verifies and stages every bound artifact into a privileged-only
// per-execution directory (<stageRoot>/<challengeID>), rewriting command and argv
// (including --flag=<path>) to reference ONLY the staged paths.
// Fails closed with ErrTamperDetected on any hash/size/realpath mismatch or I/O error.
func StageAndVerifyBindings(stageRoot, challengeID string, bindings []Binding, command string, argv []string) (*StagedExecution, error) {
	return StageAndVerifyBindingsWithWorkDir(stageRoot, challengeID, bindings, command, argv, "")
}

// StageAndVerifyBindingsWithWorkDir behaves like StageAndVerifyBindings while also resolving
// relative path arguments against workingDir when rewriting argv to staged paths.
func StageAndVerifyBindingsWithWorkDir(stageRoot, challengeID string, bindings []Binding, command string, argv []string, workingDir string) (*StagedExecution, error) {
	argvCopy := append([]string(nil), argv...)
	if len(bindings) == 0 {
		return &StagedExecution{
			Command: command,
			Argv:    argvCopy,
			Staged:  map[string]string{},
			Cleanup: func() {},
		}, nil
	}

	if strings.TrimSpace(stageRoot) == "" {
		return nil, fmt.Errorf("%w: staging root directory is empty", ErrTamperDetected)
	}
	if !safeChallengeIDRe.MatchString(challengeID) {
		return nil, fmt.Errorf("%w: invalid staging challenge_id %q", ErrTamperDetected, challengeID)
	}

	if err := os.MkdirAll(stageRoot, 0o700); err != nil {
		return nil, fmt.Errorf("%w: cannot create staging root %s: %v", ErrTamperDetected, stageRoot, err)
	}
	if err := verifyStageRoot(stageRoot); err != nil {
		return nil, fmt.Errorf("%w: insecure staging root: %v", ErrTamperDetected, err)
	}

	stageDir := filepath.Join(stageRoot, challengeID)
	if err := os.Mkdir(stageDir, 0o700); err != nil {
		return nil, fmt.Errorf("%w: cannot create per-execution stage dir %s: %v", ErrTamperDetected, stageDir, err)
	}

	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(stageDir)
		}
	}()

	stagedMap := make(map[string]string, len(bindings)*2)
	lookupMap := make(map[string]string, len(bindings)*2)

	for idx, b := range bindings {
		stagedPath, didStage, err := stageOneBinding(stageDir, idx, b)
		if err != nil {
			return nil, err
		}
		if didStage {
			stagedMap[b.Path] = stagedPath
			stagedMap[b.ResolvedPath] = stagedPath
			recordLookup(lookupMap, b.Path, stagedPath)
			recordLookup(lookupMap, b.ResolvedPath, stagedPath)
		}
	}

	rewrittenCmd := rewriteSingleArg(command, workingDir, lookupMap)
	rewrittenArgv := make([]string, len(argvCopy))
	for i, a := range argvCopy {
		rewrittenArgv[i] = rewriteSingleArg(a, workingDir, lookupMap)
	}

	success = true
	return &StagedExecution{
		StageDir: stageDir,
		Command:  rewrittenCmd,
		Argv:     rewrittenArgv,
		Staged:   stagedMap,
		Cleanup: func() {
			_ = os.RemoveAll(stageDir)
		},
	}, nil
}

func stageOneBinding(stageDir string, idx int, b Binding) (string, bool, error) {
	if strings.TrimSpace(b.Path) == "" || strings.TrimSpace(b.ResolvedPath) == "" || len(strings.TrimSpace(b.SHA256)) != 64 {
		return "", false, fmt.Errorf("%w: invalid artifact binding for %q", ErrTamperDetected, b.Path)
	}
	if b.SizeBytes < 0 || b.SizeBytes > MaxHashFileBytes {
		return "", false, fmt.Errorf("%w: invalid artifact size %d for %q", ErrTamperDetected, b.SizeBytes, b.Path)
	}

	resolvedNow, err := filepath.EvalSymlinks(b.Path)
	if err != nil {
		return "", false, fmt.Errorf("%w: cannot resolve %s: %v", ErrTamperDetected, b.Path, err)
	}
	resolvedNow = filepath.Clean(resolvedNow)
	expectedResolved := filepath.Clean(b.ResolvedPath)
	if !pathsEqualForOS(resolvedNow, expectedResolved) {
		return "", false, fmt.Errorf("%w: realpath changed for %s: got %s, signed %s", ErrTamperDetected, b.Path, resolvedNow, expectedResolved)
	}

	src, err := openForStaging(resolvedNow)
	if err != nil {
		return "", false, fmt.Errorf("%w: cannot open %s for staging: %v", ErrTamperDetected, resolvedNow, err)
	}
	defer src.Close()

	fi, err := src.Stat()
	if err != nil {
		return "", false, fmt.Errorf("%w: cannot stat %s: %v", ErrTamperDetected, resolvedNow, err)
	}
	if !fi.Mode().IsRegular() {
		return "", false, fmt.Errorf("%w: %s is not a regular file (%s)", ErrTamperDetected, resolvedNow, fi.Mode().String())
	}
	if fi.Size() != b.SizeBytes {
		return "", false, fmt.Errorf("%w: size changed for %s: got %d, signed %d", ErrTamperDetected, b.Path, fi.Size(), b.SizeBytes)
	}

	want := strings.ToLower(strings.TrimSpace(b.SHA256))

	// If the file and its entire ancestor chain are already root-only non-user-writable,
	// verify SHA-256 directly from the open fd without needing to duplicate it.
	if isRootOnlyAncestorChain(resolvedNow) {
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(src, b.SizeBytes+1))
		if err != nil {
			return "", false, fmt.Errorf("%w: read error for %s: %v", ErrTamperDetected, b.Path, err)
		}
		if n != b.SizeBytes {
			return "", false, fmt.Errorf("%w: byte count mismatch for %s: got %d, signed %d", ErrTamperDetected, b.Path, n, b.SizeBytes)
		}
		actual := hex.EncodeToString(h.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(actual), []byte(want)) != 1 {
			return "", false, fmt.Errorf("%w: file SHA-256 mismatch before execution (%s: got %s, signed %s)", ErrTamperDetected, b.Path, actual, want)
		}
		return resolvedNow, false, nil
	}

	// Copy and hash in a single pass into the privileged-only staging directory.
	stagedName := fmt.Sprintf("%d_%s", idx, sanitizeStageBasename(filepath.Base(resolvedNow)))
	stagedPath := filepath.Join(stageDir, stagedName)
	dst, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", false, fmt.Errorf("%w: create staged file %s: %v", ErrTamperDetected, stagedPath, err)
	}

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, b.SizeBytes+1))
	syncErr := dst.Sync()
	targetMode := os.FileMode(0o400)
	if fi.Mode().Perm()&0o111 != 0 {
		targetMode = 0o500
	}
	chmodErr := dst.Chmod(targetMode)
	closeErr := dst.Close()

	if copyErr != nil {
		return "", false, fmt.Errorf("%w: copy error staging %s: %v", ErrTamperDetected, b.Path, copyErr)
	}
	if syncErr != nil {
		return "", false, fmt.Errorf("%w: sync error staging %s: %v", ErrTamperDetected, b.Path, syncErr)
	}
	if chmodErr != nil && runtime.GOOS != "windows" {
		return "", false, fmt.Errorf("%w: chmod error staging %s: %v", ErrTamperDetected, b.Path, chmodErr)
	}
	if closeErr != nil {
		return "", false, fmt.Errorf("%w: close error staging %s: %v", ErrTamperDetected, b.Path, closeErr)
	}
	if n != b.SizeBytes {
		return "", false, fmt.Errorf("%w: staged byte count mismatch for %s: got %d, signed %d", ErrTamperDetected, b.Path, n, b.SizeBytes)
	}

	actual := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(want)) != 1 {
		return "", false, fmt.Errorf("%w: file SHA-256 mismatch before execution (%s: got %s, signed %s)", ErrTamperDetected, b.Path, actual, want)
	}
	return stagedPath, true, nil
}

func sanitizeStageBasename(base string) string {
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	cleanToken := func(s string) string {
		var sb strings.Builder
		for _, r := range s {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
				sb.WriteRune(r)
			} else {
				sb.WriteByte('_')
			}
		}
		return sb.String()
	}
	cleanStem := strings.TrimLeft(cleanToken(stem), ".")
	cleanExt := cleanToken(ext)
	if len(cleanExt) > 16 {
		cleanExt = cleanExt[:16]
	}
	if cleanStem == "" {
		cleanStem = "artifact"
	}
	if len(cleanStem) > 96 {
		cleanStem = cleanStem[:96]
	}
	res := cleanStem + cleanExt
	if res == "" || res == "." || res == ".." {
		return "artifact"
	}
	return res
}

func pathsEqualForOS(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func normalizeLookupKey(p string) string {
	cleaned := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(cleaned)
	}
	return cleaned
}

func recordLookup(m map[string]string, orig, staged string) {
	if orig == "" {
		return
	}
	m[orig] = staged
	m[normalizeLookupKey(orig)] = staged
}

func lookupStagedPath(candidate, workingDir string, lookupMap map[string]string) (string, bool) {
	if candidate == "" {
		return "", false
	}
	if v, ok := lookupMap[candidate]; ok {
		return v, true
	}
	if v, ok := lookupMap[normalizeLookupKey(candidate)]; ok {
		return v, true
	}
	if workingDir != "" && !isAbsPath(candidate) {
		joined := filepath.Join(workingDir, candidate)
		if v, ok := lookupMap[normalizeLookupKey(joined)]; ok {
			return v, true
		}
	}
	return "", false
}

func rewriteSingleArg(arg, workingDir string, lookupMap map[string]string) string {
	if v, ok := lookupStagedPath(arg, workingDir, lookupMap); ok {
		return v
	}
	// Handle --flag=/path/to/file or -f=/path/to/file
	if strings.HasPrefix(arg, "-") {
		if eq := strings.IndexByte(arg, '='); eq > 0 && eq+1 < len(arg) {
			rhs := arg[eq+1:]
			if v, ok := lookupStagedPath(rhs, workingDir, lookupMap); ok {
				return arg[:eq+1] + v
			}
		}
	}
	return arg
}
