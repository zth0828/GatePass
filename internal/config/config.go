package config

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DefaultPort         = 8443
	DefaultRequestTTL   = 90 // seconds
	DefaultEnrollTTL    = 300
	DefaultActionTimout = 120
	MaxArgLength        = 512
)

var (
	actionIDRegex  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
	paramNameRegex = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	placeholderRe  = regexp.MustCompile(`\$\{([a-z][a-z0-9_]{0,31})\}`)
)

// disallowedShells prevents allowlist entries from directly exposing an arbitrary shell.
var disallowedShells = map[string]bool{
	"sh":             true,
	"bash":           true,
	"zsh":            true,
	"dash":           true,
	"fish":           true,
	"csh":            true,
	"tcsh":           true,
	"ksh":            true,
	"cmd":            true,
	"cmd.exe":        true,
	"powershell":     true,
	"powershell.exe": true,
	"pwsh":           true,
	"pwsh.exe":       true,
}

// Paths holds all filesystem paths used by GatePass.
type Paths struct {
	ConfigDir string
}

// DefaultPaths resolves the GatePass configuration directory (~/.config/gatepass
// or GATEPASS_CONFIG_DIR).
func DefaultPaths() (Paths, error) {
	if env := strings.TrimSpace(os.Getenv("GATEPASS_CONFIG_DIR")); env != "" {
		return Paths{ConfigDir: env}, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolve user home dir: %w", err)
	}
	return Paths{ConfigDir: filepath.Join(home, ".config", "gatepass")}, nil
}

// EnsureDirs creates the config and certs directories with strict 0700 permissions.
func (p Paths) EnsureDirs() error {
	if err := os.MkdirAll(p.ConfigDir, 0o700); err != nil {
		return err
	}
	return os.MkdirAll(p.CertsDir(), 0o700)
}

func (p Paths) CredentialsFile() string { return filepath.Join(p.ConfigDir, "credentials.json") }
func (p Paths) AuditLogFile() string    { return filepath.Join(p.ConfigDir, "audit.jsonl") }
func (p Paths) CertsDir() string        { return filepath.Join(p.ConfigDir, "certs") }
func (p Paths) ActionsFile() string     { return filepath.Join(p.ConfigDir, "actions.yaml") }
func (p Paths) IPCSocketPath() string   { return filepath.Join(p.ConfigDir, "ipc.sock") }
func (p Paths) IPCAddrPath() string     { return filepath.Join(p.ConfigDir, "ipc.addr") }
func (p Paths) IPCTokenPath() string    { return filepath.Join(p.ConfigDir, "ipc.token") }
func (p Paths) AdminSocketPath() string { return filepath.Join(p.ConfigDir, "admin.sock") }
func (p Paths) AdminAddrPath() string   { return filepath.Join(p.ConfigDir, "admin.addr") }
func (p Paths) AdminTokenPath() string  { return filepath.Join(p.ConfigDir, "admin.token") }
func (p Paths) ServeLockPath() string   { return filepath.Join(p.ConfigDir, "serve.lock") }
func (p Paths) ServeLogPath() string    { return filepath.Join(p.ConfigDir, "serve.log") }

func systemProgramDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "GatePass")
}

// SystemActionsFile returns the root/admin-owned system allowlist path for the current OS.
func SystemActionsFile() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(systemProgramDataDir(), "actions.yaml")
	}
	return "/etc/gatepass/actions.yaml"
}

// SystemCredentialsFile returns the root/SYSTEM-owned authoritative WebAuthn credentials path.
func SystemCredentialsFile() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(systemProgramDataDir(), "credentials.json")
	}
	return "/etc/gatepass/credentials.json"
}

// SystemHelperStateDir returns the root/SYSTEM-only helper state directory (challenges.json + lock).
func SystemHelperStateDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(systemProgramDataDir(), "state")
	}
	return "/var/run/gatepass-helper"
}

// SystemStagingDir returns the root/SYSTEM-only anti-TOCTOU staging directory.
func SystemStagingDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(systemProgramDataDir(), "staging")
	}
	return "/var/run/gatepass-helper/stage"
}

// ResolveActionsFile returns the first existing actions.yaml path in priority order:
// explicit flag -> GATEPASS_ACTIONS_FILE -> system path -> user path.
func ResolveActionsFile(explicit string, paths Paths) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	if env := strings.TrimSpace(os.Getenv("GATEPASS_ACTIONS_FILE")); env != "" {
		return env
	}
	sys := SystemActionsFile()
	if _, err := os.Stat(sys); err == nil {
		return sys
	}
	user := paths.ActionsFile()
	if _, err := os.Stat(user); err == nil {
		return user
	}
	return ""
}

// ActionsConfig represents actions.yaml.
type ActionsConfig struct {
	Version        int          `yaml:"version" json:"version"`
	AllowAdhoc     bool         `yaml:"allow_adhoc,omitempty" json:"allow_adhoc,omitempty"`
	AllowAddAction bool         `yaml:"allow_add_action,omitempty" json:"allow_add_action,omitempty"`
	Actions        []ActionSpec `yaml:"actions" json:"actions"`
}

// ActionSpec defines a single allowlisted privileged action.
type ActionSpec struct {
	ID             string               `yaml:"id" json:"id"`
	Title          string               `yaml:"title" json:"title"`
	Description    string               `yaml:"description" json:"description"`
	Platform       string               `yaml:"platform" json:"platform"` // darwin | windows | linux | any
	Risk           string               `yaml:"risk" json:"risk"`         // low | medium | high | critical
	Command        string               `yaml:"command" json:"command"`
	FixedArgs      []string             `yaml:"fixed_args" json:"fixed_args"`
	BinarySHA256   string               `yaml:"binary_sha256,omitempty" json:"binary_sha256,omitempty"`
	WorkingDir     string               `yaml:"working_dir,omitempty" json:"working_dir,omitempty"`
	TimeoutSeconds int                  `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	RequiresHelper bool                 `yaml:"requires_helper,omitempty" json:"requires_helper,omitempty"`
	Params         map[string]ParamSpec `yaml:"params,omitempty" json:"params,omitempty"`
}

// ParamSpec constrains an action parameter supplied by the AI agent.
type ParamSpec struct {
	Description     string   `yaml:"description" json:"description"`
	Type            string   `yaml:"type" json:"type"` // string | path | int | enum
	Required        bool     `yaml:"required" json:"required"`
	Default         string   `yaml:"default,omitempty" json:"default,omitempty"`
	Pattern         string   `yaml:"pattern,omitempty" json:"pattern,omitempty"`
	AllowedValues   []string `yaml:"allowed_values,omitempty" json:"allowed_values,omitempty"`
	AllowedPrefixes []string `yaml:"allowed_prefixes,omitempty" json:"allowed_prefixes,omitempty"`
	AllowedSuffixes []string `yaml:"allowed_suffixes,omitempty" json:"allowed_suffixes,omitempty"`
	MaxLength       int      `yaml:"max_length,omitempty" json:"max_length,omitempty"`
	SHA256          string   `yaml:"sha256,omitempty" json:"sha256,omitempty"` // optional fixed expected file sha256 for path params
}

// LoadActions reads and validates an actions.yaml file.
func LoadActions(path string) (*ActionsConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read actions config %s: %w", path, err)
	}
	return ParseActions(data)
}

// ParseActions parses and validates YAML action configuration bytes.
func ParseActions(data []byte) (*ActionsConfig, error) {
	var cfg ActionsConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse actions yaml: %w", err)
	}
	if cfg.Version == 0 {
		cfg.Version = 1
	}
	if cfg.Version != 1 {
		return nil, fmt.Errorf("unsupported actions config version %d", cfg.Version)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ValidateActionSpec validates and normalizes a single ActionSpec for safety invariants.
func ValidateActionSpec(a *ActionSpec) error {
	if a == nil {
		return errors.New("nil action spec")
	}
	if !actionIDRegex.MatchString(a.ID) {
		return fmt.Errorf("invalid action id %q (must match ^[a-z0-9][a-z0-9_-]{1,63}$)", a.ID)
	}
	if strings.TrimSpace(a.Title) == "" {
		return fmt.Errorf("action %q missing title", a.ID)
	}
	if a.Platform == "" {
		a.Platform = "any"
	}
	switch a.Platform {
	case "darwin", "windows", "linux", "any":
	default:
		return fmt.Errorf("action %q invalid platform %q", a.ID, a.Platform)
	}
	if a.Risk == "" {
		a.Risk = "high"
	}
	switch a.Risk {
	case "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("action %q invalid risk %q", a.ID, a.Risk)
	}
	if strings.TrimSpace(a.Command) == "" {
		return fmt.Errorf("action %q missing command", a.ID)
	}
	if strings.ContainsAny(a.Command, "\x00\r\n;|&`><") || strings.Contains(a.Command, "$(") {
		return fmt.Errorf("action %q command %q contains disallowed shell metacharacters", a.ID, a.Command)
	}
	if !isAbsoluteCrossPlatform(a.Command) {
		return fmt.Errorf("action %q command %q must be an absolute path", a.ID, a.Command)
	}
	base := strings.ToLower(baseCrossPlatform(a.Command))
	if disallowedShells[base] {
		return fmt.Errorf("action %q command %q cannot invoke a shell directly", a.ID, a.Command)
	}
	if a.WorkingDir != "" {
		if strings.ContainsAny(a.WorkingDir, "\x00\r\n") || containsPathTraversal(a.WorkingDir) || !isAbsoluteCrossPlatform(a.WorkingDir) {
			return fmt.Errorf("action %q working_dir %q must be a clean absolute path", a.ID, a.WorkingDir)
		}
	}
	if a.BinarySHA256 != "" {
		if err := validateSHA256Hex(a.BinarySHA256); err != nil {
			return fmt.Errorf("action %q binary_sha256: %w", a.ID, err)
		}
	}
	if a.TimeoutSeconds <= 0 {
		a.TimeoutSeconds = DefaultActionTimout
	}
	for pname, pspec := range a.Params {
		if !paramNameRegex.MatchString(pname) {
			return fmt.Errorf("action %q invalid param name %q", a.ID, pname)
		}
		switch pspec.Type {
		case "", "string", "path", "int", "enum":
		default:
			return fmt.Errorf("action %q param %q invalid type %q", a.ID, pname, pspec.Type)
		}
		if pspec.Pattern != "" {
			if _, err := regexp.Compile(pspec.Pattern); err != nil {
				return fmt.Errorf("action %q param %q invalid regex: %w", a.ID, pname, err)
			}
		}
		if pspec.SHA256 != "" {
			if err := validateSHA256Hex(pspec.SHA256); err != nil {
				return fmt.Errorf("action %q param %q sha256: %w", a.ID, pname, err)
			}
		}
	}
	for _, arg := range a.FixedArgs {
		if strings.ContainsAny(arg, "\x00\r\n;|&`><") || strings.Contains(arg, "$(") {
			return fmt.Errorf("action %q fixed_arg %q contains disallowed shell metacharacters", a.ID, arg)
		}
		for _, m := range placeholderRe.FindAllStringSubmatch(arg, -1) {
			if _, ok := a.Params[m[1]]; !ok {
				return fmt.Errorf("action %q fixed_arg %q references undeclared param %q", a.ID, arg, m[1])
			}
		}
	}
	return nil
}

// Validate checks every action specification for safety invariants.
func (c *ActionsConfig) Validate() error {
	seen := make(map[string]bool, len(c.Actions))
	for i := range c.Actions {
		a := &c.Actions[i]
		if err := ValidateActionSpec(a); err != nil {
			return err
		}
		if seen[a.ID] {
			return fmt.Errorf("duplicate action id %q", a.ID)
		}
		seen[a.ID] = true
	}
	return nil
}

// AppendActionAtomic validates and atomically persists a new ActionSpec into path.
// It rejects duplicate IDs and preserves existing file permissions when overwriting.
func AppendActionAtomic(path string, spec ActionSpec) (*ActionsConfig, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("actions.yaml path is empty")
	}
	if err := ValidateActionSpec(&spec); err != nil {
		return nil, err
	}

	var cfg *ActionsConfig
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
		cfg, err = LoadActions(path)
		if err != nil {
			return nil, fmt.Errorf("load existing actions config %s: %w", path, err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		cfg = &ActionsConfig{
			Version:        1,
			AllowAdhoc:     false,
			AllowAddAction: false,
		}
	} else {
		return nil, err
	}

	if _, exists := cfg.Find(spec.ID); exists {
		return nil, fmt.Errorf("action %q already exists in allowlist", spec.ID)
	}

	cfg.Actions = append(cfg.Actions, spec)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	out, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal actions yaml: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create config dir %s: %w", dir, err)
	}
	tmpFile, err := os.CreateTemp(dir, ".actions-*.yaml.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp actions file: %w", err)
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(out); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("write temp actions file: %w", err)
	}
	if err := tmpFile.Chmod(mode); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("chmod temp actions file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("sync temp actions file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("close temp actions file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return nil, fmt.Errorf("atomically replace %s: %w", path, err)
	}
	cleanup = false
	return cfg, nil
}

// ValidateAdhocCommand enforces absolute executable paths, no shell interpolation,
// and a hard safety seatbelt rejecting obviously catastrophic commands.
func ValidateAdhocCommand(command string, args []string, workingDir string) error {
	command = strings.TrimSpace(command)
	if command == "" {
		return errors.New("command is required")
	}
	if strings.ContainsAny(command, "\x00\r\n") {
		return errors.New("command contains disallowed control characters")
	}
	if !isAbsoluteCrossPlatform(command) {
		return fmt.Errorf("command %q must be an absolute path", command)
	}
	if len(args) > 256 {
		return fmt.Errorf("too many arguments (%d > 256)", len(args))
	}
	for i, a := range args {
		if strings.ContainsAny(a, "\x00\r\n") {
			return fmt.Errorf("arg[%d] contains disallowed control characters", i)
		}
		if len(a) > 4096 {
			return fmt.Errorf("arg[%d] exceeds max length 4096", i)
		}
	}
	if workingDir != "" {
		if strings.ContainsAny(workingDir, "\x00\r\n") || containsPathTraversal(workingDir) || !isAbsoluteCrossPlatform(workingDir) {
			return fmt.Errorf("working_dir %q must be a clean absolute path", workingDir)
		}
	}

	base := strings.ToLower(baseCrossPlatform(command))
	if disallowedShells[base] {
		return fmt.Errorf("safety seatbelt: ad-hoc command %q cannot invoke a shell interpreter directly (pass the target binary and argv instead)", command)
	}

	// Hard safety seatbelt: block destructive filesystem / power / raw-disk commands.
	if base == "mkfs" || strings.HasPrefix(base, "mkfs.") ||
		base == "newfs" || strings.HasPrefix(base, "newfs_") ||
		base == "format" || base == "format.com" ||
		base == "diskpart" || base == "diskpart.exe" {
		return fmt.Errorf("safety seatbelt: filesystem formatting command %q is blocked for ad-hoc execution", base)
	}
	switch base {
	case "shutdown", "shutdown.exe", "reboot", "halt", "poweroff", "init":
		return fmt.Errorf("safety seatbelt: power/system-state command %q is blocked for ad-hoc execution (add an explicit allowlist rule if required)", base)
	}

	if base == "dd" {
		for _, a := range args {
			lower := strings.ToLower(strings.TrimSpace(a))
			if strings.HasPrefix(lower, "of=") {
				target := strings.TrimPrefix(lower, "of=")
				if isRawDiskTarget(target) {
					return fmt.Errorf("safety seatbelt: dd writing to raw disk device %q is blocked", target)
				}
			}
		}
	}

	if base == "diskutil" {
		for _, a := range args {
			switch strings.ToLower(strings.TrimSpace(a)) {
			case "erasedisk", "erasevolume", "zerodisk", "randomdisk", "partitiondisk", "deletecontainer", "reformat":
				return fmt.Errorf("safety seatbelt: destructive diskutil subcommand %q is blocked for ad-hoc execution", a)
			}
		}
	}

	if base == "rm" || base == "rm.exe" {
		recursive := false
		afterDoubleDash := false
		for _, a := range args {
			if !afterDoubleDash && a == "--" {
				afterDoubleDash = true
				continue
			}
			if !afterDoubleDash && strings.HasPrefix(a, "-") {
				if a == "--recursive" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsAny(a[1:], "rR")) {
					recursive = true
				}
				continue
			}
			if isCatastrophicDeleteTarget(a, recursive) {
				return fmt.Errorf("safety seatbelt: rm targeting protected path %q is blocked", a)
			}
		}
	}

	if base == "chmod" || base == "chown" {
		recursive := false
		for _, a := range args {
			if a == "-R" || a == "--recursive" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a[1:], "R")) {
				recursive = true
			}
		}
		if recursive {
			for _, a := range args {
				if cleanUnixPath(a) == "/" {
					return fmt.Errorf("safety seatbelt: recursive %s targeting / is blocked", base)
				}
			}
		}
	}

	return nil
}

func isRawDiskTarget(target string) bool {
	for _, pre := range []string{"/dev/disk", "/dev/rdisk", "/dev/sd", "/dev/nvme", "/dev/hd", "/dev/vd", `\\.\physicaldrive`} {
		if strings.HasPrefix(target, pre) {
			return true
		}
	}
	return false
}

func cleanUnixPath(p string) string {
	replaced := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	if replaced == "" {
		return ""
	}
	cleaned := filepath.ToSlash(filepath.Clean(replaced))
	return cleaned
}

func isCatastrophicDeleteTarget(raw string, recursive bool) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "/" || trimmed == "/*" || trimmed == `\` || trimmed == `\*` {
		return true
	}
	cleaned := cleanUnixPath(trimmed)
	if cleaned == "/" || cleaned == "/*" {
		return true
	}
	lower := strings.ToLower(cleaned)
	// Windows root drives or Windows directory
	if len(lower) >= 2 && lower[1] == ':' && (lower[0] >= 'a' && lower[0] <= 'z') {
		rest := strings.TrimPrefix(lower[2:], "/")
		if rest == "" || rest == "*" || rest == "windows" || rest == "windows/*" {
			return true
		}
	}
	protected := map[string]bool{
		"/system":  true,
		"/usr":     true,
		"/bin":     true,
		"/sbin":    true,
		"/etc":     true,
		"/var":     true,
		"/library": true,
		"/users":   true,
		"/home":    true,
		"/boot":    true,
		"/dev":     true,
		"/proc":    true,
		"/sys":     true,
	}
	if protected[lower] || protected[strings.TrimSuffix(lower, "/*")] {
		return true
	}
	if recursive && strings.HasPrefix(lower, "/system/") {
		return true
	}
	return false
}

// Find looks up an action by ID.
func (c *ActionsConfig) Find(id string) (ActionSpec, bool) {
	if c == nil {
		return ActionSpec{}, false
	}
	for _, a := range c.Actions {
		if a.ID == id {
			return a, true
		}
	}
	return ActionSpec{}, false
}

// ForPlatform returns actions applicable to the specified GOOS (or all if empty).
func (c *ActionsConfig) ForPlatform(goos string) []ActionSpec {
	if c == nil {
		return nil
	}
	var out []ActionSpec
	for _, a := range c.Actions {
		if goos == "" || a.Platform == "any" || a.Platform == goos {
			out = append(out, a)
		}
	}
	return out
}

// ResolveArgs validates caller-supplied args against ActionSpec.Params and expands
// placeholders in FixedArgs. Returns the final argv slice (excluding Command) and
// the normalized parameter map.
func (a ActionSpec) ResolveArgs(input map[string]string) ([]string, map[string]string, error) {
	// Reject any unknown parameter key.
	for k := range input {
		if _, ok := a.Params[k]; !ok {
			return nil, nil, fmt.Errorf("action %q: unknown parameter %q", a.ID, k)
		}
	}

	resolved := make(map[string]string, len(a.Params))
	for name, spec := range a.Params {
		val, provided := input[name]
		if !provided || val == "" {
			if spec.Default != "" {
				val = spec.Default
			} else if spec.Required {
				return nil, nil, fmt.Errorf("action %q: missing required parameter %q", a.ID, name)
			} else {
				continue
			}
		}
		cleanVal, err := validateParamValue(name, val, spec)
		if err != nil {
			return nil, nil, fmt.Errorf("action %q: %w", a.ID, err)
		}
		resolved[name] = cleanVal
	}

	argv := make([]string, 0, len(a.FixedArgs))
	for _, tmpl := range a.FixedArgs {
		var missingErr error
		expanded := placeholderRe.ReplaceAllStringFunc(tmpl, func(match string) string {
			sub := placeholderRe.FindStringSubmatch(match)
			v, ok := resolved[sub[1]]
			if !ok {
				missingErr = fmt.Errorf("action %q: parameter %q is required by fixed_args", a.ID, sub[1])
				return ""
			}
			return v
		})
		if missingErr != nil {
			return nil, nil, missingErr
		}
		argv = append(argv, expanded)
	}
	return argv, resolved, nil
}

func validateParamValue(name, val string, spec ParamSpec) (string, error) {
	if strings.ContainsAny(val, "\x00\r\n") {
		return "", fmt.Errorf("param %q contains disallowed control characters", name)
	}
	maxLen := spec.MaxLength
	if maxLen <= 0 {
		maxLen = MaxArgLength
	}
	if len(val) > maxLen {
		return "", fmt.Errorf("param %q exceeds max length %d", name, maxLen)
	}

	ptype := spec.Type
	if ptype == "" {
		ptype = "string"
	}

	switch ptype {
	case "int":
		if _, err := strconv.ParseInt(val, 10, 64); err != nil {
			return "", fmt.Errorf("param %q must be an integer", name)
		}
	case "enum":
		ok := false
		for _, allowed := range spec.AllowedValues {
			if val == allowed {
				ok = true
				break
			}
		}
		if !ok {
			return "", fmt.Errorf("param %q value %q is not in allowed_values", name, val)
		}
	case "path":
		if containsPathTraversal(val) {
			return "", fmt.Errorf("param %q contains path traversal segment", name)
		}
		if !isAbsoluteCrossPlatform(val) {
			return "", fmt.Errorf("param %q must be an absolute path", name)
		}
		cleaned := filepath.Clean(val)
		if err := checkPathConstraints(name, cleaned, spec); err != nil {
			return "", err
		}
		// If the path exists on disk, also verify its symlink-resolved real path satisfies allowed_prefixes.
		if realPath, err := filepath.EvalSymlinks(cleaned); err == nil {
			if err := checkPathConstraintsResolved(name, realPath, spec); err != nil {
				return "", fmt.Errorf("symlink target rejected: %w", err)
			}
			if spec.SHA256 != "" {
				if err := VerifyFileSHA256(realPath, spec.SHA256); err != nil {
					return "", fmt.Errorf("param %q checksum check failed: %w", name, err)
				}
			}
		}
		val = cleaned
	case "string":
		if spec.Pattern != "" {
			re := regexp.MustCompile(spec.Pattern)
			if !re.MatchString(val) {
				return "", fmt.Errorf("param %q does not match required pattern", name)
			}
		}
	}
	return val, nil
}

func checkPathConstraints(name, p string, spec ParamSpec) error {
	return checkPathConstraintsWithPrefixes(name, p, spec.AllowedPrefixes, spec.AllowedSuffixes)
}

func checkPathConstraintsResolved(name, realPath string, spec ParamSpec) error {
	if len(spec.AllowedPrefixes) == 0 && len(spec.AllowedSuffixes) == 0 {
		return nil
	}
	resolvedPrefixes := make([]string, 0, len(spec.AllowedPrefixes)*2)
	for _, pre := range spec.AllowedPrefixes {
		resolvedPrefixes = append(resolvedPrefixes, pre)
		if rp, err := filepath.EvalSymlinks(filepath.Clean(pre)); err == nil && rp != "" {
			if strings.HasSuffix(pre, "/") || strings.HasSuffix(pre, `\`) {
				resolvedPrefixes = append(resolvedPrefixes, rp+string(filepath.Separator))
			} else {
				resolvedPrefixes = append(resolvedPrefixes, rp)
			}
		}
	}
	return checkPathConstraintsWithPrefixes(name, realPath, resolvedPrefixes, spec.AllowedSuffixes)
}

func checkPathConstraintsWithPrefixes(name, p string, prefixes, suffixes []string) error {
	if len(prefixes) > 0 {
		matched := false
		cmpP := p
		if runtime.GOOS == "windows" {
			cmpP = strings.ToLower(p)
		}
		for _, pre := range prefixes {
			normPre := filepath.Clean(pre)
			cmpNormPre := normPre
			cmpPre := pre
			if runtime.GOOS == "windows" {
				cmpNormPre = strings.ToLower(normPre)
				cmpPre = strings.ToLower(pre)
			}
			if strings.HasSuffix(pre, "/") || strings.HasSuffix(pre, `\`) {
				if strings.HasPrefix(cmpP, cmpNormPre+string(filepath.Separator)) || strings.HasPrefix(cmpP, cmpPre) {
					matched = true
					break
				}
			} else if cmpP == cmpNormPre || strings.HasPrefix(cmpP, cmpNormPre+string(filepath.Separator)) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("param %q path %q is outside allowed_prefixes", name, p)
		}
	}
	if len(suffixes) > 0 {
		matched := false
		lower := strings.ToLower(p)
		for _, suf := range suffixes {
			if strings.HasSuffix(lower, strings.ToLower(suf)) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("param %q path %q does not match allowed_suffixes", name, p)
		}
	}
	return nil
}

func containsPathTraversal(p string) bool {
	replaced := strings.ReplaceAll(p, `\`, "/")
	for _, part := range strings.Split(replaced, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func isAbsoluteCrossPlatform(p string) bool {
	if filepath.IsAbs(p) {
		return true
	}
	// Handle POSIX absolute paths (e.g. /usr/sbin/installer) when validating cross-platform configs on Windows.
	if strings.HasPrefix(p, "/") {
		return true
	}
	// Handle Windows drive paths (e.g. C:\Windows\...) when validating cross-platform configs on macOS/Linux.
	if len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func baseCrossPlatform(p string) string {
	replaced := strings.ReplaceAll(p, `\`, "/")
	idx := strings.LastIndex(replaced, "/")
	if idx >= 0 {
		return replaced[idx+1:]
	}
	return replaced
}

func validateSHA256Hex(h string) error {
	b, err := hex.DecodeString(strings.TrimSpace(h))
	if err != nil || len(b) != sha256.Size {
		return errors.New("must be a 64-character hex SHA-256 digest")
	}
	return nil
}

// FileSHA256 computes the lowercase hex SHA-256 digest of a file.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyFileSHA256 verifies a file's SHA-256 digest in constant time.
func VerifyFileSHA256(path, expectedHex string) error {
	if err := validateSHA256Hex(expectedHex); err != nil {
		return err
	}
	actual, err := FileSHA256(path)
	if err != nil {
		return err
	}
	want := strings.ToLower(strings.TrimSpace(expectedHex))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(want)) != 1 {
		return fmt.Errorf("sha256 mismatch for %s: got %s, want %s", path, actual, want)
	}
	return nil
}
