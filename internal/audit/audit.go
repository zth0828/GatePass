package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is a single append-only, hash-chained audit record.
type Entry struct {
	Timestamp          string `json:"timestamp"`
	RequestID          string `json:"request_id"`
	Host               string `json:"host"`
	OS                 string `json:"os"`
	ActionID           string `json:"action_id"`
	PayloadSHA256      string `json:"payload_sha256"`
	Decision           string `json:"decision"`
	CredentialIDPrefix string `json:"credential_id_prefix,omitempty"`
	ExitCode           *int   `json:"exit_code,omitempty"`
	DurationMS         int64  `json:"duration_ms,omitempty"`
	Detail             string `json:"detail,omitempty"`
	PrevHash           string `json:"prev_hash"`
	EntryHash          string `json:"entry_hash"`
}

// Logger appends sanitized, hash-chained JSONL audit entries to a 0600 file.
type Logger struct {
	mu       sync.Mutex
	path     string
	host     string
	lastHash string
}

// NewLogger initializes an audit logger at path, recovering the chain tip if the file exists.
func NewLogger(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	lastHash := genesisHash
	if f, err := os.Open(path); err == nil {
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var e Entry
			if json.Unmarshal([]byte(line), &e) == nil && e.EntryHash != "" {
				lastHash = e.EntryHash
			}
		}
		f.Close()
	}
	return &Logger{
		path:     path,
		host:     host,
		lastHash: lastHash,
	}, nil
}

// Log writes a single sanitized entry to the JSONL audit log.
func (l *Logger) Log(e Entry) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if e.Host == "" {
		e.Host = l.host
	}
	if e.OS == "" {
		e.OS = runtime.GOOS
	}
	e.Detail = Sanitize(e.Detail)
	if len(e.CredentialIDPrefix) > 12 {
		e.CredentialIDPrefix = e.CredentialIDPrefix[:12]
	}
	e.PrevHash = l.lastHash
	e.EntryHash = ""

	hash, err := computeEntryHash(e)
	if err != nil {
		return err
	}
	e.EntryHash = hash

	line, err := json.Marshal(e)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	l.lastHash = hash
	return nil
}

func computeEntryHash(e Entry) (string, error) {
	e.EntryHash = ""
	raw, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyChain validates the tamper-evident hash chain of an audit JSONL file.
// Returns the number of verified entries.
func VerifyChain(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	prev := genesisHash
	count := 0
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		count++
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return count, fmt.Errorf("line %d invalid json: %w", count, err)
		}
		if e.PrevHash != prev {
			return count, fmt.Errorf("line %d prev_hash mismatch: got %s, want %s", count, e.PrevHash, prev)
		}
		expected, err := computeEntryHash(e)
		if err != nil {
			return count, err
		}
		if e.EntryHash != expected {
			return count, fmt.Errorf("line %d entry_hash tampered: got %s, want %s", count, e.EntryHash, expected)
		}
		prev = e.EntryHash
	}
	if err := scanner.Err(); err != nil {
		return count, err
	}
	return count, nil
}

var (
	redactionRules = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*`),
		regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|authorization)\s*[:=]\s*)([^\s,;'"&]+)`),
		regexp.MustCompile(`([?&]t=)([A-Za-z0-9\-._~+/]+=*)`),
		regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{16,}|tskey-[A-Za-z0-9\-]{16,})\b`),
	}
)

// Sanitize removes sensitive tokens, credentials, and private keys from log strings.
func Sanitize(input string) string {
	if input == "" {
		return ""
	}
	s := input
	s = redactionRules[0].ReplaceAllString(s, "${1}[REDACTED]")
	s = redactionRules[1].ReplaceAllString(s, "${1}[REDACTED]")
	s = redactionRules[2].ReplaceAllString(s, "${1}[REDACTED]")
	s = redactionRules[3].ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = redactionRules[4].ReplaceAllString(s, "[REDACTED_TOKEN]")
	if len(s) > 1024 {
		s = s[:1024] + "...(truncated)"
	}
	return s
}
