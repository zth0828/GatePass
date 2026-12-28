package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	MaxPendingChallenges = 32
	MinChallengeTTL      = 30 * time.Second
	MaxChallengeTTL      = 300 * time.Second
	DefaultChallengeTTL  = 90 * time.Second
)

var (
	ErrTooManyChallenges = errors.New("too many pending privileged challenges (limit 32)")
	ErrInvalidTTL        = errors.New("challenge TTL must be between 30s and 300s")
)

// PendingChallenge is a single-use privileged WebAuthn challenge persisted atomically on disk
// so 0-idle LaunchDaemon (--inetd) helpers and Windows services share identical replay safety.
type PendingChallenge struct {
	ChallengeID      string               `json:"challenge_id"`
	RequestID        string               `json:"request_id"`
	ChallengeB64URL  string               `json:"challenge_b64url"`
	NonceB64URL      string               `json:"nonce_b64url"`
	SessionData      webauthn.SessionData `json:"session_data"`
	PayloadSHA256    string               `json:"payload_sha256"`
	CanonicalPayload json.RawMessage      `json:"canonical_payload"`
	CanonicalBytes   []byte               `json:"canonical_bytes"`
	Artifacts        json.RawMessage      `json:"artifacts,omitempty"`
	CreatedAt        time.Time            `json:"created_at"`
	ExpiresAt        time.Time            `json:"expires_at"`
	Used             bool                 `json:"used"`
}

type challengeFileSchema struct {
	Version    int                          `json:"version"`
	Challenges map[string]*PendingChallenge `json:"challenges"`
}

// ChallengeStore provides cross-process atomic single-use challenge persistence guarded by
// an exclusive OS file lock (flock on Unix, LockFileEx on Windows).
type ChallengeStore struct {
	stateDir string
	dataPath string
	lockPath string

	mu  sync.Mutex
	now func() time.Time
}

// NewChallengeStore initializes a file-backed challenge store under stateDir (0700).
func NewChallengeStore(stateDir string) (*ChallengeStore, error) {
	if stateDir == "" {
		return nil, errors.New("challenge state directory is empty")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create challenge state dir %s: %w", stateDir, err)
	}
	return &ChallengeStore{
		stateDir: stateDir,
		dataPath: filepath.Join(stateDir, "challenges.json"),
		lockPath: filepath.Join(stateDir, "challenges.lock"),
		now:      time.Now,
	}, nil
}

// SetClock overrides the wall clock for deterministic unit tests.
func (s *ChallengeStore) SetClock(fn func() time.Time) {
	s.mu.Lock()
	s.now = fn
	s.mu.Unlock()
}

func (s *ChallengeStore) currentTime() time.Time {
	s.mu.Lock()
	fn := s.now
	s.mu.Unlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

// ClampChallengeTTL normalizes an optional caller TTL into [MinChallengeTTL, MaxChallengeTTL].
func ClampChallengeTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return DefaultChallengeTTL
	}
	if ttl < MinChallengeTTL {
		return MinChallengeTTL
	}
	if ttl > MaxChallengeTTL {
		return MaxChallengeTTL
	}
	return ttl
}

// Put persists a new pending challenge under an exclusive OS file lock, pruning expired/used
// entries and enforcing MaxPendingChallenges and TTL bounds.
func (s *ChallengeStore) Put(entry PendingChallenge) error {
	if entry.ChallengeID == "" {
		return errors.New("challenge_id is required")
	}
	now := s.currentTime()
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = now
	}
	ttl := entry.ExpiresAt.Sub(entry.CreatedAt)
	if ttl < MinChallengeTTL || ttl > MaxChallengeTTL {
		return fmt.Errorf("%w: got %s", ErrInvalidTTL, ttl)
	}
	if !now.Before(entry.ExpiresAt) {
		return fmt.Errorf("%w: expires_at is not in the future", ErrInvalidTTL)
	}
	entry.Used = false

	return s.withLock(func() error {
		doc, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		pruned := pruneChallenges(doc, now)
		if _, exists := doc.Challenges[entry.ChallengeID]; exists {
			if pruned {
				_ = s.saveAtomicUnlocked(doc)
			}
			return fmt.Errorf("duplicate challenge_id %q", entry.ChallengeID)
		}
		if len(doc.Challenges) >= MaxPendingChallenges {
			if pruned {
				_ = s.saveAtomicUnlocked(doc)
			}
			return ErrTooManyChallenges
		}
		cp := entry
		doc.Challenges[entry.ChallengeID] = &cp
		return s.saveAtomicUnlocked(doc)
	})
}

// Consume atomically validates, deletes, and fsync-persists the removal of challengeID BEFORE
// returning it, eliminating concurrent replay races across processes and goroutines.
func (s *ChallengeStore) Consume(challengeID string) (*PendingChallenge, error) {
	if challengeID == "" {
		return nil, ErrChallengeNotFound
	}
	now := s.currentTime()
	var consumed *PendingChallenge

	err := s.withLock(func() error {
		doc, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		pruned := pruneChallenges(doc, now)
		entry, ok := doc.Challenges[challengeID]
		if !ok || entry == nil || entry.Used || !now.Before(entry.ExpiresAt) {
			if pruned {
				_ = s.saveAtomicUnlocked(doc)
			}
			return ErrChallengeNotFound
		}
		delete(doc.Challenges, challengeID)
		if err := s.saveAtomicUnlocked(doc); err != nil {
			return err
		}
		cp := *entry
		consumed = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return consumed, nil
}

// Count prunes expired entries and returns the number of currently active pending challenges.
func (s *ChallengeStore) Count() (int, error) {
	now := s.currentTime()
	var n int
	err := s.withLock(func() error {
		doc, err := s.loadUnlocked()
		if err != nil {
			return err
		}
		if pruneChallenges(doc, now) {
			if err := s.saveAtomicUnlocked(doc); err != nil {
				return err
			}
		}
		n = len(doc.Challenges)
		return nil
	})
	return n, err
}

func (s *ChallengeStore) withLock(fn func() error) error {
	// Serialize in-process goroutines first (flock is per-open-file-description on BSD/macOS
	// and LockFileEx is per-handle, so process-local mutex avoids intra-process contention).
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return fmt.Errorf("ensure challenge state dir: %w", err)
	}
	lf, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open challenge lock %s: %w", s.lockPath, err)
	}
	defer lf.Close()

	if err := lockFileExclusive(lf); err != nil {
		return fmt.Errorf("lock %s: %w", s.lockPath, err)
	}
	defer func() {
		_ = unlockFile(lf)
	}()

	return fn()
}

func (s *ChallengeStore) loadUnlocked() (*challengeFileSchema, error) {
	raw, err := os.ReadFile(s.dataPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &challengeFileSchema{
				Version:    1,
				Challenges: make(map[string]*PendingChallenge),
			}, nil
		}
		return nil, fmt.Errorf("read %s: %w", s.dataPath, err)
	}
	var doc challengeFileSchema
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", s.dataPath, err)
	}
	if doc.Version == 0 {
		doc.Version = 1
	}
	if doc.Challenges == nil {
		doc.Challenges = make(map[string]*PendingChallenge)
	}
	return &doc, nil
}

func (s *ChallengeStore) saveAtomicUnlocked(doc *challengeFileSchema) error {
	doc.Version = 1
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.stateDir, ".challenges-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create temp challenges file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp challenges file: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp challenges file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp challenges file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp challenges file: %w", err)
	}
	if err := os.Rename(tmpName, s.dataPath); err != nil {
		return fmt.Errorf("rename %s: %w", s.dataPath, err)
	}
	cleanup = false
	return nil
}

func pruneChallenges(doc *challengeFileSchema, now time.Time) bool {
	changed := false
	for id, entry := range doc.Challenges {
		if entry == nil || entry.Used || !now.Before(entry.ExpiresAt) {
			delete(doc.Challenges, id)
			changed = true
		}
	}
	return changed
}
