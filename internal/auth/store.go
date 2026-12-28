package auth

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// StoredCredential wraps a WebAuthn credential with human-friendly metadata.
type StoredCredential struct {
	Label      string              `json:"label"`
	CreatedAt  time.Time           `json:"created_at"`
	LastUsedAt *time.Time          `json:"last_used_at,omitempty"`
	Credential webauthn.Credential `json:"credential"`
}

// CredentialFile is the on-disk JSON schema for credentials.json.
// Version 2 stores authoritative RPID and RPOrigins in root/SYSTEM-owned credentials.json.
type CredentialFile struct {
	Version     int                `json:"version,omitempty"`
	RPID        string             `json:"rp_id,omitempty"`
	RPOrigins   []string           `json:"rp_origins,omitempty"`
	UserID      []byte             `json:"user_id"`
	UserName    string             `json:"user_name"`
	DisplayName string             `json:"display_name"`
	Credentials []StoredCredential `json:"credentials"`
}

// OwnerUser implements webauthn.User for the single GatePass machine owner.
type OwnerUser struct {
	ID          []byte
	Name        string
	DisplayName string
	Credentials []webauthn.Credential
}

func (u OwnerUser) WebAuthnID() []byte                         { return u.ID }
func (u OwnerUser) WebAuthnName() string                       { return u.Name }
func (u OwnerUser) WebAuthnDisplayName() string                { return u.DisplayName }
func (u OwnerUser) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// Store manages persisted owner WebAuthn credentials with atomic persistence.
type Store struct {
	mu       sync.RWMutex
	path     string
	fileMode os.FileMode
	data     CredentialFile
}

// NewStore loads or initializes a credential store at path.
func NewStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create credential store dir: %w", err)
	}
	s := &Store{path: path, fileMode: 0o600}
	if fi, err := os.Stat(path); err == nil {
		s.fileMode = fi.Mode().Perm()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			uid := make([]byte, 32)
			if _, err := rand.Read(uid); err != nil {
				return nil, err
			}
			host, _ := os.Hostname()
			if host == "" {
				host = "gatepass-host"
			}
			s.data = CredentialFile{
				Version:     2,
				UserID:      uid,
				UserName:    "owner@" + host,
				DisplayName: "GatePass Owner (" + host + ")",
				Credentials: []StoredCredential{},
			}
			return s, nil
		}
		return nil, fmt.Errorf("read credentials file: %w", err)
	}
	if err := json.Unmarshal(raw, &s.data); err != nil {
		return nil, fmt.Errorf("parse credentials file: %w", err)
	}
	if len(s.data.UserID) == 0 {
		uid := make([]byte, 32)
		_, _ = rand.Read(uid)
		s.data.UserID = uid
	}
	return s, nil
}

// Path returns the filesystem path backing this credential store.
func (s *Store) Path() string { return s.path }

// SetFileMode sets the file permission mode used when atomically writing credentials.json.
func (s *Store) SetFileMode(mode os.FileMode) {
	s.mu.Lock()
	s.fileMode = mode
	s.mu.Unlock()
}

// RPID returns the authoritative WebAuthn Relying Party ID persisted in credentials.json.
func (s *Store) RPID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.RPID
}

// RPOrigins returns a copy of the authoritative WebAuthn RP origins persisted in credentials.json.
func (s *Store) RPOrigins() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.data.RPOrigins...)
}

// SetRPConfig updates the authoritative RPID and RPOrigins in memory (version 2).
func (s *Store) SetRPConfig(rpID string, rpOrigins []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Version = 2
	s.data.RPID = rpID
	s.data.RPOrigins = append([]string(nil), rpOrigins...)
}

// SaveRPConfig updates and atomically persists the authoritative RPID and RPOrigins.
func (s *Store) SaveRPConfig(rpID string, rpOrigins []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Version = 2
	s.data.RPID = rpID
	s.data.RPOrigins = append([]string(nil), rpOrigins...)
	return s.saveLocked()
}

// Reload refreshes credentials from disk (useful if enrolled via standalone CLI).
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var cf CredentialFile
	if err := json.Unmarshal(raw, &cf); err != nil {
		return err
	}
	s.data = cf
	return nil
}

// User returns a snapshot of the OwnerUser for WebAuthn ceremonies.
func (s *Store) User() OwnerUser {
	s.mu.RLock()
	defer s.mu.RUnlock()
	creds := make([]webauthn.Credential, len(s.data.Credentials))
	for i, c := range s.data.Credentials {
		creds[i] = c.Credential
	}
	idCopy := append([]byte(nil), s.data.UserID...)
	return OwnerUser{
		ID:          idCopy,
		Name:        s.data.UserName,
		DisplayName: s.data.DisplayName,
		Credentials: creds,
	}
}

// Count returns the number of enrolled passkeys.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data.Credentials)
}

// List returns shallow copies of stored credential summaries.
func (s *Store) List() []StoredCredential {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredCredential, len(s.data.Credentials))
	copy(out, s.data.Credentials)
	return out
}

// AddCredential persists a newly registered passkey credential.
func (s *Store) AddCredential(label string, cred webauthn.Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if label == "" {
		label = fmt.Sprintf("Device %d", len(s.data.Credentials)+1)
	}
	s.data.Credentials = append(s.data.Credentials, StoredCredential{
		Label:      label,
		CreatedAt:  time.Now().UTC(),
		Credential: cred,
	})
	return s.saveLocked()
}

// UpdateCredentialSignCount updates sign counter and last-used time after assertion.
func (s *Store) UpdateCredentialSignCount(credID []byte, signCount uint32, cloneWarning bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for i := range s.data.Credentials {
		if string(s.data.Credentials[i].Credential.ID) == string(credID) {
			s.data.Credentials[i].Credential.Authenticator.SignCount = signCount
			s.data.Credentials[i].Credential.Authenticator.CloneWarning = cloneWarning
			s.data.Credentials[i].LastUsedAt = &now
			label := s.data.Credentials[i].Label
			if err := s.saveLocked(); err != nil {
				return label, err
			}
			return label, nil
		}
	}
	return "", errors.New("credential not found")
}

func (s *Store) saveLocked() error {
	if s.data.Version == 0 && (s.data.RPID != "" || len(s.data.RPOrigins) > 0) {
		s.data.Version = 2
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	mode := s.fileMode
	if mode == 0 {
		mode = 0o600
	}
	dir := filepath.Dir(s.path)
	tmpFile, err := os.CreateTemp(dir, ".credentials-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create credentials temp file: %w", err)
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write credentials temp file: %w", err)
	}
	if err := tmpFile.Chmod(mode); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod credentials temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync credentials temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close credentials temp file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("rename credentials file: %w", err)
	}
	cleanup = false
	return nil
}

// CredentialIDPrefix returns the first 8 hex characters of a credential ID for audit logs.
func CredentialIDPrefix(credID []byte) string {
	h := hex.EncodeToString(credID)
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

// RandomToken returns a URL-safe cryptographically random token.
func RandomToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
