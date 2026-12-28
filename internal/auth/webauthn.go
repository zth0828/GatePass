package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

var (
	ErrInvalidEnrollToken = errors.New("enrollment token is invalid, already used, or expired")
	ErrNoCredentials      = errors.New("no enrolled passkeys; run `gatepass enroll` first")
	ErrMissingRPConfig    = errors.New("credentials.json is missing authoritative rp_id/rp_origins; run `gatepass enroll --root`")
	ErrChallengeNotFound  = errors.New("webauthn challenge not found or expired")
	ErrPayloadTampered    = errors.New("request payload hash does not match signed challenge")
	ErrUserNotVerified    = errors.New("authenticator did not perform user verification (biometric/PIN required)")
	ErrUserNotPresent     = errors.New("authenticator did not confirm user presence (UP=1 required)")
)

// EnrollToken tracks a short-lived one-time passkey enrollment token.
type EnrollToken struct {
	Token     string    `json:"token"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Used      bool      `json:"used"`
}

type regSession struct {
	Session   *webauthn.SessionData
	Label     string
	ExpiresAt time.Time
}

type assertionSession struct {
	Session        *webauthn.SessionData
	RequestID      string
	Nonce          []byte
	PayloadSHA256  string
	ChallengeBytes []byte
	ExpiresAt      time.Time
}

// VerifiedAssertion summarizes a verified WebAuthn biometric approval.
type VerifiedAssertion struct {
	CredentialID       []byte
	CredentialIDPrefix string
	DeviceLabel        string
	SignCount          uint32
}

// Service manages WebAuthn passkey enrollment and payload-bound approval assertions.
type Service struct {
	wa    *webauthn.WebAuthn
	store *Store
	now   func() time.Time

	mu           sync.Mutex
	enrollTokens map[string]*EnrollToken
	regSessions  map[string]*regSession
	assertSess   map[string]*assertionSession
}

// Config configures the WebAuthn Relying Party.
type Config struct {
	RPID          string
	RPDisplayName string
	RPOrigins     []string
}

// NewService constructs a WebAuthn service enforcing UserVerificationRequired.
func NewService(cfg Config, store *Store) (*Service, error) {
	if cfg.RPDisplayName == "" {
		cfg.RPDisplayName = "GatePass"
	}
	wcfg := &webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPDisplayName,
		RPOrigins:     cfg.RPOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	}
	wa, err := webauthn.New(wcfg)
	if err != nil {
		return nil, fmt.Errorf("init webauthn: %w", err)
	}
	return &Service{
		wa:           wa,
		store:        store,
		now:          time.Now,
		enrollTokens: make(map[string]*EnrollToken),
		regSessions:  make(map[string]*regSession),
		assertSess:   make(map[string]*assertionSession),
	}, nil
}

// Store returns the underlying credential store.
func (s *Service) Store() *Store { return s.store }

// SetClock overrides the clock for deterministic unit tests.
func (s *Service) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = fn
}

// ComputeBoundChallenge binds an approval WebAuthn challenge cryptographically to:
// SHA-256(request_id || "|" || canonical_action_payload || "|" || random_nonce).
func ComputeBoundChallenge(requestID string, canonicalPayload []byte, nonce []byte) []byte {
	h := sha256.New()
	h.Write([]byte(requestID))
	h.Write([]byte("|"))
	h.Write(canonicalPayload)
	h.Write([]byte("|"))
	h.Write(nonce)
	return h.Sum(nil)
}

// ComputePrivilegedBoundChallenge binds a v0.4 privileged helper challenge cryptographically to:
// SHA-256(request_id || "|" || challenge_id || "|" || payload_sha256 || "|" || nonce).
func ComputePrivilegedBoundChallenge(requestID, challengeID, payloadSHA256 string, nonce []byte) []byte {
	h := sha256.New()
	h.Write([]byte(requestID))
	h.Write([]byte("|"))
	h.Write([]byte(challengeID))
	h.Write([]byte("|"))
	h.Write([]byte(payloadSHA256))
	h.Write([]byte("|"))
	h.Write(nonce)
	return h.Sum(nil)
}

// NewWebAuthnForStore constructs a webauthn.WebAuthn instance using the authoritative
// rp_id and rp_origins stored inside root/SYSTEM-owned credentials.json.
func NewWebAuthnForStore(store *Store) (*webauthn.WebAuthn, error) {
	if store == nil {
		return nil, errors.New("nil credential store")
	}
	rpID := strings.TrimSpace(store.RPID())
	origins := store.RPOrigins()
	cleanOrigins := make([]string, 0, len(origins))
	for _, o := range origins {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			cleanOrigins = append(cleanOrigins, trimmed)
		}
	}
	if rpID == "" || len(cleanOrigins) == 0 {
		return nil, ErrMissingRPConfig
	}
	return webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: "GatePass",
		RPOrigins:     cleanOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
}

// VerifyAssertionBytes independently verifies a raw W3C PublicKeyCredential assertion JSON
// against the authoritative rp_id, rp_origins, and public keys stored in store.
// Enforces type == "webauthn.get", UP == 1, UV == 1, exact bound challenge match,
// COSE signature verification, and atomically updates SignCount and LastUsedAt in store.
func VerifyAssertionBytes(store *Store, session webauthn.SessionData, expectedChallenge []byte, assertionJSON []byte) (*VerifiedAssertion, error) {
	if store == nil {
		return nil, errors.New("nil credential store")
	}
	user := store.User()
	if len(user.Credentials) == 0 {
		return nil, ErrNoCredentials
	}
	if len(expectedChallenge) == 0 {
		return nil, ErrPayloadTampered
	}

	wa, err := NewWebAuthnForStore(store)
	if err != nil {
		return nil, err
	}

	expectedB64 := base64.RawURLEncoding.EncodeToString(expectedChallenge)
	if subtle.ConstantTimeCompare([]byte(session.Challenge), []byte(expectedB64)) != 1 {
		return nil, ErrPayloadTampered
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionJSON)
	if err != nil {
		return nil, fmt.Errorf("parse webauthn assertion: %w", err)
	}
	if parsed.Response.CollectedClientData.Type != protocol.AssertCeremony {
		return nil, fmt.Errorf("unexpected webauthn ceremony type %q (expected %q)", parsed.Response.CollectedClientData.Type, protocol.AssertCeremony)
	}
	if subtle.ConstantTimeCompare([]byte(parsed.Response.CollectedClientData.Challenge), []byte(expectedB64)) != 1 {
		return nil, ErrPayloadTampered
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserPresent() {
		return nil, ErrUserNotPresent
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return nil, ErrUserNotVerified
	}

	session.UserVerification = protocol.VerificationRequired
	cred, err := wa.ValidateLogin(user, session, parsed)
	if err != nil {
		return nil, fmt.Errorf("verify assertion: %w", err)
	}

	label, err := store.UpdateCredentialSignCount(cred.ID, cred.Authenticator.SignCount, cred.Authenticator.CloneWarning)
	if err != nil {
		return nil, fmt.Errorf("update credential sign count: %w", err)
	}
	return &VerifiedAssertion{
		CredentialID:       cred.ID,
		CredentialIDPrefix: CredentialIDPrefix(cred.ID),
		DeviceLabel:        label,
		SignCount:          cred.Authenticator.SignCount,
	}, nil
}

// CreateEnrollToken generates a single-use enrollment token with the given TTL.
func (s *Service) CreateEnrollToken(ttl time.Duration) (EnrollToken, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	tok, err := RandomToken(24)
	if err != nil {
		return EnrollToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	et := &EnrollToken{
		Token:     tok,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	s.enrollTokens[tok] = et
	s.pruneLocked(now)
	return *et, nil
}

// ValidateEnrollToken checks whether a token is currently valid (unused and unexpired).
func (s *Service) ValidateEnrollToken(token string) (EnrollToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	et, ok := s.enrollTokens[token]
	if !ok || et.Used || !now.Before(et.ExpiresAt) {
		return EnrollToken{}, ErrInvalidEnrollToken
	}
	return *et, nil
}

// ActiveEnrollCount reports the number of unused, unexpired enrollment tokens.
func (s *Service) ActiveEnrollCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	s.pruneLocked(now)
	return len(s.enrollTokens)
}

// BeginEnrollment starts a WebAuthn registration ceremony for a valid enrollment token.
func (s *Service) BeginEnrollment(token, label string) (*protocol.CredentialCreation, error) {
	s.mu.Lock()
	now := s.now().UTC()
	et, ok := s.enrollTokens[token]
	if !ok || et.Used || !now.Before(et.ExpiresAt) {
		s.mu.Unlock()
		return nil, ErrInvalidEnrollToken
	}
	expiresAt := et.ExpiresAt
	s.mu.Unlock()

	user := s.store.User()
	exclusions := make([]protocol.CredentialDescriptor, 0, len(user.Credentials))
	for _, c := range user.Credentials {
		exclusions = append(exclusions, c.Descriptor())
	}

	creation, session, err := s.wa.BeginRegistration(
		user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclusions),
	)
	if err != nil {
		return nil, fmt.Errorf("begin registration: %w", err)
	}

	s.mu.Lock()
	s.regSessions[token] = &regSession{
		Session:   session,
		Label:     label,
		ExpiresAt: expiresAt,
	}
	s.mu.Unlock()
	return creation, nil
}

// FinishEnrollment verifies the WebAuthn attestation response and stores the new passkey.
func (s *Service) FinishEnrollment(token string, parsed *protocol.ParsedCredentialCreationData) (*StoredCredential, error) {
	s.mu.Lock()
	now := s.now().UTC()
	et, ok := s.enrollTokens[token]
	if !ok || et.Used || !now.Before(et.ExpiresAt) {
		s.mu.Unlock()
		return nil, ErrInvalidEnrollToken
	}
	rs, ok := s.regSessions[token]
	if !ok || !now.Before(rs.ExpiresAt) {
		s.mu.Unlock()
		return nil, ErrChallengeNotFound
	}
	// Consume registration session immediately to prevent replay.
	delete(s.regSessions, token)
	s.mu.Unlock()

	if !parsed.Response.AttestationObject.AuthData.Flags.HasUserVerified() {
		return nil, ErrUserNotVerified
	}

	user := s.store.User()
	cred, err := s.wa.CreateCredential(user, *rs.Session, parsed)
	if err != nil {
		return nil, fmt.Errorf("verify registration credential: %w", err)
	}

	// Atomically mark the enrollment token as used before persisting.
	s.mu.Lock()
	if et.Used {
		s.mu.Unlock()
		return nil, ErrInvalidEnrollToken
	}
	et.Used = true
	s.mu.Unlock()

	label := rs.Label
	if label == "" {
		label = "Phone Passkey"
	}
	if err := s.store.AddCredential(label, *cred); err != nil {
		return nil, fmt.Errorf("persist credential: %w", err)
	}
	return &StoredCredential{
		Label:      label,
		CreatedAt:  now,
		Credential: *cred,
	}, nil
}

// BeginApprovalAssertion issues a payload-bound WebAuthn assertion challenge for requestID.
// The challenge is SHA-256(requestID || "|" || canonicalPayload || "|" || random_nonce).
func (s *Service) BeginApprovalAssertion(requestID string, canonicalPayload []byte, ttl time.Duration) (*protocol.CredentialAssertion, error) {
	user := s.store.User()
	if len(user.Credentials) == 0 {
		return nil, ErrNoCredentials
	}
	if ttl <= 0 {
		ttl = 90 * time.Second
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	challenge := ComputeBoundChallenge(requestID, canonicalPayload, nonce)
	payloadSum := sha256.Sum256(canonicalPayload)
	payloadHex := hex.EncodeToString(payloadSum[:])

	assertion, session, err := s.wa.BeginLogin(
		user,
		webauthn.WithChallenge(challenge),
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return nil, fmt.Errorf("begin assertion: %w", err)
	}

	s.mu.Lock()
	now := s.now().UTC()
	s.assertSess[requestID] = &assertionSession{
		Session:        session,
		RequestID:      requestID,
		Nonce:          nonce,
		PayloadSHA256:  payloadHex,
		ChallengeBytes: challenge,
		ExpiresAt:      now.Add(ttl),
	}
	s.pruneLocked(now)
	s.mu.Unlock()
	return assertion, nil
}

// FinishApprovalAssertion verifies the WebAuthn assertion response and cryptographically
// checks that canonicalPayload has not changed since the challenge was issued.
func (s *Service) FinishApprovalAssertion(requestID string, canonicalPayload []byte, parsed *protocol.ParsedCredentialAssertionData) (*VerifiedAssertion, error) {
	s.mu.Lock()
	now := s.now().UTC()
	as, ok := s.assertSess[requestID]
	if !ok || !now.Before(as.ExpiresAt) {
		delete(s.assertSess, requestID)
		s.mu.Unlock()
		return nil, ErrChallengeNotFound
	}
	// Single-use challenge: delete immediately before verifying.
	delete(s.assertSess, requestID)
	s.mu.Unlock()

	// Verify payload immutability and cryptographic challenge binding.
	currentSum := sha256.Sum256(canonicalPayload)
	currentHex := hex.EncodeToString(currentSum[:])
	if subtle.ConstantTimeCompare([]byte(currentHex), []byte(as.PayloadSHA256)) != 1 {
		return nil, ErrPayloadTampered
	}
	expectedChallenge := ComputeBoundChallenge(requestID, canonicalPayload, as.Nonce)
	if subtle.ConstantTimeCompare(expectedChallenge, as.ChallengeBytes) != 1 {
		return nil, ErrPayloadTampered
	}

	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return nil, ErrUserNotVerified
	}

	user := s.store.User()
	cred, err := s.wa.ValidateLogin(user, *as.Session, parsed)
	if err != nil {
		return nil, fmt.Errorf("verify assertion: %w", err)
	}

	label, _ := s.store.UpdateCredentialSignCount(cred.ID, cred.Authenticator.SignCount, cred.Authenticator.CloneWarning)
	return &VerifiedAssertion{
		CredentialID:       cred.ID,
		CredentialIDPrefix: CredentialIDPrefix(cred.ID),
		DeviceLabel:        label,
		SignCount:          cred.Authenticator.SignCount,
	}, nil
}

func (s *Service) pruneLocked(now time.Time) {
	for tok, et := range s.enrollTokens {
		if et.Used || !now.Before(et.ExpiresAt) {
			delete(s.enrollTokens, tok)
			delete(s.regSessions, tok)
		}
	}
	for rid, as := range s.assertSess {
		if !now.Before(as.ExpiresAt) {
			delete(s.assertSess, rid)
		}
	}
}
