package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

func TestChallengeStoreAtomicSingleUseTTLAndCapacity(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	cs, err := NewChallengeStore(stateDir)
	if err != nil {
		t.Fatalf("NewChallengeStore: %v", err)
	}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	cs.SetClock(func() time.Time { return now })

	// 1. TTL bounds (< 30s or > 300s) must be rejected.
	if err := cs.Put(PendingChallenge{
		ChallengeID: "chg_too_short",
		CreatedAt:   now,
		ExpiresAt:   now.Add(10 * time.Second),
	}); !errors.Is(err, ErrInvalidTTL) {
		t.Fatalf("expected ErrInvalidTTL for 10s ttl, got: %v", err)
	}
	if err := cs.Put(PendingChallenge{
		ChallengeID: "chg_too_long",
		CreatedAt:   now,
		ExpiresAt:   now.Add(301 * time.Second),
	}); !errors.Is(err, ErrInvalidTTL) {
		t.Fatalf("expected ErrInvalidTTL for 301s ttl, got: %v", err)
	}

	// 2. Concurrent Consume race: only ONE goroutine may consume a challenge_id.
	if err := cs.Put(PendingChallenge{
		ChallengeID:   "chg_race_1",
		RequestID:     "req_1",
		PayloadSHA256: "abc",
		CreatedAt:     now,
		ExpiresAt:     now.Add(90 * time.Second),
	}); err != nil {
		t.Fatalf("Put chg_race_1: %v", err)
	}

	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, err := cs.Consume("chg_race_1"); err == nil && got != nil {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent Consume winner, got %d", winners.Load())
	}

	// Replay after Consume must fail.
	if _, err := cs.Consume("chg_race_1"); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("expected ErrChallengeNotFound on replay, got: %v", err)
	}

	// 3. Enforce MaxPendingChallenges = 32 and prune expired entries automatically.
	for i := 0; i < MaxPendingChallenges; i++ {
		if err := cs.Put(PendingChallenge{
			ChallengeID: fmt.Sprintf("chg_%02d", i),
			RequestID:   fmt.Sprintf("req_%02d", i),
			CreatedAt:   now,
			ExpiresAt:   now.Add(60 * time.Second),
		}); err != nil {
			t.Fatalf("Put #%d failed: %v", i, err)
		}
	}
	if err := cs.Put(PendingChallenge{
		ChallengeID: "chg_overflow",
		RequestID:   "req_overflow",
		CreatedAt:   now,
		ExpiresAt:   now.Add(60 * time.Second),
	}); !errors.Is(err, ErrTooManyChallenges) {
		t.Fatalf("expected ErrTooManyChallenges on 33rd entry, got: %v", err)
	}

	// Advance clock past 60s -> expired entries pruned automatically, new Put succeeds!
	now = now.Add(65 * time.Second)
	if _, err := cs.Consume("chg_00"); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("expected expired challenge rejection, got: %v", err)
	}
	if err := cs.Put(PendingChallenge{
		ChallengeID: "chg_after_prune",
		RequestID:   "req_after_prune",
		CreatedAt:   now,
		ExpiresAt:   now.Add(90 * time.Second),
	}); err != nil {
		t.Fatalf("expected Put after expiry prune to succeed, got: %v", err)
	}
	cnt, err := cs.Count()
	if err != nil || cnt != 1 {
		t.Fatalf("expected count=1 after prune, got cnt=%d err=%v", cnt, err)
	}
}

func makeRawAssertionJSON(t *testing.T, v *virtualAuthenticator, challenge []byte, typ, origin, rpID string, up, uv bool) []byte {
	t.Helper()
	v.signCnt++
	clientData := map[string]any{
		"type":      typ,
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin":    origin,
	}
	cdJSON, _ := json.Marshal(clientData)
	cdHash := sha256.Sum256(cdJSON)

	rpHash := sha256.Sum256([]byte(rpID))
	var flags byte
	if up {
		flags |= 0x01
	}
	if uv {
		flags |= 0x04
	}
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, v.signCnt)
	ad := authData.Bytes()

	signedData := append(append([]byte(nil), ad...), cdHash[:]...)
	digest := sha256.Sum256(signedData)
	sig, err := ecdsa.SignASN1(rand.Reader, v.privKey, digest[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}

	raw, _ := json.Marshal(map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(v.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(v.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdJSON),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	return raw
}

func TestVerifyAssertionBytesStrictChecks(t *testing.T) {
	rpID := "node.example.ts.net"
	origin := "https://node.example.ts.net:8443"
	credPath := filepath.Join(t.TempDir(), "credentials.json")

	store, err := NewStore(credPath)
	if err != nil {
		t.Fatal(err)
	}
	store.SetRPConfig(rpID, []string{origin})

	svc, err := NewService(Config{RPID: rpID, RPOrigins: []string{origin}}, store)
	if err != nil {
		t.Fatal(err)
	}
	dev := newVirtualAuthenticator(t, rpID, origin)
	tok, err := svc.CreateEnrollToken(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	creation, err := svc.BeginEnrollment(tok.Token, "Owner Phone")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishEnrollment(tok.Token, dev.makeRegistrationResponse(t, creation.Response.Challenge, true)); err != nil {
		t.Fatalf("FinishEnrollment: %v", err)
	}

	// Reload from disk to verify v2 schema persistence of rp_id & rp_origins.
	reloaded, err := NewStore(credPath)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.RPID() != rpID || len(reloaded.RPOrigins()) != 1 || reloaded.RPOrigins()[0] != origin {
		t.Fatalf("expected persisted v2 rp config, got rp_id=%q origins=%v", reloaded.RPID(), reloaded.RPOrigins())
	}

	wa, err := NewWebAuthnForStore(reloaded)
	if err != nil {
		t.Fatal(err)
	}
	challenge := ComputePrivilegedBoundChallenge("req_1", "chg_1", "deadbeef", []byte("nonce123"))
	_, session, err := wa.BeginLogin(reloaded.User(), webauthn.WithChallenge(challenge), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		t.Fatal(err)
	}

	// Reject UV=0
	noUV := makeRawAssertionJSON(t, dev, challenge, "webauthn.get", origin, rpID, true, false)
	if _, err := VerifyAssertionBytes(reloaded, *session, challenge, noUV); !errors.Is(err, ErrUserNotVerified) {
		t.Fatalf("expected ErrUserNotVerified, got %v", err)
	}

	// Reject UP=0
	noUP := makeRawAssertionJSON(t, dev, challenge, "webauthn.get", origin, rpID, false, true)
	if _, err := VerifyAssertionBytes(reloaded, *session, challenge, noUP); !errors.Is(err, ErrUserNotPresent) {
		t.Fatalf("expected ErrUserNotPresent, got %v", err)
	}

	// Reject wrong origin
	wrongOrigin := makeRawAssertionJSON(t, dev, challenge, "webauthn.get", "https://evil.example.com", rpID, true, true)
	if _, err := VerifyAssertionBytes(reloaded, *session, challenge, wrongOrigin); err == nil {
		t.Fatal("expected rejection for wrong origin")
	}

	// Reject wrong rp_id
	wrongRP := makeRawAssertionJSON(t, dev, challenge, "webauthn.get", origin, "evil.example.com", true, true)
	if _, err := VerifyAssertionBytes(reloaded, *session, challenge, wrongRP); err == nil {
		t.Fatal("expected rejection for wrong rp_id")
	}

	// Reject tampered challenge
	badChg := makeRawAssertionJSON(t, dev, []byte("wrong-challenge"), "webauthn.get", origin, rpID, true, true)
	if _, err := VerifyAssertionBytes(reloaded, *session, challenge, badChg); !errors.Is(err, ErrPayloadTampered) {
		t.Fatalf("expected ErrPayloadTampered for wrong challenge, got %v", err)
	}

	// Reject unknown credential
	rogueDev := newVirtualAuthenticator(t, rpID, origin)
	rogueAssert := makeRawAssertionJSON(t, rogueDev, challenge, "webauthn.get", origin, rpID, true, true)
	if _, err := VerifyAssertionBytes(reloaded, *session, challenge, rogueAssert); err == nil {
		t.Fatal("expected rejection for unenrolled credential")
	}

	// Valid assertion succeeds and updates SignCount + LastUsedAt atomically.
	validAssert := makeRawAssertionJSON(t, dev, challenge, "webauthn.get", origin, rpID, true, true)
	verified, err := VerifyAssertionBytes(reloaded, *session, challenge, validAssert)
	if err != nil {
		t.Fatalf("VerifyAssertionBytes valid failed: %v", err)
	}
	if verified.DeviceLabel != "Owner Phone" || verified.SignCount == 0 {
		t.Fatalf("unexpected verified assertion: %+v", verified)
	}
	reloaded2, err := NewStore(credPath)
	if err != nil {
		t.Fatal(err)
	}
	creds := reloaded2.List()
	if len(creds) != 1 || creds[0].LastUsedAt == nil || creds[0].Credential.Authenticator.SignCount != verified.SignCount {
		t.Fatalf("expected signCount & lastUsedAt persisted on disk, got: %+v", creds)
	}
}
