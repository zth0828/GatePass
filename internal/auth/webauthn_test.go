package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
)

// virtualAuthenticator simulates a real FIDO2/WebAuthn P-256 platform authenticator (e.g. Android fingerprint).
type virtualAuthenticator struct {
	rpID    string
	origin  string
	credID  []byte
	privKey *ecdsa.PrivateKey
	signCnt uint32
}

func newVirtualAuthenticator(t *testing.T, rpID, origin string) *virtualAuthenticator {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	return &virtualAuthenticator{
		rpID:    rpID,
		origin:  origin,
		credID:  credID,
		privKey: priv,
		signCnt: 1,
	}
}

// buildCOSEEC2P256 encodes a CBOR map {1: 2, 3: -7, -1: 1, -2: x(32), -3: y(32)}.
func (v *virtualAuthenticator) buildCOSEEC2P256() []byte {
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	v.privKey.PublicKey.X.FillBytes(xBytes)
	v.privKey.PublicKey.Y.FillBytes(yBytes)

	var b bytes.Buffer
	b.WriteByte(0xa5) // map(5)
	// 1: 2 (kty: EC2)
	b.Write([]byte{0x01, 0x02})
	// 3: -7 (alg: ES256 -> negative int 6 => 0x26)
	b.Write([]byte{0x03, 0x26})
	// -1: 1 (crv: P-256 -> negative int 0 => 0x20)
	b.Write([]byte{0x20, 0x01})
	// -2: bstr(32) x -> negative int 1 => 0x21, bstr len 32 => 0x58 0x20
	b.Write([]byte{0x21, 0x58, 0x20})
	b.Write(xBytes)
	// -3: bstr(32) y -> negative int 2 => 0x22, bstr len 32 => 0x58 0x20
	b.Write([]byte{0x22, 0x58, 0x20})
	b.Write(yBytes)
	return b.Bytes()
}

// buildAttestationObject builds a valid "none" CBOR attestation object.
func (v *virtualAuthenticator) buildAttestationObject(uv bool) []byte {
	rpHash := sha256.Sum256([]byte(v.rpID))
	var flags byte = 0x01 | 0x40 // UP | AT
	if uv {
		flags |= 0x04 // UV
	}

	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, v.signCnt)
	authData.Write(make([]byte, 16)) // AAGUID (zeros)
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(v.credID)))
	authData.Write(v.credID)
	authData.Write(v.buildCOSEEC2P256())
	ad := authData.Bytes()

	// CBOR map(3): {"fmt": "none", "attStmt": {}, "authData": ad}
	var obj bytes.Buffer
	obj.WriteByte(0xa3)
	// "fmt": "none"
	obj.WriteByte(0x63)
	obj.WriteString("fmt")
	obj.WriteByte(0x64)
	obj.WriteString("none")
	// "attStmt": {}
	obj.WriteByte(0x67)
	obj.WriteString("attStmt")
	obj.WriteByte(0xa0)
	// "authData": bstr
	obj.WriteByte(0x68)
	obj.WriteString("authData")
	if len(ad) < 256 {
		obj.WriteByte(0x58)
		obj.WriteByte(byte(len(ad)))
	} else {
		obj.WriteByte(0x59)
		_ = binary.Write(&obj, binary.BigEndian, uint16(len(ad)))
	}
	obj.Write(ad)
	return obj.Bytes()
}

func (v *virtualAuthenticator) makeRegistrationResponse(t *testing.T, challenge protocol.URLEncodedBase64, uv bool) *protocol.ParsedCredentialCreationData {
	t.Helper()
	clientData := map[string]any{
		"type":      "webauthn.create",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin":    v.origin,
	}
	cdJSON, _ := json.Marshal(clientData)
	attObj := v.buildAttestationObject(uv)

	payload := map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(v.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(v.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdJSON),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
		},
	}
	raw, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
	parsed, err := protocol.ParseCredentialCreationResponse(req)
	if err != nil {
		t.Fatalf("ParseCredentialCreationResponse: %v", err)
	}
	return parsed
}

func (v *virtualAuthenticator) makeAssertionResponse(t *testing.T, challenge protocol.URLEncodedBase64, uv bool) *protocol.ParsedCredentialAssertionData {
	t.Helper()
	v.signCnt++
	clientData := map[string]any{
		"type":      "webauthn.get",
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin":    v.origin,
	}
	cdJSON, _ := json.Marshal(clientData)
	cdHash := sha256.Sum256(cdJSON)

	rpHash := sha256.Sum256([]byte(v.rpID))
	var flags byte = 0x01 // UP
	if uv {
		flags |= 0x04 // UV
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

	payload := map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(v.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(v.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdJSON),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	}
	raw, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
	parsed, err := protocol.ParseCredentialRequestResponse(req)
	if err != nil {
		t.Fatalf("ParseCredentialRequestResponse: %v", err)
	}
	return parsed
}

func TestWebAuthnEnrollmentAndPayloadBoundAssertion(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	rpID := "example-host.example-tailnet.ts.net"
	origin := "https://example-host.example-tailnet.ts.net:8443"
	svc, err := NewService(Config{
		RPID:          rpID,
		RPDisplayName: "GatePass Test",
		RPOrigins:     []string{origin},
	}, store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	authDev := newVirtualAuthenticator(t, rpID, origin)

	// 1. Enrollment rejects UV=false
	tok, err := svc.CreateEnrollToken(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	creation, err := svc.BeginEnrollment(tok.Token, "My Android")
	if err != nil {
		t.Fatalf("BeginEnrollment: %v", err)
	}
	noUVResp := authDev.makeRegistrationResponse(t, creation.Response.Challenge, false)
	if _, err := svc.FinishEnrollment(tok.Token, noUVResp); !errors.Is(err, ErrUserNotVerified) {
		t.Fatalf("expected ErrUserNotVerified on registration without UV, got %v", err)
	}

	// 2. Enrollment succeeds with UV=true
	creation, err = svc.BeginEnrollment(tok.Token, "My Android")
	if err != nil {
		t.Fatalf("BeginEnrollment retry: %v", err)
	}
	validRegResp := authDev.makeRegistrationResponse(t, creation.Response.Challenge, true)
	stored, err := svc.FinishEnrollment(tok.Token, validRegResp)
	if err != nil {
		t.Fatalf("FinishEnrollment valid: %v", err)
	}
	if stored.Label != "My Android" || store.Count() != 1 {
		t.Fatalf("unexpected stored credential: %+v count=%d", stored, store.Count())
	}

	// Token is single-use
	if _, err := svc.BeginEnrollment(tok.Token, "Second"); !errors.Is(err, ErrInvalidEnrollToken) {
		t.Fatalf("expected single-use enroll token rejection, got %v", err)
	}

	// 3. Payload-bound approval assertion succeeds
	reqID := "req_0011223344556677"
	canonPayload := []byte(`{"request_id":"req_0011223344556677","action_id":"upgrade_flowgate","args":{"pkg":"/tmp/a.pkg"}}`)
	assertionOpts, err := svc.BeginApprovalAssertion(reqID, canonPayload, 90*time.Second)
	if err != nil {
		t.Fatalf("BeginApprovalAssertion: %v", err)
	}
	assertResp := authDev.makeAssertionResponse(t, assertionOpts.Response.Challenge, true)
	verified, err := svc.FinishApprovalAssertion(reqID, canonPayload, assertResp)
	if err != nil {
		t.Fatalf("FinishApprovalAssertion valid: %v", err)
	}
	if verified.DeviceLabel != "My Android" || len(verified.CredentialIDPrefix) != 8 {
		t.Fatalf("unexpected verified assertion: %+v", verified)
	}

	// Replay of same assertion must fail
	if _, err := svc.FinishApprovalAssertion(reqID, canonPayload, assertResp); !errors.Is(err, ErrChallengeNotFound) {
		t.Fatalf("expected replay rejection, got %v", err)
	}

	// 4. Tampered payload after challenge issuance MUST fail!
	assertionOpts2, err := svc.BeginApprovalAssertion(reqID, canonPayload, 90*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	assertResp2 := authDev.makeAssertionResponse(t, assertionOpts2.Response.Challenge, true)
	tamperedPayload := []byte(`{"request_id":"req_0011223344556677","action_id":"upgrade_flowgate","args":{"pkg":"/tmp/evil.pkg"}}`)
	if _, err := svc.FinishApprovalAssertion(reqID, tamperedPayload, assertResp2); !errors.Is(err, ErrPayloadTampered) {
		t.Fatalf("expected ErrPayloadTampered on payload swap, got %v", err)
	}

	// 5. Assertion without UV=true MUST fail!
	assertionOpts3, err := svc.BeginApprovalAssertion(reqID, canonPayload, 90*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	noUVAssert := authDev.makeAssertionResponse(t, assertionOpts3.Response.Challenge, false)
	if _, err := svc.FinishApprovalAssertion(reqID, canonPayload, noUVAssert); !errors.Is(err, ErrUserNotVerified) {
		t.Fatalf("expected ErrUserNotVerified on assertion without UV, got %v", err)
	}
}
