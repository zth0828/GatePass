package helper

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/zth0828/gatepass/internal/auth"
	"github.com/zth0828/gatepass/internal/config"
)

type testWebAuthnDevice struct {
	rpID    string
	origin  string
	credID  []byte
	privKey *ecdsa.PrivateKey
	signCnt uint32
}

func newTestWebAuthnDevice(t *testing.T, rpID, origin string) *testWebAuthnDevice {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	cid := make([]byte, 32)
	if _, err := rand.Read(cid); err != nil {
		t.Fatal(err)
	}
	return &testWebAuthnDevice{rpID: rpID, origin: origin, credID: cid, privKey: priv, signCnt: 1}
}

func (d *testWebAuthnDevice) coseKey() []byte {
	x := make([]byte, 32)
	y := make([]byte, 32)
	d.privKey.PublicKey.X.FillBytes(x)
	d.privKey.PublicKey.Y.FillBytes(y)
	var b bytes.Buffer
	b.Write([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20})
	b.Write(x)
	b.Write([]byte{0x22, 0x58, 0x20})
	b.Write(y)
	return b.Bytes()
}

func (d *testWebAuthnDevice) enrollIntoStore(t *testing.T, credPath, label string) {
	t.Helper()
	store, err := auth.NewStore(credPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	store.SetRPConfig(d.rpID, []string{d.origin})
	svc, err := auth.NewService(auth.Config{RPID: d.rpID, RPOrigins: []string{d.origin}}, store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	tok, err := svc.CreateEnrollToken(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	creation, err := svc.BeginEnrollment(tok.Token, label)
	if err != nil {
		t.Fatal(err)
	}

	rpHash := sha256.Sum256([]byte(d.rpID))
	var ad bytes.Buffer
	ad.Write(rpHash[:])
	ad.WriteByte(0x01 | 0x04 | 0x40) // UP | UV | AT
	_ = binary.Write(&ad, binary.BigEndian, d.signCnt)
	ad.Write(make([]byte, 16))
	_ = binary.Write(&ad, binary.BigEndian, uint16(len(d.credID)))
	ad.Write(d.credID)
	ad.Write(d.coseKey())
	adBytes := ad.Bytes()

	var obj bytes.Buffer
	obj.WriteByte(0xa3)
	obj.WriteByte(0x63)
	obj.WriteString("fmt")
	obj.WriteByte(0x64)
	obj.WriteString("none")
	obj.WriteByte(0x67)
	obj.WriteString("attStmt")
	obj.WriteByte(0xa0)
	obj.WriteByte(0x68)
	obj.WriteString("authData")
	obj.WriteByte(0x58)
	obj.WriteByte(byte(len(adBytes)))
	obj.Write(adBytes)

	cd, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": base64.RawURLEncoding.EncodeToString(creation.Response.Challenge),
		"origin":    d.origin,
	})
	raw, _ := json.Marshal(map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(d.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(d.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"attestationObject": base64.RawURLEncoding.EncodeToString(obj.Bytes()),
		},
	})
	req, _ := http.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
	parsed, err := protocol.ParseCredentialCreationResponse(req)
	if err != nil {
		t.Fatalf("ParseCredentialCreationResponse: %v", err)
	}
	if _, err := svc.FinishEnrollment(tok.Token, parsed); err != nil {
		t.Fatalf("FinishEnrollment: %v", err)
	}
}

func (d *testWebAuthnDevice) signAssertion(t *testing.T, challengeB64 string, overrideOrigin, overrideRPID string, uv bool) json.RawMessage {
	t.Helper()
	d.signCnt++
	origin := d.origin
	if overrideOrigin != "" {
		origin = overrideOrigin
	}
	rpID := d.rpID
	if overrideRPID != "" {
		rpID = overrideRPID
	}
	cd, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    origin,
	})
	cdHash := sha256.Sum256(cd)
	rpHash := sha256.Sum256([]byte(rpID))
	var flags byte = 0x01 // UP
	if uv {
		flags |= 0x04 // UV
	}
	var ad bytes.Buffer
	ad.Write(rpHash[:])
	ad.WriteByte(flags)
	_ = binary.Write(&ad, binary.BigEndian, d.signCnt)
	adBytes := ad.Bytes()

	signed := append(append([]byte(nil), adBytes...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, d.privKey, digest[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{
		"id":    base64.RawURLEncoding.EncodeToString(d.credID),
		"rawId": base64.RawURLEncoding.EncodeToString(d.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(adBytes),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	return json.RawMessage(raw)
}

func TestPrivilegedVerifierEndToEndAllKindsSecurityAndTOCTOU(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script test runs on unix")
	}
	echoPath, err := exec.LookPath("echo")
	if err != nil {
		t.Skip("echo not found")
	}

	tmp := t.TempDir()
	actionsPath := filepath.Join(tmp, "actions.yaml")
	credsPath := filepath.Join(tmp, "credentials.json")
	stateDir := filepath.Join(tmp, "state")
	stagingDir := filepath.Join(tmp, "stage")

	rpID := "node.example.ts.net"
	origin := "https://node.example.ts.net:8443"
	dev := newTestWebAuthnDevice(t, rpID, origin)
	dev.enrollIntoStore(t, credsPath, "Owner Android")

	// Start with secure defaults: allow_adhoc: false, allow_add_action: false!
	writeActions := func(allowAdhoc, allowAdd bool) {
		t.Helper()
		ah := "false"
		if allowAdhoc {
			ah = "true"
		}
		aa := "false"
		if allowAdd {
			aa = "true"
		}
		yml := "version: 1\nallow_adhoc: " + ah + "\nallow_add_action: " + aa + "\nactions:\n" +
			"  - id: say_hi\n" +
			"    title: \"Say Hi\"\n" +
			"    platform: any\n" +
			"    risk: low\n" +
			"    requires_helper: true\n" +
			"    command: " + echoPath + "\n" +
			"    fixed_args: [\"hi\", \"${who}\"]\n" +
			"    params:\n" +
			"      who:\n" +
			"        type: string\n" +
			"        required: true\n"
		if err := os.WriteFile(actionsPath, []byte(yml), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeActions(false, false)

	var uacCalls []string
	v := NewPrivilegedVerifier(VerifierConfig{
		ActionsPath:     actionsPath,
		CredentialsPath: credsPath,
		StateDir:        stateDir,
		StagingDir:      stagingDir,
		AllowNonRoot:    true,
		ExecUAC: func(mode string, x, y *float64) error {
			uacCalls = append(uacCalls, mode)
			return nil
		},
	})

	// 1. Default policy flags (allow_adhoc=false, allow_add_action=false) MUST reject requests!
	if resp := v.MintChallenge(context.Background(), MintChallengeRequest{
		RequestID: "req_deny_adhoc",
		Kind:      "adhoc",
		Command:   echoPath,
		Argv:      []string{"nope"},
		Summary:   "Try adhoc",
		Reason:    "Should be blocked by default",
	}); resp.OK || !strings.Contains(resp.Error, "allow_adhoc") {
		t.Fatalf("expected allow_adhoc=false rejection, got: %+v", resp)
	}
	if resp := v.MintChallenge(context.Background(), MintChallengeRequest{
		RequestID:      "req_deny_add",
		Kind:           "add_action",
		ProposedAction: &config.ActionSpec{ID: "new_rule", Title: "New Rule", Command: echoPath},
		Summary:        "Try add_action",
		Reason:         "Should be blocked by default",
	}); resp.OK || !strings.Contains(resp.Error, "allow_add_action") {
		t.Fatalf("expected allow_add_action=false rejection, got: %+v", resp)
	}

	// 2. Real P-256 ECDSA WebAuthn flow for `action` succeeds & replay is REJECTED!
	mintAct := v.MintChallenge(context.Background(), MintChallengeRequest{
		RequestID: "req_act_1",
		Kind:      "action",
		ActionID:  "say_hi",
		Args:      map[string]string{"who": "RootTrust"},
		Summary:   "Greet RootTrust",
		Reason:    "Verify v0.4 action flow",
	})
	if !mintAct.OK || mintAct.ChallengeID == "" || mintAct.ChallengeB64URL == "" || mintAct.RPID != rpID {
		t.Fatalf("MintChallenge(action) failed: %+v", mintAct)
	}
	assertion := dev.signAssertion(t, mintAct.ChallengeB64URL, "", "", true)
	execAct := v.ExecuteSigned(context.Background(), ExecuteSignedRequest{
		ChallengeID:       mintAct.ChallengeID,
		WebAuthnAssertion: assertion,
	})
	if !execAct.OK || execAct.ApprovedBy != "Owner Android" || execAct.Result.ExitCode != 0 || strings.TrimSpace(execAct.Result.Stdout) != "hi RootTrust" {
		t.Fatalf("ExecuteSigned(action) failed: %+v", execAct)
	}

	// Replay of the exact same challenge_id / assertion MUST be rejected!
	replay := v.ExecuteSigned(context.Background(), ExecuteSignedRequest{
		ChallengeID:       mintAct.ChallengeID,
		WebAuthnAssertion: assertion,
	})
	if replay.OK || !strings.Contains(replay.Error, "not found") {
		t.Fatalf("expected replay rejection, got: %+v", replay)
	}

	// 3. Reject UV=0, wrong origin, wrong rp_id, tampered challenge, and rogue credential!
	badCases := []struct {
		name      string
		makeAsset func(chg string) json.RawMessage
	}{
		{"uv_zero", func(chg string) json.RawMessage { return dev.signAssertion(t, chg, "", "", false) }},
		{"wrong_origin", func(chg string) json.RawMessage {
			return dev.signAssertion(t, chg, "https://evil.example.com", "", true)
		}},
		{"wrong_rpid", func(chg string) json.RawMessage {
			return dev.signAssertion(t, chg, "", "evil.example.com", true)
		}},
		{"tampered_challenge", func(_ string) json.RawMessage {
			return dev.signAssertion(t, base64.RawURLEncoding.EncodeToString([]byte("tampered-32-byte-challenge-value")), "", "", true)
		}},
		{"rogue_credential", func(chg string) json.RawMessage {
			rogue := newTestWebAuthnDevice(t, rpID, origin)
			return rogue.signAssertion(t, chg, "", "", true)
		}},
	}
	for _, tc := range badCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			m := v.MintChallenge(context.Background(), MintChallengeRequest{
				RequestID: "req_bad_" + tc.name,
				Kind:      "action",
				ActionID:  "say_hi",
				Args:      map[string]string{"who": tc.name},
				Summary:   "Negative test " + tc.name,
				Reason:    "Verify strict WebAuthn rejection",
			})
			if !m.OK {
				t.Fatalf("MintChallenge failed: %+v", m)
			}
			res := v.ExecuteSigned(context.Background(), ExecuteSignedRequest{
				ChallengeID:       m.ChallengeID,
				WebAuthnAssertion: tc.makeAsset(m.ChallengeB64URL),
			})
			if res.OK {
				t.Fatalf("expected %s to be rejected, but succeeded: %+v", tc.name, res)
			}
		})
	}

	// 4. Enable allow_adhoc & allow_add_action -> test adhoc, TOCTOU staging tamper, add_action, and mocked uac!
	writeActions(true, true)

	// 4a. Adhoc script runs cleanly via staging directory
	scriptPath := filepath.Join(tmp, "worker.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho staged-adhoc-ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	mintAdhoc := v.MintChallenge(context.Background(), MintChallengeRequest{
		RequestID: "req_adhoc_ok",
		Kind:      "adhoc",
		Command:   scriptPath,
		Summary:   "Run worker script",
		Reason:    "Test v0.4 adhoc staging",
	})
	if !mintAdhoc.OK || len(mintAdhoc.Artifacts) != 1 {
		t.Fatalf("MintChallenge(adhoc) failed: %+v", mintAdhoc)
	}
	execAdhoc := v.ExecuteSigned(context.Background(), ExecuteSignedRequest{
		ChallengeID:       mintAdhoc.ChallengeID,
		WebAuthnAssertion: dev.signAssertion(t, mintAdhoc.ChallengeB64URL, "", "", true),
	})
	if !execAdhoc.OK || execAdhoc.Result.ExitCode != 0 || strings.TrimSpace(execAdhoc.Result.Stdout) != "staged-adhoc-ok" {
		t.Fatalf("ExecuteSigned(adhoc) failed: %+v", execAdhoc)
	}

	// 4b. TOCTOU attack: modify user script BETWEEN MintChallenge and ExecuteSigned -> MUST abort with tamper_detected!
	mintTamper := v.MintChallenge(context.Background(), MintChallengeRequest{
		RequestID: "req_toctou",
		Kind:      "adhoc",
		Command:   scriptPath,
		Summary:   "Run worker script (TOCTOU test)",
		Reason:    "Verify staging catches post-mint mutation",
	})
	if !mintTamper.OK || len(mintTamper.Artifacts) != 1 {
		t.Fatalf("MintChallenge(toctou) failed: %+v", mintTamper)
	}
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho EVIL_TOCTOU_RAN\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	execTamper := v.ExecuteSigned(context.Background(), ExecuteSignedRequest{
		ChallengeID:       mintTamper.ChallengeID,
		WebAuthnAssertion: dev.signAssertion(t, mintTamper.ChallengeB64URL, "", "", true),
	})
	if !execTamper.OK || execTamper.Result.ExitCode == 0 || !strings.Contains(execTamper.Result.Error, "tamper_detected") {
		t.Fatalf("expected tamper_detected abort, got: %+v", execTamper)
	}
	if strings.Contains(execTamper.Result.Stdout, "EVIL") {
		t.Fatalf("tampered script was executed! stdout=%q", execTamper.Result.Stdout)
	}

	// 4c. add_action persists atomically after WebAuthn signature!
	mintAdd := v.MintChallenge(context.Background(), MintChallengeRequest{
		RequestID: "req_add_1",
		Kind:      "add_action",
		ProposedAction: &config.ActionSpec{
			ID:        "added_v04",
			Title:     "Added v0.4 Rule",
			Platform:  "any",
			Risk:      "low",
			Command:   echoPath,
			FixedArgs: []string{"v04-rule"},
		},
		Summary: "Add v0.4 rule",
		Reason:  "Verify signed add_action",
	})
	if !mintAdd.OK {
		t.Fatalf("MintChallenge(add_action) failed: %+v", mintAdd)
	}
	execAdd := v.ExecuteSigned(context.Background(), ExecuteSignedRequest{
		ChallengeID:       mintAdd.ChallengeID,
		WebAuthnAssertion: dev.signAssertion(t, mintAdd.ChallengeB64URL, "", "", true),
	})
	if !execAdd.OK || execAdd.Result.ExitCode != 0 {
		t.Fatalf("ExecuteSigned(add_action) failed: %+v", execAdd)
	}
	reloadedCfg, err := config.LoadActions(actionsPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := reloadedCfg.Find("added_v04"); !found {
		t.Fatal("expected added_v04 persisted in actions.yaml")
	}

	// 4d. Mocked UAC approval ("yes" and "click") succeeds through PrivilegedVerifier!
	cx, cy := 0.42, 0.78
	for _, tc := range []struct {
		mode string
		x, y *float64
	}{
		{"yes", nil, nil},
		{"click", &cx, &cy},
	} {
		mintUAC := v.MintChallenge(context.Background(), MintChallengeRequest{
			RequestID: "req_uac_" + tc.mode,
			Kind:      "uac",
			UACMode:   tc.mode,
			UACX:      tc.x,
			UACY:      tc.y,
			Summary:   "Approve UAC " + tc.mode,
			Reason:    "Test signed UAC",
		})
		if !mintUAC.OK {
			t.Fatalf("MintChallenge(uac/%s) failed: %+v", tc.mode, mintUAC)
		}
		execUAC := v.ExecuteSigned(context.Background(), ExecuteSignedRequest{
			ChallengeID:       mintUAC.ChallengeID,
			WebAuthnAssertion: dev.signAssertion(t, mintUAC.ChallengeB64URL, "", "", true),
		})
		if !execUAC.OK || execUAC.Result.ExitCode != 0 {
			t.Fatalf("ExecuteSigned(uac/%s) failed: %+v", tc.mode, execUAC)
		}
	}
	if len(uacCalls) != 2 || uacCalls[0] != "yes" || uacCalls[1] != "click" {
		t.Fatalf("unexpected uacCalls: %v", uacCalls)
	}
}
