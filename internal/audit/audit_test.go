package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLogRedactionAndHashChain(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "audit.jsonl")

	logger, err := NewLogger(logPath)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}

	code := 0
	if err := logger.Log(Entry{
		RequestID:          "req_1",
		ActionID:           "upgrade_flowgate",
		PayloadSHA256:      "abc123",
		Decision:           "approved",
		CredentialIDPrefix: "deadbeef1234567890",
		ExitCode:           &code,
		DurationMS:         42,
		Detail:             "Bearer supersecret123 password=my_pass token=tok_xyz ?t=viewsecret ghp_12345678901234567890123456",
	}); err != nil {
		t.Fatalf("Log 1: %v", err)
	}

	if err := logger.Log(Entry{
		RequestID:     "req_2",
		ActionID:      "uac_yes",
		PayloadSHA256: "def456",
		Decision:      "denied",
		Detail:        "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----",
	}); err != nil {
		t.Fatalf("Log 2: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	content := string(raw)
	for _, secret := range []string{"supersecret123", "my_pass", "tok_xyz", "viewsecret", "ghp_12345678901234567890123456", "MIIEvAIBADANBgkqhkiG9w0BAQEF"} {
		if strings.Contains(content, secret) {
			t.Fatalf("secret %q leaked into audit log: %s", secret, content)
		}
	}
	if !strings.Contains(content, "[REDACTED]") || !strings.Contains(content, "[REDACTED_PRIVATE_KEY]") {
		t.Fatalf("expected redaction markers in log: %s", content)
	}

	// Verify hash chain passes
	count, err := VerifyChain(logPath)
	if err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 entries, got %d", count)
	}

	// Re-open logger and append a 3rd entry to verify continuity
	logger2, err := NewLogger(logPath)
	if err != nil {
		t.Fatalf("NewLogger reopen: %v", err)
	}
	if err := logger2.Log(Entry{
		RequestID:     "req_3",
		ActionID:      "restart_service",
		PayloadSHA256: "789",
		Decision:      "completed",
	}); err != nil {
		t.Fatalf("Log 3: %v", err)
	}
	count, err = VerifyChain(logPath)
	if err != nil || count != 3 {
		t.Fatalf("VerifyChain after reopen: count=%d err=%v", count, err)
	}

	// Tamper with log and ensure VerifyChain detects it
	tampered := strings.Replace(content, `"approved"`, `"tampered"`, 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyChain(logPath); err == nil {
		t.Fatal("expected VerifyChain to reject tampered audit log")
	}
}
