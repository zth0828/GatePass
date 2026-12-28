package helper

import (
	"encoding/json"
	"time"

	"github.com/zth0828/gatepass/internal/approval"
	"github.com/zth0828/gatepass/internal/artifact"
	"github.com/zth0828/gatepass/internal/config"
)

const (
	OpMintChallenge = "mint_challenge"
	OpExecuteSigned = "execute_signed"
)

// MintChallengeRequest is sent by `gatepass serve` to the privileged helper at Submit* time.
// NOTE: Client-supplied artifact hashes are NEVER accepted; the helper independently discovers
// and hashes all referenced files via artifact.DiscoverAndSnapshot.
type MintChallengeRequest struct {
	Op             string             `json:"op,omitempty"`
	RequestID      string             `json:"request_id"`
	Kind           string             `json:"kind"` // "action" | "adhoc" | "add_action" | "uac"
	ActionID       string             `json:"action_id,omitempty"`
	Args           map[string]string  `json:"args,omitempty"`
	Command        string             `json:"command,omitempty"`
	Argv           []string           `json:"argv,omitempty"`
	WorkingDir     string             `json:"working_dir,omitempty"`
	TimeoutSeconds int                `json:"timeout_seconds,omitempty"`
	ProposedAction *config.ActionSpec `json:"proposed_action,omitempty"`
	UACMode        string             `json:"uac_mode,omitempty"`
	UACX           *float64           `json:"uac_x,omitempty"`
	UACY           *float64           `json:"uac_y,omitempty"`
	InspectFiles   []string           `json:"inspect_files,omitempty"`
	Summary        string             `json:"summary"`
	Reason         string             `json:"reason"`
	TTLSeconds     int                `json:"ttl_seconds,omitempty"`
}

// MintChallengeResponse returns the helper-authoritative WebAuthn challenge, canonical payload,
// and artifact bindings minted inside the privileged trust boundary.
type MintChallengeResponse struct {
	OK                          bool                   `json:"ok"`
	Error                       string                 `json:"error,omitempty"`
	ChallengeID                 string                 `json:"challenge_id,omitempty"`
	ChallengeB64URL             string                 `json:"challenge_b64url,omitempty"`
	RPID                        string                 `json:"rp_id,omitempty"`
	AllowedCredentialIDs        []string               `json:"allowed_credential_ids,omitempty"`
	AllowedCredentialTransports map[string][]string    `json:"allowed_credential_transports,omitempty"`
	UserVerification            string                 `json:"user_verification,omitempty"`
	PayloadSHA256               string                 `json:"payload_sha256,omitempty"`
	CanonicalPayload            approval.ActionPayload `json:"canonical_payload"`
	Artifacts                   []artifact.Binding     `json:"artifacts,omitempty"`
	ExpiresAt                   time.Time              `json:"expires_at,omitempty"`
}

// ExecuteSignedRequest forwards ONLY the challenge_id and raw W3C WebAuthn assertion JSON
// to the privileged helper. No command, args, action_id, or artifacts are accepted from the caller.
type ExecuteSignedRequest struct {
	Op                string          `json:"op,omitempty"`
	ChallengeID       string          `json:"challenge_id"`
	WebAuthnAssertion json.RawMessage `json:"webauthn_assertion"`
}

// ExecuteSignedResponse reports the verified passkey identity and privileged execution outcome.
// OK is true whenever cryptographic WebAuthn verification succeeded (even if the approved
// command subsequently failed or aborted on TOCTOU tamper, which is captured in Result).
type ExecuteSignedResponse struct {
	OK                 bool                     `json:"ok"`
	Error              string                   `json:"error,omitempty"`
	CredentialIDPrefix string                   `json:"credential_id_prefix,omitempty"`
	ApprovedBy         string                   `json:"approved_by,omitempty"`
	Result             approval.ExecutionResult `json:"result"`
}
