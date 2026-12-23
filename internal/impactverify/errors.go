// Package impactverify implements the evaluation-only claim/evidence verifier
// for the Autonomous Impact Maximization addendum (Task A5).
//
// The package never writes verified state and never transitions findings,
// chains or V5 crypto proofs. It evaluates a candidate claim against the
// existing canonical store/evidence/artifacts/verification contracts and
// returns a deterministic verdict that names the existing verification service
// to which any state transition is delegated.
//
// All exported sentinels are errors.Is-compatible. Errors and verdict reasons
// never include raw evidence bytes, operator secrets or foreign/unknown IDs.
package impactverify

import "errors"

// Claim-specific sentinel errors. Evidence failures reuse and wrap the actual
// internal/evidence sentinels (ErrEvidenceHashMismatch,
// ErrEvidenceScopeRequired, ErrEvidencePurged) so callers can use errors.Is
// against the canonical evidence package.
var (
	// ErrNotConfigured rejects evaluation when required dependencies are nil or
	// incompletely wired.
	ErrNotConfigured = errors.New("impactverify: verifier dependencies are not configured")
	// ErrInvalidContext rejects evaluation without a usable context.
	ErrInvalidContext = errors.New("impactverify: context is required")
	// ErrInvalidClaim rejects malformed, unknown-field or schema-invalid claims.
	ErrInvalidClaim = errors.New("impactverify: invalid claim")
	// ErrUnsupportedClaimKind rejects claims outside the closed claim vocabulary.
	ErrUnsupportedClaimKind = errors.New("impactverify: unsupported claim kind")
	// ErrClaimStatusNotCandidate rejects claims that attempt to assert any
	// status other than candidate.
	ErrClaimStatusNotCandidate = errors.New("impactverify: claim status must be candidate")
	// ErrMissingRequiredField rejects claims missing a required field.
	ErrMissingRequiredField = errors.New("impactverify: required claim field is missing")
	// ErrPromptInjection rejects claim content carrying untrusted delimiter or
	// prompt-injection control text.
	ErrPromptInjection = errors.New("impactverify: unsafe claim content rejected")
	// ErrOperatorSecretDetected rejects claims containing an operator secret.
	ErrOperatorSecretDetected = errors.New("impactverify: operator secret detected in claim")
	// ErrCrossEngagement rejects references to entities owned by another
	// engagement. It intentionally embeds no IDs or secrets.
	ErrCrossEngagement = errors.New("impactverify: cross-engagement reference rejected")
	// ErrEvidenceMissing rejects claims whose evidence reference does not exist.
	ErrEvidenceMissing = errors.New("impactverify: referenced evidence is missing")
	// ErrEvidenceExpired rejects claims whose referenced evidence passed its
	// retention window.
	ErrEvidenceExpired = errors.New("impactverify: referenced evidence has expired")
	// ErrEvidenceVerification is the generic fail-closed evidence verification
	// error for failures not covered by a canonical evidence sentinel.
	ErrEvidenceVerification = errors.New("impactverify: evidence verification failed")
	// ErrArtifactHashMismatch rejects a claim whose artifact hash does not match
	// the sealed evidence or stored artifact binding.
	ErrArtifactHashMismatch = errors.New("impactverify: artifact hash does not match evidence")
	// ErrFindingMissing rejects claims citing a missing finding.
	ErrFindingMissing = errors.New("impactverify: referenced finding is missing")
	// ErrChainMissing rejects claims citing a missing finding chain.
	ErrChainMissing = errors.New("impactverify: referenced chain is missing")
	// ErrToolResultMissing rejects claims citing a missing tool invocation or
	// tool result artifact.
	ErrToolResultMissing = errors.New("impactverify: referenced tool result is missing")
	// ErrToolResultMismatch rejects claim fields that contradict the actual tool
	// result artifact/schema.
	ErrToolResultMismatch = errors.New("impactverify: claim does not match tool result")
	// ErrForgedToolArtifact rejects artifacts that are tampered, unbound or not
	// legitimate untrusted tool output.
	ErrForgedToolArtifact = errors.New("impactverify: forged or tampered tool artifact rejected")
	// ErrCryptoProofRequired rejects crypto claims not backed by a stored V5
	// proof run record.
	ErrCryptoProofRequired = errors.New("impactverify: stored V5 verified proof is required")
	// ErrCryptoProofInvalid rejects stored V5 proof records that are not
	// verified by a trusted verifier mode or whose stored facts do not back the
	// claim.
	ErrCryptoProofInvalid = errors.New("impactverify: stored V5 proof record is not trusted")
)

// Stable deterministic verdict reason codes. They contain no user data.
const (
	ReasonInvalidClaim          = "invalid_claim"
	ReasonUnknownField          = "unknown_field"
	ReasonUnsupportedClaimKind  = "unsupported_claim_kind"
	ReasonClaimNotCandidate     = "claim_status_not_candidate"
	ReasonMissingRequiredField  = "missing_required_field"
	ReasonPromptInjection       = "prompt_injection_detected"
	ReasonOperatorSecret        = "operator_secret_detected"
	ReasonCrossEngagement       = "cross_engagement"
	ReasonEvidenceMissing       = "evidence_missing"
	ReasonEvidenceExpired       = "evidence_expired"
	ReasonEvidencePurged        = "evidence_purged"
	ReasonEvidenceScopeRequired = "evidence_scope_required"
	ReasonEvidenceHashMismatch  = "evidence_hash_mismatch"
	ReasonEvidenceInvalid       = "evidence_invalid"
	ReasonArtifactHashMismatch  = "artifact_hash_mismatch"
	ReasonFindingMissing        = "finding_missing"
	ReasonChainMissing          = "chain_missing"
	ReasonToolResultMissing     = "tool_result_missing"
	ReasonToolResultMismatch    = "tool_result_mismatch"
	ReasonForgedToolArtifact    = "forged_tool_artifact"
	ReasonCryptoProofRequired   = "crypto_proof_required"
	ReasonCryptoProofInvalid    = "crypto_proof_invalid"
)

func appendReasonUnique(reasons []string, reason string) []string {
	if reason == "" {
		return reasons
	}
	for _, existing := range reasons {
		if existing == reason {
			return reasons
		}
	}
	if reasons == nil {
		reasons = []string{}
	}
	return append(reasons, reason)
}
