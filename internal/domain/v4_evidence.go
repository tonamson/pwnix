package domain

import (
	"fmt"
	"strings"
	"time"

	"pwnix/internal/platform"
)

// Authorized target evidence domain model (V4 section 7 and section 12).
//
// SecretClassOperator values are always rejected; target evidence records only
// metadata, hashes, ciphertext references and custody state. Raw plaintext is
// never part of this struct or its persistence row.

type SecretClass string

const (
	SecretClassOperator       SecretClass = "operator"
	SecretClassTargetEvidence SecretClass = "target_evidence"
	SecretClassLabSeed        SecretClass = "lab_seed"
)

func (c SecretClass) Valid() bool {
	switch c {
	case SecretClassOperator, SecretClassTargetEvidence, SecretClassLabSeed:
		return true
	}
	return false
}

// V4 authorized target evidence kinds reuse the existing EvidenceKind string
// type so legacy finding evidence and target evidence cannot drift, but they
// use a separate closed V4 vocabulary: legacy EvidenceKind.Valid() keeps its
// original nine finding-evidence values only.
const (
	EvidenceKindPrivateKey     EvidenceKind = "private_key"
	EvidenceKindSeedPhrase     EvidenceKind = "seed_phrase"
	EvidenceKindKeystore       EvidenceKind = "keystore"
	EvidenceKindFlag           EvidenceKind = "flag"
	EvidenceKindDBDump         EvidenceKind = "db_dump"
	EvidenceKindSourceDump     EvidenceKind = "source_dump"
	EvidenceKindEnvDump        EvidenceKind = "env_dump"
	EvidenceKindSessionToken   EvidenceKind = "session_token"
	EvidenceKindAuthToken      EvidenceKind = "auth_token"
	EvidenceKindPrivateMessage EvidenceKind = "private_message"
	EvidenceKindUserData       EvidenceKind = "user_data"
	EvidenceKindCryptoBalance  EvidenceKind = "crypto_balance"
	EvidenceKindTxProof        EvidenceKind = "tx_proof"
	EvidenceKindReceipt        EvidenceKind = "receipt"
	EvidenceKindLedgerState    EvidenceKind = "ledger_state"
	EvidenceKindOther          EvidenceKind = "other"
)

// ValidTargetEvidenceKind reports whether k is one of the 16 authorized
// target evidence kinds from V4 spec sections 7.4/12.
func (k EvidenceKind) ValidTargetEvidenceKind() bool {
	switch k {
	case EvidenceKindPrivateKey, EvidenceKindSeedPhrase, EvidenceKindKeystore,
		EvidenceKindFlag, EvidenceKindDBDump, EvidenceKindSourceDump,
		EvidenceKindEnvDump, EvidenceKindSessionToken, EvidenceKindAuthToken,
		EvidenceKindPrivateMessage, EvidenceKindUserData, EvidenceKindCryptoBalance,
		EvidenceKindTxProof, EvidenceKindReceipt, EvidenceKindLedgerState,
		EvidenceKindOther:
		return true
	}
	return false
}

type CustodyStatus string

const (
	CustodyCaptured       CustodyStatus = "captured"
	CustodyVerified       CustodyStatus = "verified"
	CustodyReportIncluded CustodyStatus = "report_included"
	CustodyRetained       CustodyStatus = "retained"
	CustodyPurged         CustodyStatus = "purged"
)

func (s CustodyStatus) Valid() bool {
	switch s {
	case CustodyCaptured, CustodyVerified, CustodyReportIncluded,
		CustodyRetained, CustodyPurged:
		return true
	}
	return false
}

// CanTransitionTo enforces the linear custody chain captured -> verified ->
// report_included -> retained -> purged. Purged is terminal and cannot be
// reached directly from captured.
func (s CustodyStatus) CanTransitionTo(next CustodyStatus) bool {
	if !s.Valid() || !next.Valid() || s == next {
		return false
	}
	switch s {
	case CustodyCaptured:
		return next == CustodyVerified
	case CustodyVerified:
		return next == CustodyReportIncluded
	case CustodyReportIncluded:
		return next == CustodyRetained
	case CustodyRetained:
		return next == CustodyPurged
	default:
		return false
	}
}

type TargetEvidence struct {
	ID               string        `json:"id"`
	EngagementID     string        `json:"engagement_id"`
	RunID            string        `json:"run_id"`
	NodeID           string        `json:"node_id"`
	FindingID        string        `json:"finding_id"`
	ArtifactID       string        `json:"artifact_id"`
	SecretClass      SecretClass   `json:"secret_class"`
	Kind             EvidenceKind  `json:"kind"`
	Encoding         string        `json:"encoding"`
	PlaintextSHA256  string        `json:"plaintext_sha256"`
	CiphertextSHA256 string        `json:"ciphertext_sha256"`
	StorageRef       string        `json:"storage_ref"`
	KeyVersion       string        `json:"key_version"`
	SizeBytes        int64         `json:"size_bytes"`
	CaptureSource    string        `json:"capture_source"`
	Custody          CustodyStatus `json:"custody"`
	AccessPolicy     string        `json:"access_policy"`
	Exempt           bool          `json:"exempt"`
	RetentionUntil   time.Time     `json:"retention_until"`
	CreatedAt        time.Time     `json:"created_at"`
	UpdatedAt        time.Time     `json:"updated_at"`
}

func (e TargetEvidence) Validate() error {
	if err := v4ValidateOptionalID("target evidence id", e.ID); err != nil {
		return err
	}
	if !e.SecretClass.Valid() {
		return fmt.Errorf("unknown target evidence secret_class %q", e.SecretClass)
	}
	if e.SecretClass == SecretClassOperator {
		return platform.Errorf(platform.CodeOperatorSecretDetected, "operator secret class is never captured as target evidence")
	}
	if strings.TrimSpace(e.EngagementID) == "" {
		return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "target evidence requires an engagement binding")
	}
	if err := v4ValidateRequiredID("target evidence engagement_id", e.EngagementID); err != nil {
		return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "%s", err.Error())
	}
	if err := v4ValidateOptionalID("target evidence run_id", e.RunID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("target evidence node_id", e.NodeID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("target evidence finding_id", e.FindingID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("target evidence artifact_id", e.ArtifactID); err != nil {
		return err
	}
	if !e.Kind.ValidTargetEvidenceKind() {
		// Spec section 16 has no dedicated target_evidence_invalid_kind code;
		// target_evidence_missing is the stable canonical code for an
		// unsupported/absent target evidence kind.
		return platform.Errorf(platform.CodeTargetEvidenceMissing, "unsupported target evidence kind %q", e.Kind)
	}
	if err := v4ValidateRequiredText("target evidence encoding", e.Encoding, 64, false); err != nil {
		return err
	}
	if strings.TrimSpace(e.PlaintextSHA256) == "" {
		return platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence requires plaintext_sha256")
	}
	if err := v4ValidateSHA256Ref("target evidence plaintext_sha256", e.PlaintextSHA256); err != nil {
		return err
	}
	if strings.TrimSpace(e.CiphertextSHA256) == "" {
		return platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence requires ciphertext_sha256")
	}
	if err := v4ValidateSHA256Ref("target evidence ciphertext_sha256", e.CiphertextSHA256); err != nil {
		return err
	}
	if e.SizeBytes < 0 {
		return fmt.Errorf("target evidence size_bytes must be >= 0")
	}
	if err := v4ValidateText("target evidence storage_ref", e.StorageRef, v4MaxPathLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("target evidence key_version", e.KeyVersion, 128, false); err != nil {
		return err
	}
	if err := v4ValidateText("target evidence capture_source", e.CaptureSource, v4MaxTextLen, false); err != nil {
		return err
	}
	if !e.Custody.Valid() {
		return fmt.Errorf("unknown target evidence custody status %q", e.Custody)
	}
	if err := v4ValidateRequiredText("target evidence access_policy", e.AccessPolicy, 128, false); err != nil {
		return err
	}
	if e.SecretClass == SecretClassLabSeed {
		if e.Exempt {
			return fmt.Errorf("lab seed evidence is masked and cannot be exempt")
		}
		if e.AccessPolicy != "masked" {
			return fmt.Errorf("lab seed evidence access_policy must be masked")
		}
	}
	if e.Custody == CustodyPurged && (e.StorageRef != "" || e.KeyVersion != "") {
		return platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "purged target evidence must not retain storage_ref or key_version")
	}
	if err := v4ValidateUTC("target evidence retention_until", e.RetentionUntil); err != nil {
		return err
	}
	if err := v4ValidateUTC("target evidence created_at", e.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("target evidence updated_at", e.UpdatedAt)
}

// ValidateCustodyTransition reports whether this evidence row may move to the
// requested custody status. Invalid early purges return
// target_evidence_purge_refused.
func (e TargetEvidence) ValidateCustodyTransition(next CustodyStatus) error {
	if !next.Valid() {
		return fmt.Errorf("unknown target evidence custody status %q", next)
	}
	if e.Custody.CanTransitionTo(next) {
		return nil
	}
	if next == CustodyPurged {
		return platform.Errorf(platform.CodeTargetEvidencePurgeRefused, "custody transition %s -> %s is not allowed", e.Custody, next)
	}
	return fmt.Errorf("invalid target evidence custody transition %s -> %s", e.Custody, next)
}
