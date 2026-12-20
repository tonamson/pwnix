package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/platform"
)

// V5 authorized target evidence vocabulary and additive capture/exemption/
// custody model.
//
// V4 already defines SecretClass, EvidenceKind, TargetEvidence and the closed
// 16-kind ValidTargetEvidenceKind vocabulary in v4_evidence.go, and
// EvidenceAccessLog/EvidenceAccessAction in v4_platform.go. This file never
// redeclares those types; it adds the V5 canonical kind sub-vocabulary and
// mapping helpers, the capture/exemption/custody structs, and custody hash
// helpers. Raw key material and raw evidence bytes are never fields on these
// structs: only hashes, sealed artifact references and masked previews.

const (
	// V5 canonical evidence kinds additions. Existing V4 constants cover
	// private_key, keystore, flag, session_token, db_dump, source_dump,
	// env_dump, tx_proof and other; V5 adds the crypto-specific names and maps
	// V4 synonyms (seed_phrase -> mnemonic, auth_token -> credential,
	// private_message -> message, crypto_balance -> wallet_balance).
	EvidenceKindMnemonic      EvidenceKind = "mnemonic"
	EvidenceKindWIF           EvidenceKind = "wif"
	EvidenceKindSolanaKeypair EvidenceKind = "solana_keypair"
	EvidenceKindCredential    EvidenceKind = "credential"
	EvidenceKindMessage       EvidenceKind = "message"
	EvidenceKindWalletBalance EvidenceKind = "wallet_balance"
)

// ValidCryptoEvidenceKind reports whether k is one of the V5 canonical
// evidence kinds (spec section 11.1).
func (k EvidenceKind) ValidCryptoEvidenceKind() bool {
	switch k {
	case EvidenceKindPrivateKey, EvidenceKindMnemonic, EvidenceKindKeystore,
		EvidenceKindWIF, EvidenceKindSolanaKeypair, EvidenceKindFlag,
		EvidenceKindCredential, EvidenceKindSessionToken, EvidenceKindDBDump,
		EvidenceKindSourceDump, EvidenceKindEnvDump, EvidenceKindMessage,
		EvidenceKindWalletBalance, EvidenceKindTxProof, EvidenceKindOther:
		return true
	}
	return false
}

// ValidCryptoEvidenceKind is the package-level form of the V5 kind check.
func ValidCryptoEvidenceKind(k EvidenceKind) bool {
	return k.ValidCryptoEvidenceKind()
}

// CanonicalCryptoEvidenceKind maps V4 target evidence kinds onto the V5
// canonical vocabulary. Unknown values are returned unchanged so validation
// still rejects them.
func CanonicalCryptoEvidenceKind(k EvidenceKind) EvidenceKind {
	switch k {
	case EvidenceKindSeedPhrase:
		return EvidenceKindMnemonic
	case EvidenceKindAuthToken:
		return EvidenceKindCredential
	case EvidenceKindPrivateMessage:
		return EvidenceKindMessage
	case EvidenceKindCryptoBalance:
		return EvidenceKindWalletBalance
	case EvidenceKindUserData, EvidenceKindReceipt, EvidenceKindLedgerState:
		return EvidenceKindOther
	default:
		return k
	}
}

// TargetEvidenceKindForCrypto maps a V5 canonical kind onto the closed V4
// target_evidence.kind CHECK vocabulary. The canonical V5 kind is preserved in
// target_evidence.v5_kind.
func TargetEvidenceKindForCrypto(k EvidenceKind) EvidenceKind {
	k = CanonicalCryptoEvidenceKind(k)
	switch k {
	case EvidenceKindMnemonic:
		return EvidenceKindSeedPhrase
	case EvidenceKindWIF, EvidenceKindSolanaKeypair:
		return EvidenceKindPrivateKey
	case EvidenceKindCredential:
		return EvidenceKindAuthToken
	case EvidenceKindMessage:
		return EvidenceKindPrivateMessage
	case EvidenceKindWalletBalance:
		return EvidenceKindCryptoBalance
	default:
		return k
	}
}

// CryptoEvidenceKindForTarget maps a stored V4 target_evidence.kind value onto
// the V5 canonical vocabulary.
func CryptoEvidenceKindForTarget(k EvidenceKind) EvidenceKind {
	return CanonicalCryptoEvidenceKind(k)
}

var (
	v5EvidenceFormatPattern      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	v5EvidenceFingerprintPattern = regexp.MustCompile(`^([0-9a-f]{32}|[0-9a-f]{64}|sha256:[0-9a-f]{64})$`)
)

// LabSeedPromotionProvenanceKey is the provenance_json marker required when a
// capture is promoted from lab_seed to target_evidence while keeping
// origin_class=lab_seed. It may also use "promoted_from":"lab_seed".
const LabSeedPromotionProvenanceKey = "promoted_from_lab_seed"

// allowedEvidenceFormats is the closed kind→format vocabulary. Key-material
// kinds require their concrete spec §7.1 key formats; generic_secret is only
// accepted for explicit non-key kinds that do not name a concrete detector
// format. Unknown/pattern-valid strings (for example kind=flag format=text)
// are rejected.
var allowedEvidenceFormats = map[EvidenceKind]map[string]bool{
	EvidenceKindPrivateKey: {
		string(KeyFormatEVMPrivateKey): true,
		string(KeyFormatBIP32XPRV):     true,
	},
	EvidenceKindMnemonic: {
		string(KeyFormatBIP39Mnemonic): true,
	},
	EvidenceKindKeystore: {
		string(KeyFormatEVMKeystore):      true,
		string(KeyFormatBitcoinWalletDat): true,
	},
	EvidenceKindWIF: {
		string(KeyFormatBitcoinWIF): true,
	},
	EvidenceKindSolanaKeypair: {
		string(KeyFormatSolanaKeypair): true,
	},
	EvidenceKindFlag: {
		string(KeyFormatCTFFlag):     true,
		string(KeyFormatProductFlag): true,
	},
	EvidenceKindCredential: {
		string(KeyFormatGenericSecret): true,
		"credential":                   true,
	},
	EvidenceKindSessionToken: {
		string(KeyFormatGenericSecret): true,
		"session_token":                true,
	},
	EvidenceKindDBDump: {
		"db_dump":  true,
		"sql_dump": true,
		"sqlite":   true,
	},
	EvidenceKindSourceDump: {
		"source_dump":    true,
		"source_archive": true,
		"archive":        true,
	},
	EvidenceKindEnvDump: {
		"env_dump":                     true,
		"dotenv":                       true,
		string(KeyFormatGenericSecret): true,
	},
	EvidenceKindMessage: {
		"message": true,
		"text":    true,
		"json":    true,
	},
	EvidenceKindWalletBalance: {
		"wallet_balance": true,
		"json":           true,
		"decimal":        true,
	},
	EvidenceKindTxProof: {
		"tx_proof": true,
		"tx_hash":  true,
		"receipt":  true,
		"raw_tx":   true,
		"json":     true,
	},
	EvidenceKindOther: {
		string(KeyFormatGenericSecret): true,
		"other":                        true,
		"text":                         true,
		"json":                         true,
		"binary":                       true,
	},
}

func validateEvidenceCaptureFormat(kind EvidenceKind, format string) error {
	if strings.TrimSpace(format) == "" {
		return fmt.Errorf("evidence capture format is required")
	}
	if len(format) > 64 || !v5EvidenceFormatPattern.MatchString(format) {
		return fmt.Errorf("evidence capture format %q is invalid", format)
	}
	canonical := CanonicalCryptoEvidenceKind(kind)
	allowed, ok := allowedEvidenceFormats[canonical]
	if !ok || !allowed[format] {
		return fmt.Errorf("evidence kind %q is inconsistent with format %q", canonical, format)
	}
	return nil
}

func validateEvidenceFingerprint(fp string) error {
	if fp == "" {
		return nil
	}
	if len(fp) > 128 || !v5EvidenceFingerprintPattern.MatchString(fp) {
		return fmt.Errorf("evidence key_fingerprint must be 32 or 64 lowercase hex characters")
	}
	return nil
}

func hasLabSeedPromotionMarker(provenanceJSON string) bool {
	trimmed := strings.TrimSpace(provenanceJSON)
	if trimmed == "" {
		return false
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return false
	}
	if v, ok := obj[LabSeedPromotionProvenanceKey]; ok {
		switch tv := v.(type) {
		case bool:
			if tv {
				return true
			}
		case string:
			if strings.TrimSpace(tv) != "" {
				return true
			}
		}
	}
	if v, ok := obj["promoted_from"]; ok {
		if s, ok := v.(string); ok && s == "lab_seed" {
			return true
		}
	}
	return false
}

// EvidenceCapture is the V5 logical evidence_captures record. Physically it is
// stored in the canonical V4 target_evidence table extended with additive V5
// metadata columns. No raw bytes/key material fields exist here.
type EvidenceCapture struct {
	ID               string        `json:"id"`
	EngagementID     string        `json:"engagement_id"`
	RunID            string        `json:"run_id"`
	NodeID           string        `json:"node_id"`
	FindingID        string        `json:"finding_id"`
	LabID            string        `json:"lab_id"`
	OperationID      string        `json:"operation_id"`
	Class            SecretClass   `json:"class"`
	OriginClass      SecretClass   `json:"origin_class"`
	Kind             EvidenceKind  `json:"kind"`
	Format           string        `json:"format"`
	Chain            Chain         `json:"chain"`
	Address          string        `json:"address"`
	Source           string        `json:"source"`
	SourceRef        string        `json:"source_ref"`
	ArtifactID       string        `json:"artifact_id"`
	MediaType        string        `json:"media_type"`
	Encoding         string        `json:"encoding"`
	StorageRef       string        `json:"storage_ref"`
	KeyVersion       string        `json:"key_version"`
	PlaintextSHA256  string        `json:"plaintext_sha256"`
	CiphertextSHA256 string        `json:"ciphertext_sha256"`
	SizeBytes        int64         `json:"size_bytes"`
	MaskedPreview    string        `json:"masked_preview"`
	KeyFingerprint   string        `json:"key_fingerprint"`
	VaultRef         string        `json:"vault_ref"`
	RawReadable      bool          `json:"raw_readable"`
	ProvenanceJSON   string        `json:"provenance_json"`
	Custody          CustodyStatus `json:"custody"`
	AccessPolicy     string        `json:"access_policy"`
	Exempt           bool          `json:"exempt"`
	RetentionUntil   time.Time     `json:"retention_until"`
	CapturedBy       string        `json:"captured_by"`
	CapturedAt       time.Time     `json:"captured_at"`
	PurgedAt         time.Time     `json:"purged_at"`
	CreatedAt        time.Time     `json:"created_at"`
	UpdatedAt        time.Time     `json:"updated_at"`
}

// IsPromotedLabSeed reports whether this capture is target evidence promoted
// from a lab seed origin.
func (c EvidenceCapture) IsPromotedLabSeed() bool {
	return c.Class == SecretClassTargetEvidence && c.OriginClass == SecretClassLabSeed
}

// Validate fail-closed validates a V5 evidence capture record.
func (c EvidenceCapture) Validate() error {
	if err := v4ValidateRequiredID("evidence capture id", c.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("evidence capture engagement_id", c.EngagementID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("evidence capture run_id", c.RunID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("evidence capture node_id", c.NodeID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("evidence capture finding_id", c.FindingID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("evidence capture lab_id", c.LabID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("evidence capture operation_id", c.OperationID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("evidence capture artifact_id", c.ArtifactID); err != nil {
		return err
	}
	if c.Class == SecretClassOperator || c.OriginClass == SecretClassOperator {
		return fmt.Errorf("operator-class values are never captured as evidence")
	}
	if !c.Class.Valid() {
		return fmt.Errorf("unknown evidence capture class %q", c.Class)
	}
	if !c.OriginClass.Valid() {
		return fmt.Errorf("unknown evidence capture origin_class %q", c.OriginClass)
	}
	if c.Class == SecretClassLabSeed {
		if c.OriginClass != SecretClassLabSeed {
			return fmt.Errorf("lab seed requires origin/class consistency and explicit promotion state")
		}
		if c.RawReadable {
			return fmt.Errorf("lab seed requires origin/class consistency and explicit promotion state: lab seed cannot be raw readable")
		}
		if c.Exempt {
			return fmt.Errorf("lab seed requires origin/class consistency and explicit promotion state: lab seed cannot be exempt")
		}
		if c.AccessPolicy != "" && c.AccessPolicy != "masked" {
			return fmt.Errorf("lab seed access_policy must be masked")
		}
	}
	if c.OriginClass == SecretClassLabSeed && c.Class == SecretClassTargetEvidence {
		if !hasLabSeedPromotionMarker(c.ProvenanceJSON) {
			return fmt.Errorf("promoted lab seed requires explicit promotion state and provenance marker %q", LabSeedPromotionProvenanceKey)
		}
	}
	canonicalKind := CanonicalCryptoEvidenceKind(c.Kind)
	if !canonicalKind.ValidCryptoEvidenceKind() {
		return platform.Errorf(platform.CodeTargetEvidenceMissing, "unsupported crypto evidence kind %q", c.Kind)
	}
	if err := validateEvidenceCaptureFormat(canonicalKind, c.Format); err != nil {
		return err
	}
	if c.Chain != "" && !c.Chain.Valid() {
		return fmt.Errorf("unknown evidence capture chain %q", c.Chain)
	}
	if err := v4ValidateText("evidence capture address", c.Address, 256, false); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("evidence capture source", c.Source, v4MaxTextLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("evidence capture source_ref", c.SourceRef, v4MaxPathLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("evidence capture media_type", c.MediaType, 128, false); err != nil {
		return err
	}
	if err := v4ValidateText("evidence capture encoding", c.Encoding, 64, false); err != nil {
		return err
	}
	if err := v4ValidateText("evidence capture storage_ref", c.StorageRef, v4MaxPathLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("evidence capture key_version", c.KeyVersion, 128, false); err != nil {
		return err
	}
	if strings.TrimSpace(c.PlaintextSHA256) == "" {
		return platform.Errorf(platform.CodeTargetEvidenceMissing, "evidence capture requires plaintext_sha256")
	}
	if err := v4ValidateSHA256Ref("evidence capture plaintext_sha256", c.PlaintextSHA256); err != nil {
		return err
	}
	if strings.TrimSpace(c.CiphertextSHA256) == "" {
		return platform.Errorf(platform.CodeTargetEvidenceMissing, "evidence capture requires ciphertext_sha256")
	}
	if err := v4ValidateSHA256Ref("evidence capture ciphertext_sha256", c.CiphertextSHA256); err != nil {
		return err
	}
	if c.SizeBytes < 0 {
		return fmt.Errorf("evidence capture size_bytes must be >= 0")
	}
	if err := v4ValidateText("evidence capture masked_preview", c.MaskedPreview, 256, false); err != nil {
		return err
	}
	if err := validateEvidenceFingerprint(c.KeyFingerprint); err != nil {
		return err
	}
	if err := v4ValidateText("evidence capture vault_ref", c.VaultRef, 256, false); err != nil {
		return err
	}
	if err := v4ValidateJSON("evidence capture provenance_json", c.ProvenanceJSON, "object", false); err != nil {
		return err
	}
	if c.Custody != "" && !c.Custody.Valid() {
		return fmt.Errorf("unknown evidence capture custody status %q", c.Custody)
	}
	if err := v4ValidateText("evidence capture access_policy", c.AccessPolicy, 128, false); err != nil {
		return err
	}
	if err := v4ValidateText("evidence capture captured_by", c.CapturedBy, v4MaxNameLen, false); err != nil {
		return err
	}
	if c.RawReadable && (c.PurgedAt != time.Time{} || c.Custody == CustodyPurged) {
		return fmt.Errorf("purged evidence capture cannot be raw readable")
	}
	if c.CapturedAt.IsZero() {
		return fmt.Errorf("evidence capture captured_at is required")
	}
	if err := v4ValidateUTC("evidence capture captured_at", c.CapturedAt); err != nil {
		return err
	}
	if err := v4ValidateUTC("evidence capture purged_at", c.PurgedAt); err != nil {
		return err
	}
	if err := v4ValidateUTC("evidence capture retention_until", c.RetentionUntil); err != nil {
		return err
	}
	if err := v4ValidateUTC("evidence capture created_at", c.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("evidence capture updated_at", c.UpdatedAt)
}

// V5 exemption scopes (spec section 5.4/11.1).
const (
	EvidenceScopeUI       = "evidence_ui"
	EvidenceScopeVerifier = "verifier"
	EvidenceScopeReport   = "report"
	EvidenceScopeExport   = "export"
	EvidenceScopePrompt   = "prompt"
)

func ValidEvidenceExemptionScope(scope string) bool {
	switch scope {
	case EvidenceScopeUI, EvidenceScopeVerifier, EvidenceScopeReport,
		EvidenceScopeExport, EvidenceScopePrompt:
		return true
	}
	return false
}

// EvidencePurpose is a V5 raw evidence access purpose. It is a string alias
// for compatibility with API/request string fields.
type EvidencePurpose = string

const (
	EvidencePurposeUIReveal EvidencePurpose = "ui_reveal"
	EvidencePurposeVerifier EvidencePurpose = "verifier"
	EvidencePurposeReport   EvidencePurpose = "report"
	EvidencePurposeExport   EvidencePurpose = "export"
	EvidencePurposePrompt   EvidencePurpose = "prompt"
)

func ValidEvidencePurpose(purpose string) bool {
	switch purpose {
	case "", EvidencePurposeUIReveal, EvidencePurposeVerifier,
		EvidencePurposeReport, EvidencePurposeExport, EvidencePurposePrompt:
		return true
	}
	return false
}

// EvidenceExemption grants scoped raw-evidence access to one capture content
// hash. Rows are bound to capture_id + content_sha256; revocation/expiry fails
// closed.
type EvidenceExemption struct {
	ID            string    `json:"id"`
	CaptureID     string    `json:"capture_id"`
	ArtifactID    string    `json:"artifact_id"`
	ContentSHA256 string    `json:"content_sha256"`
	Scope         string    `json:"scope"`
	Reason        string    `json:"reason"`
	ApprovedBy    string    `json:"approved_by"`
	ApprovedAt    time.Time `json:"approved_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	RevokedAt     time.Time `json:"revoked_at"`
	CreatedAt     time.Time `json:"created_at"`
}

func (e EvidenceExemption) Validate() error {
	if err := v4ValidateOptionalID("evidence exemption id", e.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("evidence exemption capture_id", e.CaptureID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("evidence exemption artifact_id", e.ArtifactID); err != nil {
		return err
	}
	if err := v4ValidateSHA256Ref("evidence exemption content_sha256", e.ContentSHA256); err != nil {
		return err
	}
	if !ValidEvidenceExemptionScope(e.Scope) {
		return fmt.Errorf("unknown evidence exemption scope %q", e.Scope)
	}
	if err := v4ValidateText("evidence exemption reason", e.Reason, v4MaxReasonLen, false); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("evidence exemption approved_by", e.ApprovedBy, v4MaxNameLen, false); err != nil {
		return err
	}
	if e.ApprovedAt.IsZero() {
		return fmt.Errorf("evidence exemption approved_at is required")
	}
	if err := v4ValidateUTC("evidence exemption approved_at", e.ApprovedAt); err != nil {
		return err
	}
	if err := v4ValidateUTC("evidence exemption expires_at", e.ExpiresAt); err != nil {
		return err
	}
	if err := v4ValidateUTC("evidence exemption revoked_at", e.RevokedAt); err != nil {
		return err
	}
	if !e.ExpiresAt.IsZero() && e.ExpiresAt.Before(e.ApprovedAt) {
		return fmt.Errorf("evidence exemption expires_at must not precede approved_at")
	}
	if !e.RevokedAt.IsZero() && e.RevokedAt.Before(e.ApprovedAt) {
		return fmt.Errorf("evidence exemption revoked_at must not precede approved_at")
	}
	if e.CreatedAt.IsZero() {
		return fmt.Errorf("evidence exemption created_at is required")
	}
	return v4ValidateUTC("evidence exemption created_at", e.CreatedAt)
}

// ActiveAt reports whether an exemption permits access at time t.
func (e EvidenceExemption) ActiveAt(t time.Time) bool {
	if !e.RevokedAt.IsZero() {
		return false
	}
	if !e.ExpiresAt.IsZero() && !t.Before(e.ExpiresAt) {
		return false
	}
	if !e.ApprovedAt.IsZero() && t.Before(e.ApprovedAt) {
		return false
	}
	return true
}

// EvidenceCustodyAction is the custody ledger action vocabulary (spec 11.1).
type EvidenceCustodyAction string

const (
	EvidenceCustodyCaptured    EvidenceCustodyAction = "captured"
	EvidenceCustodySealed      EvidenceCustodyAction = "sealed"
	EvidenceCustodyAccessed    EvidenceCustodyAction = "accessed"
	EvidenceCustodyExported    EvidenceCustodyAction = "exported"
	EvidenceCustodySigned      EvidenceCustodyAction = "signed"
	EvidenceCustodyBroadcast   EvidenceCustodyAction = "broadcast"
	EvidenceCustodyTransferred EvidenceCustodyAction = "transferred"
	EvidenceCustodyReturned    EvidenceCustodyAction = "returned"
	EvidenceCustodyRetained    EvidenceCustodyAction = "retained"
	EvidenceCustodyDestroyed   EvidenceCustodyAction = "destroyed"
	EvidenceCustodyPurged      EvidenceCustodyAction = "purged"
)

func (a EvidenceCustodyAction) Valid() bool {
	switch a {
	case EvidenceCustodyCaptured, EvidenceCustodySealed, EvidenceCustodyAccessed,
		EvidenceCustodyExported, EvidenceCustodySigned, EvidenceCustodyBroadcast,
		EvidenceCustodyTransferred, EvidenceCustodyReturned, EvidenceCustodyRetained,
		EvidenceCustodyDestroyed, EvidenceCustodyPurged:
		return true
	}
	return false
}

// EvidenceCustodyEntry is one link in the per-capture hash-chained custody
// ledger (spec 7.2/11.1).
type EvidenceCustodyEntry struct {
	ID             string                `json:"id"`
	EngagementID   string                `json:"engagement_id"`
	CaptureID      string                `json:"capture_id"`
	Action         EvidenceCustodyAction `json:"action"`
	Actor          string                `json:"actor"`
	ApprovalID     string                `json:"approval_id"`
	ArtifactID     string                `json:"artifact_id"`
	ArtifactSHA256 string                `json:"artifact_sha256"`
	HashPrev       string                `json:"hash_prev"`
	Hash           string                `json:"hash"`
	MetadataJSON   string                `json:"metadata_json"`
	CreatedAt      time.Time             `json:"created_at"`
}

func (e EvidenceCustodyEntry) Validate() error {
	if err := v4ValidateOptionalID("evidence custody entry id", e.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("evidence custody entry engagement_id", e.EngagementID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("evidence custody entry capture_id", e.CaptureID); err != nil {
		return err
	}
	if !e.Action.Valid() {
		return fmt.Errorf("unknown evidence custody action %q", e.Action)
	}
	if err := v4ValidateRequiredText("evidence custody entry actor", e.Actor, v4MaxNameLen, false); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("evidence custody entry approval_id", e.ApprovalID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("evidence custody entry artifact_id", e.ArtifactID); err != nil {
		return err
	}
	if e.ArtifactSHA256 != "" {
		if err := v4ValidateSHA256Ref("evidence custody entry artifact_sha256", e.ArtifactSHA256); err != nil {
			return err
		}
	}
	if e.HashPrev != "" {
		if err := v4ValidateHexSHA256("evidence custody entry hash_prev", e.HashPrev); err != nil {
			return err
		}
	}
	if e.Hash != "" {
		if err := v4ValidateHexSHA256("evidence custody entry hash", e.Hash); err != nil {
			return err
		}
	}
	if err := v4ValidateJSON("evidence custody entry metadata_json", e.MetadataJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateUTC("evidence custody entry created_at", e.CreatedAt); err != nil {
		return err
	}
	return nil
}

// GenesisCustodyHash is the 64-zero genesis hash_prev for a custody chain.
const GenesisCustodyHash = "0000000000000000000000000000000000000000000000000000000000000000"

// EvidenceCustodyHash computes the canonical spec 7.2 hash-chain link:
// sha256(prev_hash + "\n" + action + "\n" + capture_id + "\n" +
// artifact_sha256 + "\n" + created_at_rfc3339nano).
func EvidenceCustodyHash(prevHash string, action EvidenceCustodyAction, captureID, artifactSHA256 string, createdAt time.Time) string {
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte("\n"))
	h.Write([]byte(action))
	h.Write([]byte("\n"))
	h.Write([]byte(captureID))
	h.Write([]byte("\n"))
	h.Write([]byte(artifactSHA256))
	h.Write([]byte("\n"))
	h.Write([]byte(createdAt.UTC().Format(time.RFC3339Nano)))
	return hex.EncodeToString(h.Sum(nil))
}

// MapV5EvidenceAccessAction maps a V5 logical access action onto the closed V4
// evidence_access_log.action CHECK vocabulary. The original V5 action is
// preserved in the additive v5_action column.
func MapV5EvidenceAccessAction(action string) (EvidenceAccessAction, bool) {
	switch action {
	case "capture":
		return EvidenceAccessCapture, true
	case "read":
		return EvidenceAccessRead, true
	case "raw_read", "read_raw":
		return EvidenceAccessRawRead, true
	case "verify":
		return EvidenceAccessVerify, true
	case "report_include", "report", "report_export":
		return EvidenceAccessReportInclude, true
	case "retain", "exemption_grant", "exemption_revoke":
		return EvidenceAccessRetain, true
	case "export":
		return EvidenceAccessExport, true
	case "copy":
		return EvidenceAccessCopy, true
	case "download":
		return EvidenceAccessDownload, true
	case "purge":
		return EvidenceAccessPurge, true
	case "reveal":
		return EvidenceAccessReveal, true
	default:
		return "", false
	}
}
