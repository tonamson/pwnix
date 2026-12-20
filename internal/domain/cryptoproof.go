package domain

import (
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// V5 crypto impact proof domain model: chain/network/asset enums, key/format
// vocabularies, proof/finding/plan/transfer/evidence/capability structs and
// fail-closed validators.
//
// CapabilityStatus and its available/unavailable/skipped constants are NOT
// redeclared here: existing domain.CapabilityStatus (v4_platform.go) already
// defines that type including the V5 values. CryptoCapability.Validate further
// restricts the stored status to the crypto subset (available|unavailable|
// skipped).

// --- Enums ---

type Chain string

const (
	ChainEVM     Chain = "evm"
	ChainSolana  Chain = "solana"
	ChainBitcoin Chain = "bitcoin"
)

func (c Chain) Valid() bool {
	switch c {
	case ChainEVM, ChainSolana, ChainBitcoin:
		return true
	}
	return false
}

type Network string

const (
	NetworkLabLocal Network = "lab_local"
	NetworkTestnet  Network = "testnet"
	NetworkMainnet  Network = "mainnet"
)

func (n Network) Valid() bool {
	switch n {
	case NetworkLabLocal, NetworkTestnet, NetworkMainnet:
		return true
	}
	return false
}

// CryptoAssetKind is the V5 crypto asset vocabulary. The type name is
// prefixed because domain.AssetKind already exists in topology.go for
// topology assets (host|domain|url|ip|cidr|cloud_resource|repo).
type CryptoAssetKind string

const (
	AssetNative  CryptoAssetKind = "native"
	AssetERC20   CryptoAssetKind = "erc20"
	AssetSPL     CryptoAssetKind = "spl"
	AssetBTCUTXO CryptoAssetKind = "btc_utxo"
)

func (a CryptoAssetKind) Valid() bool {
	switch a {
	case AssetNative, AssetERC20, AssetSPL, AssetBTCUTXO:
		return true
	}
	return false
}

type CryptoProofStatus string

const (
	ProofRequested       CryptoProofStatus = "requested"
	ProofDiscovering     CryptoProofStatus = "discovering"
	ProofPlanned         CryptoProofStatus = "planned"
	ProofPreviewed       CryptoProofStatus = "previewed"
	ProofApprovalPending CryptoProofStatus = "approval_pending"
	ProofApproved        CryptoProofStatus = "approved"
	ProofExecuting       CryptoProofStatus = "executing"
	ProofBroadcast       CryptoProofStatus = "broadcast"
	ProofVerified        CryptoProofStatus = "verified"
	ProofFailed          CryptoProofStatus = "failed"
	ProofBlocked         CryptoProofStatus = "blocked"
	ProofSkipped         CryptoProofStatus = "skipped"
	ProofWaived          CryptoProofStatus = "waived"
)

func (s CryptoProofStatus) Valid() bool {
	switch s {
	case ProofRequested, ProofDiscovering, ProofPlanned, ProofPreviewed,
		ProofApprovalPending, ProofApproved, ProofExecuting, ProofBroadcast,
		ProofVerified, ProofFailed, ProofBlocked, ProofSkipped, ProofWaived:
		return true
	}
	return false
}

type ProofKind string

const (
	ProofKeyDiscovery     ProofKind = "key_discovery"
	ProofWalletInspection ProofKind = "wallet_inspection"
	ProofLabSweep         ProofKind = "lab_sweep"
	ProofLiveSweep        ProofKind = "live_sweep"
)

func (k ProofKind) Valid() bool {
	switch k {
	case ProofKeyDiscovery, ProofWalletInspection, ProofLabSweep, ProofLiveSweep:
		return true
	}
	return false
}

type KeyFormat string

const (
	KeyFormatEVMPrivateKey    KeyFormat = "evm_private_key"
	KeyFormatEVMKeystore      KeyFormat = "evm_keystore"
	KeyFormatBIP39Mnemonic    KeyFormat = "bip39_mnemonic"
	KeyFormatBIP32XPRV        KeyFormat = "bip32_xprv"
	KeyFormatBitcoinWIF       KeyFormat = "bitcoin_wif"
	KeyFormatSolanaKeypair    KeyFormat = "solana_keypair"
	KeyFormatBitcoinWalletDat KeyFormat = "bitcoin_wallet_dat"
	KeyFormatCTFFlag          KeyFormat = "ctf_flag"
	KeyFormatProductFlag      KeyFormat = "product_flag"
	KeyFormatGenericSecret    KeyFormat = "generic_secret"
)

func (f KeyFormat) Valid() bool {
	switch f {
	case KeyFormatEVMPrivateKey, KeyFormatEVMKeystore, KeyFormatBIP39Mnemonic,
		KeyFormatBIP32XPRV, KeyFormatBitcoinWIF, KeyFormatSolanaKeypair,
		KeyFormatBitcoinWalletDat, KeyFormatCTFFlag, KeyFormatProductFlag,
		KeyFormatGenericSecret:
		return true
	}
	return false
}

type KeySourceKind string

const (
	SourceAppArtifact   KeySourceKind = "app_artifact"
	SourceSourceArchive KeySourceKind = "source_archive"
	SourceLog           KeySourceKind = "log"
	SourceConfig        KeySourceKind = "config"
	SourceDBDump        KeySourceKind = "db_dump"
	SourceEnv           KeySourceKind = "env"
	SourceMemory        KeySourceKind = "memory"
	SourcePartnerFlag   KeySourceKind = "partner_flag"
	SourceLab           KeySourceKind = "lab"
)

func (s KeySourceKind) Valid() bool {
	switch s {
	case SourceAppArtifact, SourceSourceArchive, SourceLog, SourceConfig,
		SourceDBDump, SourceEnv, SourceMemory, SourcePartnerFlag, SourceLab:
		return true
	}
	return false
}

type SweepPlanStatus string

const (
	SweepDraft     SweepPlanStatus = "draft"
	SweepPreviewed SweepPlanStatus = "previewed"
	SweepApproved  SweepPlanStatus = "approved"
	SweepSigned    SweepPlanStatus = "signed"
	SweepBroadcast SweepPlanStatus = "broadcast"
	SweepConfirmed SweepPlanStatus = "confirmed"
	SweepPartial   SweepPlanStatus = "partial"
	SweepFailed    SweepPlanStatus = "failed"
	SweepSkipped   SweepPlanStatus = "skipped"
)

func (s SweepPlanStatus) Valid() bool {
	switch s {
	case SweepDraft, SweepPreviewed, SweepApproved, SweepSigned, SweepBroadcast,
		SweepConfirmed, SweepPartial, SweepFailed, SweepSkipped:
		return true
	}
	return false
}

type AssetTransferStatus string

const (
	TransferPlanned   AssetTransferStatus = "planned"
	TransferSigned    AssetTransferStatus = "signed"
	TransferBroadcast AssetTransferStatus = "broadcast"
	TransferConfirmed AssetTransferStatus = "confirmed"
	TransferFailed    AssetTransferStatus = "failed"
	TransferSkipped   AssetTransferStatus = "skipped"
	TransferReverted  AssetTransferStatus = "reverted"
)

func (s AssetTransferStatus) Valid() bool {
	switch s {
	case TransferPlanned, TransferSigned, TransferBroadcast, TransferConfirmed,
		TransferFailed, TransferSkipped, TransferReverted:
		return true
	}
	return false
}

func (s AssetTransferStatus) ActiveNonceStatus() bool {
	switch s {
	case TransferSigned, TransferBroadcast, TransferConfirmed:
		return true
	}
	return false
}

type TxVerificationMode string

const (
	VerifyIndependentRPC TxVerificationMode = "independent_rpc"
	VerifySharedNode     TxVerificationMode = "shared_node"
	VerifyDecodeOnly     TxVerificationMode = "decode_only"
)

func (m TxVerificationMode) Valid() bool {
	switch m {
	case VerifyIndependentRPC, VerifySharedNode, VerifyDecodeOnly:
		return true
	}
	return false
}

type RPCEndpointKind string

const (
	RPCEndpointExecution RPCEndpointKind = "execution"
	RPCEndpointVerifier  RPCEndpointKind = "verifier"
)

func (k RPCEndpointKind) Valid() bool {
	switch k {
	case RPCEndpointExecution, RPCEndpointVerifier:
		return true
	}
	return false
}

// --- Shared strict value validators ---

var (
	v5AtomicPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,77})$`)
	v5MaxAtomic     = new(big.Int).Lsh(big.NewInt(1), 256)
)

func v5ValidateAtomic(field, v string, required bool) error {
	if v == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if strings.HasPrefix(v, "-") {
		return fmt.Errorf("%s must be a non-negative atomic integer", field)
	}
	if !v5AtomicPattern.MatchString(v) {
		return fmt.Errorf("%s must be a non-negative base-10 atomic integer", field)
	}
	n, ok := new(big.Int).SetString(v, 10)
	if !ok || n.Sign() < 0 || n.Cmp(v5MaxAtomic) >= 0 {
		return fmt.Errorf("%s overflows uint256 atomic bounds", field)
	}
	return nil
}

func v5ValidateDecimals(field string, decimals int) error {
	if decimals < 0 || decimals > 36 {
		return fmt.Errorf("%s must be between 0 and 36", field)
	}
	return nil
}

func v5ValidateOptionalSHA256(field, v string) error {
	if v == "" {
		return nil
	}
	return v4ValidateSHA256Ref(field, v)
}

func v5ValidateRequiredSHA256(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return v4ValidateSHA256Ref(field, v)
}

// --- Structs ---

type CryptoProofConfig struct {
	EngagementID       string    `json:"engagement_id"`
	FingerprintSalt    []byte    `json:"fingerprint_salt"`
	DefaultNetwork     Network   `json:"default_network"`
	MainnetEnabled     bool      `json:"mainnet_enabled"`
	TokenAllowlistJSON string    `json:"token_allowlist_json"`
	CapsJSON           string    `json:"caps_json"`
	UpdatedBy          string    `json:"updated_by"`
	UpdatedAt          time.Time `json:"updated_at"`
}

func (c CryptoProofConfig) Validate() error {
	if err := v4ValidateRequiredID("crypto proof config engagement_id", c.EngagementID); err != nil {
		return err
	}
	if len(c.FingerprintSalt) != 32 {
		return fmt.Errorf("crypto proof config fingerprint_salt must be exactly 32 bytes")
	}
	if !c.DefaultNetwork.Valid() {
		return fmt.Errorf("unknown crypto proof config default_network %q", c.DefaultNetwork)
	}
	if err := v4ValidateJSON("crypto proof config token_allowlist_json", c.TokenAllowlistJSON, "array", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto proof config caps_json", c.CapsJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto proof config updated_by", c.UpdatedBy, v4MaxNameLen, false); err != nil {
		return err
	}
	return v4ValidateUTC("crypto proof config updated_at", c.UpdatedAt)
}

type CryptoRPCEndpoint struct {
	ID              string          `json:"id"`
	EngagementID    string          `json:"engagement_id"`
	Chain           Chain           `json:"chain"`
	Network         Network         `json:"network"`
	Kind            RPCEndpointKind `json:"kind"`
	URLRef          string          `json:"url_ref"`
	ExpectedChainID string          `json:"expected_chain_id"`
	Enabled         bool            `json:"enabled"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

func (e CryptoRPCEndpoint) Validate() error {
	if err := v4ValidateRequiredID("crypto rpc endpoint id", e.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("crypto rpc endpoint engagement_id", e.EngagementID); err != nil {
		return err
	}
	if !e.Chain.Valid() {
		return fmt.Errorf("unknown crypto rpc endpoint chain %q", e.Chain)
	}
	if !e.Network.Valid() {
		return fmt.Errorf("unknown crypto rpc endpoint network %q", e.Network)
	}
	if !e.Kind.Valid() {
		return fmt.Errorf("unknown crypto rpc endpoint kind %q", e.Kind)
	}
	if err := v4ValidateRequiredText("crypto rpc endpoint url_ref", e.URLRef, 512, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto rpc endpoint expected_chain_id", e.ExpectedChainID, 128, false); err != nil {
		return err
	}
	if err := v4ValidateUTC("crypto rpc endpoint created_at", e.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("crypto rpc endpoint updated_at", e.UpdatedAt)
}

type CryptoDestination struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	Chain        Chain     `json:"chain"`
	Address      string    `json:"address"`
	Label        string    `json:"label"`
	RegisteredBy string    `json:"registered_by"`
	CreatedAt    time.Time `json:"created_at"`
	RevokedAt    time.Time `json:"revoked_at"`
}

func (d CryptoDestination) Validate() error {
	if err := v4ValidateRequiredID("crypto destination id", d.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("crypto destination engagement_id", d.EngagementID); err != nil {
		return err
	}
	if !d.Chain.Valid() {
		return fmt.Errorf("unknown crypto destination chain %q", d.Chain)
	}
	if err := v4ValidateRequiredText("crypto destination address", d.Address, 256, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto destination label", d.Label, v4MaxNameLen, false); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("crypto destination registered_by", d.RegisteredBy, v4MaxNameLen, false); err != nil {
		return err
	}
	if err := v4ValidateUTC("crypto destination created_at", d.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("crypto destination revoked_at", d.RevokedAt)
}

type CryptoProofRun struct {
	ID                 string            `json:"id"`
	EngagementID       string            `json:"engagement_id"`
	RunID              string            `json:"run_id"`
	NodeID             string            `json:"node_id"`
	Kind               ProofKind         `json:"kind"`
	Status             CryptoProofStatus `json:"status"`
	Chain              Chain             `json:"chain"`
	Network            Network           `json:"network"`
	SourceKind         KeySourceKind     `json:"source_kind"`
	SourceRef          string            `json:"source_ref"`
	KeyFindingID       string            `json:"key_finding_id"`
	WalletAddress      string            `json:"wallet_address"`
	DestinationID      string            `json:"destination_id"`
	DestinationAddress string            `json:"destination_address"`
	LabProofRunID      string            `json:"lab_proof_run_id"`
	IntentHash         string            `json:"intent_hash"`
	PlanHash           string            `json:"plan_hash"`
	CapabilityJSON     string            `json:"capability_json"`
	CapsJSON           string            `json:"caps_json"`
	ResultJSON         string            `json:"result_json"`
	EvidenceRefsJSON   string            `json:"evidence_refs_json"`
	VerifierStatus     string            `json:"verifier_status"`
	SkipReason         string            `json:"skip_reason"`
	CreatedBy          string            `json:"created_by"`
	ApprovedBy         string            `json:"approved_by"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

func (r CryptoProofRun) Validate() error {
	if err := v4ValidateRequiredID("crypto proof run id", r.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("crypto proof run engagement_id", r.EngagementID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto proof run run_id", r.RunID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto proof run node_id", r.NodeID); err != nil {
		return err
	}
	if !r.Kind.Valid() {
		return fmt.Errorf("unknown crypto proof run kind %q", r.Kind)
	}
	if !r.Status.Valid() {
		return fmt.Errorf("unknown crypto proof run status %q", r.Status)
	}
	if !r.Chain.Valid() {
		return fmt.Errorf("unknown crypto proof run chain %q", r.Chain)
	}
	if !r.Network.Valid() {
		return fmt.Errorf("unknown crypto proof run network %q", r.Network)
	}
	if !r.SourceKind.Valid() {
		return fmt.Errorf("unknown crypto proof run source_kind %q", r.SourceKind)
	}
	if err := v4ValidateText("crypto proof run source_ref", r.SourceRef, v4MaxPathLen, false); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto proof run key_finding_id", r.KeyFindingID); err != nil {
		return err
	}
	if err := v4ValidateText("crypto proof run wallet_address", r.WalletAddress, 256, false); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto proof run destination_id", r.DestinationID); err != nil {
		return err
	}
	if err := v4ValidateText("crypto proof run destination_address", r.DestinationAddress, 256, false); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto proof run lab_proof_run_id", r.LabProofRunID); err != nil {
		return err
	}
	if err := v5ValidateOptionalSHA256("crypto proof run intent_hash", r.IntentHash); err != nil {
		return err
	}
	if err := v5ValidateOptionalSHA256("crypto proof run plan_hash", r.PlanHash); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto proof run capability_json", r.CapabilityJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto proof run caps_json", r.CapsJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto proof run result_json", r.ResultJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto proof run evidence_refs_json", r.EvidenceRefsJSON, "array", false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto proof run verifier_status", r.VerifierStatus, 128, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto proof run skip_reason", r.SkipReason, v4MaxReasonLen, false); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("crypto proof run created_by", r.CreatedBy, v4MaxNameLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto proof run approved_by", r.ApprovedBy, v4MaxNameLen, false); err != nil {
		return err
	}
	if r.Network == NetworkMainnet {
		switch r.Status {
		case ProofApproved, ProofExecuting, ProofBroadcast, ProofVerified:
			if strings.TrimSpace(r.DestinationAddress) == "" ||
				strings.TrimSpace(r.LabProofRunID) == "" ||
				strings.TrimSpace(r.ApprovedBy) == "" {
				return fmt.Errorf("live mainnet requires destination, lab proof and approvals")
			}
			if r.Status == ProofVerified && r.VerifierStatus != string(VerifyIndependentRPC) {
				return fmt.Errorf("live mainnet verification requires independent_rpc verifier mode")
			}
			if r.IntentHash == "" || r.PlanHash == "" {
				return fmt.Errorf("live mainnet approved proof requires intent_hash and plan_hash")
			}
		}
	}
	switch r.Status {
	case ProofApproved, ProofExecuting, ProofBroadcast:
		if r.IntentHash == "" || r.PlanHash == "" {
			return fmt.Errorf("approved crypto proof run requires intent_hash and plan_hash")
		}
	case ProofVerified:
		if r.IntentHash == "" || r.PlanHash == "" {
			return fmt.Errorf("verified crypto proof run requires intent_hash and plan_hash")
		}
		if strings.TrimSpace(r.VerifierStatus) == "" {
			return fmt.Errorf("verified crypto proof run requires verifier_status")
		}
	}
	if err := v4ValidateUTC("crypto proof run created_at", r.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("crypto proof run updated_at", r.UpdatedAt)
}

type CryptoWalletFinding struct {
	ID              string        `json:"id"`
	EngagementID    string        `json:"engagement_id"`
	ProofRunID      string        `json:"proof_run_id"`
	NodeID          string        `json:"node_id"`
	EvidenceID      string        `json:"evidence_id"`
	SourceKind      KeySourceKind `json:"source_kind"`
	SourceRef       string        `json:"source_ref"`
	ArtifactID      string        `json:"artifact_id"`
	Path            string        `json:"path"`
	Line            int           `json:"line"`
	Format          KeyFormat     `json:"format"`
	Chain           Chain         `json:"chain"`
	Address         string        `json:"address"`
	DerivationPath  string        `json:"derivation_path"`
	KeyFingerprint  string        `json:"key_fingerprint"`
	RawSHA256       string        `json:"raw_sha256"`
	MaskedPreview   string        `json:"masked_preview"`
	Confidence      float64       `json:"confidence"`
	Validated       bool          `json:"validated"`
	ValidationError string        `json:"validation_error"`
	ProvenanceJSON  string        `json:"provenance_json"`
	CreatedAt       time.Time     `json:"created_at"`
	PurgedAt        time.Time     `json:"purged_at"`
}

func (f CryptoWalletFinding) Validate() error {
	if err := v4ValidateRequiredID("crypto wallet finding id", f.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("crypto wallet finding engagement_id", f.EngagementID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto wallet finding proof_run_id", f.ProofRunID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto wallet finding node_id", f.NodeID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto wallet finding evidence_id", f.EvidenceID); err != nil {
		return err
	}
	if !f.SourceKind.Valid() {
		return fmt.Errorf("unknown crypto wallet finding source_kind %q", f.SourceKind)
	}
	if err := v4ValidateRequiredText("crypto wallet finding source_ref", f.SourceRef, v4MaxPathLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto wallet finding artifact_id", f.ArtifactID, v4MaxIDLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto wallet finding path", f.Path, v4MaxPathLen, false); err != nil {
		return err
	}
	if f.Line < 0 {
		return fmt.Errorf("crypto wallet finding line must be >= 0")
	}
	if !f.Format.Valid() {
		return fmt.Errorf("unknown crypto wallet finding format %q", f.Format)
	}
	if f.Chain != "" && !f.Chain.Valid() {
		return fmt.Errorf("unknown crypto wallet finding chain %q", f.Chain)
	}
	if err := v4ValidateText("crypto wallet finding address", f.Address, 256, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto wallet finding derivation_path", f.DerivationPath, 256, false); err != nil {
		return err
	}
	if strings.TrimSpace(f.KeyFingerprint) == "" {
		return fmt.Errorf("crypto wallet finding key_fingerprint is required")
	}
	if err := validateEvidenceFingerprint(f.KeyFingerprint); err != nil {
		return err
	}
	if err := v5ValidateRequiredSHA256("crypto wallet finding raw_sha256", f.RawSHA256); err != nil {
		return err
	}
	if err := v4ValidateText("crypto wallet finding masked_preview", f.MaskedPreview, 256, false); err != nil {
		return err
	}
	if math.IsNaN(f.Confidence) || math.IsInf(f.Confidence, 0) || f.Confidence < 0 || f.Confidence > 1 {
		return fmt.Errorf("crypto wallet finding confidence must be between 0 and 1")
	}
	if err := v4ValidateText("crypto wallet finding validation_error", f.ValidationError, v4MaxReasonLen, false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto wallet finding provenance_json", f.ProvenanceJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateUTC("crypto wallet finding created_at", f.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("crypto wallet finding purged_at", f.PurgedAt)
}

type CryptoSweepPlan struct {
	ID                   string          `json:"id"`
	ProofRunID           string          `json:"proof_run_id"`
	EngagementID         string          `json:"engagement_id"`
	Chain                Chain           `json:"chain"`
	Network              Network         `json:"network"`
	FromAddress          string          `json:"from_address"`
	DestinationAddress   string          `json:"destination_address"`
	TokenScopeJSON       string          `json:"token_scope_json"`
	DiscoveredTokensJSON string          `json:"discovered_tokens_json"`
	FeePolicyJSON        string          `json:"fee_policy_json"`
	GasPolicyJSON        string          `json:"gas_policy_json"`
	PlanJSON             string          `json:"plan_json"`
	IntentHash           string          `json:"intent_hash"`
	PlanHash             string          `json:"plan_hash"`
	Status               SweepPlanStatus `json:"status"`
	SkipReason           string          `json:"skip_reason"`
	CreatedAt            time.Time       `json:"created_at"`
	UpdatedAt            time.Time       `json:"updated_at"`
}

func (p CryptoSweepPlan) Validate() error {
	if err := v4ValidateRequiredID("crypto sweep plan id", p.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("crypto sweep plan proof_run_id", p.ProofRunID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("crypto sweep plan engagement_id", p.EngagementID); err != nil {
		return err
	}
	if !p.Chain.Valid() {
		return fmt.Errorf("unknown crypto sweep plan chain %q", p.Chain)
	}
	if !p.Network.Valid() {
		return fmt.Errorf("unknown crypto sweep plan network %q", p.Network)
	}
	if err := v4ValidateRequiredText("crypto sweep plan from_address", p.FromAddress, 256, false); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("crypto sweep plan destination_address", p.DestinationAddress, 256, false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto sweep plan token_scope_json", p.TokenScopeJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto sweep plan discovered_tokens_json", p.DiscoveredTokensJSON, "array", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto sweep plan fee_policy_json", p.FeePolicyJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto sweep plan gas_policy_json", p.GasPolicyJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto sweep plan plan_json", p.PlanJSON, "object", false); err != nil {
		return err
	}
	if err := v5ValidateRequiredSHA256("crypto sweep plan intent_hash", p.IntentHash); err != nil {
		return err
	}
	if err := v5ValidateRequiredSHA256("crypto sweep plan plan_hash", p.PlanHash); err != nil {
		return err
	}
	if !p.Status.Valid() {
		return fmt.Errorf("unknown crypto sweep plan status %q", p.Status)
	}
	if err := v4ValidateText("crypto sweep plan skip_reason", p.SkipReason, v4MaxReasonLen, false); err != nil {
		return err
	}
	if err := v4ValidateUTC("crypto sweep plan created_at", p.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("crypto sweep plan updated_at", p.UpdatedAt)
}

type CryptoSweepPlanItem struct {
	ID                  string          `json:"id"`
	PlanID              string          `json:"plan_id"`
	AssetKind           CryptoAssetKind `json:"asset_kind"`
	AssetID             string          `json:"asset_id"`
	Symbol              string          `json:"symbol"`
	Decimals            int             `json:"decimals"`
	AmountAtomic        string          `json:"amount_atomic"`
	BalanceBeforeAtomic string          `json:"balance_before_atomic"`
	Transferable        bool            `json:"transferable"`
	SkipReason          string          `json:"skip_reason"`
	CreatedAt           time.Time       `json:"created_at"`
}

func (i CryptoSweepPlanItem) Validate() error {
	if err := v4ValidateRequiredID("crypto sweep plan item id", i.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("crypto sweep plan item plan_id", i.PlanID); err != nil {
		return err
	}
	if !i.AssetKind.Valid() {
		return fmt.Errorf("unknown crypto sweep plan item asset_kind %q", i.AssetKind)
	}
	if err := v4ValidateText("crypto sweep plan item asset_id", i.AssetID, 256, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto sweep plan item symbol", i.Symbol, 64, false); err != nil {
		return err
	}
	if err := v5ValidateDecimals("crypto sweep plan item decimals", i.Decimals); err != nil {
		return err
	}
	if err := v5ValidateAtomic("crypto sweep plan item amount_atomic", i.AmountAtomic, true); err != nil {
		return err
	}
	if err := v5ValidateAtomic("crypto sweep plan item balance_before_atomic", i.BalanceBeforeAtomic, true); err != nil {
		return err
	}
	if err := v4ValidateText("crypto sweep plan item skip_reason", i.SkipReason, v4MaxReasonLen, false); err != nil {
		return err
	}
	return v4ValidateUTC("crypto sweep plan item created_at", i.CreatedAt)
}

type CryptoAssetTransfer struct {
	ID                     string              `json:"id"`
	PlanID                 string              `json:"plan_id"`
	ProofRunID             string              `json:"proof_run_id"`
	EngagementID           string              `json:"engagement_id"`
	Chain                  Chain               `json:"chain"`
	Network                Network             `json:"network"`
	FromAddress            string              `json:"from_address"`
	ToAddress              string              `json:"to_address"`
	AssetKind              CryptoAssetKind     `json:"asset_kind"`
	AssetID                string              `json:"asset_id"`
	AssetIDsJSON           string              `json:"asset_ids_json"`
	AmountAtomic           string              `json:"amount_atomic"`
	Decimals               int                 `json:"decimals"`
	FeeAmountAtomic        string              `json:"fee_amount_atomic"`
	FeeAsset               string              `json:"fee_asset"`
	NonceOrBlockhash       string              `json:"nonce_or_blockhash"`
	RawSignedArtifactID    string              `json:"raw_signed_artifact_id"`
	SignedTxSHA256         string              `json:"signed_tx_sha256"`
	TxHash                 string              `json:"tx_hash"`
	Status                 AssetTransferStatus `json:"status"`
	BlockNumber            int64               `json:"block_number"`
	Confirmations          int64               `json:"confirmations"`
	IdempotencyKey         string              `json:"idempotency_key"`
	Attempt                int                 `json:"attempt"`
	ApprovalConfirmationID string              `json:"approval_confirmation_id"`
	ApprovalToolID         string              `json:"approval_tool_id"`
	EvidenceID             string              `json:"evidence_id"`
	SkipReason             string              `json:"skip_reason"`
	CreatedAt              time.Time           `json:"created_at"`
	UpdatedAt              time.Time           `json:"updated_at"`
}

func (t CryptoAssetTransfer) Validate() error {
	if err := v4ValidateRequiredID("crypto asset transfer id", t.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("crypto asset transfer plan_id", t.PlanID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto asset transfer proof_run_id", t.ProofRunID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto asset transfer engagement_id", t.EngagementID); err != nil {
		return err
	}
	if !t.Chain.Valid() {
		return fmt.Errorf("unknown crypto asset transfer chain %q", t.Chain)
	}
	if !t.Network.Valid() {
		return fmt.Errorf("unknown crypto asset transfer network %q", t.Network)
	}
	if err := v4ValidateRequiredText("crypto asset transfer from_address", t.FromAddress, 256, false); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("crypto asset transfer to_address", t.ToAddress, 256, false); err != nil {
		return err
	}
	if !t.AssetKind.Valid() {
		return fmt.Errorf("unknown crypto asset transfer asset_kind %q", t.AssetKind)
	}
	if err := v4ValidateText("crypto asset transfer asset_id", t.AssetID, 256, false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto asset transfer asset_ids_json", t.AssetIDsJSON, "array", false); err != nil {
		return err
	}
	if err := v5ValidateAtomic("crypto asset transfer amount_atomic", t.AmountAtomic, true); err != nil {
		return err
	}
	if err := v5ValidateDecimals("crypto asset transfer decimals", t.Decimals); err != nil {
		return err
	}
	if err := v5ValidateAtomic("crypto asset transfer fee_amount_atomic", t.FeeAmountAtomic, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto asset transfer fee_asset", t.FeeAsset, 128, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto asset transfer nonce_or_blockhash", t.NonceOrBlockhash, 256, false); err != nil {
		return err
	}
	if err := v4ValidateText("crypto asset transfer raw_signed_artifact_id", t.RawSignedArtifactID, v4MaxIDLen, false); err != nil {
		return err
	}
	if err := v5ValidateOptionalSHA256("crypto asset transfer signed_tx_sha256", t.SignedTxSHA256); err != nil {
		return err
	}
	if err := v4ValidateText("crypto asset transfer tx_hash", t.TxHash, 256, false); err != nil {
		return err
	}
	if !t.Status.Valid() {
		return fmt.Errorf("unknown crypto asset transfer status %q", t.Status)
	}
	if t.BlockNumber < 0 {
		return fmt.Errorf("crypto asset transfer block_number must be >= 0")
	}
	if t.Confirmations < 0 {
		return fmt.Errorf("crypto asset transfer confirmations must be >= 0")
	}
	if err := v4ValidateRequiredText("crypto asset transfer idempotency_key", t.IdempotencyKey, 256, false); err != nil {
		return err
	}
	if t.Attempt < 0 {
		return fmt.Errorf("crypto asset transfer attempt must be >= 0")
	}
	if err := v4ValidateOptionalID("crypto asset transfer approval_confirmation_id", t.ApprovalConfirmationID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto asset transfer approval_tool_id", t.ApprovalToolID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto asset transfer evidence_id", t.EvidenceID); err != nil {
		return err
	}
	if err := v4ValidateText("crypto asset transfer skip_reason", t.SkipReason, v4MaxReasonLen, false); err != nil {
		return err
	}
	if err := v4ValidateUTC("crypto asset transfer created_at", t.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("crypto asset transfer updated_at", t.UpdatedAt)
}

type CryptoTxEvidence struct {
	ID                 string             `json:"id"`
	TransferID         string             `json:"transfer_id"`
	ProofRunID         string             `json:"proof_run_id"`
	Chain              Chain              `json:"chain"`
	Network            Network            `json:"network"`
	TxHash             string             `json:"tx_hash"`
	BlockNumber        int64              `json:"block_number"`
	BlockHash          string             `json:"block_hash"`
	Confirmations      int64              `json:"confirmations"`
	ReceiptJSON        string             `json:"receipt_json"`
	BeforeBalancesJSON string             `json:"before_balances_json"`
	AfterBalancesJSON  string             `json:"after_balances_json"`
	RawResponseSHA256  string             `json:"raw_response_sha256"`
	VerificationMode   TxVerificationMode `json:"verification_mode"`
	VerifierActor      string             `json:"verifier_actor"`
	VerifiedAt         time.Time          `json:"verified_at"`
	EvidenceID         string             `json:"evidence_id"`
	CreatedAt          time.Time          `json:"created_at"`
}

func (e CryptoTxEvidence) Validate() error {
	if err := v4ValidateRequiredID("crypto tx evidence id", e.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("crypto tx evidence transfer_id", e.TransferID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto tx evidence proof_run_id", e.ProofRunID); err != nil {
		return err
	}
	if !e.Chain.Valid() {
		return fmt.Errorf("unknown crypto tx evidence chain %q", e.Chain)
	}
	if !e.Network.Valid() {
		return fmt.Errorf("unknown crypto tx evidence network %q", e.Network)
	}
	if err := v4ValidateRequiredText("crypto tx evidence tx_hash", e.TxHash, 256, false); err != nil {
		return err
	}
	if e.BlockNumber < 0 {
		return fmt.Errorf("crypto tx evidence block_number must be >= 0")
	}
	if err := v4ValidateText("crypto tx evidence block_hash", e.BlockHash, 256, false); err != nil {
		return err
	}
	if e.Confirmations < 0 {
		return fmt.Errorf("crypto tx evidence confirmations must be >= 0")
	}
	if err := v4ValidateJSON("crypto tx evidence receipt_json", e.ReceiptJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto tx evidence before_balances_json", e.BeforeBalancesJSON, "array", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto tx evidence after_balances_json", e.AfterBalancesJSON, "array", false); err != nil {
		return err
	}
	if err := v5ValidateOptionalSHA256("crypto tx evidence raw_response_sha256", e.RawResponseSHA256); err != nil {
		return err
	}
	if !e.VerificationMode.Valid() {
		return fmt.Errorf("unknown crypto tx evidence verification_mode %q", e.VerificationMode)
	}
	if e.VerificationMode == VerifySharedNode && e.Network != NetworkLabLocal {
		return fmt.Errorf("shared_node verification is only permitted for lab_local, got %q", e.Network)
	}
	if e.Network == NetworkMainnet && e.VerificationMode != VerifyIndependentRPC {
		return fmt.Errorf("live mainnet tx evidence requires independent_rpc verification_mode, got %q", e.VerificationMode)
	}
	if err := v4ValidateRequiredText("crypto tx evidence verifier_actor", e.VerifierActor, v4MaxNameLen, false); err != nil {
		return err
	}
	if err := v4ValidateUTC("crypto tx evidence verified_at", e.VerifiedAt); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("crypto tx evidence evidence_id", e.EvidenceID); err != nil {
		return err
	}
	return v4ValidateUTC("crypto tx evidence created_at", e.CreatedAt)
}

type CryptoCapability struct {
	ID           string           `json:"id"`
	EngagementID string           `json:"engagement_id"`
	Chain        Chain            `json:"chain"`
	Network      Network          `json:"network"`
	Capability   string           `json:"capability"`
	Status       CapabilityStatus `json:"status"`
	Reason       string           `json:"reason"`
	DetailJSON   string           `json:"detail_json"`
	CheckedAt    time.Time        `json:"checked_at"`
}

func (c CryptoCapability) Validate() error {
	if err := v4ValidateRequiredID("crypto capability id", c.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("crypto capability engagement_id", c.EngagementID); err != nil {
		return err
	}
	if !c.Chain.Valid() {
		return fmt.Errorf("unknown crypto capability chain %q", c.Chain)
	}
	if !c.Network.Valid() {
		return fmt.Errorf("unknown crypto capability network %q", c.Network)
	}
	if err := v4ValidateRequiredText("crypto capability capability", c.Capability, 64, false); err != nil {
		return err
	}
	switch c.Status {
	case CapabilityAvailable, CapabilityUnavailable, CapabilitySkipped:
	default:
		return fmt.Errorf("unknown crypto capability status %q", c.Status)
	}
	if err := v4ValidateText("crypto capability reason", c.Reason, v4MaxReasonLen, false); err != nil {
		return err
	}
	if err := v4ValidateJSON("crypto capability detail_json", c.DetailJSON, "object", false); err != nil {
		return err
	}
	return v4ValidateUTC("crypto capability checked_at", c.CheckedAt)
}
