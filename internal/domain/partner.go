package domain

import (
	"fmt"
	"strings"
	"time"
)

type TargetKind string

const (
	TargetKindHoneypot TargetKind = "honeypot"
	TargetKindWeb      TargetKind = "web"
	TargetKindAD       TargetKind = "ad"
	TargetKindSaaS     TargetKind = "saas"
	TargetKindK8s      TargetKind = "k8s"
)

func (k TargetKind) Valid() bool {
	switch k {
	case TargetKindHoneypot, TargetKindWeb, TargetKindAD, TargetKindSaaS, TargetKindK8s:
		return true
	}
	return false
}

type Plane string

const (
	PlaneTor  Plane = "tor"
	PlaneJump Plane = "jump"
)

func (p Plane) Valid() bool { return p == PlaneTor || p == PlaneJump }

type FlagFormat string
type FlagEncoding string

const (
	FlagEncodingUTF8   FlagEncoding = "utf8"
	FlagEncodingBase64 FlagEncoding = "base64"
	FlagEncodingHex    FlagEncoding = "hex"
)

func (e FlagEncoding) Valid() bool {
	return e == FlagEncodingUTF8 || e == FlagEncodingBase64 || e == FlagEncodingHex
}

type PartnerEgressMode string

const (
	PartnerEgressTorOnly   PartnerEgressMode = "tor_only"
	PartnerEgressTorOrJump PartnerEgressMode = "tor_or_jump"
)

func (m PartnerEgressMode) Valid() bool {
	return m == PartnerEgressTorOnly || m == PartnerEgressTorOrJump
}

type TorSettings struct {
	Enabled                  bool
	SocksPort                int
	DNSPort                  int
	ControlPort              int
	ControlEnabled           bool
	ControlPasswordEncrypted []byte
	BridgeTransport          string
	BridgesEncrypted         []byte
	BootstrapTimeoutSeconds  int
	MaxRetryAttempts         int
	RetryBaseMS              int
	RetryMaxMS               int
	RotationStrategy         string
	RequestTimeoutSeconds    int
	OASTMode                 string
	UpdatedAt                time.Time
	UpdatedBy                string
}

func (t TorSettings) Validate() error {
	if t.SocksPort < 1024 || t.SocksPort > 65535 || t.DNSPort < 1024 || t.DNSPort > 65535 || t.ControlPort < 1024 || t.ControlPort > 65535 {
		return fmt.Errorf("domain: invalid tor ports")
	}
	if t.BridgeTransport != "" && t.BridgeTransport != "obfs4" {
		return fmt.Errorf("domain: invalid bridge transport")
	}
	if t.BootstrapTimeoutSeconds < 30 || t.BootstrapTimeoutSeconds > 600 {
		return fmt.Errorf("domain: invalid bootstrap timeout")
	}
	if t.MaxRetryAttempts < 1 || t.MaxRetryAttempts > 8 {
		return fmt.Errorf("domain: invalid max retry attempts")
	}
	if t.RetryBaseMS < 250 || t.RetryBaseMS > 60000 || t.RetryMaxMS < 1000 || t.RetryMaxMS > 300000 {
		return fmt.Errorf("domain: invalid retry bounds")
	}
	if t.RotationStrategy != "socks_credentials" && t.RotationStrategy != "control_newnym" {
		return fmt.Errorf("domain: invalid rotation strategy")
	}
	if t.RequestTimeoutSeconds < 5 || t.RequestTimeoutSeconds > 300 {
		return fmt.Errorf("domain: invalid request timeout")
	}
	if t.OASTMode != "disabled" && t.OASTMode != "onion_only" {
		return fmt.Errorf("domain: invalid oast mode")
	}
	if t.ControlEnabled && len(t.ControlPasswordEncrypted) == 0 {
		return fmt.Errorf("domain: control enabled requires sealed control password")
	}
	return nil
}

// SourceChunk is the canonical resumable ZIP chunk descriptor (single owner).
type SourceChunk struct {
	Index               int    `json:"index"`
	Path                string `json:"path"`
	FileOffset          int64  `json:"file_offset"`
	Offset              int64  `json:"offset"`
	Length              int64  `json:"length"`
	FileSHA256          string `json:"file_sha256"`
	ExpectedChunkSHA256 string `json:"expected_chunk_sha256"`
}

func (c SourceChunk) Validate() error {
	if c.Index < 0 || c.FileOffset < 0 || c.Offset < 0 || c.Length <= 0 {
		return fmt.Errorf("domain: invalid source chunk offsets")
	}
	if strings.TrimSpace(c.Path) == "" || strings.ContainsAny(c.Path, "\x00\r\n") {
		return fmt.Errorf("domain: invalid source chunk path")
	}
	if len(c.FileSHA256) != 64 || len(c.ExpectedChunkSHA256) != 64 {
		return fmt.Errorf("domain: source chunk requires sha256 hashes")
	}
	return nil
}

// TorProfile is the per-engagement sealed SOCKS credential profile.
type TorProfile struct {
	EngagementID           string
	Enabled                bool
	SocksUsername          string
	SocksPasswordEncrypted []byte
	CircuitGeneration      int
	ExitFingerprintHash    string
	LastBootstrapPercent   int
	LastProofAt            string
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

type BlueTeamTelemetryMode string

const (
	BlueTeamTelemetryAvailable    BlueTeamTelemetryMode = "available"
	BlueTeamTelemetryNotAvailable BlueTeamTelemetryMode = "not_available"
	BlueTeamTelemetryOnRequest    BlueTeamTelemetryMode = "on_request"
)

func (m BlueTeamTelemetryMode) Valid() bool {
	switch m {
	case BlueTeamTelemetryAvailable, BlueTeamTelemetryNotAvailable, BlueTeamTelemetryOnRequest:
		return true
	}
	return false
}

type PartnerTargetKind string

const (
	PartnerTargetURL        PartnerTargetKind = "url"
	PartnerTargetHost       PartnerTargetKind = "host"
	PartnerTargetIP         PartnerTargetKind = "ip"
	PartnerTargetCIDR       PartnerTargetKind = "cidr"
	PartnerTargetK8sCluster PartnerTargetKind = "k8s_cluster"
	PartnerTargetSaaSTenant PartnerTargetKind = "saas_tenant"
)

func (k PartnerTargetKind) Valid() bool {
	switch k {
	case PartnerTargetURL, PartnerTargetHost, PartnerTargetIP, PartnerTargetCIDR, PartnerTargetK8sCluster, PartnerTargetSaaSTenant:
		return true
	}
	return false
}

type PartnerEngagement struct {
	EngagementID                  string
	PartnerName                   string
	TargetKind                    TargetKind
	AuthorizationRecordArtifactID string
	PartnerContact                string
	BlueTeamTelemetry             BlueTeamTelemetryMode
	EgressMode                    PartnerEgressMode
	JumpHostEndpoint              string
	JumpHostCredentialRef         string
	SourceMaxTotalBytes           int64
	SourceChunkBytes              int64
	SourceMaxFiles                int
	RetentionDays                 int
	FlagFingerprintSalt           []byte
	CreatedAt                     time.Time
	UpdatedAt                     time.Time
}

type PartnerTarget struct {
	ID                  string
	EngagementID        string
	Label               string
	Kind                string
	Endpoint            string
	Port                int
	Protocol            string
	FingerprintKind     string
	ExpectedFingerprint string
	ScopeRuleID         string
	CredentialRef       string
	PlatformTargetID    string
	CreatedAt           time.Time
}

// TorSettingsUpdate is the plaintext write-only anonymity settings input.
// Encrypted/sealed fields are never accepted from callers.
type TorSettingsUpdate struct {
	Enabled                 bool   `json:"enabled"`
	SocksPort               int    `json:"socks_port"`
	DNSPort                 int    `json:"dns_port"`
	ControlPort             int    `json:"control_port"`
	ControlEnabled          bool   `json:"control_enabled"`
	BridgeTransport         string `json:"bridge_transport"`
	Bridges                 string `json:"bridges,omitempty"`
	BootstrapTimeoutSeconds int    `json:"bootstrap_timeout_seconds"`
	MaxRetryAttempts        int    `json:"max_retry_attempts"`
	RetryBaseMS             int    `json:"retry_base_ms"`
	RetryMaxMS              int    `json:"retry_max_ms"`
	RotationStrategy        string `json:"rotation_strategy"`
	RequestTimeoutSeconds   int    `json:"request_timeout_seconds"`
	OASTMode                string `json:"oast_mode"`
	UpdatedBy               string `json:"updated_by,omitempty"`
}

type PartnerOperation struct {
	ID                      string    `json:"id"`
	EngagementID            string    `json:"engagement_id"`
	RunID                   string    `json:"run_id"`
	NodeID                  string    `json:"node_id"`
	Kind                    string    `json:"kind"`
	Plane                   string    `json:"plane"`
	Status                  string    `json:"status"`
	FailureReason           string    `json:"failure_reason"`
	JumpSessionID           string    `json:"jump_session_id"`
	AnonymityProfileHash    string    `json:"anonymity_profile_hash"`
	AnonymityProofID        string    `json:"anonymity_proof_id"`
	ImpactDossierArtifactID string    `json:"impact_dossier_artifact_id"`
	StartedAt               time.Time `json:"started_at"`
	EndedAt                 time.Time `json:"ended_at"`
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

type PartnerNotification struct {
	ID             string    `json:"id"`
	EngagementID   string    `json:"engagement_id"`
	OperationID    string    `json:"operation_id"`
	Kind           string    `json:"kind"`
	Severity       string    `json:"severity"`
	Status         string    `json:"status"`
	Summary        string    `json:"summary"`
	ArtifactID     string    `json:"artifact_id"`
	CreatedAt      time.Time `json:"created_at"`
	AcknowledgedAt time.Time `json:"acknowledged_at"`
	AcknowledgedBy string    `json:"acknowledged_by"`
}

type CustodyState string

const (
	PartnerCustodyCollected   CustodyState = "collected"
	PartnerCustodyOperator    CustodyState = "operator_custody"
	PartnerCustodyTransferred CustodyState = "transferred"
	PartnerCustodyReturned    CustodyState = "returned"
	PartnerCustodyDestroyed   CustodyState = "destroyed"
	PartnerCustodyRetained    CustodyState = "retained"
)

func (c CustodyState) Valid() bool {
	switch c {
	case PartnerCustodyCollected, PartnerCustodyOperator, PartnerCustodyTransferred,
		PartnerCustodyReturned, PartnerCustodyDestroyed, PartnerCustodyRetained:
		return true
	}
	return false
}

type CustodyEntry struct {
	State CustodyState `json:"state"`
	Actor string       `json:"actor,omitempty"`
	Note  string       `json:"note,omitempty"`
	At    time.Time    `json:"at"`
}

type PartnerCollection struct {
	ID               string       `json:"id"`
	EngagementID     string       `json:"engagement_id"`
	RunID            string       `json:"run_id"`
	OperationID      string       `json:"operation_id"`
	Category         string       `json:"category"`
	ArtifactID       string       `json:"artifact_id"`
	SHA256           string       `json:"sha256"`
	SizeBytes        int64        `json:"size_bytes"`
	SampleArtifactID string       `json:"sample_artifact_id"`
	ProvenanceJSON   string       `json:"provenance_json"`
	CustodyJSON      string       `json:"custody_json"`
	CustodyStatus    CustodyState `json:"custody_status"`
	RetentionUntil   time.Time    `json:"retention_until"`
	CreatedAt        time.Time    `json:"created_at"`
	UpdatedAt        time.Time    `json:"updated_at"`
}

type FlagRecord struct {
	ID             string    `json:"id"`
	EngagementID   string    `json:"engagement_id"`
	OperationID    string    `json:"operation_id"`
	CollectionID   string    `json:"collection_id"`
	Label          string    `json:"label"`
	Path           string    `json:"path"`
	Filename       string    `json:"filename"`
	Format         string    `json:"format"`
	SizeBytes      int64     `json:"size_bytes"`
	SHA256         string    `json:"sha256"`
	WalletAddress  string    `json:"wallet_address"`
	Chain          string    `json:"chain"`
	KeyType        string    `json:"key_type"`
	Fingerprint    string    `json:"fingerprint"`
	RawValue       string    `json:"raw_value"`
	RawEncoding    string    `json:"raw_encoding"`
	Captured       bool      `json:"captured"`
	StorageRef     string    `json:"storage_ref"`
	ProvenanceJSON string    `json:"provenance_json"`
	CapturedAt     time.Time `json:"captured_at"`
	PurgedAt       time.Time `json:"purged_at"`
	CreatedAt      time.Time `json:"created_at"`
}

type FlagRawExemption struct {
	FlagID   string
	RawValue string
}

type SourceTransfer struct {
	ID                     string    `json:"id"`
	EngagementID           string    `json:"engagement_id"`
	OperationID            string    `json:"operation_id"`
	SessionID              string    `json:"session_id"`
	RootPath               string    `json:"root_path"`
	ManifestSHA256         string    `json:"manifest_sha256"`
	TotalBytes             int64     `json:"total_bytes"`
	TransferredBytes       int64     `json:"transferred_bytes"`
	NextOffset             int64     `json:"next_offset"`
	ChunkChainHash         string    `json:"chunk_chain_hash"`
	ChunkPlanJSON          string    `json:"chunk_plan_json"`
	Status                 string    `json:"status"`
	Attempts               int       `json:"attempts"`
	ArchiveEvidenceRef     string    `json:"archive_evidence_ref"`
	ManifestEvidenceRef    string    `json:"manifest_evidence_ref"`
	ArchiveArtifactID      string    `json:"archive_artifact_id"`
	SourceAssetID          string    `json:"source_asset_id"`
	License                string    `json:"license"`
	AuthorizationNote      string    `json:"authorization_note"`
	HandoffStatus          string    `json:"handoff_status"`
	HandoffIndexedFiles    int       `json:"handoff_indexed_files"`
	HandoffSkippedFiles    int       `json:"handoff_skipped_files"`
	HandoffScannerFindings int       `json:"handoff_scanner_findings"`
	HandoffError           string    `json:"handoff_error"`
	HandoffMetadataJSON    string    `json:"handoff_metadata_json"`
	UpdatedAt              time.Time `json:"updated_at"`
}

type AnonymityProof struct {
	ID                            string    `json:"id"`
	EngagementID                  string    `json:"engagement_id"`
	RunID                         string    `json:"run_id"`
	OperationID                   string    `json:"operation_id"`
	CircuitGeneration             int       `json:"circuit_generation"`
	ExitFingerprintHash           string    `json:"exit_fingerprint_hash"`
	SocksCredentialHash           string    `json:"socks_credential_hash"`
	LeakChecksJSON                string    `json:"leak_checks_json"`
	Status                        string    `json:"status"`
	PartnerConfirmed              bool      `json:"partner_confirmed"`
	PartnerConfirmationArtifactID string    `json:"partner_confirmation_artifact_id"`
	PartnerConfirmedBy            string    `json:"partner_confirmed_by"`
	PartnerConfirmedAt            time.Time `json:"partner_confirmed_at"`
	EvidenceArtifactID            string    `json:"evidence_artifact_id"`
	CreatedAt                     time.Time `json:"created_at"`
	UpdatedAt                     time.Time `json:"updated_at"`
}

type BlueTeamDetection struct {
	ID                  string    `json:"id"`
	EngagementID        string    `json:"engagement_id"`
	RunID               string    `json:"run_id"`
	OperationID         string    `json:"operation_id"`
	ActionRef           string    `json:"action_ref"`
	Outcome             string    `json:"outcome"`
	TimeToDetectSeconds int       `json:"time_to_detect_seconds"`
	HighImpact          bool      `json:"high_impact"`
	AlertRef            string    `json:"alert_ref"`
	ContainmentNote     string    `json:"containment_note"`
	TelemetrySource     string    `json:"telemetry_source"`
	EvidenceArtifactID  string    `json:"evidence_artifact_id"`
	CreatedAt           time.Time `json:"created_at"`
}
