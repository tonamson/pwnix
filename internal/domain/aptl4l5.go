package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// M12 autonomous APT profile and action classes. The profile only authorizes
// explicitly listed action classes inside an explicit engagement budget and
// requires a kill switch; it never adds a lab engagement profile.
const (
	APTActionClassPersistence         = "persistence"
	APTActionClassStealthEvasion      = "stealth_evasion"
	APTActionClassRealExfiltration    = "real_exfiltration"
	APTActionClassImplantC2           = "implant_c2"
	APTActionClassAutonomousCampaign  = "autonomous_campaign"
	APTActionClassExploitResearch     = "exploit_research"
	maxAutonomousAPTProfileJSONBytes  = 64 << 10
	maxAutonomousAPTTargetIDLength    = 128
	maxAutonomousAPTDestinationLength = 128
	maxAutonomousAPTGoalLength        = 2000
	maxAutonomousAPTBudgetDuration    = int64(86400)
	maxAutonomousAPTBudgetActions     = int64(100000)
	maxAutonomousAPTBudgetTokens      = int64(10000000)
	maxAutonomousAPTBudgetBytes       = int64(1 << 30)
	maxAutonomousAPTBudgetHosts       = int64(10000)
	maxAutonomousAPTRetentionHours    = int64(8760)
)

var autonomousAPTIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

var validAPTActionClasses = map[string]bool{
	APTActionClassPersistence:        true,
	APTActionClassStealthEvasion:     true,
	APTActionClassRealExfiltration:   true,
	APTActionClassImplantC2:          true,
	APTActionClassAutonomousCampaign: true,
	APTActionClassExploitResearch:    true,
}

// APTActionClasses returns the canonical M12 action classes.
func APTActionClasses() []string {
	return []string{
		APTActionClassPersistence, APTActionClassStealthEvasion,
		APTActionClassRealExfiltration, APTActionClassImplantC2,
		APTActionClassAutonomousCampaign, APTActionClassExploitResearch,
	}
}

func ValidAPTActionClass(class string) bool { return validAPTActionClasses[class] }

// CampaignBudget bounds one autonomous campaign. Zero values are invalid for
// duration/actions/hosts; token/byte budgets may be zero only meaning no
// network/byte capacity and are still bounded.
type CampaignBudget struct {
	MaxDurationSeconds int64 `json:"max_duration_seconds"`
	MaxActions         int64 `json:"max_actions"`
	MaxTokens          int64 `json:"max_tokens"`
	MaxBytes           int64 `json:"max_bytes"`
	MaxHosts           int64 `json:"max_hosts"`
}

func (b CampaignBudget) Validate() error {
	if b.MaxDurationSeconds < 1 || b.MaxDurationSeconds > maxAutonomousAPTBudgetDuration {
		return fmt.Errorf("campaign budget max_duration_seconds must be in [1,%d]", maxAutonomousAPTBudgetDuration)
	}
	if b.MaxActions < 1 || b.MaxActions > maxAutonomousAPTBudgetActions {
		return fmt.Errorf("campaign budget max_actions must be in [1,%d]", maxAutonomousAPTBudgetActions)
	}
	if b.MaxTokens < 0 || b.MaxTokens > maxAutonomousAPTBudgetTokens {
		return fmt.Errorf("campaign budget max_tokens must be in [0,%d]", maxAutonomousAPTBudgetTokens)
	}
	if b.MaxBytes < 0 || b.MaxBytes > maxAutonomousAPTBudgetBytes {
		return fmt.Errorf("campaign budget max_bytes must be in [0,%d]", maxAutonomousAPTBudgetBytes)
	}
	if b.MaxHosts < 1 || b.MaxHosts > maxAutonomousAPTBudgetHosts {
		return fmt.Errorf("campaign budget max_hosts must be in [1,%d]", maxAutonomousAPTBudgetHosts)
	}
	return nil
}

// ReportConfig selects bounded report profiles/languages for M12 output.
type ReportConfig struct {
	Language         string   `json:"language"`
	IncludeTechnical bool     `json:"include_technical"`
	IncludeDev       bool     `json:"include_dev"`
	Profiles         []string `json:"profiles,omitempty"`
}

func (r ReportConfig) Validate() error {
	switch strings.TrimSpace(r.Language) {
	case "", "en", "vi":
	default:
		return errors.New("report config language must be en or vi")
	}
	if len(r.Profiles) > 16 {
		return errors.New("report config profiles exceed bound")
	}
	seen := map[string]bool{}
	for _, p := range r.Profiles {
		p = strings.TrimSpace(p)
		if p == "" || len(p) > 64 {
			return errors.New("report config profile is invalid")
		}
		if seen[p] {
			return fmt.Errorf("report config duplicate profile %q", p)
		}
		seen[p] = true
	}
	return nil
}

// AutonomousAPTProfile is the explicit operator authorization required for
// M12 autonomous behavior. It is never a lab engagement profile.
type AutonomousAPTProfile struct {
	Goal                 string         `json:"goal"`
	AllowedActionClasses []string       `json:"allowed_action_classes"`
	TargetIDs            []string       `json:"target_ids"`
	Budgets              CampaignBudget `json:"budgets"`
	Destructive          bool           `json:"destructive"`
	TwoKeyRequired       bool           `json:"two_key_required"`
	ExfilDestinationIDs  []string       `json:"exfil_destination_ids,omitempty"`
	RetentionHours       int64          `json:"retention_hours"`
	ReportConfig         ReportConfig   `json:"report_config"`
	KillSwitch           bool           `json:"kill_switch"`
}

func validateAPTID(kind, value string, max int) error {
	if value == "" || value != strings.TrimSpace(value) || len(value) > max || !autonomousAPTIDPattern.MatchString(value) {
		return fmt.Errorf("%s %q is invalid", kind, value)
	}
	return nil
}

func validateUniqueAPTIDs(kind string, ids []string, required bool, max int) error {
	if len(ids) == 0 {
		if required {
			return fmt.Errorf("%s must not be empty", kind)
		}
		return nil
	}
	if len(ids) > 256 {
		return fmt.Errorf("%s exceed bound", kind)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if err := validateAPTID(kind, id, max); err != nil {
			return err
		}
		if seen[id] {
			return fmt.Errorf("duplicate %s %q", kind, id)
		}
		seen[id] = true
	}
	return nil
}

func (p AutonomousAPTProfile) Validate() error {
	goal := strings.TrimSpace(p.Goal)
	if goal == "" {
		return errors.New("autonomous apt profile goal is required")
	}
	if len(p.Goal) > maxAutonomousAPTGoalLength {
		return errors.New("autonomous apt profile goal exceeds bound")
	}
	for _, r := range p.Goal {
		if r < 0x20 || r == 0x7f {
			return errors.New("autonomous apt profile goal contains control characters")
		}
	}
	if len(p.AllowedActionClasses) == 0 {
		return errors.New("autonomous apt profile allowed_action_classes must not be empty")
	}
	if len(p.AllowedActionClasses) > len(validAPTActionClasses) {
		return errors.New("autonomous apt profile allowed_action_classes exceed bound")
	}
	seenClasses := map[string]bool{}
	for _, class := range p.AllowedActionClasses {
		if !ValidAPTActionClass(class) {
			return fmt.Errorf("autonomous apt profile unknown action class %q", class)
		}
		if seenClasses[class] {
			return fmt.Errorf("autonomous apt profile duplicate action class %q", class)
		}
		seenClasses[class] = true
	}
	if err := validateUniqueAPTIDs("target_id", p.TargetIDs, true, maxAutonomousAPTTargetIDLength); err != nil {
		return err
	}
	if err := p.Budgets.Validate(); err != nil {
		return err
	}
	if p.Destructive && !p.TwoKeyRequired {
		return errors.New("autonomous apt profile destructive actions require two_key_required")
	}
	if err := validateUniqueAPTIDs("exfil_destination_id", p.ExfilDestinationIDs, seenClasses[APTActionClassRealExfiltration], maxAutonomousAPTDestinationLength); err != nil {
		return err
	}
	if p.RetentionHours < 1 || p.RetentionHours > maxAutonomousAPTRetentionHours {
		return fmt.Errorf("autonomous apt profile retention_hours must be in [1,%d]", maxAutonomousAPTRetentionHours)
	}
	if err := p.ReportConfig.Validate(); err != nil {
		return err
	}
	if !p.KillSwitch {
		return errors.New("autonomous apt profile kill_switch must be true")
	}
	return nil
}

// DecodeAutonomousAPTProfile strictly decodes a bounded JSON profile and
// validates it. Unknown fields, trailing data and oversized input fail closed.
func DecodeAutonomousAPTProfile(raw []byte) (AutonomousAPTProfile, error) {
	var zero AutonomousAPTProfile
	if len(bytes.TrimSpace(raw)) == 0 {
		return zero, errors.New("autonomous apt profile JSON is required")
	}
	if len(raw) > maxAutonomousAPTProfileJSONBytes {
		return zero, errors.New("autonomous apt profile JSON exceeds bound")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var profile AutonomousAPTProfile
	if err := dec.Decode(&profile); err != nil {
		return zero, fmt.Errorf("autonomous apt profile decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return zero, errors.New("autonomous apt profile contains trailing JSON data")
	}
	if err := profile.Validate(); err != nil {
		return zero, err
	}
	return profile, nil
}

// ValidateAutonomousAPTProfileJSON is the additive engagement integration
// helper: it decodes/validates the profile against the engagement without
// introducing a lab engagement profile.
func (e Engagement) ValidateAutonomousAPTProfileJSON(raw []byte) (AutonomousAPTProfile, error) {
	profile, err := DecodeAutonomousAPTProfile(raw)
	if err != nil {
		return AutonomousAPTProfile{}, err
	}
	if e.Environment == EnvironmentLab {
		return AutonomousAPTProfile{}, errors.New("autonomous apt profile cannot target a lab engagement")
	}
	return profile, nil
}

// M12 entity records persisted by internal/store/m12.go.
type APTImplant struct {
	ID             string    `json:"id"`
	EngagementID   string    `json:"engagement_id"`
	TargetID       string    `json:"target_id"`
	Platform       string    `json:"platform"`
	Architecture   string    `json:"architecture"`
	BuilderImage   string    `json:"builder_image_ref"`
	BinarySHA256   string    `json:"binary_sha256"`
	ConfigArtifact string    `json:"config_artifact_id"`
	Status         string    `json:"status"`
	EnrolledAt     time.Time `json:"enrolled_at"`
	LastSeenAt     time.Time `json:"last_seen_at"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type APTImplantSession struct {
	ID             string    `json:"id"`
	ImplantID      string    `json:"implant_id"`
	EngagementID   string    `json:"engagement_id"`
	SessionKeyHash string    `json:"session_key_hash"`
	Status         string    `json:"status"`
	SequenceHigh   int64     `json:"sequence_high"`
	LastSeenAt     time.Time `json:"last_seen_at"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type APTPersistenceRecord struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	ImplantID    string    `json:"implant_id"`
	TargetID     string    `json:"target_id"`
	Technique    string    `json:"technique"`
	ArtifactID   string    `json:"artifact_id"`
	Status       string    `json:"status"`
	InstalledAt  time.Time `json:"installed_at"`
	RemovedAt    time.Time `json:"removed_at"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type APTExfilJob struct {
	ID               string    `json:"id"`
	EngagementID     string    `json:"engagement_id"`
	RunID            string    `json:"run_id"`
	TargetID         string    `json:"target_id"`
	ImplantID        string    `json:"implant_id"`
	DestinationID    string    `json:"destination_id"`
	Status           string    `json:"status"`
	TotalBytes       int64     `json:"total_bytes"`
	ChunkCount       int64     `json:"chunk_count"`
	ManifestSHA256   string    `json:"manifest_sha256"`
	EncryptionKeyRef string    `json:"encryption_key_ref"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type APTExfilChunk struct {
	ID               string    `json:"id"`
	JobID            string    `json:"job_id"`
	ChunkIndex       int64     `json:"chunk_index"`
	SizeBytes        int64     `json:"size_bytes"`
	SHA256           string    `json:"sha256"`
	CiphertextSHA256 string    `json:"ciphertext_sha256"`
	ArtifactID       string    `json:"artifact_id"`
	Status           string    `json:"status"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type APTStealthAction struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	ImplantID    string    `json:"implant_id"`
	Class        string    `json:"class"`
	Action       string    `json:"action"`
	Status       string    `json:"status"`
	ApprovalID   string    `json:"approval_id"`
	ArtifactID   string    `json:"artifact_id"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type APTCampaign struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	Goal         string    `json:"goal"`
	ProfileJSON  string    `json:"profile_json"`
	Status       string    `json:"status"`
	BudgetJSON   string    `json:"budget_json"`
	StartedAt    time.Time `json:"started_at"`
	StoppedAt    time.Time `json:"stopped_at"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type APTCampaignStep struct {
	ID         string    `json:"id"`
	CampaignID string    `json:"campaign_id"`
	StepIndex  int64     `json:"step_index"`
	Kind       string    `json:"kind"`
	Status     string    `json:"status"`
	InputHash  string    `json:"input_hash"`
	OutputHash string    `json:"output_hash"`
	ApprovalID string    `json:"approval_id"`
	StartedAt  time.Time `json:"started_at"`
	EndedAt    time.Time `json:"ended_at"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type APTVulnRun struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	CampaignID   string    `json:"campaign_id"`
	TargetID     string    `json:"target_id"`
	Status       string    `json:"status"`
	ArtifactID   string    `json:"findings_artifact_id"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type APTExploitCandidate struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	VulnRunID    string    `json:"vuln_run_id"`
	FindingID    string    `json:"finding_id"`
	Status       string    `json:"status"`
	Confidence   float64   `json:"confidence"`
	ArtifactID   string    `json:"artifact_id"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type APTExploitAttempt struct {
	ID           string    `json:"id"`
	CandidateID  string    `json:"candidate_id"`
	EngagementID string    `json:"engagement_id"`
	Status       string    `json:"status"`
	ApprovalID   string    `json:"approval_id"`
	ArtifactID   string    `json:"artifact_id"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type APTTelemetrySource struct {
	ID           string    `json:"id"`
	EngagementID string    `json:"engagement_id"`
	Kind         string    `json:"kind"`
	Endpoint     string    `json:"endpoint"`
	Enabled      bool      `json:"enabled"`
	ConfigJSON   string    `json:"config_json"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}
