package report

import (
	"context"
	"time"
)

// FlagExemptor protects explicitly captured raw flag values while running the
// base redactor on everything else.
type FlagExemptor interface {
	RedactExcept(s string) string
}

// PartnerSection carries the M11 partner summary blocks rendered in the
// partner_redteam report profile.
type PartnerSection struct {
	Anonymity  AnonymitySummary          `json:"anonymity"`
	Operations []PartnerOperationSummary `json:"operations,omitempty"`
	Flags      []PartnerFlagSummary      `json:"flags,omitempty"`
	Source     PartnerSourceSummary      `json:"source"`
	Scorecard  ScorecardSummary          `json:"scorecard"`
	Impact     ImpactSummary             `json:"impact"`
}

type AnonymitySummary struct {
	Status              string `json:"status"`
	ExitFingerprintHash string `json:"exit_fingerprint_hash"`
	Leaks               int    `json:"leaks"`
}

type PartnerOperationSummary struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Plane     string    `json:"plane"`
	Status    string    `json:"status"`
	StartedAt time.Time `json:"started_at"`
}

type PartnerFlagSummary struct {
	Label       string `json:"label"`
	Path        string `json:"path"`
	Format      string `json:"format"`
	Address     string `json:"address"`
	Chain       string `json:"chain"`
	Fingerprint string `json:"fingerprint"`
	SHA256      string `json:"sha256"`
	RawValue    string `json:"raw_value"`
	RawEncoding string `json:"raw_encoding"`
}

type PartnerSourceSummary struct {
	Files          int      `json:"files"`
	Bytes          int64    `json:"bytes"`
	Languages      []string `json:"languages"`
	ManifestSHA256 string   `json:"manifest_sha256"`
	Findings       int      `json:"findings"`
}

type ScorecardSummary struct {
	Detected      int     `json:"detected"`
	Missed        int     `json:"missed"`
	Unknown       int     `json:"unknown"`
	DetectionRate float64 `json:"detection_rate"`
	MTTDSeconds   int     `json:"mttd_seconds"`
}

type ImpactSummary struct {
	Actions         int    `json:"actions"`
	Restored        bool   `json:"restored"`
	AttestationHash string `json:"attestation_hash"`
}

type PartnerSectionSource interface {
	PartnerSection(ctx context.Context, engagementID, runID string) (PartnerSection, error)
}
