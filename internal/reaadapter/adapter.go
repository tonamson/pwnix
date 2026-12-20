package reaadapter

import (
	"context"
	"time"

	"pwnix/internal/platform"
)

const (
	// ArtifactMountPath is the fixed read-only artifact mount root inside the
	// isolated REA container. Adapter inputs can never escape this root.
	ArtifactMountPath = "/work/input"

	// Evidence import bounds (V4 addendum section 5.2).
	MaxEvidenceBytes         int64 = 8 << 20
	MaxEvidenceFacts               = 5000
	MaxEvidenceDepth               = 64
	MaxEvidenceKeysPerObject       = 256
	MaxEvidenceStringBytes         = 4096
	MaxEvidenceLimitations         = 1024
	MaxEvidenceIDs                 = 1024

	DefaultTimeout = 2 * time.Minute
	MaxTimeout     = 15 * time.Minute
)

// Request is one bounded, read-only REA analysis request. Command must be one
// of the fixed allowlisted REA commands (or derivable from TargetKind when
// empty). Args are validated per command and never passed through a shell.
type Request struct {
	AnalysisID   string
	ArtifactPath string
	TargetKind   string
	Command      string
	Args         []string
	MaxBytes     int64
	Timeout      time.Duration
}

// Fact is one bounded, redacted, untrusted fact imported from REA evidence.
type Fact struct {
	ID         string `json:"id,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Key        string `json:"key,omitempty"`
	Summary    string `json:"summary,omitempty"`
	Value      string `json:"value,omitempty"`
	Source     string `json:"source,omitempty"`
	EvidenceID string `json:"evidence_id,omitempty"`
	Confidence string `json:"confidence,omitempty"`
}

// Result is the bounded, redacted result of one REA analysis. EvidenceJSON is
// deterministic bounded JSON marked untrusted; callers presenting it to a
// model must use WrapEvidenceForModel with a per-run nonce.
type Result struct {
	Version      string
	EvidenceJSON []byte
	Facts        []Fact
	Limitations  []string
	Redactions   int
	EvidenceIDs  []string
}

// ProviderStatus is one REA/provider probe row. Status is one of available,
// unavailable, license_gated, unverified or skipped.
type ProviderStatus struct {
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	Version      string   `json:"version,omitempty"`
	License      string   `json:"license"`
	Status       string   `json:"status"`
	Reason       string   `json:"reason,omitempty"`
	Bundled      bool     `json:"bundled"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// DoctorReport is the validated REA runtime and provider readiness report.
type DoctorReport struct {
	Version          string           `json:"version"`
	NodeVersion      string           `json:"node_version"`
	SupportedRuntime bool             `json:"supported_runtime"`
	Providers        []ProviderStatus `json:"providers"`
}

// Adapter is the pinned REA adapter contract used by the engine and
// rea_analyst role.
type Adapter interface {
	Doctor(ctx context.Context) (DoctorReport, error)
	Analyze(ctx context.Context, req Request) (Result, error)
	Capabilities(ctx context.Context) ([]platform.Capability, error)
}

// Executor runs a fixed argv inside the isolated REA container. It receives
// no host environment, host MCP configuration, vault or network credentials.
type Executor interface {
	Run(ctx context.Context, argv []string, stdin []byte) (stdout, stderr []byte, err error)
}
