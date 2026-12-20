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

	// Bounded raw-proof side channel limits (values captured before the
	// model-facing evidence redaction). Raw proofs are never serialized into
	// EvidenceJSON/Facts; oversized raw proof output fails closed.
	MaxRawProofItems      = 256
	MaxRawProofValueBytes = 1 << 20 // 1 MiB per raw proof value
	MaxRawProofTotalBytes = MaxEvidenceBytes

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
	// EngagementID and ArtifactSourcePath are additive engine/runtime
	// provenance fields used by production isolated executors. They are never
	// passed into REA argv or model-facing evidence.
	EngagementID       string
	ArtifactSourcePath string
}

type requestContextKey struct{}

// WithRequest attaches a copy of req to ctx for isolated Executor
// implementations that need to stage the read-only artifact mount.
func WithRequest(ctx context.Context, req Request) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestContextKey{}, req)
}

// RequestFromContext returns the request bound by CLIAdapter/MCPAdapter for
// the current Execute call.
func RequestFromContext(ctx context.Context) (Request, bool) {
	if ctx == nil {
		return Request{}, false
	}
	req, ok := ctx.Value(requestContextKey{}).(Request)
	return req, ok
}

// RawProof is one bounded raw target proof value captured before the
// model-facing redaction pass. It is carried on Result as an additive side
// channel for the engine's encrypted evidence pipeline and must never be
// copied into EvidenceJSON, Facts, summaries, events or model prompts.
type RawProof struct {
	Kind              string `json:"kind,omitempty"`
	Key               string `json:"key,omitempty"`
	Source            string `json:"source,omitempty"`
	Value             string `json:"value"`
	Encoding          string `json:"encoding,omitempty"`
	EvidenceID        string `json:"evidence_id,omitempty"`
	Confidence        string `json:"confidence,omitempty"`
	SecretClass       string `json:"secret_class,omitempty"`
	RedactedInSummary bool   `json:"redacted_in_summary"`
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
	// RawProofs carries bounded raw proof values captured before redaction.
	// Engines capture these into the encrypted target-evidence store; they
	// are never part of the model-facing EvidenceJSON/Facts summary.
	RawProofs []RawProof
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
