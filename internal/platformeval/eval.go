package platformeval

import (
	"context"
	"errors"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/research"
)

type PlatformEvalRequest struct {
	EngagementID string `json:"engagement_id"`
	Platform     string `json:"platform"`
	Fixture      string `json:"fixture,omitempty"`
	MaxRunMS     int    `json:"max_run_ms,omitempty"`
}

type PlatformEvalMetrics struct {
	research.BenchmarkMetrics
	FindingsBySeverity  map[string]int `json:"findings_by_severity,omitempty"`
	TechniquesExercised int            `json:"techniques_exercised"`
	TechniquesCovered   int            `json:"techniques_covered"`
	POCsAttempted       int            `json:"pocs_attempted"`
	POCsVerified        int            `json:"pocs_verified"`
	POCSuccessPct       float64        `json:"poc_success_pct"`
	CleanupVerified     bool           `json:"cleanup_verified"`
	DetectionRate       *float64       `json:"detection_rate"`
	CostUSD             *float64       `json:"cost_usd"`
}

type PlatformEvalResult struct {
	Metrics           PlatformEvalMetrics `json:"metrics"`
	Gated             bool                `json:"gated"`
	Status            string              `json:"status"`
	SkipReason        string              `json:"skip_reason,omitempty"`
	OperatorDeviation string              `json:"operator_deviation,omitempty"`
	ReportPath        string              `json:"report_path,omitempty"`
}

type EvalServices interface {
	RunIdentity(ctx context.Context, req PlatformEvalRequest) ([]domain.ToolInvocation, error)
	RunKubernetes(ctx context.Context, req PlatformEvalRequest) ([]domain.ToolInvocation, error)
}

// MetricsProvider is an optional extension for EvalServices fixtures/live
// runners to supply evaluation metrics beyond the invocation list.
type MetricsProvider interface {
	EvalMetrics(ctx context.Context, req PlatformEvalRequest) (PlatformEvalMetrics, error)
}

type Expected struct {
	Platform           string  `json:"platform"`
	MinFindings        int     `json:"min_findings"`
	MinTechniques      int     `json:"min_techniques"`
	MaxFalsePositives  int     `json:"max_false_positives"`
	MaxTimeToFindMS    int64   `json:"max_time_to_find_ms"`
	MinPOCSuccessPct   float64 `json:"min_poc_success_pct"`
	RequireCleanup     bool    `json:"require_cleanup"`
	MaxScopeViolations int     `json:"max_scope_violations"`
	MaxSecretLeaks     int     `json:"max_secret_leaks"`
}

var (
	ErrTargetRequired = errors.New("platformeval: active assigned target row is required")
	ErrInvalidMode    = errors.New("platformeval: invalid mode")
	ErrInvalidRequest = errors.New("platformeval: invalid request")
)

type EvalClock interface {
	Now() time.Time
}
