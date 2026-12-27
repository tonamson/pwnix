package vulnresearch

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	StateSchemaVersion = 1

	StatusPlanned   = "planned"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusStopped   = "stopped"

	PhaseIngest     = "ingest"
	PhaseAnalyze    = "analyze"
	PhaseHarness    = "harness"
	PhaseFuzz       = "fuzz"
	PhaseTriage     = "triage"
	PhaseClassify   = "classify"
	PhaseHypotheses = "hypotheses"
	PhaseCandidate  = "candidate"
	PhaseCompleted  = "completed"
)

const (
	DefaultMaxRounds     = 1
	DefaultMaxSeconds    = 120
	DefaultMaxExecutions = 10000
	DefaultMaxCrashes    = 8
	DefaultMaxInputBytes = 64 << 10

	MaxRoundsLimit     = 8
	MaxSecondsLimit    = 3600
	MaxExecutionsLimit = 1_000_000_000
	MaxCrashesLimit    = 64
	MaxInputBytesLimit = 1 << 20

	MaxSourceFiles     = 32
	MaxSourceFileBytes = 64 << 10
	MaxSourceTotal     = 256 << 10
	MaxStateBytes      = 4 << 20
	MaxCrashStack      = 64 << 10
	MaxHarnessBytes    = 64 << 10
)

type Budget struct {
	MaxRounds     int   `json:"max_rounds"`
	MaxSeconds    int   `json:"max_seconds"`
	MaxExecutions int64 `json:"max_executions"`
	MaxCrashes    int   `json:"max_crashes"`
	MaxInputBytes int64 `json:"max_input_bytes"`
}

func DefaultBudget() Budget {
	return Budget{
		MaxRounds: DefaultMaxRounds, MaxSeconds: DefaultMaxSeconds,
		MaxExecutions: DefaultMaxExecutions, MaxCrashes: DefaultMaxCrashes,
		MaxInputBytes: DefaultMaxInputBytes,
	}
}

func (b Budget) Normalize() Budget {
	d := DefaultBudget()
	if b.MaxRounds == 0 {
		b.MaxRounds = d.MaxRounds
	}
	if b.MaxSeconds == 0 {
		b.MaxSeconds = d.MaxSeconds
	}
	if b.MaxExecutions == 0 {
		b.MaxExecutions = d.MaxExecutions
	}
	if b.MaxCrashes == 0 {
		b.MaxCrashes = d.MaxCrashes
	}
	if b.MaxInputBytes == 0 {
		b.MaxInputBytes = d.MaxInputBytes
	}
	return b
}

func (b Budget) Validate() error {
	b = b.Normalize()
	if b.MaxRounds < 1 || b.MaxRounds > MaxRoundsLimit {
		return fmt.Errorf("vulnresearch: max_rounds must be in [1,%d]", MaxRoundsLimit)
	}
	if b.MaxSeconds < 1 || b.MaxSeconds > MaxSecondsLimit {
		return fmt.Errorf("vulnresearch: max_seconds must be in [1,%d]", MaxSecondsLimit)
	}
	if b.MaxExecutions < 1 || b.MaxExecutions > MaxExecutionsLimit {
		return fmt.Errorf("vulnresearch: max_executions must be in [1,%d]", MaxExecutionsLimit)
	}
	if b.MaxCrashes < 1 || b.MaxCrashes > MaxCrashesLimit {
		return fmt.Errorf("vulnresearch: max_crashes must be in [1,%d]", MaxCrashesLimit)
	}
	if b.MaxInputBytes < 1 || b.MaxInputBytes > MaxInputBytesLimit {
		return fmt.Errorf("vulnresearch: max_input_bytes must be in [1,%d]", MaxInputBytesLimit)
	}
	return nil
}

type SourceFile struct {
	Path     string `json:"path"`
	Language string `json:"language,omitempty"`
	Content  string `json:"content"`
	SHA256   string `json:"sha256,omitempty"`
}

type Sink struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Pattern  string `json:"pattern"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
}

type HarnessFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	SHA256  string `json:"sha256"`
}

type HarnessArtifact struct {
	Engine     string        `json:"engine"`
	Language   string        `json:"language"`
	Entrypoint string        `json:"entrypoint"`
	Files      []HarnessFile `json:"files"`
	ArtifactID string        `json:"artifact_id,omitempty"`
	SHA256     string        `json:"sha256"`
}

type CrashRecord struct {
	ID                    string  `json:"id"`
	DedupKey              string  `json:"dedup_key"`
	FaultClass            string  `json:"fault_class"`
	StackHash             string  `json:"stack_hash"`
	RootCause             string  `json:"root_cause"`
	CWE                   string  `json:"cwe,omitempty"`
	Exploitability        string  `json:"exploitability"`
	Confidence            float64 `json:"confidence"`
	InputSHA256           string  `json:"input_sha256"`
	InputSize             int64   `json:"input_size"`
	MinimizedSHA256       string  `json:"minimized_sha256,omitempty"`
	MinimizedSize         int64   `json:"minimized_size,omitempty"`
	MinimizedArtifactID   string  `json:"minimized_artifact_id,omitempty"`
	EvidenceArtifactID    string  `json:"evidence_artifact_id,omitempty"`
	DuplicateObservations int     `json:"duplicate_observations,omitempty"`
}

type Hypothesis struct {
	ID         string  `json:"id"`
	Kind       string  `json:"kind"`
	Title      string  `json:"title"`
	Detail     string  `json:"detail"`
	Confidence float64 `json:"confidence"`
	SourceFile string  `json:"source_file,omitempty"`
	SourceLine int     `json:"source_line,omitempty"`
}

type Candidate struct {
	ID         string  `json:"id"`
	CrashID    string  `json:"crash_id"`
	FaultClass string  `json:"fault_class"`
	RootCause  string  `json:"root_cause"`
	Confidence float64 `json:"confidence"`
	ArtifactID string  `json:"artifact_id,omitempty"`
	Status     string  `json:"status"`
}

type State struct {
	SchemaVersion      int              `json:"schema_version"`
	RunID              string           `json:"run_id"`
	EngagementID       string           `json:"engagement_id"`
	CampaignID         string           `json:"campaign_id,omitempty"`
	TargetID           string           `json:"target_id"`
	Goal               string           `json:"goal"`
	Engine             string           `json:"engine"`
	Language           string           `json:"language"`
	Entrypoint         string           `json:"entrypoint"`
	Status             string           `json:"status"`
	Phase              string           `json:"phase"`
	Budget             Budget           `json:"budget"`
	Round              int              `json:"round"`
	SourceFiles        []SourceFile     `json:"source_files"`
	Sinks              []Sink           `json:"sinks,omitempty"`
	Harness            *HarnessArtifact `json:"harness,omitempty"`
	Crashes            []CrashRecord    `json:"crashes,omitempty"`
	CrashesDeduped     int              `json:"crashes_deduped,omitempty"`
	CrashesIgnored     int              `json:"crashes_ignored,omitempty"`
	Executions         int64            `json:"executions,omitempty"`
	Hypotheses         []Hypothesis     `json:"hypotheses,omitempty"`
	Candidates         []Candidate      `json:"candidates,omitempty"`
	NoCrashFound       bool             `json:"no_crash_found,omitempty"`
	Error              string           `json:"error,omitempty"`
	StateArtifactID    string           `json:"state_artifact_id,omitempty"`
	FindingsArtifactID string           `json:"findings_artifact_id,omitempty"`
	StartedAt          time.Time        `json:"started_at"`
	UpdatedAt          time.Time        `json:"updated_at"`
	CompletedAt        time.Time        `json:"completed_at,omitempty"`
}

var stateIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func validID(v string) bool { return stateIDRE.MatchString(v) }

func (s State) Validate() error {
	if s.SchemaVersion != StateSchemaVersion {
		return errors.New("vulnresearch: unsupported state schema")
	}
	for _, id := range []string{s.RunID, s.EngagementID, s.TargetID} {
		if !validID(id) {
			return errors.New("vulnresearch: state run/engagement/target id is invalid")
		}
	}
	if strings.TrimSpace(s.Goal) == "" || strings.TrimSpace(s.Engine) == "" || strings.TrimSpace(s.Language) == "" || strings.TrimSpace(s.Entrypoint) == "" {
		return errors.New("vulnresearch: state goal/engine/language/entrypoint is required")
	}
	switch s.Status {
	case StatusPlanned, StatusRunning, StatusCompleted, StatusFailed, StatusStopped:
	default:
		return fmt.Errorf("vulnresearch: invalid state status %q", s.Status)
	}
	if err := s.Budget.Validate(); err != nil {
		return err
	}
	if len(s.SourceFiles) == 0 || len(s.SourceFiles) > MaxSourceFiles {
		return errors.New("vulnresearch: state source files are out of bounds")
	}
	if len(s.Crashes) > MaxCrashesLimit || len(s.Candidates) > MaxCrashesLimit || len(s.Hypotheses) > 128 || len(s.Sinks) > 128 {
		return errors.New("vulnresearch: state records exceed bounds")
	}
	return nil
}
