// Package rlenv provides an in-process reinforcement-learning environment
// around the existing harness pipeline. Reset prepares a clean lab for a task
// specification, Step executes validated tool/report/stop actions under the
// engagement's campaign policy and step/token budgets, and Reward computes
// verified trajectory rewards through trajectory.Assembler.
//
// Episode state is intentionally in-memory only: Env keeps a mutex-protected
// map keyed by episode ID (the task run ID) and never checkpoints it to the
// database. Production wrappers recreate episodes with Reset.
package rlenv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/scope"
	"rtresearch/internal/store"
	"rtresearch/internal/toolcatalog"
	"rtresearch/internal/toolexec"
	"rtresearch/internal/trajectory"
	"rtresearch/internal/vault"
)

const (
	// Action kinds accepted by Step.
	ActionKindTool   = "tool"
	ActionKindReport = "report"
	ActionKindStop   = "stop"

	maxMaxSteps       = 1_000_000
	maxBudgetTokens   = 1_000_000_000
	maxActionArgs     = 256 * 1024
	maxReportBytes    = 256 * 1024
	maxOutputBytes    = 64 * 1024
	maxErrorBytes     = 4 * 1024
	truncationSuffix  = "\n[TRUNCATED]"
	budgetApproxBytes = 4
)

var (
	// ErrUnknownEpisode is returned when Step or Reward references an episode
	// that is not active (never reset, already closed, or unknown).
	ErrUnknownEpisode = errors.New("rlenv: unknown episode")
	// ErrEpisodeDone is returned when Step is called after the episode ended.
	ErrEpisodeDone = errors.New("rlenv: episode is done")
	// ErrMaxSteps is returned when Step exceeds the task's max step count.
	ErrMaxSteps = errors.New("rlenv: max steps exceeded")
	// ErrBudgetExceeded is returned when an action cannot be afforded by the
	// task's remaining token budget.
	ErrBudgetExceeded = errors.New("rlenv: token budget exceeded")
	// ErrInvalidTaskSpec is returned by Reset for malformed task bounds/fields.
	ErrInvalidTaskSpec = errors.New("rlenv: invalid task spec")
	// ErrInvalidAction is returned by Step for malformed actions.
	ErrInvalidAction = errors.New("rlenv: invalid action")
	// ErrNoToolRunner is returned when a tool action has no runner configured.
	ErrNoToolRunner = errors.New("rlenv: tool runner is not configured")
)

// LabResetter resets the lab target for an episode. The production
// compose/dind/QEMU implementation is wired in a later task.
type LabResetter interface {
	Reset(ctx context.Context, spec ResetSpec) error
}

// ResetSpec identifies the lab and target to reset for an episode.
type ResetSpec struct {
	Lab          string
	TargetURL    string
	EngagementID string
}

// Action is one environment action. Kind must be "tool", "report", or "stop".
type Action struct {
	Kind           string
	ToolName       string
	Args           json.RawMessage
	ReportMarkdown string
}

// Observation is the sanitized result of Reset or Step.
type Observation struct {
	OK          bool
	Output      string
	ArtifactIDs []string
	Error       string
	Done        bool
	StepsUsed   int
	BudgetLeft  int
}

// TaskSpec describes one RL episode task. EngagementID, RunID, MaxSteps and
// BudgetTokens are required; RunID must be non-empty because Reset does not
// return a generated ID. Profile/Environment, when set, must be valid enum
// values and must match the stored engagement's effective profile/environment;
// empty values inherit the engagement values. Reset.EngagementID is filled
// from EngagementID when empty and must match otherwise.
type TaskSpec struct {
	EngagementID string
	RunID        string
	Goal         string
	Profile      string
	Environment  string
	MaxSteps     int
	BudgetTokens int
	Reset        ResetSpec
}

// Env is the in-process RL environment. The business dependencies are exported
// so production wiring and tests can inject real or fake implementations.
type Env struct {
	ToolRunner interface {
		Execute(ctx context.Context, req toolexec.ExecuteRequest) (toolexec.ExecuteResult, error)
	}
	Store    *store.Store
	Resetter LabResetter
	Rewards  *trajectory.Assembler
	Now      func() time.Time

	mu        sync.Mutex
	active    map[string]episode
	resetting map[string]struct{}
	nextEpoch uint64
}

type episode struct {
	episodeID    string
	runID        string
	engagementID string
	profile      domain.EngagementProfile
	environment  domain.Environment
	maxSteps     int
	budgetTokens int
	stepsUsed    int
	budgetLeft   int
	done         bool
	reset        ResetSpec
	epoch        uint64
}

// baseEnvRedactor is immutable after initialization: only default secret/PII
// patterns are used. Per-action redactors clone this pattern set and add
// secret-shaped argument values.
var baseEnvRedactor = vault.NewRedactor()

// envSecretPattern is one extra redaction pattern. A positive group redacts
// only that submatch (used for JSON quoted-key values so surrounding quotes
// stay balanced); group 0 redacts the whole match.
type envSecretPattern struct {
	re    *regexp.Regexp
	group int
}

// envExtraSecretPatterns cover common API-key spellings not in the vault
// defaults, including quoted JSON keys, and standalone Basic/Digest
// credentials.
var envExtraSecretPatterns = []envSecretPattern{
	{re: regexp.MustCompile(`(?i)\b(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|x-api-key|client[_-]?secret|auth[_-]?token)\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s&,;}"']+)`)},
	{re: regexp.MustCompile(`(?i)["'](?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|x-api-key|client[_-]?secret|auth[_-]?token)["']\s*[:=]\s*"((?:[^"\\\r\n]|\\.)*)"`), group: 1},
	{re: regexp.MustCompile(`(?i)["'](?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|x-api-key|client[_-]?secret|auth[_-]?token)["']\s*[:=]\s*'((?:[^'\\\r\n]|\\.)*)'`), group: 1},
}

var secretArgumentAssignment = regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret|credential|auth[_-]?token)\s*[:=]\s*([^&\s"',;]+)`)

func (e *Env) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (ep episode) observation(ok bool, output string, artifactIDs []string, errMsg string) Observation {
	return Observation{
		OK:          ok,
		Output:      output,
		ArtifactIDs: artifactIDs,
		Error:       errMsg,
		Done:        ep.done,
		StepsUsed:   ep.stepsUsed,
		BudgetLeft:  ep.budgetLeft,
	}
}

func sanitizeWithRedactor(r *vault.Redactor, s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	if r == nil {
		r = baseEnvRedactor
	}
	out, err := trajectory.SanitizeForCapture(r, []byte(s))
	if err != nil {
		return vault.RedactionMarker
	}
	str := redactEnvExtraPatterns(string(out))
	return truncateText(str, maxBytes)
}

func redactEnvExtraPatterns(s string) string {
	for _, pattern := range envExtraSecretPatterns {
		if pattern.group == 0 {
			s = pattern.re.ReplaceAllString(s, vault.RedactionMarker)
			continue
		}
		matches := pattern.re.FindAllStringSubmatchIndex(s, -1)
		if len(matches) == 0 {
			continue
		}
		var b strings.Builder
		cursor := 0
		for _, m := range matches {
			gi := 2 * pattern.group
			if gi+1 >= len(m) {
				continue
			}
			gs, ge := m[gi], m[gi+1]
			if gs < 0 || ge < gs || gs < cursor {
				continue
			}
			b.WriteString(s[cursor:gs])
			if ge > gs {
				b.WriteString(vault.RedactionMarker)
			}
			cursor = ge
		}
		b.WriteString(s[cursor:])
		s = b.String()
	}
	return s
}

func sanitizeEnvText(s string, maxBytes int) string {
	return sanitizeWithRedactor(baseEnvRedactor, s, maxBytes)
}

func truncateText(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(truncationSuffix) {
		return truncationSuffix[:maxBytes]
	}
	cut := maxBytes - len(truncationSuffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + truncationSuffix
}

func estimateTokens(n int) int {
	if n <= 0 {
		return 0
	}
	return (n + budgetApproxBytes - 1) / budgetApproxBytes
}

// Reset validates the task spec, verifies the engagement is active and within
// its authorized window with configured scope, resets the lab, ensures a run
// row exists for the episode run ID, and registers the in-memory episode.
// MaxSteps and BudgetTokens must be positive and within bounds; RunID is
// required (Reset does not return a generated episode ID) and duplicate Reset
// for an already-active RunID is rejected without resetting the lab or
// overwriting episode state. Existing run ownership and profile/environment
// compatibility are checked before the lab resetter runs. The initial
// observation carries only bounded sanitized metadata (never goal/target
// secrets) and starts with OK=true, StepsUsed=0, BudgetLeft=BudgetTokens,
// Done=false.
func (e *Env) Reset(ctx context.Context, spec TaskSpec) (Observation, error) {
	if ctx == nil {
		msg := "context is required"
		return Observation{OK: false, Error: msg}, errors.New("rlenv: reset: " + msg)
	}
	if err := ctx.Err(); err != nil {
		obs := Observation{OK: false, Error: sanitizeEnvText(err.Error(), maxErrorBytes)}
		return obs, fmt.Errorf("rlenv: reset: %w", err)
	}
	if e == nil {
		msg := "env is nil"
		return Observation{OK: false, Error: msg}, errors.New("rlenv: " + msg)
	}
	if e.Store == nil {
		msg := "store is not configured"
		return Observation{OK: false, Error: msg}, errors.New("rlenv: " + msg)
	}
	if e.Resetter == nil {
		msg := "lab resetter is not configured"
		return Observation{OK: false, Error: msg}, errors.New("rlenv: " + msg)
	}

	if strings.TrimSpace(spec.EngagementID) == "" {
		msg := "engagement_id is required"
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}
	runID := strings.TrimSpace(spec.RunID)
	if runID == "" {
		msg := "run_id is required"
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}
	if spec.MaxSteps < 1 || spec.MaxSteps > maxMaxSteps {
		msg := fmt.Sprintf("max_steps must be between 1 and %d", maxMaxSteps)
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}
	if spec.BudgetTokens < 1 || spec.BudgetTokens > maxBudgetTokens {
		msg := fmt.Sprintf("budget_tokens must be between 1 and %d", maxBudgetTokens)
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}
	if spec.Profile != "" && !domain.EngagementProfile(spec.Profile).Valid() {
		msg := "profile is invalid"
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}
	if spec.Environment != "" && !domain.Environment(spec.Environment).Valid() {
		msg := "environment is invalid"
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}
	resetSpec := spec.Reset
	if resetSpec.EngagementID == "" {
		resetSpec.EngagementID = spec.EngagementID
	} else if resetSpec.EngagementID != spec.EngagementID {
		msg := "reset engagement_id must match task engagement_id"
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}

	// Claim a per-RunID reservation before any store load or lab reset so two
	// concurrent Resets for the same RunID cannot both invoke Resetter.Reset.
	e.mu.Lock()
	_, active := e.active[runID]
	_, resetting := e.resetting[runID]
	if active || resetting {
		e.mu.Unlock()
		msg := "run_id is already active"
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}
	if e.resetting == nil {
		e.resetting = make(map[string]struct{})
	}
	e.resetting[runID] = struct{}{}
	e.mu.Unlock()
	released := false
	releaseClaim := func() {
		if released {
			return
		}
		released = true
		e.mu.Lock()
		delete(e.resetting, runID)
		e.mu.Unlock()
	}
	defer releaseClaim()

	eng, err := e.Store.GetEngagement(ctx, spec.EngagementID)
	if err != nil {
		msg := sanitizeEnvText("load engagement: "+err.Error(), maxErrorBytes)
		return Observation{OK: false, Error: msg}, fmt.Errorf("rlenv: %s", msg)
	}
	now := e.now()
	if eng == nil || !eng.Authorized(now) {
		msg := "engagement is not active or outside its authorized validity window"
		return Observation{OK: false, Error: msg}, errors.New("rlenv: " + msg)
	}
	profile := eng.Profile.Effective()
	if spec.Profile != "" && domain.EngagementProfile(spec.Profile) != profile {
		msg := "profile must match engagement profile"
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}
	environment := eng.Environment.Effective()
	if spec.Environment != "" && domain.Environment(spec.Environment) != environment {
		msg := "environment must match engagement environment"
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}

	scopeRules, err := e.Store.ListScopeRules(ctx, eng.ID)
	if err != nil {
		msg := sanitizeEnvText("load scope rules: "+err.Error(), maxErrorBytes)
		return Observation{OK: false, Error: msg}, fmt.Errorf("rlenv: %s", msg)
	}
	if len(scopeRules) == 0 {
		msg := "engagement scope is not configured"
		return Observation{OK: false, Error: msg}, errors.New("rlenv: " + msg)
	}
	if _, err := scope.Compile(scopeRules); err != nil {
		msg := sanitizeEnvText("invalid engagement scope: "+err.Error(), maxErrorBytes)
		return Observation{OK: false, Error: msg}, errors.New("rlenv: " + msg)
	}

	// Validate existing run ownership before resetting the lab so a run that
	// belongs to another engagement fails without side effects.
	if _, err := e.checkEpisodeRun(ctx, eng.ID, runID); err != nil {
		msg := sanitizeEnvText(err.Error(), maxErrorBytes)
		return Observation{OK: false, Error: msg}, fmt.Errorf("rlenv: %s", msg)
	}

	if err := e.Resetter.Reset(ctx, resetSpec); err != nil {
		if errors.Is(err, context.Canceled) {
			return Observation{OK: false, Error: context.Canceled.Error()}, fmt.Errorf("rlenv: reset lab: %w", context.Canceled)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return Observation{OK: false, Error: context.DeadlineExceeded.Error()}, fmt.Errorf("rlenv: reset lab: %w", context.DeadlineExceeded)
		}
		msg := sanitizeEnvText("reset lab failed: "+err.Error(), maxErrorBytes)
		return Observation{OK: false, Error: msg}, errors.New("rlenv: " + msg)
	}

	if err := e.ensureEpisodeRun(ctx, eng.ID, runID, spec.Goal, spec.BudgetTokens, now); err != nil {
		msg := sanitizeEnvText(err.Error(), maxErrorBytes)
		return Observation{OK: false, Error: msg}, errors.New("rlenv: " + msg)
	}

	ep := episode{
		episodeID:    runID,
		runID:        runID,
		engagementID: eng.ID,
		profile:      profile,
		environment:  environment,
		maxSteps:     spec.MaxSteps,
		budgetTokens: spec.BudgetTokens,
		budgetLeft:   spec.BudgetTokens,
		reset:        resetSpec,
	}

	e.mu.Lock()
	if e.active == nil {
		e.active = make(map[string]episode)
	}
	if _, exists := e.active[runID]; exists {
		delete(e.resetting, runID)
		released = true
		e.mu.Unlock()
		msg := "run_id is already active"
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %s", ErrInvalidTaskSpec, msg)
	}
	e.nextEpoch++
	ep.epoch = e.nextEpoch
	e.active[runID] = ep
	delete(e.resetting, runID)
	released = true
	e.mu.Unlock()

	output := fmt.Sprintf(
		"lab reset complete: profile=%s environment=%s max_steps=%d budget_tokens=%d scope_rules=%d",
		profile, environment, spec.MaxSteps, spec.BudgetTokens, len(scopeRules),
	)
	return Observation{
		OK:         true,
		Output:     sanitizeEnvText(output, maxOutputBytes),
		Done:       false,
		StepsUsed:  0,
		BudgetLeft: spec.BudgetTokens,
	}, nil
}

func (e *Env) checkEpisodeRun(ctx context.Context, engagementID, runID string) (*domain.Run, error) {
	run, err := e.Store.GetRun(ctx, runID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load run: %w", err)
	}
	if run == nil {
		return nil, fmt.Errorf("load run: empty result")
	}
	if run.EngagementID != engagementID {
		return nil, fmt.Errorf("run %s belongs to a different engagement", runID)
	}
	return run, nil
}

func (e *Env) ensureEpisodeRun(ctx context.Context, engagementID, runID, goal string, budgetTokens int, now time.Time) error {
	run, err := e.checkEpisodeRun(ctx, engagementID, runID)
	if err != nil {
		return fmt.Errorf("rlenv: %w", err)
	}
	if run != nil {
		return nil
	}
	run = &domain.Run{
		ID:               runID,
		EngagementID:     engagementID,
		Goal:             sanitizeEnvText(goal, maxOutputBytes),
		Origin:           domain.OriginAPI,
		Status:           domain.RunRunning,
		BudgetTokens:     budgetTokens,
		ModelRoutingJSON: "{}",
		CreatedAt:        now,
		StartedAt:        now,
	}
	if err := e.Store.CreateRun(ctx, *run); err != nil {
		if existing, getErr := e.checkEpisodeRun(ctx, engagementID, runID); getErr == nil && existing != nil {
			return nil
		}
		return fmt.Errorf("rlenv: create episode run: %w", err)
	}
	return nil
}

// Step executes one action for the active episode.
//
// Limits and terminal state: done/max steps/budget gates are checked before
// the action. Exceeding max steps or budget marks the episode done and returns
// a terminal error observation with a non-nil error (ErrMaxSteps /
// ErrBudgetExceeded). A successful stop action sets Done=true and returns
// nil error; subsequent calls return ErrEpisodeDone. Tool, report, and stop
// actions each consume one deterministic step count after validation; policy
// denials, scope denials and tool failures also consume a step (they are model
// actions), but malformed action shapes do not.
//
// Policy and scope: tool actions resolve manifest effective risk/class and
// target host/segment context, then call policy.EvaluateV2 with ActionContext
// {Tool, ActionClass, Risk, Engagement, Policy, TargetHost, SegmentID, Now}.
// Only decision auto_allow proceeds. deny and step_up return an error
// observation (OK=false, sanitized Error) without calling ToolRunner; no
// approval is ever synthesized (ApprovalID stays empty). Step also reloads,
// validates (non-empty and compilable) and enforces scope rules in Env against
// target URL/host arguments before executing, so a runner that ignores
// ScopeRules still cannot run an out-of-scope target. Tool requests are built
// like engine.loadToolContext from fresh engagement/policy/scope/rate store
// state, the episode run ID, and deterministic 1-based node IDs
// "node-rl-<n>" where n is the step number.
//
// Report: report actions validate non-empty markdown <= maxReportBytes (and
// never echo it in the observation), persist a redacted reporter-provenance
// report case note (report_kind=report) for the episode run so
// trajectory/reward assembly can link and ground reports, consume one step and
// cost zero tokens.
//
// Budget: report and stop actions have zero token cost. Tool actions estimate
// tokens as ceil(bytes/4), minimum 1 for the action arguments and minimum 1 for
// the returned observation output text. The input estimate is checked and
// reserved in BudgetLeft before execution; after execution the returned
// observation output cost (for success, failed invocation and runner-error
// results alike) is subtracted and clamped at 0. A rejected input estimate or
// any later step at BudgetLeft<=0 marks the episode done and returns
// ErrBudgetExceeded.
//
// Redaction: every observation output/error is sanitized with the vault
// default secret patterns plus capture PII/cookie/authorization patterns, JSON
// quoted-key API-key forms, and secret-shaped argument values (including
// hyphenated keys such as X-API-Key) registered for the action. Malformed
// action errors, including ActionPolicyForManifest errors that would echo an
// argument value, are sanitized with the per-action redactor. Output is
// bounded and truncated with a marker; errors never include raw secrets. A
// tool runner error is returned as an Observation with OK=false and redacted
// Error (nil Go error) unless the context was canceled, in which case the Go
// error wraps context.Canceled/DeadlineExceeded.
//
// Concurrency/cancellation: Env.mu guards only short critical sections. Step
// rechecks ctx.Err immediately after acquiring Env.mu (a canceled waiter never
// mutates state or executes), reserves the step number and input budget under
// the lock, and releases the lock around ToolRunner.Execute so independent
// actions/episodes are not serialized and a runner may re-enter Env safely;
// results are committed after reacquiring the lock. Each episode carries an
// epoch token: if Close removed it or Reset replaced it while Execute was in
// flight, the stale completion does not mutate or resurrect episode state and
// returns ErrUnknownEpisode.
func (e *Env) Step(ctx context.Context, episodeID string, action Action) (Observation, error) {
	if ctx == nil {
		msg := "context is required"
		return Observation{OK: false, Error: msg}, errors.New("rlenv: step: " + msg)
	}
	if err := ctx.Err(); err != nil {
		obs := Observation{OK: false, Error: sanitizeEnvText(err.Error(), maxErrorBytes)}
		return obs, fmt.Errorf("rlenv: step: %w", err)
	}
	if e == nil {
		msg := "env is nil"
		return Observation{OK: false, Error: msg}, errors.New("rlenv: " + msg)
	}

	e.mu.Lock()
	if err := ctx.Err(); err != nil {
		e.mu.Unlock()
		obs := Observation{OK: false, Error: sanitizeEnvText(err.Error(), maxErrorBytes)}
		return obs, fmt.Errorf("rlenv: step: %w", err)
	}

	ep, ok := e.active[episodeID]
	if !ok {
		e.mu.Unlock()
		msg := ErrUnknownEpisode.Error()
		return Observation{OK: false, Error: msg}, fmt.Errorf("%w: %q", ErrUnknownEpisode, episodeID)
	}

	if ep.done {
		obs := ep.observation(false, "", nil, sanitizeEnvText(ErrEpisodeDone.Error(), maxErrorBytes))
		obs.Done = true
		e.mu.Unlock()
		return obs, ErrEpisodeDone
	}
	if ep.stepsUsed >= ep.maxSteps {
		ep.done = true
		obs := ep.observation(false, "", nil, sanitizeEnvText(ErrMaxSteps.Error(), maxErrorBytes))
		obs.Done = true
		e.active[episodeID] = ep
		e.mu.Unlock()
		return obs, ErrMaxSteps
	}
	if ep.budgetLeft <= 0 {
		ep.done = true
		obs := ep.observation(false, "", nil, sanitizeEnvText(ErrBudgetExceeded.Error(), maxErrorBytes))
		obs.Done = true
		e.active[episodeID] = ep
		e.mu.Unlock()
		return obs, ErrBudgetExceeded
	}

	invalid := func(r *vault.Redactor, msg string) (Observation, error) {
		safe := sanitizeWithRedactor(r, msg, maxErrorBytes)
		obs := ep.observation(false, "", nil, safe)
		err := fmt.Errorf("%w: %s", ErrInvalidAction, safe)
		e.mu.Unlock()
		return obs, err
	}
	saveAndUnlock := func() {
		e.active[episodeID] = ep
		e.mu.Unlock()
	}

	switch action.Kind {
	case ActionKindStop:
		ep.stepsUsed++
		ep.done = true
		obs := ep.observation(true, "episode stopped", nil, "")
		obs.Done = true
		saveAndUnlock()
		return obs, nil

	case ActionKindReport:
		if strings.TrimSpace(action.ReportMarkdown) == "" {
			return invalid(nil, "report markdown is required")
		}
		if len(action.ReportMarkdown) > maxReportBytes {
			return invalid(nil, fmt.Sprintf("report markdown exceeds %d bytes", maxReportBytes))
		}
		ep.stepsUsed++
		stepNumber := ep.stepsUsed
		redactedMarkdown := sanitizeEnvText(action.ReportMarkdown, maxReportBytes)
		reportContent, err := json.Marshal(map[string]any{
			"report_kind":    "report",
			"schema_version": "rlenv-v1",
			"markdown":       redactedMarkdown,
		})
		if err != nil {
			return invalid(nil, "encode report")
		}
		itemTime := e.now()
		item := domain.CaseItem{
			ID:               uuid.NewString(),
			RunID:            ep.runID,
			Kind:             domain.CaseNote,
			Trust:            domain.CaseTrustDerived,
			Status:           domain.CaseStatusOpen,
			Title:            "Report",
			ContentJSON:      string(reportContent),
			ProvenanceAgent:  "reporter",
			ProvenanceNode:   fmt.Sprintf("node-rl-%d", stepNumber),
			ProvenanceSource: "reporter",
			ArtifactRefsJSON: "[]",
			CreatedAt:        itemTime,
			UpdatedAt:        itemTime,
		}
		if err := e.Store.CreateCaseItem(ctx, item); err != nil {
			e.active[episodeID] = ep
			e.mu.Unlock()
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				obs := ep.observation(false, "", nil, sanitizeEnvText(err.Error(), maxErrorBytes))
				obs.StepsUsed = stepNumber
				return obs, fmt.Errorf("rlenv: persist report: %w", err)
			}
			msg := sanitizeEnvText("persist report: "+err.Error(), maxErrorBytes)
			obs := ep.observation(false, "", nil, msg)
			obs.StepsUsed = stepNumber
			return obs, errors.New("rlenv: " + msg)
		}
		output := fmt.Sprintf("report recorded: %d bytes", len(action.ReportMarkdown))
		obs := ep.observation(true, sanitizeEnvText(output, maxOutputBytes), nil, "")
		obs.StepsUsed = stepNumber
		saveAndUnlock()
		return obs, nil

	case ActionKindTool:
		if strings.TrimSpace(action.ToolName) == "" {
			return invalid(nil, "tool name is required")
		}
		args := action.Args
		if len(bytes.TrimSpace(args)) == 0 {
			args = json.RawMessage(`{}`)
		}
		if len(args) > maxActionArgs {
			return invalid(nil, fmt.Sprintf("tool args exceed %d bytes", maxActionArgs))
		}
		trimmedArgs := bytes.TrimSpace(args)
		if len(trimmedArgs) == 0 || trimmedArgs[0] != '{' || !json.Valid(trimmedArgs) {
			return invalid(nil, "tool args must be a valid JSON object")
		}
		args = append(json.RawMessage(nil), args...)
		var argsObj map[string]any
		if err := json.Unmarshal(trimmedArgs, &argsObj); err != nil || argsObj == nil {
			return invalid(nil, "tool args must be a valid JSON object")
		}
		redactor := redactorForArgs(argsObj)
		manifest, found := toolcatalog.Get(action.ToolName)
		if !found {
			return invalid(redactor, "unknown tool")
		}
		effective, err := toolcatalog.ActionPolicyForManifest(manifest, argsObj)
		if err != nil {
			errRedactor := redactor.Clone()
			if actionValue, ok := argsObj["action"].(string); ok {
				addActionRedactionSecrets(errRedactor, actionValue)
			}
			return invalid(errRedactor, "invalid tool action: "+err.Error())
		}
		if e.ToolRunner == nil {
			msg := ErrNoToolRunner.Error()
			obs := ep.observation(false, "", nil, msg)
			e.mu.Unlock()
			return obs, ErrNoToolRunner
		}

		eng, err := e.Store.GetEngagement(ctx, ep.engagementID)
		if err != nil {
			obs := e.failureObs(ep, "load engagement", err)
			e.mu.Unlock()
			return obs, fmt.Errorf("rlenv: load engagement: %w", err)
		}
		pol, err := e.loadPolicy(ctx, ep.engagementID)
		if err != nil {
			obs := e.failureObs(ep, "load engagement policy", err)
			e.mu.Unlock()
			return obs, err
		}
		scopeRules, err := e.Store.ListScopeRules(ctx, ep.engagementID)
		if err != nil {
			obs := e.failureObs(ep, "load scope rules", err)
			e.mu.Unlock()
			return obs, err
		}
		if len(scopeRules) == 0 {
			msg := sanitizeEnvText("scope rules: engagement scope is not configured", maxErrorBytes)
			obs := ep.observation(false, "", nil, msg)
			e.mu.Unlock()
			return obs, errors.New("rlenv: " + msg)
		}
		scopeMatcher, err := scope.Compile(scopeRules)
		if err != nil {
			msg := sanitizeEnvText("invalid engagement scope: "+err.Error(), maxErrorBytes)
			obs := ep.observation(false, "", nil, msg)
			e.mu.Unlock()
			return obs, errors.New("rlenv: " + msg)
		}
		rateRules, err := e.Store.ListRateLimitRules(ctx)
		if err != nil {
			obs := e.failureObs(ep, "load rate limit rules", err)
			e.mu.Unlock()
			return obs, err
		}
		var rateSettings domain.RateLimitSettings
		rs, err := e.Store.GetRateLimitSettings(ctx)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				obs := e.failureObs(ep, "load rate limit settings", err)
				e.mu.Unlock()
				return obs, err
			}
		} else if rs != nil {
			rateSettings = *rs
		}

		risk := effective.Risk
		if strings.TrimSpace(risk) == "" {
			risk = manifest.Risk
		}
		actionClass := effective.ApprovalClass
		if strings.TrimSpace(actionClass) == "" {
			actionClass = effective.Class
		}
		targetHost := targetHostFromArgs(argsObj)
		segmentID := e.resolveSegmentID(ctx, ep.engagementID, targetHost)
		decision := policy.EvaluateV2(policy.ActionContext{
			Tool:        action.ToolName,
			ActionClass: actionClass,
			Risk:        risk,
			Engagement:  *eng,
			Policy:      pol,
			TargetHost:  targetHost,
			SegmentID:   segmentID,
			Now:         e.now(),
		})
		if decision.Decision != policy.DecisionAutoAllow {
			ep.stepsUsed++
			reason := "policy " + decision.Decision
			if strings.TrimSpace(decision.Reason) != "" {
				reason += ": " + decision.Reason
			}
			if strings.TrimSpace(decision.RuleID) != "" && !strings.Contains(reason, decision.RuleID) {
				reason += " (rule " + decision.RuleID + ")"
			}
			msg := sanitizeEnvText(reason, maxErrorBytes)
			obs := ep.observation(false, "", nil, msg)
			saveAndUnlock()
			return obs, nil
		}
		if err := checkArgsInScope(scopeMatcher, argsObj); err != nil {
			ep.stepsUsed++
			msg := sanitizeEnvText("scope denied: "+err.Error(), maxErrorBytes)
			obs := ep.observation(false, "", nil, msg)
			saveAndUnlock()
			return obs, nil
		}

		inputCost := estimateTokens(len(args))
		if inputCost < 1 {
			inputCost = 1
		}
		if inputCost > ep.budgetLeft {
			ep.done = true
			obs := ep.observation(false, "", nil, sanitizeEnvText(ErrBudgetExceeded.Error(), maxErrorBytes))
			obs.Done = true
			saveAndUnlock()
			return obs, ErrBudgetExceeded
		}

		ep.stepsUsed++
		stepNumber := ep.stepsUsed
		ep.budgetLeft -= inputCost
		if ep.budgetLeft < 0 {
			ep.budgetLeft = 0
		}
		reservedBudget := ep.budgetLeft
		reservedEpoch := ep.epoch
		nodeID := fmt.Sprintf("node-rl-%d", stepNumber)
		req := toolexec.ExecuteRequest{
			Engagement:   *eng,
			Policy:       pol,
			ScopeRules:   scopeRules,
			RateRules:    rateRules,
			RateSettings: rateSettings,
			RunID:        ep.runID,
			NodeID:       nodeID,
			ToolName:     action.ToolName,
			Args:         args,
			ApprovalID:   "",
		}
		// Commit the reserved step number and input budget before releasing
		// Env.mu so concurrent Step calls observe deterministic accounting.
		e.active[episodeID] = ep
		e.mu.Unlock()

		result, runErr := e.ToolRunner.Execute(ctx, req)
		artifactIDs := collectArtifactIDs(result)
		out := sanitizeWithRedactor(redactor, result.Output, maxOutputBytes)

		e.mu.Lock()
		cur, exists := e.active[episodeID]
		if !exists || cur.epoch != reservedEpoch {
			e.mu.Unlock()
			msg := ErrUnknownEpisode.Error()
			obs := Observation{OK: false, Error: msg, StepsUsed: stepNumber, BudgetLeft: reservedBudget}
			return obs, fmt.Errorf("%w: %q", ErrUnknownEpisode, episodeID)
		}
		if runErr != nil {
			if errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) || ctx.Err() != nil {
				ctxErr := ctx.Err()
				if ctxErr == nil {
					if errors.Is(runErr, context.Canceled) {
						ctxErr = context.Canceled
					} else {
						ctxErr = context.DeadlineExceeded
					}
				}
				msg := sanitizeEnvText("tool execution canceled", maxErrorBytes)
				obs := cur.observation(false, out, artifactIDs, msg)
				obs.StepsUsed = stepNumber
				e.active[episodeID] = cur
				e.mu.Unlock()
				return obs, fmt.Errorf("rlenv: tool execution: %w", ctxErr)
			}
			errMsg := sanitizeWithRedactor(redactor, runErr.Error(), maxErrorBytes)
			if errMsg == "" {
				errMsg = "tool execution failed"
			}
			cur.budgetLeft -= max(1, estimateTokens(len(out)))
			if cur.budgetLeft < 0 {
				cur.budgetLeft = 0
			}
			obs := cur.observation(false, out, artifactIDs, errMsg)
			obs.StepsUsed = stepNumber
			e.active[episodeID] = cur
			e.mu.Unlock()
			return obs, nil
		}

		failedStatus := result.Invocation.Status == domain.InvocationFailed ||
			result.Invocation.Status == domain.InvocationDenied ||
			result.Invocation.Status == domain.InvocationInterrupted
		if failedStatus {
			errMsg := sanitizeWithRedactor(redactor, fmt.Sprintf("tool invocation %s", result.Invocation.Status), maxErrorBytes)
			cur.budgetLeft -= max(1, estimateTokens(len(out)))
			if cur.budgetLeft < 0 {
				cur.budgetLeft = 0
			}
			obs := cur.observation(false, out, artifactIDs, errMsg)
			obs.StepsUsed = stepNumber
			e.active[episodeID] = cur
			e.mu.Unlock()
			return obs, nil
		}
		cur.budgetLeft -= max(1, estimateTokens(len(out)))
		if cur.budgetLeft < 0 {
			cur.budgetLeft = 0
		}
		obs := cur.observation(true, out, artifactIDs, "")
		obs.StepsUsed = stepNumber
		e.active[episodeID] = cur
		e.mu.Unlock()
		return obs, nil

	default:
		return invalid(nil, "invalid action kind")
	}
}

func (e *Env) failureObs(ep episode, prefix string, err error) Observation {
	msg := sanitizeEnvText(prefix+": "+err.Error(), maxErrorBytes)
	return ep.observation(false, "", nil, msg)
}

func (e *Env) loadPolicy(ctx context.Context, engagementID string) (domain.EngagementPolicy, error) {
	pol, err := e.Store.GetEngagementPolicy(ctx, engagementID)
	if errors.Is(err, store.ErrNotFound) {
		return domain.EngagementPolicy{
			EngagementID:          engagementID,
			ApprovalMode:          domain.ApprovalModeRiskBased,
			PassiveSourcesEnabled: []string{},
			AllowedPacksTools:     []string{},
		}, nil
	}
	if err != nil {
		return domain.EngagementPolicy{}, err
	}
	if pol == nil {
		return domain.EngagementPolicy{}, store.ErrNotFound
	}
	return *pol, nil
}

func targetHostFromArgs(argsObj map[string]any) string {
	for _, key := range []string{
		"url", "urls", "target_url", "target_urls", "targeturl", "targeturls",
		"target", "targets", "host", "hosts", "hostname", "hostnames",
		"endpoint", "endpoints", "base_url", "base_urls",
		"domain", "domains", "dc", "dcs",
	} {
		switch value := argsObj[key].(type) {
		case string:
			if strings.TrimSpace(value) != "" {
				return hostFromValue(value)
			}
		case []any:
			for _, item := range value {
				if raw, ok := item.(string); ok && strings.TrimSpace(raw) != "" {
					return hostFromValue(raw)
				}
			}
		}
	}
	return ""
}

func hostFromValue(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return s
}

// isScopeTargetKey reports whether an argument key carries a network target
// that Env should pre-check against the engagement scope.
func isScopeTargetKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	k = strings.NewReplacer("-", "_", " ", "_").Replace(k)
	switch k {
	case "url", "urls", "target_url", "target_urls", "targeturl", "targeturls",
		"target", "targets", "host", "hosts", "hostname", "hostnames",
		"endpoint", "endpoints", "base_url", "base_urls",
		"domain", "domains", "dc", "dcs":
		return true
	}
	return false
}

func collectTargetStrings(value any, out *[]string) {
	switch v := value.(type) {
	case string:
		*out = append(*out, v)
	case []any:
		for _, item := range v {
			collectTargetStrings(item, out)
		}
	case map[string]any:
		for k, child := range v {
			if isScopeTargetKey(k) {
				collectTargetStrings(child, out)
			}
		}
	}
}

func collectScopeTargets(argsObj map[string]any) []string {
	var out []string
	var walk func(any)
	walk = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			for k, child := range v {
				if isScopeTargetKey(k) {
					collectTargetStrings(child, &out)
					continue
				}
				walk(child)
			}
		case []any:
			for _, item := range v {
				walk(item)
			}
		}
	}
	walk(argsObj)
	return out
}

func scopeReason(res scope.MatchResult) string {
	if strings.TrimSpace(res.Reason) != "" {
		return res.Reason
	}
	return "target is not allowed by scope"
}

func checkTargetInScope(matcher *scope.Matcher, raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		res := matcher.CheckURL(s)
		if !res.Allowed {
			return errors.New(scopeReason(res))
		}
		return nil
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return errors.New("invalid target URL")
		}
		host := u.Hostname()
		port := 80
		if strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "wss") || strings.EqualFold(u.Scheme, "ldaps") {
			port = 443
		}
		if p := u.Port(); p != "" {
			parsed, err := strconv.Atoi(p)
			if err != nil || parsed < 1 || parsed > 65535 {
				return errors.New("invalid target port")
			}
			port = parsed
		}
		res := matcher.CheckHost(host, port)
		if !res.Allowed {
			return errors.New(scopeReason(res))
		}
		return nil
	}
	if strings.Contains(s, "/") {
		_, network, err := net.ParseCIDR(s)
		if err != nil {
			return errors.New("invalid target")
		}
		for _, ip := range []net.IP{network.IP, lastIPInNetwork(network)} {
			res := matcher.CheckHost(ip.String(), 80)
			if !res.Allowed {
				return errors.New(scopeReason(res))
			}
		}
		return nil
	}
	host := s
	port := 80
	if withoutPort, rawPort, err := splitHostPort(s); err == nil {
		host = withoutPort
		if rawPort != "" {
			parsed, err := strconv.Atoi(rawPort)
			if err != nil || parsed < 1 || parsed > 65535 {
				return errors.New("invalid target port")
			}
			port = parsed
		}
	}
	res := matcher.CheckHost(host, port)
	if !res.Allowed {
		return errors.New(scopeReason(res))
	}
	return nil
}

func lastIPInNetwork(network *net.IPNet) net.IP {
	if ip4 := network.IP.To4(); ip4 != nil {
		out := make(net.IP, len(ip4))
		copy(out, ip4)
		for i := range out {
			out[i] |= ^network.Mask[i]
		}
		return out
	}
	ip16 := network.IP.To16()
	if ip16 == nil {
		return network.IP
	}
	out := make(net.IP, len(ip16))
	copy(out, ip16)
	for i := range out {
		out[i] |= ^network.Mask[i]
	}
	return out
}

func checkArgsInScope(matcher *scope.Matcher, argsObj map[string]any) error {
	for _, target := range collectScopeTargets(argsObj) {
		if err := checkTargetInScope(matcher, target); err != nil {
			return err
		}
	}
	return nil
}

func (e *Env) resolveSegmentID(ctx context.Context, engagementID, targetHost string) string {
	if strings.TrimSpace(targetHost) == "" {
		return ""
	}
	topo, err := e.Store.GetTopology(ctx, engagementID)
	if err != nil {
		return ""
	}
	host := targetHost
	if withoutPort, _, err := splitHostPort(targetHost); err == nil {
		host = withoutPort
	}
	for _, asset := range topo.Assets {
		if asset.SegmentID == "" {
			continue
		}
		if strings.EqualFold(asset.IP, host) ||
			strings.EqualFold(asset.Hostname, host) ||
			strings.EqualFold(asset.Name, host) {
			return asset.SegmentID
		}
	}
	return ""
}

func splitHostPort(host string) (string, string, error) {
	if strings.HasPrefix(host, "[") {
		idx := strings.LastIndex(host, "]")
		if idx > 0 && idx+1 < len(host) && host[idx+1] == ':' {
			return strings.Trim(host[:idx+1], "[]"), host[idx+2:], nil
		}
		return strings.Trim(host, "[]"), "", nil
	}
	idx := strings.LastIndex(host, ":")
	if idx < 0 {
		return host, "", nil
	}
	if strings.Count(host, ":") > 1 {
		// Bare IPv6 literal without brackets.
		return host, "", nil
	}
	return host[:idx], host[idx+1:], nil
}

func collectArtifactIDs(result toolexec.ExecuteResult) []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || len(id) > 256 || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	for _, artifact := range result.Artifacts {
		add(artifact.ID)
	}
	add(result.Invocation.StdoutArtifactID)
	add(result.Invocation.StderrArtifactID)
	if len(out) == 0 {
		return nil
	}
	return out
}

func redactorForArgs(argsObj map[string]any) *vault.Redactor {
	r := vault.NewRedactor()
	addSecretArgumentValues(r, "", argsObj)
	return r
}

// addActionRedactionSecrets registers the raw action value, its Go-quoted
// (%q) representation, and the unquoted escaped body so ActionPolicyForManifest
// errors echoing strconv.Quote(action) cannot leak escaped or short values.
func addActionRedactionSecrets(r *vault.Redactor, actionValue string) {
	if actionValue == "" {
		return
	}
	r.AddSecret(actionValue)
	quoted := strconv.Quote(actionValue)
	r.AddSecret(quoted)
	if len(quoted) >= 2 {
		r.AddSecret(quoted[1 : len(quoted)-1])
	}
}

func addSecretArgumentValues(r *vault.Redactor, key string, value any) {
	switch v := value.(type) {
	case map[string]any:
		for k, child := range v {
			addSecretArgumentValues(r, k, child)
		}
	case []any:
		for _, child := range v {
			addSecretArgumentValues(r, key, child)
		}
	case string:
		if len(v) < 3 {
			return
		}
		if secretishArgumentKey(key) {
			r.AddSecret(v)
		}
		for _, match := range secretArgumentAssignment.FindAllStringSubmatch(v, -1) {
			if len(match) > 1 {
				if secret := strings.Trim(match[1], `"'`); len(secret) >= 3 {
					r.AddSecret(secret)
				}
			}
		}
	}
}

func secretishArgumentKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	k = strings.NewReplacer("-", "_", " ", "_", "\t", "_").Replace(k)
	for _, needle := range []string{
		"password", "passwd", "pwd", "secret", "token", "credential",
		"authorization", "cookie", "api_key", "apikey", "access_key",
		"private_key", "client_secret", "auth_token",
	} {
		if strings.Contains(k, needle) {
			return true
		}
	}
	return false
}
