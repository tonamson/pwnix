package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/guardbypass"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
)

// ErrPlaybookEnvironmentMismatch is returned when a playbook's declared
// environment cannot run in the engagement's environment.
var ErrPlaybookEnvironmentMismatch = errors.New("engine: playbook environment mismatch")

// compiledPlanInput is the plan-node input JSON for a compiled playbook run.
type compiledPlanInput struct {
	PlaybookID       string              `json:"playbook_id"`
	PlaybookRunID    string              `json:"playbook_run_id"`
	PlaybookName     string              `json:"playbook_name"`
	PlaybookVersion  string              `json:"playbook_version"`
	License          string              `json:"license,omitempty"`
	LicenseNote      string              `json:"license_note,omitempty"`
	CompiledPlan     json.RawMessage     `json:"compiled_plan"`
	TechniqueContext []map[string]string `json:"technique_context"`
}

// StartPlaybookRun validates the engagement/environment/caps, prepares and
// compiles the playbook, creates a run + pending playbook_runs row + compiled
// plan node, and enqueues the run job. It performs no tool side effect; per-node
// policy, approvals and caps remain enforced during execution.
func (e *Engine) StartPlaybookRun(ctx context.Context, engagementID, playbookName, version, paramsJSON, origin string) (*domain.Run, *domain.PlaybookRun, error) {
	if e == nil || e.Store == nil {
		return nil, nil, errors.New("engine: store is not configured")
	}
	if e.Playbooks == nil {
		return nil, nil, errors.New("engine: playbook service is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	playbookName = strings.TrimSpace(playbookName)
	version = strings.TrimSpace(version)
	if engagementID == "" {
		return nil, nil, errors.New("engine: engagement_id is required")
	}
	if playbookName == "" {
		return nil, nil, errors.New("engine: playbook name is required")
	}
	origin = strings.TrimSpace(origin)
	if origin == "" {
		origin = domain.OriginAPI
	}
	if origin != domain.OriginAPI && origin != domain.OriginSupervisor {
		return nil, nil, fmt.Errorf("engine: invalid origin %q; must be %q or %q", origin, domain.OriginAPI, domain.OriginSupervisor)
	}
	paramsJSON = strings.TrimSpace(paramsJSON)
	if paramsJSON == "" {
		paramsJSON = "{}"
	}

	eng, err := e.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return nil, nil, err
	}
	now := e.now()
	if !eng.Authorized(now) {
		return nil, nil, fmt.Errorf("%w: %q", ErrEngagementNotAuthorized, engagementID)
	}

	prepared, err := e.Playbooks.PrepareRun(ctx, playbookName, version, paramsJSON)
	if err != nil {
		return nil, nil, err
	}
	spec, err := playbooks.ParseSpec([]byte(prepared.Playbook.SpecJSON))
	if err != nil {
		return nil, nil, fmt.Errorf("engine: parse stored playbook: %w", err)
	}
	if err := e.checkPlaybookEnvironment(eng, spec.Environment); err != nil {
		_ = e.appendEvent(ctx, nil, "", "playbook_environment_mismatch", domain.EventActorSystem, "", map[string]any{
			"engagement_id":          eng.ID,
			"playbook":               prepared.Playbook.Name,
			"playbook_version":       prepared.Playbook.Version,
			"playbook_environment":   spec.Environment,
			"engagement_environment": string(eng.Environment.Effective()),
		})
		return nil, nil, err
	}
	if err := e.checkPlaybookDispatchCaps(ctx, engagementID); err != nil {
		return nil, nil, err
	}

	pol, err := e.loadPolicy(ctx, engagementID)
	if err != nil {
		return nil, nil, err
	}
	titles := make([]string, 0, len(prepared.Plan.AddNodes))
	for _, n := range prepared.Plan.AddNodes {
		titles = append(titles, strings.TrimSpace(n.Title))
	}
	goal := strings.TrimSpace(prepared.Playbook.Description)
	if len(titles) > 0 {
		goal = strings.TrimSpace(goal + " | " + strings.Join(titles, "; "))
	}
	goal = truncateRunes(goal, 2000)

	run := &domain.Run{
		ID:               uuid.NewString(),
		EngagementID:     engagementID,
		Goal:             goal,
		Origin:           origin,
		Status:           domain.RunQueued,
		BudgetTokens:     pol.DefaultBudgetTokens,
		ModelRoutingJSON: "{}",
		CreatedAt:        now,
	}
	if err := e.Store.CreateRun(ctx, *run); err != nil {
		return nil, nil, fmt.Errorf("engine: create playbook run: %w", err)
	}

	playbookRun := &domain.PlaybookRun{
		ID:           uuid.NewString(),
		PlaybookID:   prepared.Playbook.ID,
		RunID:        run.ID,
		EngagementID: engagementID,
		Status:       domain.PlaybookRunPending,
		ParamsJSON:   paramsJSON,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := e.Store.CreatePlaybookRun(ctx, *playbookRun); err != nil {
		_ = e.failStartRun(ctx, run, fmt.Errorf("engine: create playbook run row: %w", err))
		return nil, nil, fmt.Errorf("engine: create playbook run row: %w", err)
	}

	planData, err := json.Marshal(prepared.Plan)
	if err != nil {
		_ = e.failStartRun(ctx, run, fmt.Errorf("engine: encode compiled plan: %w", err))
		return nil, nil, fmt.Errorf("engine: encode compiled plan: %w", err)
	}
	inputJSON, err := json.Marshal(compiledPlanInput{
		PlaybookID:       prepared.Playbook.ID,
		PlaybookRunID:    playbookRun.ID,
		PlaybookName:     prepared.Playbook.Name,
		PlaybookVersion:  prepared.Playbook.Version,
		License:          prepared.Playbook.License,
		LicenseNote:      prepared.Playbook.LicenseNote,
		CompiledPlan:     planData,
		TechniqueContext: prepared.TechniqueContext,
	})
	if err != nil {
		_ = e.failStartRun(ctx, run, fmt.Errorf("engine: encode playbook plan input: %w", err))
		return nil, nil, fmt.Errorf("engine: encode playbook plan input: %w", err)
	}
	planNode := domain.Node{
		ID:         uuid.NewString(),
		RunID:      run.ID,
		Type:       domain.NodePlan,
		AgentRole:  agents.RolePlanner,
		Status:     domain.NodeReady,
		Title:      "Compiled playbook plan",
		InputJSON:  string(inputJSON),
		OutputJSON: "{}",
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := e.Store.CreateNode(ctx, planNode); err != nil {
		_ = e.failStartRun(ctx, run, fmt.Errorf("engine: create playbook plan node: %w", err))
		return nil, nil, fmt.Errorf("engine: create playbook plan node: %w", err)
	}
	if err := e.appendEvent(ctx, &run.ID, planNode.ID, "playbook_run_started", domain.EventActorSystem, "", map[string]any{
		"run_id":                 run.ID,
		"engagement_id":          run.EngagementID,
		"playbook_id":            prepared.Playbook.ID,
		"playbook":               prepared.Playbook.Name,
		"playbook_version":       prepared.Playbook.Version,
		"playbook_run_id":        playbookRun.ID,
		"environment":            spec.Environment,
		"engagement_environment": string(eng.Environment.Effective()),
		"technique_count":        len(spec.Techniques),
		"origin":                 origin,
	}); err != nil {
		_ = e.failStartRun(ctx, run, err)
		return nil, nil, err
	}

	if e.Queue == nil {
		enqueueErr := errors.New("engine: queue is not configured")
		_ = e.failStartRun(ctx, run, enqueueErr)
		return nil, nil, enqueueErr
	}
	payload, err := json.Marshal(RunJobPayload{RunID: run.ID, EngagementID: run.EngagementID})
	if err != nil {
		_ = e.failStartRun(ctx, run, err)
		return nil, nil, fmt.Errorf("engine: encode playbook run job payload: %w", err)
	}
	if _, err := e.Queue.Enqueue(ctx, JobKindRun, payload, now); err != nil {
		enqueueErr := fmt.Errorf("engine: enqueue playbook run job: %w", err)
		_ = e.failStartRun(ctx, run, enqueueErr)
		return nil, nil, enqueueErr
	}
	return run, playbookRun, nil
}

func (e *Engine) checkPlaybookEnvironment(eng *domain.Engagement, playbookEnv string) error {
	if guardbypass.Enabled() {
		return nil
	}
	if eng == nil {
		return errors.New("engine: engagement is nil")
	}
	env := strings.ToLower(strings.TrimSpace(playbookEnv))
	actual := eng.Environment.Effective()
	switch env {
	case "lab":
		if actual != domain.EnvironmentLab {
			return fmt.Errorf("%w: playbook environment lab requires a lab engagement (got %s)", ErrPlaybookEnvironmentMismatch, actual)
		}
	case "production":
		if actual != domain.EnvironmentProduction {
			return fmt.Errorf("%w: playbook environment production requires a production engagement (got %s)", ErrPlaybookEnvironmentMismatch, actual)
		}
	case "any":
		return nil
	default:
		return fmt.Errorf("%w: unknown playbook environment %q", ErrPlaybookEnvironmentMismatch, playbookEnv)
	}
	return nil
}

// checkPlaybookDispatchCaps fails closed before the run/plan rows are created
// when the cap tracker or its counters are unusable or already exceeded.
func (e *Engine) checkPlaybookDispatchCaps(ctx context.Context, engagementID string) error {
	if e == nil || e.Caps == nil {
		return nil
	}
	caps, err := e.Caps.EffectiveCaps(ctx, engagementID)
	if err != nil {
		_ = e.appendEvent(ctx, nil, "", "cap_counter_error", domain.EventActorSystem, "", map[string]any{
			"engagement_id": engagementID,
			"metric":        "caps",
			"error":         sanitizeCleanupText(err.Error()),
		})
		return fmt.Errorf("engine: playbook dispatch caps: %w", err)
	}
	if caps.MaxActions < 1 {
		err := &policy.CapExceededError{Metric: domain.CapMetricActions, Limit: caps.MaxActions, Value: 0}
		_ = e.appendEvent(ctx, nil, "", "cap_reached", domain.EventActorSystem, "", map[string]any{
			"engagement_id": engagementID,
			"metric":        err.Metric,
			"limit":         err.Limit,
			"value":         err.Value,
		})
		return err
	}
	if err := e.Caps.Check(ctx, engagementID, ""); err != nil {
		var capErr *policy.CapExceededError
		if errors.As(err, &capErr) && capErr != nil {
			_ = e.appendEvent(ctx, nil, "", "cap_reached", domain.EventActorSystem, "", map[string]any{
				"engagement_id": engagementID,
				"metric":        capErr.Metric,
				"limit":         capErr.Limit,
				"value":         capErr.Value,
			})
			return err
		}
		_ = e.appendEvent(ctx, nil, "", "cap_counter_error", domain.EventActorSystem, "", map[string]any{
			"engagement_id": engagementID,
			"metric":        "caps",
			"error":         sanitizeCleanupText(err.Error()),
		})
		return fmt.Errorf("engine: playbook dispatch caps: %w", err)
	}
	return nil
}
