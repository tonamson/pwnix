package trajectory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/domain"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
)

// Trajectory assembly (V2 U7 Task 5).
//
// Existing trajectory schema has no join tables for findings/evidence/POC
// runs/cleanup/report links and no migration changes are allowed in U7 Task 5.
// Assembler therefore maps links into trajectories.reward_json under a "links"
// object while preserving any other reward_json keys written by
// ComputeRewards (total/reward_count). Only IDs and enum labels are stored in
// links — never titles, payloads, commands or other content.
//
// Steps captured by CaptureService are preserved unchanged (including their
// content/reasoning artifact references and seq order). When a trajectory has
// no steps yet, AssembleRun builds metadata-only fallback steps from
// agent_messages, events, tool_invocations, report case items and, as a last
// resort, chat llm_calls. Provider probe calls (llm_calls.kind='probe') are
// always excluded.

const trajectoryTimeLayout = "2006-01-02T15:04:05.000000000Z"

const (
	eventKindTrajectoryRewarded = "trajectory_rewarded"
	legacyEventListLimit        = 1000
)

// Assembler builds and refreshes one trajectory per run from durable store
// facts. Now (UTC) is injectable for deterministic tests.
type Assembler struct {
	Store *store.Store
	Now   func() time.Time
}

type trajectoryLinks struct {
	Findings          []findingLink       `json:"findings,omitempty"`
	Evidence          []evidenceLink      `json:"evidence,omitempty"`
	POCRuns           []pocRunLink        `json:"poc_runs,omitempty"`
	CleanupActions    []cleanupActionLink `json:"cleanup_actions,omitempty"`
	ReportCaseItemIDs []string            `json:"report_case_item_ids,omitempty"`
}

type findingLink struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Source   string `json:"source"`
}

type evidenceLink struct {
	ID         string `json:"id"`
	FindingID  string `json:"finding_id,omitempty"`
	Kind       string `json:"kind"`
	ArtifactID string `json:"artifact_id,omitempty"`
}

type pocRunLink struct {
	ID        string `json:"id"`
	POCID     string `json:"poc_id,omitempty"`
	FindingID string `json:"finding_id,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Result    string `json:"result,omitempty"`
}

type cleanupActionLink struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
}

type findingFact struct {
	ID       string
	Severity domain.Severity
	Status   string
	NodeID   string
	Source   string
}

type evidenceFact struct {
	ID         string
	FindingID  string
	Kind       string
	ArtifactID string
}

type pocRunFact struct {
	ID        string
	POCID     string
	FindingID string
	Mode      string
	Result    string
}

type cleanupFact struct {
	ID     string
	Kind   string
	Status string
}

type reportFact struct {
	ID      string
	Item    domain.CaseItem
	Content map[string]any
}

type collectedRunFacts struct {
	Run             *domain.Run
	ChatCalls       []domain.LLMCall
	Events          []domain.Event
	CaseItems       []domain.CaseItem
	ToolInvocations []domain.ToolInvocation
	Approvals       []domain.Approval
	Usage           store.UsageTotals
	LabServices     []domain.LabService
	AgentMessages   int

	Findings    []findingFact
	Evidence    []evidenceFact
	POCRuns     []pocRunFact
	Cleanup     []cleanupFact
	ReportItems []reportFact
}

func (a *Assembler) nowUTC() time.Time {
	if a != nil && a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func formatTrajectoryTime(t time.Time) string {
	return t.UTC().Format(trajectoryTimeLayout)
}

func parseTrajectoryTime(raw string) time.Time {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}
	}
	t, err := time.Parse(trajectoryTimeLayout, raw)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func checkAssemblerContext(ctx context.Context, a *Assembler) error {
	if a == nil || a.Store == nil {
		return errors.New("trajectory: assembler store is required")
	}
	if ctx == nil {
		return errors.New("trajectory: context is required")
	}
	return ctx.Err()
}

// AssembleRun creates or updates the trajectory for runID. It snapshots the
// engagement profile/environment, derives teacher model and prompt/harness
// versions from chat llm_calls (excluding probes), derives status/outcome
// from the run status, links findings/evidence/poc_runs/cleanup/report records
// in reward_json.links, and preserves or builds ordered trajectory steps.
// Repeated calls are idempotent.
func (a *Assembler) AssembleRun(ctx context.Context, runID string) (domain.Trajectory, error) {
	if err := checkAssemblerContext(ctx, a); err != nil {
		return domain.Trajectory{}, err
	}
	if strings.TrimSpace(runID) == "" {
		return domain.Trajectory{}, errors.New("trajectory: run id is required")
	}
	run, err := a.Store.GetRun(ctx, runID)
	if err != nil {
		return domain.Trajectory{}, fmt.Errorf("trajectory: assemble lookup run: %w", err)
	}
	engagement, err := a.Store.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		return domain.Trajectory{}, fmt.Errorf("trajectory: assemble lookup engagement: %w", err)
	}
	facts, err := collectRunFacts(ctx, a.Store, run)
	if err != nil {
		return domain.Trajectory{}, fmt.Errorf("trajectory: assemble collect facts: %w", err)
	}
	links := buildTrajectoryLinks(facts)

	now := a.nowUTC()
	derivedModel, derivedPrompt, derivedHarness, derivedThread := deriveTrajectoryMetadata(facts.ChatCalls)
	status, outcome := trajectoryOutcomeForRunStatus(run.Status)

	existingList, err := a.Store.ListTrajectoriesByRun(ctx, runID)
	if err != nil {
		return domain.Trajectory{}, fmt.Errorf("trajectory: assemble list trajectories: %w", err)
	}
	var existing *domain.Trajectory
	if len(existingList) > 0 {
		cp := existingList[0]
		existing = &cp
	}

	if existing == nil {
		rewardJSON, err := mergeLinksIntoRewardJSON("", links)
		if err != nil {
			return domain.Trajectory{}, err
		}
		t := domain.Trajectory{
			ID:             uuid.NewString(),
			EngagementID:   engagement.ID,
			RunID:          run.ID,
			ThreadID:       cleanTrajectoryText(derivedThread, 128),
			Profile:        engagement.Profile.Effective(),
			Environment:    engagement.Environment.Effective(),
			TeacherModel:   cleanTrajectoryText(derivedModel, 255),
			PromptVersion:  cleanTrajectoryText(derivedPrompt, 1024),
			HarnessVersion: cleanTrajectoryText(derivedHarness, 1024),
			Status:         status,
			Outcome:        outcome,
			RewardJSON:     rewardJSON,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := a.Store.CreateTrajectory(ctx, t); err != nil {
			return domain.Trajectory{}, fmt.Errorf("trajectory: assemble create trajectory: %w", err)
		}
		if err := a.ensureSteps(ctx, t.ID, facts, now); err != nil {
			return domain.Trajectory{}, err
		}
		created, err := a.Store.GetTrajectory(ctx, t.ID)
		if err != nil {
			return domain.Trajectory{}, fmt.Errorf("trajectory: assemble reload trajectory: %w", err)
		}
		return *created, nil
	}

	updated := *existing
	updated.EngagementID = engagement.ID
	updated.RunID = run.ID
	if updated.ThreadID == "" && derivedThread != "" {
		updated.ThreadID = cleanTrajectoryText(derivedThread, 128)
	}
	updated.Profile = engagement.Profile.Effective()
	updated.Environment = engagement.Environment.Effective()
	if derivedModel != "" {
		updated.TeacherModel = cleanTrajectoryText(derivedModel, 255)
	}
	if derivedPrompt != "" {
		updated.PromptVersion = cleanTrajectoryText(derivedPrompt, 1024)
	}
	if derivedHarness != "" {
		updated.HarnessVersion = cleanTrajectoryText(derivedHarness, 1024)
	}
	updated.Status = status
	updated.Outcome = outcome
	rewardJSON, err := mergeLinksIntoRewardJSON(existing.RewardJSON, links)
	if err != nil {
		return domain.Trajectory{}, err
	}
	updated.RewardJSON = rewardJSON

	if trajectoryChanged(*existing, updated) {
		updated.UpdatedAt = now
		if err := updated.Validate(); err != nil {
			return domain.Trajectory{}, fmt.Errorf("trajectory: assemble validate trajectory: %w", err)
		}
		res, err := a.Store.DB().ExecContext(ctx, `UPDATE trajectories SET engagement_id=?, run_id=?, thread_id=?, profile=?, environment=?, teacher_model=?, prompt_version=?, harness_version=?, status=?, outcome=?, reward_json=?, updated_at=? WHERE id=?`,
			updated.EngagementID, updated.RunID, updated.ThreadID, string(updated.Profile), string(updated.Environment),
			updated.TeacherModel, updated.PromptVersion, updated.HarnessVersion, updated.Status, updated.Outcome,
			updated.RewardJSON, formatTrajectoryTime(updated.UpdatedAt), updated.ID)
		if err != nil {
			return domain.Trajectory{}, fmt.Errorf("trajectory: assemble update trajectory: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.Trajectory{}, fmt.Errorf("trajectory: assemble update trajectory: %w", store.ErrNotFound)
		}
	}
	if err := a.ensureSteps(ctx, updated.ID, facts, now); err != nil {
		return domain.Trajectory{}, err
	}
	reloaded, err := a.Store.GetTrajectory(ctx, updated.ID)
	if err != nil {
		return domain.Trajectory{}, fmt.Errorf("trajectory: assemble reload trajectory: %w", err)
	}
	return *reloaded, nil
}

func deriveTrajectoryMetadata(calls []domain.LLMCall) (model, promptVersion, harnessVersion, threadID string) {
	for _, c := range calls {
		if c.Kind == domain.LLMCallKindProbe {
			continue
		}
		// Later non-empty values win so re-assembly reflects the most recent
		// captured teacher configuration; thread identity keeps the first
		// non-empty value observed for the run.
		if strings.TrimSpace(c.Model) != "" {
			model = c.Model
		}
		if strings.TrimSpace(c.PromptVersion) != "" {
			promptVersion = c.PromptVersion
		}
		if strings.TrimSpace(c.HarnessVersion) != "" {
			harnessVersion = c.HarnessVersion
		}
		if threadID == "" && strings.TrimSpace(c.ThreadID) != "" {
			threadID = c.ThreadID
		}
	}
	return model, promptVersion, harnessVersion, threadID
}

// trajectoryOutcomeForRunStatus maps run lifecycle states to bounded
// trajectory status/outcome labels.
func trajectoryOutcomeForRunStatus(status domain.RunStatus) (string, string) {
	switch status {
	case domain.RunQueued:
		return "queued", "pending"
	case domain.RunRunning:
		return "active", "in_progress"
	case domain.RunPausing, domain.RunPaused:
		return "paused", "paused"
	case domain.RunStopping:
		return "stopping", "stopped"
	case domain.RunStopped:
		return "stopped", "stopped"
	case domain.RunCompleted:
		return "completed", "success"
	case domain.RunFailed:
		return "failed", "failure"
	default:
		if strings.TrimSpace(string(status)) == "" {
			return "unknown", "unknown"
		}
		return cleanTrajectoryText(string(status), 64), "unknown"
	}
}

func trajectoryChanged(old, updated domain.Trajectory) bool {
	return old.EngagementID != updated.EngagementID ||
		old.RunID != updated.RunID ||
		old.ThreadID != updated.ThreadID ||
		old.Profile != updated.Profile ||
		old.Environment != updated.Environment ||
		old.TeacherModel != updated.TeacherModel ||
		old.PromptVersion != updated.PromptVersion ||
		old.HarnessVersion != updated.HarnessVersion ||
		old.Status != updated.Status ||
		old.Outcome != updated.Outcome ||
		old.RewardJSON != updated.RewardJSON
}

func mergeLinksIntoRewardJSON(existing string, links trajectoryLinks) (string, error) {
	obj := map[string]json.RawMessage{}
	trimmed := strings.TrimSpace(existing)
	if trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
			return "", fmt.Errorf("trajectory: invalid existing reward_json: %w", err)
		}
		if obj == nil {
			obj = map[string]json.RawMessage{}
		}
	}
	if trajectoryLinksEmpty(links) {
		delete(obj, "links")
	} else {
		raw, err := json.Marshal(links)
		if err != nil {
			return "", fmt.Errorf("trajectory: encode trajectory links: %w", err)
		}
		obj["links"] = raw
	}
	if len(obj) == 0 {
		return "{}", nil
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return "", fmt.Errorf("trajectory: encode reward_json: %w", err)
	}
	return string(raw), nil
}

func trajectoryLinksEmpty(links trajectoryLinks) bool {
	return len(links.Findings) == 0 && len(links.Evidence) == 0 &&
		len(links.POCRuns) == 0 && len(links.CleanupActions) == 0 &&
		len(links.ReportCaseItemIDs) == 0
}

func buildTrajectoryLinks(facts *collectedRunFacts) trajectoryLinks {
	var links trajectoryLinks
	if facts == nil {
		return links
	}
	for _, f := range facts.Findings {
		links.Findings = append(links.Findings, findingLink{
			ID: f.ID, Severity: string(normalizeSeverity(string(f.Severity))), Status: f.Status, Source: f.Source,
		})
	}
	for _, e := range facts.Evidence {
		links.Evidence = append(links.Evidence, evidenceLink{
			ID: e.ID, FindingID: e.FindingID, Kind: e.Kind, ArtifactID: e.ArtifactID,
		})
	}
	for _, p := range facts.POCRuns {
		links.POCRuns = append(links.POCRuns, pocRunLink{
			ID: p.ID, POCID: p.POCID, FindingID: p.FindingID, Mode: p.Mode, Result: p.Result,
		})
	}
	for _, c := range facts.Cleanup {
		links.CleanupActions = append(links.CleanupActions, cleanupActionLink{
			ID: c.ID, Kind: c.Kind, Status: c.Status,
		})
	}
	for _, r := range facts.ReportItems {
		links.ReportCaseItemIDs = append(links.ReportCaseItemIDs, r.ID)
	}
	sort.Slice(links.Findings, func(i, j int) bool { return links.Findings[i].ID < links.Findings[j].ID })
	sort.Slice(links.Evidence, func(i, j int) bool { return links.Evidence[i].ID < links.Evidence[j].ID })
	sort.Slice(links.POCRuns, func(i, j int) bool { return links.POCRuns[i].ID < links.POCRuns[j].ID })
	sort.Slice(links.CleanupActions, func(i, j int) bool { return links.CleanupActions[i].ID < links.CleanupActions[j].ID })
	sort.Strings(links.ReportCaseItemIDs)
	return links
}

// --- Fallback step construction ---

type fallbackAgentMessage struct {
	ID            string
	ThreadID      string
	NodeID        string
	Role          string
	ContentJSON   string
	UsageRecordID string
	CreatedAt     time.Time
}

type fallbackStepCandidate struct {
	ts       time.Time
	priority int
	seq      int64
	key      string
	step     domain.TrajectoryStep
}

func (a *Assembler) ensureSteps(ctx context.Context, trajectoryID string, facts *collectedRunFacts, now time.Time) error {
	existing, err := a.Store.ListTrajectorySteps(ctx, trajectoryID)
	if err != nil {
		return fmt.Errorf("trajectory: assemble list steps: %w", err)
	}
	if len(existing) > 0 {
		// Preserve captured steps and their artifact references unchanged.
		return nil
	}
	steps, err := buildFallbackSteps(ctx, a.Store, trajectoryID, facts, now)
	if err != nil {
		return err
	}
	for i := range steps {
		if err := steps[i].Validate(); err != nil {
			return fmt.Errorf("trajectory: assemble validate fallback step: %w", err)
		}
	}
	for _, st := range steps {
		if err := a.Store.CreateTrajectoryStep(ctx, st); err != nil {
			return fmt.Errorf("trajectory: assemble create fallback step: %w", err)
		}
	}
	return nil
}

func buildFallbackSteps(ctx context.Context, st *store.Store, trajectoryID string, facts *collectedRunFacts, now time.Time) ([]domain.TrajectoryStep, error) {
	if facts == nil || facts.Run == nil {
		return nil, nil
	}
	messages, err := loadAgentMessagesForRun(ctx, st, facts.Run.ID)
	if err != nil {
		return nil, fmt.Errorf("trajectory: assemble load agent messages: %w", err)
	}

	invocationSeqs := map[string]int64{}
	reportSeqs := map[string]int64{}
	invocationIDs := map[string]bool{}
	for _, inv := range facts.ToolInvocations {
		invocationIDs[inv.ID] = true
	}
	reportIDs := map[string]bool{}
	for _, r := range facts.ReportItems {
		reportIDs[r.ID] = true
	}
	for _, ev := range facts.Events {
		payload := eventPayload(ev)
		if id := objString(payload, "invocationid"); id != "" && invocationIDs[id] {
			kind := normKey(ev.Kind)
			if kind == "toolresult" || kind == "toolcall" {
				if _, exists := invocationSeqs[id]; !exists || kind == "toolresult" {
					invocationSeqs[id] = ev.Seq
				}
			}
		}
		if rid := objString(payload, "reportcaseitemid"); rid != "" && reportIDs[rid] {
			reportSeqs[rid] = ev.Seq
		}
	}

	var candidates []fallbackStepCandidate
	for _, m := range messages {
		step := fallbackStepFromAgentMessage(m, trajectoryID, now)
		ts := m.CreatedAt
		if ts.IsZero() {
			ts = now
		}
		candidates = append(candidates, fallbackStepCandidate{ts: ts, priority: 0, key: m.ID, step: step})
	}
	for _, inv := range facts.ToolInvocations {
		ts := inv.CreatedAt
		if ts.IsZero() {
			ts = now
		}
		step := domain.TrajectoryStep{
			ID:           uuid.NewString(),
			TrajectoryID: trajectoryID,
			Kind:         domain.TrajectoryStepTool,
			Role:         "tool",
			NodeID:       cleanTrajectoryText(inv.NodeID, 128),
			ToolName:     cleanTrajectoryText(inv.ToolName, 1024),
			CreatedAt:    ts.UTC(),
		}
		if seq := invocationSeqs[inv.ID]; seq > 0 {
			step.EventID = strconv.FormatInt(seq, 10)
		}
		candidates = append(candidates, fallbackStepCandidate{ts: ts, priority: 1, key: inv.ID, step: step})
	}
	for _, ev := range facts.Events {
		payload := eventPayload(ev)
		kindNorm := normKey(ev.Kind)
		if id := objString(payload, "invocationid"); id != "" && invocationIDs[id] {
			continue
		}
		if kindNorm == "reportcreated" || kindNorm == "reportrendered" {
			if rid := objString(payload, "reportcaseitemid"); rid != "" && reportIDs[rid] {
				continue
			}
		}
		stepKind := domain.TrajectoryStepObservation
		role := ev.ActorType
		toolName := ""
		toolCallID := ""
		switch {
		case kindNorm == "toolcall" || kindNorm == "toolresult" || strings.Contains(kindNorm, "toolcall") || strings.Contains(kindNorm, "toolresult"):
			stepKind = domain.TrajectoryStepTool
			role = "tool"
			toolName = objString(payload, "toolname")
			if toolName == "" {
				toolName = ev.ActorID
			}
			toolCallID = objString(payload, "toolcallid")
		case kindNorm == "reportcreated" || kindNorm == "reportrendered":
			stepKind = domain.TrajectoryStepReport
			role = "reporter"
		default:
			if role == "" {
				role = "system"
			}
		}
		ts := ev.Ts
		if ts.IsZero() {
			ts = now
		}
		step := domain.TrajectoryStep{
			ID:           uuid.NewString(),
			TrajectoryID: trajectoryID,
			Kind:         stepKind,
			Role:         cleanTrajectoryText(role, 1024),
			NodeID:       cleanTrajectoryText(ev.NodeID, 128),
			ToolName:     cleanTrajectoryText(toolName, 1024),
			ToolCallID:   cleanTrajectoryText(toolCallID, 1024),
			EventID:      strconv.FormatInt(ev.Seq, 10),
			CreatedAt:    ts.UTC(),
		}
		candidates = append(candidates, fallbackStepCandidate{ts: ts, priority: 2, seq: ev.Seq, key: fmt.Sprintf("event:%d", ev.Seq), step: step})
	}
	for _, r := range facts.ReportItems {
		ts := r.Item.CreatedAt
		if ts.IsZero() {
			ts = now
		}
		step := domain.TrajectoryStep{
			ID:           uuid.NewString(),
			TrajectoryID: trajectoryID,
			Kind:         domain.TrajectoryStepReport,
			Role:         "reporter",
			NodeID:       cleanTrajectoryText(r.Item.ProvenanceNode, 128),
			CreatedAt:    ts.UTC(),
		}
		if seq := reportSeqs[r.ID]; seq > 0 {
			step.EventID = strconv.FormatInt(seq, 10)
		}
		candidates = append(candidates, fallbackStepCandidate{ts: ts, priority: 3, key: r.ID, step: step})
	}
	if len(candidates) == 0 {
		for _, call := range facts.ChatCalls {
			if call.Kind == domain.LLMCallKindProbe {
				continue
			}
			ts := call.CreatedAt
			if ts.IsZero() {
				ts = now
			}
			step := domain.TrajectoryStep{
				ID:                  uuid.NewString(),
				TrajectoryID:        trajectoryID,
				Kind:                domain.TrajectoryStepAssistant,
				Role:                "assistant",
				NodeID:              cleanTrajectoryText(call.NodeID, 128),
				ContentArtifactID:   call.ResponseArtifactID,
				ReasoningArtifactID: call.ReasoningArtifactID,
				CreatedAt:           ts.UTC(),
			}
			candidates = append(candidates, fallbackStepCandidate{ts: ts, priority: 4, key: call.ID, step: step})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if !a.ts.Equal(b.ts) {
			return a.ts.Before(b.ts)
		}
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		if a.seq != b.seq {
			return a.seq < b.seq
		}
		return a.key < b.key
	})
	steps := make([]domain.TrajectoryStep, 0, len(candidates))
	for i, c := range candidates {
		st := c.step
		st.Seq = i
		steps = append(steps, st)
	}
	return steps, nil
}

func fallbackStepFromAgentMessage(m fallbackAgentMessage, trajectoryID string, now time.Time) domain.TrajectoryStep {
	role := strings.ToLower(strings.TrimSpace(m.Role))
	var parsed providers.Message
	parsedOK := false
	if strings.TrimSpace(m.ContentJSON) != "" {
		if err := json.Unmarshal([]byte(m.ContentJSON), &parsed); err == nil {
			parsedOK = true
			if role == "" {
				role = strings.ToLower(string(parsed.Role))
			}
		}
	}
	kind := domain.TrajectoryStepObservation
	stepRole := role
	toolName, toolCallID := "", ""
	switch providers.Role(role) {
	case providers.RoleSystem:
		kind = domain.TrajectoryStepSystem
		stepRole = "system"
	case providers.RoleUser:
		kind = domain.TrajectoryStepUser
		stepRole = "user"
	case providers.RoleAssistant:
		kind = domain.TrajectoryStepAssistant
		stepRole = "assistant"
	case providers.RoleTool:
		kind = domain.TrajectoryStepTool
		stepRole = "tool"
		if parsedOK {
			for _, part := range parsed.Content {
				if part.ToolName != "" || part.ToolCallID != "" {
					toolName = part.ToolName
					toolCallID = part.ToolCallID
					break
				}
			}
		}
	default:
		if stepRole == "" {
			stepRole = "observation"
		}
	}
	ts := m.CreatedAt
	if ts.IsZero() {
		ts = now
	}
	return domain.TrajectoryStep{
		ID:            uuid.NewString(),
		TrajectoryID:  trajectoryID,
		Kind:          kind,
		Role:          cleanTrajectoryText(stepRole, 1024),
		NodeID:        cleanTrajectoryText(m.NodeID, 128),
		ToolName:      cleanTrajectoryText(toolName, 1024),
		ToolCallID:    cleanTrajectoryText(toolCallID, 1024),
		UsageRecordID: cleanTrajectoryText(m.UsageRecordID, 128),
		CreatedAt:     ts.UTC(),
	}
}

func loadAgentMessagesForRun(ctx context.Context, st *store.Store, runID string) ([]fallbackAgentMessage, error) {
	rows, err := st.DB().QueryContext(ctx, `SELECT m.id, m.thread_id, t.node_id, m.role, m.content_json, m.usage_record_id, m.created_at
		FROM agent_messages m JOIN agent_threads t ON t.id = m.thread_id
		WHERE t.run_id = ? ORDER BY m.created_at ASC, m.id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []fallbackAgentMessage{}
	for rows.Next() {
		var m fallbackAgentMessage
		var createdAt string
		if err := rows.Scan(&m.ID, &m.ThreadID, &m.NodeID, &m.Role, &m.ContentJSON, &m.UsageRecordID, &createdAt); err != nil {
			return nil, err
		}
		m.CreatedAt = parseTrajectoryTime(createdAt)
		out = append(out, m)
	}
	return out, rows.Err()
}

func countAgentMessagesForRun(ctx context.Context, st *store.Store, runID string) (int, error) {
	var n int
	err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_messages m JOIN agent_threads t ON t.id = m.thread_id WHERE t.run_id = ?`, runID).Scan(&n)
	return n, err
}

// --- Fact collection (shared by assembly links and reward computation) ---

func collectRunFacts(ctx context.Context, st *store.Store, run *domain.Run) (*collectedRunFacts, error) {
	if st == nil || run == nil {
		return nil, errors.New("trajectory: store and run are required")
	}
	facts := &collectedRunFacts{Run: run}
	var err error
	if facts.ChatCalls, err = listChatLLMCallsByRun(ctx, st, run.ID); err != nil {
		return nil, err
	}
	if facts.Events, err = listAllRunEvents(ctx, st, run.ID); err != nil {
		return nil, err
	}
	if facts.CaseItems, err = st.ListCaseItemsByRun(ctx, run.ID); err != nil {
		return nil, err
	}
	if facts.ToolInvocations, err = st.ListToolInvocationsByRun(ctx, run.ID); err != nil {
		return nil, err
	}
	if facts.Approvals, err = st.ListApprovalsByRun(ctx, run.ID); err != nil {
		return nil, err
	}
	if facts.Usage, err = st.UsageTotal(ctx, store.UsageFilter{RunID: run.ID}); err != nil {
		return nil, err
	}
	if facts.LabServices, err = st.ListLabServicesByRun(ctx, run.ID); err != nil {
		return nil, err
	}
	if facts.AgentMessages, err = countAgentMessagesForRun(ctx, st, run.ID); err != nil {
		return nil, err
	}

	seenFindings := map[string]bool{}
	canonicalFindings, err := queryCanonicalFindings(ctx, st, run.ID)
	if err != nil {
		return nil, err
	}
	for _, f := range canonicalFindings {
		if !seenFindings[f.ID] {
			facts.Findings = append(facts.Findings, f)
			seenFindings[f.ID] = true
		}
	}
	for _, item := range facts.CaseItems {
		content := parseJSONObject(item.ContentJSON)
		if item.Kind == domain.CaseFinding {
			if !seenFindings[item.ID] {
				severity := normalizeSeverity(objString(content, "severity"))
				facts.Findings = append(facts.Findings, findingFact{
					ID: item.ID, Severity: severity, Status: string(item.Status),
					NodeID: item.ProvenanceNode, Source: "case_item",
				})
				seenFindings[item.ID] = true
			}
		}
		if isReportCaseItem(content) {
			facts.ReportItems = append(facts.ReportItems, reportFact{ID: item.ID, Item: item, Content: content})
		}
	}
	for _, ev := range facts.Events {
		kind := normKey(ev.Kind)
		if kind != "findingverified" && kind != "findingapproved" {
			continue
		}
		payload := eventPayload(ev)
		id := objString(payload, "findingid", "id")
		if id == "" || seenFindings[id] {
			continue
		}
		facts.Findings = append(facts.Findings, findingFact{
			ID: id, Severity: normalizeSeverity(objString(payload, "severity")),
			Status: "verified", NodeID: ev.NodeID, Source: "event",
		})
		seenFindings[id] = true
	}

	findingIDs := make([]string, 0, len(facts.Findings))
	for _, f := range facts.Findings {
		findingIDs = append(findingIDs, f.ID)
	}
	seenEvidence := map[string]bool{}
	canonicalEvidence, err := queryCanonicalEvidence(ctx, st, run.ID, findingIDs)
	if err != nil {
		return nil, err
	}
	for _, e := range canonicalEvidence {
		if e.ID != "" && !seenEvidence[e.ID] {
			facts.Evidence = append(facts.Evidence, e)
			seenEvidence[e.ID] = true
		}
	}
	for _, item := range facts.CaseItems {
		content := parseJSONObject(item.ContentJSON)
		if item.Kind == domain.CaseFinding {
			if ref := objString(content, "evidence"); ref != "" && len(ref) <= 128 && !seenEvidence[ref] {
				facts.Evidence = append(facts.Evidence, evidenceFact{ID: ref, FindingID: item.ID, Kind: "finding_evidence_ref"})
				seenEvidence[ref] = true
			}
		}
		if art := firstArtifactRef(item.ArtifactRefsJSON); art != "" && !seenEvidence[item.ID] {
			facts.Evidence = append(facts.Evidence, evidenceFact{
				ID: item.ID, FindingID: objString(content, "findingid"), Kind: string(item.Kind), ArtifactID: art,
			})
			seenEvidence[item.ID] = true
		}
	}

	seenPOC := map[string]bool{}
	canonicalPOCs, err := queryCanonicalPOCRuns(ctx, st, run.ID, findingIDs)
	if err != nil {
		return nil, err
	}
	for _, p := range canonicalPOCs {
		if p.ID != "" && !seenPOC[p.ID] {
			facts.POCRuns = append(facts.POCRuns, p)
			seenPOC[p.ID] = true
		}
	}
	if len(facts.POCRuns) == 0 {
		for _, ev := range facts.Events {
			fact, ok := pocRunFactFromEvent(ev)
			if !ok || seenPOC[fact.ID] {
				continue
			}
			facts.POCRuns = append(facts.POCRuns, fact)
			seenPOC[fact.ID] = true
		}
	}

	canonicalCleanup, err := queryCanonicalCleanupActions(ctx, st, run.ID)
	if err != nil {
		return nil, err
	}
	if len(canonicalCleanup) > 0 {
		facts.Cleanup = append(facts.Cleanup, canonicalCleanup...)
	} else if len(facts.LabServices) > 0 {
		for _, svc := range facts.LabServices {
			status := string(svc.CleanupState)
			if status == "" || status == string(domain.LabServiceCleanupStateNone) {
				if svc.Status == domain.LabServiceStatusCleaned {
					status = "done"
				}
			}
			facts.Cleanup = append(facts.Cleanup, cleanupFact{ID: svc.ID, Kind: "lab_service", Status: status})
		}
	} else {
		for _, ev := range facts.Events {
			if fact, ok := cleanupFactFromEvent(ev); ok {
				facts.Cleanup = append(facts.Cleanup, fact)
			}
		}
	}
	return facts, nil
}

func listChatLLMCallsByRun(ctx context.Context, st *store.Store, runID string) ([]domain.LLMCall, error) {
	rows, err := st.DB().QueryContext(ctx, `SELECT id, trajectory_id, run_id, node_id, thread_id, engagement_id, agent_role, provider_profile_id, protocol, model, prompt_version, harness_version, attempt, request_hash, request_artifact_id, response_artifact_id, reasoning_artifact_id, tools_hash, sampling_params_json, usage_json, stop_reason, error, latency_ms, reasoning_available, kind, created_at
		FROM llm_calls WHERE run_id = ? AND kind = 'chat' ORDER BY created_at ASC, attempt ASC, id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.LLMCall{}
	for rows.Next() {
		var c domain.LLMCall
		var reasoningAvailable int
		var kind, createdAt string
		if err := rows.Scan(&c.ID, &c.TrajectoryID, &c.RunID, &c.NodeID, &c.ThreadID, &c.EngagementID,
			&c.AgentRole, &c.ProviderProfileID, &c.Protocol, &c.Model, &c.PromptVersion, &c.HarnessVersion,
			&c.Attempt, &c.RequestHash, &c.RequestArtifactID, &c.ResponseArtifactID, &c.ReasoningArtifactID,
			&c.ToolsHash, &c.SamplingParamsJSON, &c.UsageJSON, &c.StopReason, &c.Error, &c.LatencyMS,
			&reasoningAvailable, &kind, &createdAt); err != nil {
			return nil, err
		}
		c.Kind = domain.LLMCallKind(kind)
		if c.Kind == "" {
			c.Kind = domain.LLMCallKindChat
		}
		if c.Kind == domain.LLMCallKindProbe {
			continue
		}
		c.ReasoningAvailable = reasoningAvailable != 0
		c.CreatedAt = parseTrajectoryTime(createdAt)
		out = append(out, c)
	}
	return out, rows.Err()
}

func listAllRunEvents(ctx context.Context, st *store.Store, runID string) ([]domain.Event, error) {
	out := []domain.Event{}
	var afterSeq int64
	for {
		page, err := st.ListEvents(ctx, &runID, afterSeq, legacyEventListLimit)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			break
		}
		out = append(out, page...)
		if len(page) < legacyEventListLimit {
			break
		}
		last := page[len(page)-1].Seq
		if last <= afterSeq {
			break
		}
		afterSeq = last
	}
	return out, nil
}

// --- Optional canonical U1/U4 tables (present when U1/U4 are applied) ---

func tableColumns(ctx context.Context, st *store.Store, table string) (map[string]bool, error) {
	rows, err := st.DB().QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[strings.ToLower(name)] = true
	}
	return cols, rows.Err()
}

func columnExpr(cols map[string]bool, col, fallback string) string {
	if cols[col] {
		return "COALESCE(" + col + ",'')"
	}
	return fallback
}

func queryCanonicalFindings(ctx context.Context, st *store.Store, runID string) ([]findingFact, error) {
	cols, err := tableColumns(ctx, st, "findings")
	if err != nil || len(cols) == 0 {
		return nil, err
	}
	if !cols["id"] || !cols["run_id"] || !cols["severity"] || !cols["status"] {
		return nil, nil
	}
	q := `SELECT id, ` + columnExpr(cols, "severity", "''") + `, ` + columnExpr(cols, "status", "''") + `, ` + columnExpr(cols, "node_id", "''") + ` FROM findings WHERE run_id = ? ORDER BY id`
	rows, err := st.DB().QueryContext(ctx, q, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []findingFact{}
	for rows.Next() {
		var id, severity, status, nodeID string
		if err := rows.Scan(&id, &severity, &status, &nodeID); err != nil {
			return nil, err
		}
		out = append(out, findingFact{ID: id, Severity: normalizeSeverity(severity), Status: status, NodeID: nodeID, Source: "finding"})
	}
	return out, rows.Err()
}

func inClausePlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func queryCanonicalEvidence(ctx context.Context, st *store.Store, runID string, findingIDs []string) ([]evidenceFact, error) {
	cols, err := tableColumns(ctx, st, "evidence")
	if err != nil || len(cols) == 0 {
		return nil, err
	}
	if !cols["id"] {
		return nil, nil
	}
	var conds []string
	var args []any
	if cols["run_id"] {
		conds = append(conds, "run_id = ?")
		args = append(args, runID)
	}
	if cols["finding_id"] && len(findingIDs) > 0 {
		conds = append(conds, "finding_id IN ("+inClausePlaceholders(len(findingIDs))+")")
		for _, id := range findingIDs {
			args = append(args, id)
		}
	}
	if len(conds) == 0 {
		return nil, nil
	}
	q := `SELECT id, ` + columnExpr(cols, "finding_id", "''") + `, ` + columnExpr(cols, "kind", "''") + `, ` + columnExpr(cols, "artifact_id", "''") + ` FROM evidence WHERE (` + strings.Join(conds, " OR ") + `) ORDER BY id`
	rows, err := st.DB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []evidenceFact{}
	for rows.Next() {
		var e evidenceFact
		if err := rows.Scan(&e.ID, &e.FindingID, &e.Kind, &e.ArtifactID); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func queryCanonicalPOCRuns(ctx context.Context, st *store.Store, runID string, findingIDs []string) ([]pocRunFact, error) {
	cols, err := tableColumns(ctx, st, "poc_runs")
	if err != nil || len(cols) == 0 {
		return nil, err
	}
	if !cols["id"] || !cols["mode"] || !cols["result"] {
		return nil, nil
	}
	var conds []string
	var args []any
	if cols["run_id"] {
		conds = append(conds, "run_id = ?")
		args = append(args, runID)
	}
	if cols["finding_id"] && len(findingIDs) > 0 {
		conds = append(conds, "finding_id IN ("+inClausePlaceholders(len(findingIDs))+")")
		for _, id := range findingIDs {
			args = append(args, id)
		}
	}
	if len(conds) == 0 {
		return nil, nil
	}
	q := `SELECT id, ` + columnExpr(cols, "poc_id", "''") + `, ` + columnExpr(cols, "finding_id", "''") + `, mode, result FROM poc_runs WHERE (` + strings.Join(conds, " OR ") + `) ORDER BY id`
	rows, err := st.DB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []pocRunFact{}
	for rows.Next() {
		var p pocRunFact
		if err := rows.Scan(&p.ID, &p.POCID, &p.FindingID, &p.Mode, &p.Result); err != nil {
			return nil, err
		}
		p.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
		p.Result = normalizePOCResult(p.Result)
		out = append(out, p)
	}
	return out, rows.Err()
}

func queryCanonicalCleanupActions(ctx context.Context, st *store.Store, runID string) ([]cleanupFact, error) {
	cols, err := tableColumns(ctx, st, "cleanup_actions")
	if err != nil || len(cols) == 0 {
		return nil, err
	}
	if !cols["id"] || !cols["run_id"] || !cols["status"] {
		return nil, nil
	}
	q := `SELECT id, ` + columnExpr(cols, "kind", "''") + `, status FROM cleanup_actions WHERE run_id = ? ORDER BY id`
	rows, err := st.DB().QueryContext(ctx, q, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []cleanupFact{}
	for rows.Next() {
		var c cleanupFact
		if err := rows.Scan(&c.ID, &c.Kind, &c.Status); err != nil {
			return nil, err
		}
		c.Kind = strings.TrimSpace(c.Kind)
		if c.Kind == "" {
			c.Kind = "cleanup_action"
		}
		c.Status = strings.ToLower(strings.TrimSpace(c.Status))
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- Event/report classification helpers ---

func normKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.NewReplacer("_", "", "-", "", " ", "", ".", "").Replace(s)
	return s
}

func parseJSONObject(raw string) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return nil
	}
	return m
}

func normalizedObject(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[normKey(k)] = v
	}
	return out
}

func objString(m map[string]any, keys ...string) string {
	if len(m) == 0 {
		return ""
	}
	nm := normalizedObject(m)
	for _, key := range keys {
		if v, ok := nm[normKey(key)]; ok {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func objBool(m map[string]any, keys ...string) (bool, bool) {
	if len(m) == 0 {
		return false, false
	}
	nm := normalizedObject(m)
	for _, key := range keys {
		if v, ok := nm[normKey(key)]; ok {
			switch b := v.(type) {
			case bool:
				return b, true
			case float64:
				return b != 0, true
			case string:
				switch strings.ToLower(strings.TrimSpace(b)) {
				case "true", "1", "yes":
					return true, true
				case "false", "0", "no":
					return false, true
				}
			}
		}
	}
	return false, false
}

func eventPayload(ev domain.Event) map[string]any {
	return parseJSONObject(ev.PayloadJSON)
}

func firstArtifactRef(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return ""
	}
	var arr []any
	if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
		return ""
	}
	for _, item := range arr {
		switch v := item.(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		case map[string]any:
			nm := normalizedObject(v)
			for _, key := range []string{"artifactid", "artifact", "id"} {
				if s, ok := nm[key].(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
	}
	return ""
}

func normalizeSeverity(raw string) domain.Severity {
	s := domain.Severity(strings.ToLower(strings.TrimSpace(raw))).Effective()
	if !s.Valid() {
		return domain.SeverityInfo
	}
	return s
}

func normalizePOCResult(raw string) string {
	r := strings.ToLower(strings.TrimSpace(raw))
	switch r {
	case "pass", "passed", "ok", "success":
		return "pass"
	case "fail", "failed":
		return "fail"
	case "error":
		return "error"
	}
	return r
}

func isReportCaseItem(content map[string]any) bool {
	if len(content) == 0 {
		return false
	}
	nm := normalizedObject(content)
	for _, key := range []string{"reportkind"} {
		if s, ok := nm[key].(string); ok && strings.EqualFold(strings.TrimSpace(s), "report") {
			return true
		}
	}
	return false
}

func isFindingStatusVerified(status string) bool {
	return strings.EqualFold(strings.TrimSpace(status), string(domain.CaseStatusVerified)) ||
		strings.EqualFold(strings.TrimSpace(status), "verified")
}

func pocRunFactFromEvent(ev domain.Event) (pocRunFact, bool) {
	kind := normKey(ev.Kind)
	if !(kind == "pocreplayed" || kind == "pocreplay" || kind == "pocrun" || kind == "pocreplaypass" ||
		strings.Contains(kind, "pocreplay") || strings.Contains(kind, "pocrun")) {
		return pocRunFact{}, false
	}
	payload := eventPayload(ev)
	mode := strings.ToLower(objString(payload, "mode"))
	if mode == "" && strings.Contains(kind, "labreplica") {
		mode = "lab_replica"
	}
	result := normalizePOCResult(objString(payload, "result", "status"))
	if result == "" {
		if b, ok := objBool(payload, "pass", "passed"); ok && b {
			result = "pass"
		} else if strings.Contains(kind, "pass") {
			result = "pass"
		} else if strings.Contains(kind, "fail") {
			result = "fail"
		}
	}
	if strings.Contains(kind, "pass") && result == "" {
		result = "pass"
	}
	if strings.Contains(kind, "fail") && result == "" {
		result = "fail"
	}
	return pocRunFact{
		ID:        fmt.Sprintf("event:%d", ev.Seq),
		POCID:     objString(payload, "pocid"),
		FindingID: objString(payload, "findingid"),
		Mode:      mode,
		Result:    result,
	}, true
}

func cleanupFactFromEvent(ev domain.Event) (cleanupFact, bool) {
	kind := normKey(ev.Kind)
	if !strings.Contains(kind, "cleanup") {
		return cleanupFact{}, false
	}
	payload := eventPayload(ev)
	status := strings.ToLower(objString(payload, "status", "cleanupstate", "cleanup_state", "result"))
	if status != "done" && status != "failed" && status != "skipped" {
		return cleanupFact{}, false
	}
	factKind := objString(payload, "kind")
	if factKind == "" {
		factKind = "cleanup_event"
	}
	return cleanupFact{ID: fmt.Sprintf("event:%d", ev.Seq), Kind: factKind, Status: status}, true
}
