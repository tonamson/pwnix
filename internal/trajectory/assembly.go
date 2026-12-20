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

	"pwnix/internal/domain"
	"pwnix/internal/providers"
	"pwnix/internal/store"
)

// Trajectory assembly (V2 U7 Task 5).
//
// Existing trajectory schema has no join tables for findings/evidence/POC
// runs/cleanup/report links and no migration changes are allowed in U7 Task 5.
// Assembler therefore maps links into trajectories.reward_json under a "links"
// object while preserving any other reward_json keys written by
// ComputeRewards (total/reward_count). Links store only validated opaque IDs,
// enum labels and registry-validated artifact references — never case-item
// titles, narrative fields (including free-text content_json.evidence),
// payloads, commands or other content. Link payloads are bounded to the
// trajectory reward_json size limit with an overflow count summary.
//
// Steps captured by CaptureService are preserved unchanged (including their
// content/reasoning artifact references and seq order). When a trajectory has
// no steps yet, AssembleRun builds metadata-only fallback steps from
// agent_messages, events, tool_invocations, report case items and, as a last
// resort, chat llm_calls. Internal trajectory audit events
// (trajectory_captured/trajectory_rewarded) never become steps. Provider probe
// calls (llm_calls.kind='probe') are always excluded.
//
// Assembly and reward replacement run in immediate SQLite transactions so
// concurrent callers share one trajectory, fallback steps are inserted
// atomically and rewards plus the trajectory_rewarded event commit together.

const trajectoryTimeLayout = "2006-01-02T15:04:05.000000000Z"

const (
	eventKindTrajectoryRewarded = "trajectory_rewarded"
	legacyEventListLimit        = 1000

	maxTrajectoryRewardJSONBytes  = 64 * 1024
	rewardSummaryReserveBytes     = 256
	maxTrajectoryLinksPerCategory = 128
	maxOpaqueLinkTokenLength      = 128
)

const trajectoryRowCols = `id, engagement_id, run_id, thread_id, profile, environment, teacher_model, prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at`

// trajectorySelectCols reads every trajectory source: engagement_id is NULL
// for assistant chat trajectories (migration 00022).
const trajectorySelectCols = `id, COALESCE(engagement_id, ''), run_id, thread_id, profile, environment, teacher_model, prompt_version, harness_version, status, outcome, reward_json, created_at, updated_at, source`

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
	Overflow          *linkOverflow       `json:"overflow,omitempty"`
}

type linkOverflow struct {
	Findings          int `json:"findings,omitempty"`
	Evidence          int `json:"evidence,omitempty"`
	POCRuns           int `json:"poc_runs,omitempty"`
	CleanupActions    int `json:"cleanup_actions,omitempty"`
	ReportCaseItemIDs int `json:"report_case_item_ids,omitempty"`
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

// withImmediateTx runs fn inside a BEGIN IMMEDIATE SQLite transaction on a
// dedicated connection. Immediate acquisition serializes concurrent writers
// (including read-then-create races) across connections and processes, and any
// error rolls the whole transaction back.
func withImmediateTx(ctx context.Context, db *sql.DB, fn func(conn *sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()
	if err := fn(conn); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func scanTrajectoryRow(sc interface{ Scan(...any) error }) (domain.Trajectory, error) {
	var t domain.Trajectory
	var profile, environment, createdAt, updatedAt, source string
	if err := sc.Scan(&t.ID, &t.EngagementID, &t.RunID, &t.ThreadID, &profile, &environment,
		&t.TeacherModel, &t.PromptVersion, &t.HarnessVersion, &t.Status, &t.Outcome,
		&t.RewardJSON, &createdAt, &updatedAt, &source); err != nil {
		return t, err
	}
	t.Source = domain.TrajectorySource(source).Effective()
	t.Profile = domain.EngagementProfile(profile).Effective()
	if !t.Profile.Valid() {
		return domain.Trajectory{}, fmt.Errorf("stored trajectory %s has invalid profile %q", t.ID, profile)
	}
	t.Environment = domain.Environment(environment).Effective()
	if !t.Environment.Valid() {
		return domain.Trajectory{}, fmt.Errorf("stored trajectory %s has invalid environment %q", t.ID, environment)
	}
	t.CreatedAt = parseTrajectoryTime(createdAt)
	t.UpdatedAt = parseTrajectoryTime(updatedAt)
	return t, nil
}

func getTrajectoryByRunConn(ctx context.Context, conn *sql.Conn, runID string) (*domain.Trajectory, error) {
	row := conn.QueryRowContext(ctx, `SELECT `+trajectorySelectCols+` FROM trajectories WHERE source='run' AND run_id=? ORDER BY created_at, id LIMIT 1`, runID)
	t, err := scanTrajectoryRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func getTrajectoryByIDConn(ctx context.Context, conn *sql.Conn, id string) (*domain.Trajectory, error) {
	row := conn.QueryRowContext(ctx, `SELECT `+trajectorySelectCols+` FROM trajectories WHERE id=?`, id)
	t, err := scanTrajectoryRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// AssembleRun creates or updates the trajectory for runID. It snapshots the
// engagement profile/environment, derives teacher model and prompt/harness
// versions from chat llm_calls (excluding probes), derives status/outcome
// from the run status, links findings/evidence/poc_runs/cleanup/report records
// in reward_json.links, and preserves or builds ordered trajectory steps.
// Repeated and concurrent calls are idempotent: trajectory mutation and
// fallback step insertion happen in one immediate transaction.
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

	var result domain.Trajectory
	err = withImmediateTx(ctx, a.Store.DB(), func(conn *sql.Conn) error {
		existing, err := getTrajectoryByRunConn(ctx, conn, runID)
		if err != nil {
			return fmt.Errorf("trajectory: assemble list trajectories: %w", err)
		}
		if existing == nil {
			rewardJSON, err := mergeLinksIntoRewardJSON("", links)
			if err != nil {
				return err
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
			if err := t.Validate(); err != nil {
				return fmt.Errorf("trajectory: assemble validate trajectory: %w", err)
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO trajectories (`+trajectoryRowCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				t.ID, t.EngagementID, t.RunID, t.ThreadID, string(t.Profile), string(t.Environment),
				t.TeacherModel, t.PromptVersion, t.HarnessVersion, t.Status, t.Outcome, t.RewardJSON,
				formatTrajectoryTime(t.CreatedAt), formatTrajectoryTime(t.UpdatedAt)); err != nil {
				return fmt.Errorf("trajectory: assemble create trajectory: %w", err)
			}
			if err := ensureFallbackStepsTx(ctx, conn, t.ID, facts, now); err != nil {
				return err
			}
			created, err := getTrajectoryByIDConn(ctx, conn, t.ID)
			if err != nil {
				return fmt.Errorf("trajectory: assemble reload trajectory: %w", err)
			}
			result = *created
			return nil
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
			return err
		}
		updated.RewardJSON = rewardJSON

		if trajectoryChanged(*existing, updated) {
			updated.UpdatedAt = now
			if err := updated.Validate(); err != nil {
				return fmt.Errorf("trajectory: assemble validate trajectory: %w", err)
			}
			res, err := conn.ExecContext(ctx, `UPDATE trajectories SET engagement_id=?, run_id=?, thread_id=?, profile=?, environment=?, teacher_model=?, prompt_version=?, harness_version=?, status=?, outcome=?, reward_json=?, updated_at=? WHERE id=?`,
				updated.EngagementID, updated.RunID, updated.ThreadID, string(updated.Profile), string(updated.Environment),
				updated.TeacherModel, updated.PromptVersion, updated.HarnessVersion, updated.Status, updated.Outcome,
				updated.RewardJSON, formatTrajectoryTime(updated.UpdatedAt), updated.ID)
			if err != nil {
				return fmt.Errorf("trajectory: assemble update trajectory: %w", err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return fmt.Errorf("trajectory: assemble update trajectory: %w", store.ErrNotFound)
			}
		}
		if err := ensureFallbackStepsTx(ctx, conn, updated.ID, facts, now); err != nil {
			return err
		}
		reloaded, err := getTrajectoryByIDConn(ctx, conn, updated.ID)
		if err != nil {
			return fmt.Errorf("trajectory: assemble reload trajectory: %w", err)
		}
		result = *reloaded
		return nil
	})
	if err != nil {
		return domain.Trajectory{}, err
	}
	return result, nil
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
	delete(obj, "links")
	if !trajectoryLinksEmpty(links) {
		raw, combined, err := fitLinksToRewardJSON(obj, links)
		if err != nil {
			return "", err
		}
		if len(raw) > 0 {
			obj["links"] = raw
			return string(combined), nil
		}
	}
	if len(obj) == 0 {
		return "{}", nil
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return "", fmt.Errorf("trajectory: encode reward_json: %w", err)
	}
	if len(raw) > maxTrajectoryRewardJSONBytes {
		return "", fmt.Errorf("trajectory: reward_json exceeds %d bytes", maxTrajectoryRewardJSONBytes)
	}
	return string(raw), nil
}

func trajectoryLinksEmpty(links trajectoryLinks) bool {
	return len(links.Findings) == 0 && len(links.Evidence) == 0 &&
		len(links.POCRuns) == 0 && len(links.CleanupActions) == 0 &&
		len(links.ReportCaseItemIDs) == 0
}

// fitLinksToRewardJSON caps and, when needed, deterministically trims link
// entries so the merged reward_json stays below the domain size limit with
// headroom reserved for ComputeRewards' total/reward_count merge. Dropped
// entries are summarized by count in links.overflow. If no link entry fits,
// nil raw bytes signals the caller to omit links entirely.
func fitLinksToRewardJSON(obj map[string]json.RawMessage, links trajectoryLinks) ([]byte, []byte, error) {
	totalFindings := len(links.Findings)
	totalEvidence := len(links.Evidence)
	totalPOCs := len(links.POCRuns)
	totalCleanup := len(links.CleanupActions)
	totalReports := len(links.ReportCaseItemIDs)
	if len(links.Findings) > maxTrajectoryLinksPerCategory {
		links.Findings = links.Findings[:maxTrajectoryLinksPerCategory]
	}
	if len(links.Evidence) > maxTrajectoryLinksPerCategory {
		links.Evidence = links.Evidence[:maxTrajectoryLinksPerCategory]
	}
	if len(links.POCRuns) > maxTrajectoryLinksPerCategory {
		links.POCRuns = links.POCRuns[:maxTrajectoryLinksPerCategory]
	}
	if len(links.CleanupActions) > maxTrajectoryLinksPerCategory {
		links.CleanupActions = links.CleanupActions[:maxTrajectoryLinksPerCategory]
	}
	if len(links.ReportCaseItemIDs) > maxTrajectoryLinksPerCategory {
		links.ReportCaseItemIDs = links.ReportCaseItemIDs[:maxTrajectoryLinksPerCategory]
	}
	limit := maxTrajectoryRewardJSONBytes - rewardSummaryReserveBytes
	for {
		if trajectoryLinksEmpty(links) {
			return nil, nil, nil
		}
		links.Overflow = nil
		omitted := linkOverflow{
			Findings:          totalFindings - len(links.Findings),
			Evidence:          totalEvidence - len(links.Evidence),
			POCRuns:           totalPOCs - len(links.POCRuns),
			CleanupActions:    totalCleanup - len(links.CleanupActions),
			ReportCaseItemIDs: totalReports - len(links.ReportCaseItemIDs),
		}
		if omitted != (linkOverflow{}) {
			links.Overflow = &omitted
		}
		linksRaw, err := json.Marshal(links)
		if err != nil {
			return nil, nil, fmt.Errorf("trajectory: encode trajectory links: %w", err)
		}
		probe := make(map[string]json.RawMessage, len(obj)+1)
		for k, v := range obj {
			probe[k] = v
		}
		probe["links"] = linksRaw
		combined, err := json.Marshal(probe)
		if err != nil {
			return nil, nil, fmt.Errorf("trajectory: encode reward_json: %w", err)
		}
		if len(combined) <= limit {
			return linksRaw, combined, nil
		}
		if !dropOneLargestLinkList(&links) {
			return nil, nil, nil
		}
	}
}

func dropOneLargestLinkList(links *trajectoryLinks) bool {
	lengths := []int{
		len(links.Findings), len(links.Evidence), len(links.POCRuns),
		len(links.CleanupActions), len(links.ReportCaseItemIDs),
	}
	bestIdx, bestLen := -1, 0
	for i, n := range lengths {
		if n > bestLen {
			bestIdx, bestLen = i, n
		}
	}
	if bestIdx < 0 {
		return false
	}
	switch bestIdx {
	case 0:
		links.Findings = links.Findings[:len(links.Findings)-1]
	case 1:
		links.Evidence = links.Evidence[:len(links.Evidence)-1]
	case 2:
		links.POCRuns = links.POCRuns[:len(links.POCRuns)-1]
	case 3:
		links.CleanupActions = links.CleanupActions[:len(links.CleanupActions)-1]
	case 4:
		links.ReportCaseItemIDs = links.ReportCaseItemIDs[:len(links.ReportCaseItemIDs)-1]
	}
	return true
}

func buildTrajectoryLinks(facts *collectedRunFacts) trajectoryLinks {
	var links trajectoryLinks
	if facts == nil {
		return links
	}
	seenFindings := map[string]bool{}
	for _, f := range facts.Findings {
		id := sanitizeOpaqueLinkToken(f.ID)
		if id == "" || seenFindings[id] {
			continue
		}
		seenFindings[id] = true
		links.Findings = append(links.Findings, findingLink{
			ID: id, Severity: string(normalizeSeverity(string(f.Severity))),
			Status: sanitizeFindingStatus(f.Status), Source: sanitizeFindingSource(f.Source),
		})
	}
	seenEvidence := map[string]bool{}
	for _, e := range facts.Evidence {
		id := sanitizeOpaqueLinkToken(e.ID)
		if id == "" || seenEvidence[id] {
			continue
		}
		seenEvidence[id] = true
		links.Evidence = append(links.Evidence, evidenceLink{
			ID: id, FindingID: sanitizeOpaqueLinkToken(e.FindingID),
			Kind: sanitizeEvidenceKind(e.Kind), ArtifactID: sanitizeOpaqueLinkToken(e.ArtifactID),
		})
	}
	seenPOC := map[string]bool{}
	for _, p := range facts.POCRuns {
		id := sanitizeOpaqueLinkToken(p.ID)
		if id == "" || seenPOC[id] {
			continue
		}
		seenPOC[id] = true
		links.POCRuns = append(links.POCRuns, pocRunLink{
			ID: id, POCID: sanitizeOpaqueLinkToken(p.POCID), FindingID: sanitizeOpaqueLinkToken(p.FindingID),
			Mode: sanitizePOCMode(p.Mode), Result: sanitizePOCResult(p.Result),
		})
	}
	seenCleanup := map[string]bool{}
	for _, c := range facts.Cleanup {
		id := sanitizeOpaqueLinkToken(c.ID)
		if id == "" || seenCleanup[id] {
			continue
		}
		seenCleanup[id] = true
		links.CleanupActions = append(links.CleanupActions, cleanupActionLink{
			ID: id, Kind: sanitizeCleanupKind(c.Kind, "cleanup_action"), Status: sanitizeCleanupStatus(c.Status),
		})
	}
	seenReports := map[string]bool{}
	for _, r := range facts.ReportItems {
		id := sanitizeOpaqueLinkToken(r.ID)
		if id == "" || seenReports[id] {
			continue
		}
		seenReports[id] = true
		links.ReportCaseItemIDs = append(links.ReportCaseItemIDs, id)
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

func ensureFallbackStepsTx(ctx context.Context, conn *sql.Conn, trajectoryID string, facts *collectedRunFacts, now time.Time) error {
	if facts == nil || facts.Run == nil {
		return nil
	}
	var existing int
	if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM trajectory_steps WHERE trajectory_id=?`, trajectoryID).Scan(&existing); err != nil {
		return fmt.Errorf("trajectory: assemble list steps: %w", err)
	}
	if existing > 0 {
		// Preserve captured steps and their artifact references unchanged.
		return nil
	}
	messages, err := loadAgentMessagesForRun(ctx, conn, facts.Run.ID)
	if err != nil {
		return fmt.Errorf("trajectory: assemble load agent messages: %w", err)
	}
	steps := buildFallbackSteps(trajectoryID, facts, messages, now)
	for i := range steps {
		if err := steps[i].Validate(); err != nil {
			return fmt.Errorf("trajectory: assemble validate fallback step: %w", err)
		}
	}
	for _, st := range steps {
		if _, err := conn.ExecContext(ctx, `INSERT INTO trajectory_steps (id, trajectory_id, seq, kind, role, node_id, tool_name, tool_call_id, content_artifact_id, reasoning_artifact_id, usage_record_id, event_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			st.ID, st.TrajectoryID, st.Seq, string(st.Kind), st.Role, st.NodeID,
			st.ToolName, st.ToolCallID, st.ContentArtifactID, st.ReasoningArtifactID,
			st.UsageRecordID, st.EventID, formatTrajectoryTime(st.CreatedAt)); err != nil {
			return fmt.Errorf("trajectory: assemble create fallback step: %w", err)
		}
	}
	return nil
}

func buildFallbackSteps(trajectoryID string, facts *collectedRunFacts, messages []fallbackAgentMessage, now time.Time) []domain.TrajectoryStep {
	if facts == nil || facts.Run == nil {
		return nil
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
		if kindNorm == normKey(eventKindTrajectoryCaptured) || kindNorm == normKey(eventKindTrajectoryRewarded) {
			// Internal trajectory audit events are not execution steps.
			continue
		}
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
	return steps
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

func loadAgentMessagesForRun(ctx context.Context, conn *sql.Conn, runID string) ([]fallbackAgentMessage, error) {
	rows, err := conn.QueryContext(ctx, `SELECT m.id, m.thread_id, t.node_id, m.role, m.content_json, m.usage_record_id, m.created_at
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
	// Canonical findings rows are authoritative for the run when present; legacy
	// case-item findings and finding events are skipped so the same finding is
	// never counted twice once U1 lands.
	canonicalFindingsAuthoritative := len(canonicalFindings) > 0
	for _, f := range canonicalFindings {
		if f.ID != "" && !seenFindings[f.ID] {
			facts.Findings = append(facts.Findings, f)
			seenFindings[f.ID] = true
		}
	}
	for _, item := range facts.CaseItems {
		content := parseJSONObject(item.ContentJSON)
		if item.Kind == domain.CaseFinding && !canonicalFindingsAuthoritative {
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
	if !canonicalFindingsAuthoritative {
		for _, ev := range facts.Events {
			kind := normKey(ev.Kind)
			if kind != "findingverified" && kind != "findingapproved" {
				continue
			}
			payload := eventPayload(ev)
			id := sanitizeOpaqueLinkToken(objString(payload, "findingid", "id"))
			if id == "" || seenFindings[id] {
				continue
			}
			facts.Findings = append(facts.Findings, findingFact{
				ID: id, Severity: normalizeSeverity(objString(payload, "severity")),
				Status: "verified", NodeID: ev.NodeID, Source: "event",
			})
			seenFindings[id] = true
		}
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
		e.ID = sanitizeOpaqueLinkToken(e.ID)
		if e.ID == "" || seenEvidence[e.ID] {
			continue
		}
		e.FindingID = sanitizeOpaqueLinkToken(e.FindingID)
		e.ArtifactID = sanitizeOpaqueLinkToken(e.ArtifactID)
		e.Kind = sanitizeEvidenceKind(e.Kind)
		facts.Evidence = append(facts.Evidence, e)
		seenEvidence[e.ID] = true
	}
	runArtifactIDs := map[string]bool{}
	runArtifacts, err := st.ListArtifactsByRun(ctx, run.ID)
	if err != nil {
		return nil, err
	}
	for _, a := range runArtifacts {
		if id := sanitizeOpaqueLinkToken(a.ID); id != "" {
			runArtifactIDs[id] = true
		}
	}
	for _, item := range facts.CaseItems {
		if item.Kind == domain.CaseFinding && canonicalFindingsAuthoritative {
			continue
		}
		itemID := sanitizeOpaqueLinkToken(item.ID)
		if itemID == "" || seenEvidence[itemID] {
			continue
		}
		art := firstRegisteredArtifactRef(item.ArtifactRefsJSON, runArtifactIDs)
		if art == "" {
			continue
		}
		content := parseJSONObject(item.ContentJSON)
		facts.Evidence = append(facts.Evidence, evidenceFact{
			ID:         itemID,
			FindingID:  sanitizeOpaqueLinkToken(objString(content, "findingid")),
			Kind:       sanitizeEvidenceKind(string(item.Kind)),
			ArtifactID: art,
		})
		seenEvidence[itemID] = true
	}

	seenPOC := map[string]bool{}
	canonicalPOCs, err := queryCanonicalPOCRuns(ctx, st, run.ID, findingIDs)
	if err != nil {
		return nil, err
	}
	for _, p := range canonicalPOCs {
		p.ID = sanitizeOpaqueLinkToken(p.ID)
		if p.ID == "" || seenPOC[p.ID] {
			continue
		}
		p.POCID = sanitizeOpaqueLinkToken(p.POCID)
		p.FindingID = sanitizeOpaqueLinkToken(p.FindingID)
		p.Mode = sanitizePOCMode(p.Mode)
		p.Result = sanitizePOCResult(p.Result)
		facts.POCRuns = append(facts.POCRuns, p)
		seenPOC[p.ID] = true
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
			id := sanitizeOpaqueLinkToken(svc.ID)
			if id == "" {
				continue
			}
			status := normalizeCleanupStatus(string(svc.CleanupState))
			if status == "" || status == "none" {
				if svc.Status == domain.LabServiceStatusCleaned {
					status = "done"
				} else {
					status = "none"
				}
			}
			facts.Cleanup = append(facts.Cleanup, cleanupFact{ID: id, Kind: "lab_service", Status: status})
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
		id = sanitizeOpaqueLinkToken(id)
		if id == "" {
			continue
		}
		out = append(out, findingFact{
			ID: id, Severity: normalizeSeverity(severity), Status: sanitizeFindingStatus(status),
			NodeID: nodeID, Source: "finding",
		})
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
		p.ID = sanitizeOpaqueLinkToken(p.ID)
		if p.ID == "" {
			continue
		}
		p.POCID = sanitizeOpaqueLinkToken(p.POCID)
		p.FindingID = sanitizeOpaqueLinkToken(p.FindingID)
		p.Mode = sanitizePOCMode(p.Mode)
		p.Result = sanitizePOCResult(p.Result)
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
		c.ID = sanitizeOpaqueLinkToken(c.ID)
		if c.ID == "" {
			continue
		}
		c.Kind = sanitizeCleanupKind(c.Kind, "cleanup_action")
		c.Status = sanitizeCleanupStatus(c.Status)
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- Event/report classification helpers ---

func sanitizeOpaqueLinkToken(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxOpaqueLinkTokenLength {
		return ""
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == ':':
		default:
			return ""
		}
	}
	return s
}

func sanitizeFindingStatus(raw string) string {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "candidate", "unverified", "verified", "rejected", "open", "closed":
		return v
	}
	return "unknown"
}

func sanitizeFindingSource(raw string) string {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "case_item", "finding", "event":
		return v
	}
	return "unknown"
}

func sanitizeEvidenceKind(raw string) string {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "http_request", "http_response", "tool_invocation", "artifact", "transcript",
		"screenshot", "crash", "poc_run", "log", "evidence",
		"observation", "hypothesis", "finding", "question", "note":
		return v
	}
	return "evidence"
}

func sanitizePOCMode(raw string) string {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "lab_replica", "in_scope_target":
		return v
	}
	return ""
}

func sanitizePOCResult(raw string) string {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "pass", "passed", "ok", "success":
		return "pass"
	case "fail", "failed":
		return "fail"
	case "error":
		return "error"
	}
	return ""
}

func normalizeCleanupStatus(raw string) string {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "pending", "running", "done", "failed", "skipped", "requested", "none":
		return v
	}
	return ""
}

func sanitizeCleanupStatus(raw string) string {
	if v := normalizeCleanupStatus(raw); v != "" {
		return v
	}
	return "unknown"
}

func sanitizeCleanupKind(raw, fallback string) string {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "session", "persistence", "account", "cloud_resource", "file", "dns", "other",
		"lab_service", "cleanup_event", "cleanup_action":
		return v
	}
	return fallback
}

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

func artifactRefsFromJSON(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return nil
	}
	var arr []any
	if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if id := sanitizeOpaqueLinkToken(s); id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, item := range arr {
		switch v := item.(type) {
		case string:
			add(v)
		case map[string]any:
			nm := normalizedObject(v)
			for _, key := range []string{"artifactid", "artifact", "id"} {
				if s, ok := nm[key].(string); ok {
					add(s)
				}
			}
		}
	}
	return out
}

func firstRegisteredArtifactRef(raw string, registry map[string]bool) string {
	if len(registry) == 0 {
		return ""
	}
	for _, ref := range artifactRefsFromJSON(raw) {
		if registry[ref] {
			return ref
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
	mode := sanitizePOCMode(objString(payload, "mode"))
	if mode == "" && strings.Contains(kind, "labreplica") {
		mode = "lab_replica"
	}
	result := sanitizePOCResult(objString(payload, "result", "status"))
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
		POCID:     sanitizeOpaqueLinkToken(objString(payload, "pocid")),
		FindingID: sanitizeOpaqueLinkToken(objString(payload, "findingid")),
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
	factKind := sanitizeCleanupKind(objString(payload, "kind"), "cleanup_event")
	return cleanupFact{ID: fmt.Sprintf("event:%d", ev.Seq), Kind: factKind, Status: status}, true
}
