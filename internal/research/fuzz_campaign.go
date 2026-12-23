package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// MaxFuzzOutputFiles bounds the runner output files collected after a run.
	MaxFuzzOutputFiles = 1024
	// MaxFuzzOutputTotalBytes bounds total collected output bytes (16 MiB).
	MaxFuzzOutputTotalBytes int64 = 16 << 20
	// MaxCrashStackBytes bounds raw stack text passed to CrashIngest (64 KiB).
	MaxCrashStackBytes  = 64 << 10
	fuzzCleanupPlanJSON = `{"cleanup":"ephemeral_sandbox_removed"}`
)

// CrashInput is one untrusted crash file emitted by a sandboxed fuzz run.
type CrashInput struct {
	CampaignID   string
	EngagementID string
	Input        []byte
	RawStack     string
	FaultType    string
	RunnerOutput []byte
}

// CrashIngestor persists/dedupes/triages crash inputs. Task 8's CrashService
// implements it; Task 7 never duplicates crash stack hashing.
type CrashIngestor interface {
	IngestCrash(ctx context.Context, in CrashInput) (*domain.FuzzCrash, bool, error)
}

// CampaignRequest is the input to StartCampaign.
type CampaignRequest struct {
	EngagementID      string `json:"engagement_id"`
	RunID             string `json:"run_id"`
	NodeID            string `json:"node_id"`
	TargetSourceID    string `json:"target_source_id"`
	HarnessArtifactID string `json:"harness_artifact_id"`
	Engine            string `json:"engine"`
	Budget            Budget `json:"budget"`
	ApprovalID        string `json:"approval_id"`
	ApprovalHash      string `json:"approval_hash"`
	// CorpusArtifactID is accepted by the strict JSON schema but non-empty
	// values fail closed until bounded corpus staging is supported.
	CorpusArtifactID string `json:"corpus_artifact_id"`
}

// FuzzService manages approval-gated, budgeted fuzz campaigns executed only in
// a hardened SandboxRunner. It never calls an LLM/gateway: campaign execution
// is strictly deterministic sandbox orchestration + crash ingestion.
type FuzzService struct {
	Store        *store.Store
	Artifacts    *artifacts.Store
	Redactor     *vault.Redactor
	Runner       SandboxRunner
	Availability *ToolAvailability
	Harness      *HarnessGenerator
	CrashIngest  CrashIngestor
	Approvals    *ResearchApprovals
	Caps         *Caps
	Enabled      bool
	Now          func() time.Time

	// Additive configuration/execution fields wired from config.
	Getenv            func(string) string
	NetworkMode       string
	MaxBudgetSeconds  int
	MaxCrashesLimit   int
	MaxFuzzInputBytes int64
	Heartbeat         time.Duration
	// DeferAvailabilityProbe lets the API daemon validate/queue campaigns
	// without a sandbox runner; ExecuteCampaign always re-probes with the
	// worker runner and marks unavailable honestly.
	DeferAvailabilityProbe bool
}

type fuzzStartedEventPayload struct {
	CampaignID        string `json:"campaign_id"`
	EngagementID      string `json:"engagement_id"`
	RunID             string `json:"run_id"`
	NodeID            string `json:"node_id"`
	TargetSourceID    string `json:"target_source_id"`
	HarnessArtifactID string `json:"harness_artifact_id"`
	Engine            string `json:"engine"`
	Status            string `json:"status"`
	Budget            Budget `json:"budget"`
}

type fuzzStoppedEventPayload struct {
	CampaignID   string `json:"campaign_id"`
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	NodeID       string `json:"node_id"`
	Status       string `json:"status"`
}

type fuzzCompletedEventPayload struct {
	CampaignID         string `json:"campaign_id"`
	EngagementID       string `json:"engagement_id"`
	RunID              string `json:"run_id"`
	NodeID             string `json:"node_id"`
	Status             string `json:"status"`
	CrashCount         int    `json:"crash_count"`
	CorpusFiles        int    `json:"corpus_files"`
	CoverageFiles      int    `json:"coverage_files"`
	CorpusArtifactID   string `json:"corpus_artifact_id"`
	CoverageArtifactID string `json:"coverage_artifact_id"`
}

type fuzzCampaignApprovalPayload struct {
	TargetSourceID    string `json:"target_source_id"`
	HarnessArtifactID string `json:"harness_artifact_id"`
	HarnessSHA256     string `json:"harness_sha256"`
	Engine            string `json:"engine"`
	Language          string `json:"language"`
	Budget            Budget `json:"budget"`
}

type fuzzBlastRadius struct {
	NetworkMode      string `json:"network_mode"`
	CPUS             int    `json:"cpus"`
	WallClockSeconds int    `json:"wall_clock_seconds"`
	MemoryBytes      int64  `json:"memory_bytes"`
	MaxCrashes       int    `json:"max_crashes"`
	MaxInputBytes    int64  `json:"max_input_bytes"`
}

func (s *FuzzService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *FuzzService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func (s *FuzzService) getenv(key string) string {
	if s != nil && s.Getenv != nil {
		return s.Getenv(key)
	}
	return os.Getenv(key)
}

func (s *FuzzService) clampBudget(b Budget) Budget {
	maxSeconds := MaxFuzzBudgetSeconds
	if s != nil && s.MaxBudgetSeconds > 0 {
		maxSeconds = s.MaxBudgetSeconds
		if maxSeconds > MaxFuzzBudgetSeconds {
			maxSeconds = MaxFuzzBudgetSeconds
		}
	}
	maxCrashes := MaxFuzzMaxCrashes
	if s != nil && s.MaxCrashesLimit > 0 {
		maxCrashes = s.MaxCrashesLimit
		if maxCrashes > MaxFuzzMaxCrashes {
			maxCrashes = MaxFuzzMaxCrashes
		}
	}
	maxInput := DefaultMaxInputBytes
	if s != nil && s.MaxFuzzInputBytes > 0 {
		maxInput = s.MaxFuzzInputBytes
		if maxInput > DefaultMaxInputBytes {
			maxInput = DefaultMaxInputBytes
		}
	}
	return clampFuzzBudget(b, maxSeconds, maxCrashes, maxInput)
}

func fuzzImageEnvKey(engine domain.FuzzEngine, language string) (string, error) {
	switch engine {
	case domain.FuzzEngineGoFuzz:
		return "PWNIX_FUZZ_IMAGE_GO", nil
	case domain.FuzzEngineLibFuzzer, domain.FuzzEngineAFLPP:
		return "PWNIX_FUZZ_IMAGE_C", nil
	case domain.FuzzEngineAtheris:
		return "PWNIX_FUZZ_IMAGE_PY", nil
	case domain.FuzzEngineJazzer:
		switch strings.ToLower(strings.TrimSpace(language)) {
		case LangJavaScript, LangTypeScript:
			return "PWNIX_FUZZ_IMAGE_JS", nil
		case LangJava:
			return "PWNIX_FUZZ_IMAGE_JAVA", nil
		}
	}
	return "", fmt.Errorf("%w: no fuzz image mapping for engine %q language %q", ErrToolUnavailable, engine, language)
}

func fuzzToolLabel(engine domain.FuzzEngine) string {
	if engine == "" {
		return "fuzz_campaign"
	}
	return "fuzz_" + string(engine)
}

func (s *FuzzService) appendFuzzEvent(ctx context.Context, kind string, payload any, runID, nodeID string) error {
	if s == nil || s.Store == nil {
		return errors.New("research: fuzz store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var engagementID string
	switch p := payload.(type) {
	case fuzzStartedEventPayload:
		engagementID = p.EngagementID
	case fuzzStoppedEventPayload:
		engagementID = p.EngagementID
	case fuzzCompletedEventPayload:
		engagementID = p.EngagementID
	}
	actorID := strings.TrimSpace(engagementID)
	if actorID == "" {
		actorID = "research"
	}
	var runPtr *string
	if run := strings.TrimSpace(runID); run != "" {
		runPtr = &run
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          s.nowUTC(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("research: append %s event: %w", kind, err)
	}
	return nil
}

func (s *FuzzService) appendToolUnavailable(ctx context.Context, engagementID, runID string, engine domain.FuzzEngine, reason string) error {
	return AppendToolUnavailableEvent(ctx, s.Store, engagementID, runID, fuzzToolLabel(engine), reason)
}

func (s *FuzzService) requireFuzzToolAvailable(ctx context.Context, engagementID, runID string, engine domain.FuzzEngine, language string, forceProbe bool) (string, error) {
	if s != nil && s.DeferAvailabilityProbe && !forceProbe {
		return "", nil
	}
	envKey, err := fuzzImageEnvKey(engine, language)
	if err != nil {
		return "", err
	}
	imageRef := strings.TrimSpace(s.getenv(envKey))
	if imageRef == "" {
		wrapped := fmt.Errorf("%w: %s is not configured", ErrToolUnavailable, envKey)
		if eventErr := s.appendToolUnavailable(ctx, engagementID, runID, engine, "image_env_unset"); eventErr != nil {
			return "", errors.Join(wrapped, eventErr)
		}
		return "", wrapped
	}
	if err := validateSandboxImageRef(imageRef); err != nil {
		wrapped := fmt.Errorf("%w: %s is not a valid pinned image reference", ErrToolUnavailable, envKey)
		if eventErr := s.appendToolUnavailable(ctx, engagementID, runID, engine, "image_ref_invalid"); eventErr != nil {
			return "", errors.Join(wrapped, eventErr)
		}
		return "", wrapped
	}
	if s.Runner == nil {
		wrapped := fmt.Errorf("%w: fuzz sandbox runner is not configured", ErrToolUnavailable)
		if eventErr := s.appendToolUnavailable(ctx, engagementID, runID, engine, "runner_unavailable"); eventErr != nil {
			return "", errors.Join(wrapped, eventErr)
		}
		return "", wrapped
	}
	if s.Availability == nil {
		wrapped := fmt.Errorf("%w: fuzz image availability is not configured", ErrToolUnavailable)
		if eventErr := s.appendToolUnavailable(ctx, engagementID, runID, engine, "image_unavailable"); eventErr != nil {
			return "", errors.Join(wrapped, eventErr)
		}
		return "", wrapped
	}
	avail := s.Availability
	if forceProbe {
		// Execution must re-probe fresh instead of trusting a cached success
		// from StartCampaign: an image disappearing before Execute marks the
		// campaign unavailable rather than fabricating results.
		avail = &ToolAvailability{Probe: s.Availability.Probe, Now: s.Availability.Now}
	}
	if err := avail.Require(ctx, imageRef); err != nil {
		wrapped := fmt.Errorf("%w: image %q (%s) unavailable for fuzz engine %q", ErrToolUnavailable, imageRef, envKey, engine)
		if eventErr := s.appendToolUnavailable(ctx, engagementID, runID, engine, "image_unavailable"); eventErr != nil {
			return "", errors.Join(wrapped, eventErr)
		}
		return "", wrapped
	}
	return imageRef, nil
}

// StartCampaign validates the target/harness/engine, probes the pinned fuzz
// image, evaluates fuzz_run policy, consumes a step-up research_action approval
// when required, consumes one actions cap, and creates a queued campaign row
// with a server-clamped budget. It never starts the runner.
func (s *FuzzService) StartCampaign(ctx context.Context, req CampaignRequest) (*domain.FuzzCampaign, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, errors.New("research: fuzz store is not configured")
	}
	if !s.Enabled {
		err := fmt.Errorf("%w: fuzz campaigns are disabled", ErrToolUnavailable)
		if eventErr := AppendToolUnavailableEvent(ctx, s.Store, strings.TrimSpace(req.EngagementID), strings.TrimSpace(req.RunID), "fuzz_campaign", "fuzz_disabled"); eventErr != nil {
			return nil, errors.Join(err, eventErr)
		}
		return nil, err
	}
	if err := validateBuildIDField("engagement id", req.EngagementID, true); err != nil {
		return nil, err
	}
	if err := validateBuildIDField("run id", req.RunID, true); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.RunID) == "" {
		return nil, fmt.Errorf("%w: run_id is required", ErrScopeDenied)
	}
	if _, err := ValidateEngagementRunScope(ctx, s.Store, strings.TrimSpace(req.EngagementID), strings.TrimSpace(req.RunID)); err != nil {
		return nil, err
	}
	if err := validateBuildIDField("node id", req.NodeID, false); err != nil {
		return nil, err
	}
	if err := validateBuildIDField("target source id", req.TargetSourceID, true); err != nil {
		return nil, err
	}
	if err := validateBuildIDField("harness artifact id", req.HarnessArtifactID, true); err != nil {
		return nil, err
	}
	engine := domain.FuzzEngine(strings.ToLower(strings.TrimSpace(req.Engine)))
	if !engine.Valid() {
		return nil, fmt.Errorf("%w: unsupported fuzz engine %q", ErrHarnessInvalid, req.Engine)
	}
	if s.Artifacts == nil {
		return nil, errors.New("research: fuzz artifacts store is not configured")
	}
	if s.Approvals == nil {
		return nil, errors.New("research: fuzz approvals wrapper is not configured")
	}
	if s.Caps == nil {
		return nil, errors.New("research: fuzz caps tracker is not configured")
	}
	asset, err := s.Store.GetSourceAsset(ctx, strings.TrimSpace(req.TargetSourceID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: target source asset not found", ErrScopeDenied)
		}
		return nil, err
	}
	if asset == nil || asset.EngagementID != strings.TrimSpace(req.EngagementID) {
		return nil, fmt.Errorf("%w: target source asset outside engagement", ErrScopeDenied)
	}
	switch asset.Status {
	case domain.SourceStatusIndexed, domain.SourceStatusBuildOK, domain.SourceStatusBuildFailed:
	default:
		return nil, fmt.Errorf("research: fuzz target source asset must be indexed (status %s)", asset.Status)
	}
	loaded, err := loadHarnessArtifact(ctx, s.Artifacts, req.HarnessArtifactID)
	if err != nil {
		return nil, err
	}
	if loaded.Draft.Engine != string(engine) || loaded.Draft.SourceAssetID != strings.TrimSpace(req.TargetSourceID) {
		return nil, fmt.Errorf("%w: harness artifact does not match campaign engine/target", ErrHarnessInvalid)
	}
	if !engineLanguageAllowed(engine, loaded.Language) {
		return nil, fmt.Errorf("%w: engine/language pairing is not allowed", ErrHarnessInvalid)
	}
	targetFiles, err := s.Store.ListSourceFilesByAsset(ctx, strings.TrimSpace(req.TargetSourceID))
	if err != nil {
		return nil, fmt.Errorf("research: list target source files: %w", err)
	}
	if len(targetFiles) == 0 {
		return nil, fmt.Errorf("research: target source asset %q has no indexed files", req.TargetSourceID)
	}
	langFound := false
	for _, f := range targetFiles {
		if strings.EqualFold(strings.TrimSpace(f.Language), loaded.Language) {
			langFound = true
			break
		}
	}
	if !langFound {
		return nil, fmt.Errorf("%w: target source language does not match engine/harness language", ErrHarnessInvalid)
	}
	networkMode := strings.TrimSpace(s.NetworkMode)
	if networkMode == "" {
		networkMode = "none"
	}
	if networkMode != "none" && networkMode != "internal-mirror" {
		return nil, fmt.Errorf("research: unsupported fuzz sandbox network mode %q", networkMode)
	}
	corpusArtifactID := strings.TrimSpace(req.CorpusArtifactID)
	if corpusArtifactID != "" {
		if rec, getErr := s.Store.GetArtifact(ctx, corpusArtifactID); getErr != nil || rec == nil {
			return nil, fmt.Errorf("research: corpus artifact unavailable: %w", getErr)
		}
		return nil, fmt.Errorf("%w: campaign corpus_artifact_id staging is not supported; omit corpus_artifact_id", ErrHarnessInvalid)
	}
	imageRef, err := s.requireFuzzToolAvailable(ctx, strings.TrimSpace(req.EngagementID), strings.TrimSpace(req.RunID), engine, loaded.Language, false)
	if err != nil {
		return nil, err
	}
	_ = imageRef
	decision, err := s.Approvals.Evaluate(ctx, strings.TrimSpace(req.EngagementID), "fuzz_run", "medium", "")
	if err != nil {
		return nil, err
	}
	needApproval := false
	switch decision.Decision {
	case policy.DecisionAutoAllow:
	case policy.DecisionStepUp:
		needApproval = true
	default:
		return nil, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, decision.Reason)
	}
	if !needApproval && (strings.TrimSpace(req.ApprovalID) != "" || strings.TrimSpace(req.ApprovalHash) != "") {
		return nil, fmt.Errorf("%w: approval is not required for this action", store.ErrApprovalInvalid)
	}
	toolPreapproved := hasToolInvocationApproval(ctx, s.Store, strings.TrimSpace(req.EngagementID), strings.TrimSpace(req.RunID), strings.TrimSpace(req.NodeID))
	if !toolPreapproved && hasInvalidEngineApprovalMarker(ctx) {
		return nil, fmt.Errorf("%w: forged or stale engine approval marker", store.ErrApprovalInvalid)
	}
	budget := s.clampBudget(req.Budget)
	payload := fuzzCampaignApprovalPayload{
		TargetSourceID:    strings.TrimSpace(req.TargetSourceID),
		HarnessArtifactID: strings.TrimSpace(req.HarnessArtifactID),
		HarnessSHA256:     loaded.Record.SHA256,
		Engine:            string(engine),
		Language:          loaded.Language,
		Budget:            budget,
	}
	blastJSON, err := policy.CanonicalApprovalJSON(fuzzBlastRadius{
		NetworkMode: networkMode, CPUS: budget.CPUS, WallClockSeconds: budget.FuzzTimeSeconds,
		MemoryBytes: budget.MemoryBytes, MaxCrashes: budget.MaxCrashes, MaxInputBytes: budget.MaxInputBytes,
	})
	if err != nil {
		return nil, err
	}
	plannedID := uuid.NewString()
	if needApproval {
		if !toolPreapproved {
			actionReq := ResearchActionRequest{
				EngagementID: strings.TrimSpace(req.EngagementID),
				RunID:        strings.TrimSpace(req.RunID), NodeID: strings.TrimSpace(req.NodeID),
				ActionClass: "fuzz_run", Risk: "medium",
				Description: "Run " + string(engine) + " fuzz campaign",
				Payload:     payload, BlastRadiusJSON: string(blastJSON),
				CleanupPlanJSON: fuzzCleanupPlanJSON,
			}
			if _, err := s.Approvals.RequireOrConsume(ctx, actionReq, req.ApprovalID, req.ApprovalHash, "operator", "fuzz_campaign:"+plannedID); err != nil {
				return nil, err
			}
		}
	}
	actionConsumed := false
	if !capsAlreadyReserved(ctx, strings.TrimSpace(req.RunID), strings.TrimSpace(req.NodeID), domain.CapMetricActions) {
		if err := s.Caps.Consume(ctx, strings.TrimSpace(req.EngagementID), strings.TrimSpace(req.RunID), strings.TrimSpace(req.NodeID), domain.CapMetricActions, 1); err != nil {
			return nil, err
		}
		actionConsumed = true
	}
	budgetBytes, err := policy.CanonicalApprovalJSON(budget)
	if err != nil {
		return nil, err
	}
	now := s.nowUTC()
	campaign := domain.FuzzCampaign{
		ID: plannedID, EngagementID: strings.TrimSpace(req.EngagementID),
		NodeID: strings.TrimSpace(req.NodeID), TargetSourceID: strings.TrimSpace(req.TargetSourceID),
		HarnessArtifactID: strings.TrimSpace(req.HarnessArtifactID), Engine: engine,
		Status: domain.FuzzCampaignStatusQueued, BudgetJSON: string(budgetBytes),
		CorpusArtifactID: corpusArtifactID, CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreateFuzzCampaign(ctx, campaign); err != nil {
		return nil, err
	}
	started := fuzzStartedEventPayload{
		CampaignID: plannedID, EngagementID: campaign.EngagementID,
		RunID: strings.TrimSpace(req.RunID), NodeID: campaign.NodeID,
		TargetSourceID: campaign.TargetSourceID, HarnessArtifactID: campaign.HarnessArtifactID,
		Engine: string(engine), Status: string(domain.FuzzCampaignStatusQueued), Budget: budget,
	}
	if err := s.appendFuzzEvent(ctx, "fuzz_started", started, started.RunID, campaign.NodeID); err != nil {
		// Compensate the just-created campaign row and the consumed actions cap
		// so a failed audit event does not leave a half-started campaign.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		compensationErrs := []error{err}
		if _, delErr := s.Store.DB().ExecContext(cleanupCtx, `DELETE FROM fuzz_campaigns WHERE id=?`, plannedID); delErr != nil {
			compensationErrs = append(compensationErrs, fmt.Errorf("research: rollback fuzz campaign row: %w", delErr))
		}
		if actionConsumed {
			if releaseErr := s.Store.ReleaseCapCounter(cleanupCtx, campaign.EngagementID, strings.TrimSpace(req.RunID), domain.CapMetricActions, 1, s.nowUTC()); releaseErr != nil {
				compensationErrs = append(compensationErrs, fmt.Errorf("research: release fuzz campaign actions cap: %w", releaseErr))
			}
		}
		return nil, errors.Join(compensationErrs...)
	}
	return s.Store.GetFuzzCampaign(ctx, plannedID)
}

func decodeFuzzBudgetJSON(raw string) (Budget, error) {
	var budget Budget
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return budget, nil
	}
	if err := decodeStrictJSONBytes([]byte(trimmed), &budget, '{'); err != nil {
		return Budget{}, fmt.Errorf("research: invalid fuzz budget JSON: %w", err)
	}
	return budget, nil
}

func (s *FuzzService) campaignRunID(ctx context.Context, campaign *domain.FuzzCampaign) string {
	if s == nil || s.Store == nil || campaign == nil {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var runID string
	if err := s.Store.DB().QueryRowContext(ctx,
		`SELECT run_id FROM approvals WHERE consumed_ref=? AND run_id!='' ORDER BY consumed_at DESC LIMIT 1`,
		"fuzz_campaign:"+campaign.ID).Scan(&runID); err == nil && strings.TrimSpace(runID) != "" {
		return strings.TrimSpace(runID)
	}
	rows, err := s.Store.DB().QueryContext(ctx,
		`SELECT payload_json FROM events WHERE kind='fuzz_started' ORDER BY seq DESC LIMIT 100`)
	if err != nil {
		return ""
	}
	defer rows.Close()
	for rows.Next() {
		var payloadJSON string
		if scanErr := rows.Scan(&payloadJSON); scanErr != nil {
			continue
		}
		var payload struct {
			CampaignID string `json:"campaign_id"`
			RunID      string `json:"run_id"`
		}
		if json.Unmarshal([]byte(payloadJSON), &payload) == nil &&
			payload.CampaignID == campaign.ID && strings.TrimSpace(payload.RunID) != "" {
			return strings.TrimSpace(payload.RunID)
		}
	}
	return ""
}

func buildCoverageJSON(status domain.FuzzCampaignStatus, summary fuzzRunSummary) string {
	value := struct {
		Status             string `json:"status"`
		CrashCount         int    `json:"crash_count"`
		CorpusFiles        int    `json:"corpus_files"`
		CoverageFiles      int    `json:"coverage_files"`
		SkippedOversize    int    `json:"skipped_oversize,omitempty"`
		CorpusArtifactID   string `json:"corpus_artifact_id,omitempty"`
		CoverageArtifactID string `json:"coverage_artifact_id,omitempty"`
	}{
		Status: string(status), CrashCount: summary.CrashCount,
		CorpusFiles: summary.CorpusFiles, CoverageFiles: summary.CoverageFiles,
		SkippedOversize:  summary.SkippedOversize,
		CorpusArtifactID: summary.CorpusArtifactID, CoverageArtifactID: summary.CoverageArtifactID,
	}
	encoded, err := policy.CanonicalApprovalJSON(value)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

func (s *FuzzService) finalizeCampaign(ctx context.Context, campaign *domain.FuzzCampaign, status domain.FuzzCampaignStatus, errorText string, summary fuzzRunSummary, coverageJSON, runID string) error {
	now := s.nowUTC()
	campaign.Status = status
	campaign.UpdatedAt = now
	campaign.EndedAt = &now
	if errorText != "" {
		campaign.Error = sanitizeResearchEventLabel(errorText, 240)
	}
	if summary.CorpusArtifactID != "" {
		campaign.CorpusArtifactID = summary.CorpusArtifactID
	}
	if strings.TrimSpace(coverageJSON) != "" {
		campaign.CoverageJSON = coverageJSON
	}
	if coverageJSON == "" {
		campaign.CoverageJSON = buildCoverageJSON(status, summary)
	}
	if err := s.Store.UpdateFuzzCampaign(ctx, *campaign); err != nil {
		return err
	}
	corpusID := summary.CorpusArtifactID
	if corpusID == "" {
		corpusID = campaign.CorpusArtifactID
	}
	completed := fuzzCompletedEventPayload{
		CampaignID: campaign.ID, EngagementID: campaign.EngagementID,
		RunID: strings.TrimSpace(runID), NodeID: campaign.NodeID,
		Status: string(status), CrashCount: summary.CrashCount,
		CorpusFiles: summary.CorpusFiles, CoverageFiles: summary.CoverageFiles,
		CorpusArtifactID: corpusID, CoverageArtifactID: summary.CoverageArtifactID,
	}
	return s.appendFuzzEvent(ctx, "fuzz_completed", completed, runID, campaign.NodeID)
}

func (s *FuzzService) failCampaign(ctx context.Context, campaign *domain.FuzzCampaign, runID, reason string, cause error) error {
	summary := fuzzRunSummary{}
	errorText := reason
	if cause != nil {
		errorText = cause.Error()
	}
	coverage := buildCoverageJSON(domain.FuzzCampaignStatusFailed, summary)
	finalizeErr := s.finalizeCampaign(ctx, campaign, domain.FuzzCampaignStatusFailed, errorText, summary, coverage, runID)
	if cause != nil {
		sanitized := sanitizeResearchEventLabel(cause.Error(), 240)
		wrapped := errors.New(sanitized)
		if finalizeErr != nil {
			return errors.Join(wrapped, finalizeErr)
		}
		return wrapped
	}
	wrapped := fmt.Errorf("research: fuzz campaign failed: %s", sanitizeResearchEventLabel(reason, 240))
	if finalizeErr != nil {
		return errors.Join(wrapped, finalizeErr)
	}
	return wrapped
}

func (s *FuzzService) markUnavailable(ctx context.Context, campaign *domain.FuzzCampaign, runID string, cause error) error {
	summary := fuzzRunSummary{}
	errorText := "tool_unavailable"
	if cause != nil {
		errorText = cause.Error()
	}
	coverage := buildCoverageJSON(domain.FuzzCampaignStatusUnavailable, summary)
	finalizeErr := s.finalizeCampaign(ctx, campaign, domain.FuzzCampaignStatusUnavailable, errorText, summary, coverage, runID)
	if cause != nil {
		if finalizeErr != nil {
			return errors.Join(cause, finalizeErr)
		}
		return cause
	}
	if finalizeErr != nil {
		return errors.Join(ErrToolUnavailable, finalizeErr)
	}
	return ErrToolUnavailable
}

type fuzzCollectedFile struct {
	path    string
	content []byte
}

type fuzzCollectedOutputs struct {
	corpus          []fuzzCollectedFile
	coverage        []fuzzCollectedFile
	crash           []fuzzCollectedFile
	skippedOversize int
}

type fuzzRunSummary struct {
	CrashCount         int
	CorpusFiles        int
	CoverageFiles      int
	SkippedOversize    int
	CrashLimitExceeded bool
	CorpusArtifactID   string
	CoverageArtifactID string
}

var fuzzOutputPathRE = regexp.MustCompile(`^/(out|crashes)/[A-Za-z0-9_][A-Za-z0-9_.+/-]*$`)

func validateFuzzOutputPath(p string) error {
	if p == "" || len(p) > 512 || !utf8.ValidString(p) || hasControlRune(p) {
		return errors.New("research: invalid fuzz output path")
	}
	if strings.Contains(p, "\\") || strings.Contains(p, "..") || strings.Contains(p, "//") || path.Clean(p) != p {
		return errors.New("research: unsafe fuzz output path")
	}
	if !fuzzOutputPathRE.MatchString(p) {
		return errors.New("research: unsafe fuzz output path")
	}
	return nil
}

func classifyFuzzOutputPath(p string) string {
	if strings.HasPrefix(p, "/crashes/") || strings.HasPrefix(p, "/out/crashes/") {
		return "crash"
	}
	base := path.Base(p)
	switch {
	case strings.HasPrefix(base, "crash-"), strings.HasPrefix(base, "crash."), strings.HasPrefix(base, "crash_"):
		return "crash"
	case strings.HasPrefix(base, "coverage"):
		return "coverage"
	default:
		return "corpus"
	}
}

func (s *FuzzService) collectOutputFiles(res SandboxRunResult, budget Budget) (fuzzCollectedOutputs, error) {
	var out fuzzCollectedOutputs
	if len(res.OutputFiles) > MaxFuzzOutputFiles {
		return out, fmt.Errorf("research: fuzz output exceeds %d files", MaxFuzzOutputFiles)
	}
	files := append([]SandboxOutputFile(nil), res.OutputFiles...)
	sort.SliceStable(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	seen := map[string]bool{}
	var total int64
	redactor := s.redactor()
	for _, f := range files {
		if err := validateFuzzOutputPath(f.Path); err != nil {
			return out, err
		}
		if seen[f.Path] {
			return out, errors.New("research: duplicate fuzz output path")
		}
		seen[f.Path] = true
		if int64(len(f.Content)) > budget.MaxInputBytes {
			out.skippedOversize++
			continue
		}
		total += int64(len(f.Content))
		if total > MaxFuzzOutputTotalBytes {
			return out, errors.New("research: fuzz output exceeds total size bound")
		}
		content := redactor.RedactBytes(append([]byte(nil), f.Content...))
		entry := fuzzCollectedFile{path: f.Path, content: content}
		switch classifyFuzzOutputPath(f.Path) {
		case "crash":
			out.crash = append(out.crash, entry)
		case "coverage":
			out.coverage = append(out.coverage, entry)
		default:
			out.corpus = append(out.corpus, entry)
		}
	}
	return out, nil
}

func classifyFuzzFault(runnerOutput string) string {
	lower := strings.ToLower(runnerOutput)
	for _, candidate := range []string{
		"heap-buffer-overflow", "stack-buffer-overflow", "stack-overflow",
		"use-after-free", "null-deref", "assertion", "timeout", "out-of-memory", "oom",
	} {
		if strings.Contains(lower, candidate) {
			if candidate == "out-of-memory" {
				return "oom"
			}
			return candidate
		}
	}
	return "crash"
}

func (s *FuzzService) ingestCrashFiles(ctx context.Context, campaign *domain.FuzzCampaign, crashFiles []fuzzCollectedFile, res SandboxRunResult) (int, error) {
	redactor := s.redactor()
	runnerOutput := composeBuildLog(res.Stdout, res.Stderr, redactor, MaxBuildLogBytes)
	rawStack := strings.TrimSpace(string(runnerOutput))
	if rawStack == "" {
		rawStack = "unknown"
	}
	if len(rawStack) > MaxCrashStackBytes {
		rawStack = truncateUTF8Bytes(rawStack, MaxCrashStackBytes)
	}
	faultType := classifyFuzzFault(string(runnerOutput))
	ingested := 0
	for _, f := range crashFiles {
		in := CrashInput{
			CampaignID: campaign.ID, EngagementID: campaign.EngagementID,
			Input: append([]byte(nil), f.content...), RawStack: rawStack,
			FaultType: faultType, RunnerOutput: append([]byte(nil), runnerOutput...),
		}
		if _, _, err := s.CrashIngest.IngestCrash(ctx, in); err != nil {
			return ingested, fmt.Errorf("research: ingest fuzz crash: %w", err)
		}
		ingested++
	}
	return ingested, nil
}

func buildFuzzOutputTar(files []fuzzCollectedFile) ([]byte, error) {
	entries := make([]dind.TarFile, 0, len(files))
	for _, f := range files {
		name := strings.TrimPrefix(f.path, "/")
		if name == "" || strings.Contains(name, "..") {
			return nil, errors.New("research: unsafe fuzz output archive path")
		}
		entries = append(entries, dind.TarFile{Name: name, Data: append([]byte(nil), f.content...), Mode: 0o444})
	}
	return dind.BuildTarArchive(entries)
}

func (s *FuzzService) storeOutputArtifacts(ctx context.Context, campaign *domain.FuzzCampaign, collected fuzzCollectedOutputs, summary *fuzzRunSummary, status domain.FuzzCampaignStatus) error {
	if len(collected.corpus) > 0 {
		tarBytes, err := buildFuzzOutputTar(collected.corpus)
		if err != nil {
			return err
		}
		art, err := s.Artifacts.Put(ctx, "", "fuzz_corpus:"+campaign.ID,
			domain.ArtifactUntrusted, "application/x-tar", tarBytes)
		if err != nil {
			return fmt.Errorf("research: store fuzz corpus artifact: %w", err)
		}
		summary.CorpusArtifactID = art.ID
	}
	var coverageBytes []byte
	coverageMedia := "application/json"
	if len(collected.coverage) > 0 {
		tarBytes, err := buildFuzzOutputTar(collected.coverage)
		if err != nil {
			return err
		}
		coverageBytes = tarBytes
		coverageMedia = "application/x-tar"
	} else {
		payload := struct {
			Status        string `json:"status"`
			CoverageFiles int    `json:"coverage_files"`
		}{Status: string(status), CoverageFiles: 0}
		encoded, err := policy.CanonicalApprovalJSON(payload)
		if err != nil {
			return err
		}
		coverageBytes = encoded
	}
	coverageArt, err := s.Artifacts.Put(ctx, "", "fuzz_coverage:"+campaign.ID,
		domain.ArtifactUntrusted, coverageMedia, coverageBytes)
	if err != nil {
		return fmt.Errorf("research: store fuzz coverage artifact: %w", err)
	}
	summary.CoverageArtifactID = coverageArt.ID
	return nil
}

func (s *FuzzService) prepareSandboxFiles(ctx context.Context, campaign *domain.FuzzCampaign, loaded *loadedHarness) ([]SandboxFile, error) {
	targetFiles, err := s.Store.ListSourceFilesByAsset(ctx, campaign.TargetSourceID)
	if err != nil {
		return nil, fmt.Errorf("research: list fuzz target files: %w", err)
	}
	if len(targetFiles) == 0 {
		return nil, errors.New("research: fuzz target has no indexed files")
	}
	if len(targetFiles)+len(loaded.Draft.Files) > MaxSandboxSourceFiles {
		return nil, fmt.Errorf("research: too many source files for fuzz sandbox")
	}
	redactor := s.redactor()
	seen := map[string]bool{}
	total := int64(0)
	out := make([]SandboxFile, 0, len(targetFiles)+len(loaded.Draft.Files))
	for _, f := range targetFiles {
		if err := validateBuildSourcePath(f.Path); err != nil {
			return nil, err
		}
		if seen[f.Path] {
			return nil, fmt.Errorf("research: duplicate source path %q", f.Path)
		}
		seen[f.Path] = true
		if f.Size > MaxSandboxSourceFileBytes {
			return nil, fmt.Errorf("research: source file %q exceeds fuzz sandbox limit", f.Path)
		}
		if strings.TrimSpace(f.ArtifactID) == "" {
			return nil, fmt.Errorf("research: source file %q has no artifact", f.Path)
		}
		data, _, readErr := s.Artifacts.Read(ctx, f.ArtifactID, MaxSandboxSourceFileBytes+1)
		if readErr != nil {
			return nil, fmt.Errorf("research: read source file %q: %w", f.Path, readErr)
		}
		if int64(len(data)) > MaxSandboxSourceFileBytes {
			return nil, fmt.Errorf("research: source file %q exceeds fuzz sandbox limit", f.Path)
		}
		content := redactor.RedactBytes(append([]byte(nil), data...))
		total += int64(len(content))
		if total > MaxSandboxSourceTotalBytes {
			return nil, errors.New("research: source files exceed fuzz sandbox total limit")
		}
		out = append(out, SandboxFile{Path: f.Path, Content: content, ReadOnly: true})
	}
	for _, hf := range loaded.Draft.Files {
		if err := validateBuildSourcePath(hf.Path); err != nil {
			return nil, err
		}
		if seen[hf.Path] {
			return nil, fmt.Errorf("research: harness path %q conflicts with source path", hf.Path)
		}
		seen[hf.Path] = true
		if int64(len(hf.Content)) > MaxSandboxSourceFileBytes {
			return nil, fmt.Errorf("research: harness file %q exceeds fuzz sandbox limit", hf.Path)
		}
		content := redactor.RedactBytes(append([]byte(nil), hf.Content...))
		total += int64(len(content))
		if total > MaxSandboxSourceTotalBytes {
			return nil, errors.New("research: harness files exceed fuzz sandbox total limit")
		}
		out = append(out, SandboxFile{Path: hf.Path, Content: content, ReadOnly: true})
	}
	return out, nil
}

func (s *FuzzService) buildSandboxRequest(campaign *domain.FuzzCampaign, loaded *loadedHarness, budget Budget, imageRef string, files []SandboxFile, timeout time.Duration, runID string) SandboxRunRequest {
	harnessFile := loaded.Metadata.HarnessFile
	args := []string{
		"/usr/local/bin/pwnix-fuzz-run",
		"--engine=" + string(campaign.Engine),
		"--entrypoint=" + loaded.Draft.Entrypoint,
		"--harness=" + harnessFile,
		"--time=" + strconv.Itoa(budget.FuzzTimeSeconds),
		"--max-input=" + strconv.FormatInt(budget.MaxInputBytes, 10),
		"--max-crashes=" + strconv.Itoa(budget.MaxCrashes),
	}
	if loaded.Metadata.BuildFile != "" {
		args = append(args, "--build-script="+loaded.Metadata.BuildFile)
	}
	env := map[string]string{
		"HOME":                 "/work",
		"TMPDIR":               "/tmp",
		"FUZZ_ENGINE":          string(campaign.Engine),
		"FUZZ_ENTRYPOINT":      loaded.Draft.Entrypoint,
		"FUZZ_HARNESS_FILE":    harnessFile,
		"FUZZ_BUDGET_SECONDS":  strconv.Itoa(budget.FuzzTimeSeconds),
		"FUZZ_MAX_INPUT_BYTES": strconv.FormatInt(budget.MaxInputBytes, 10),
		"FUZZ_MAX_CRASHES":     strconv.Itoa(budget.MaxCrashes),
	}
	networkMode := strings.TrimSpace(s.NetworkMode)
	if networkMode == "" {
		networkMode = "none"
	}
	return SandboxRunRequest{
		EngagementID: campaign.EngagementID,
		RunID:        runID,
		NodeID:       campaign.NodeID,
		Kind:         "fuzz",
		ImageRef:     imageRef,
		NetworkMode:  networkMode,
		Args:         args,
		Env:          env,
		SourceFiles:  files,
		Timeout:      timeout,
		MaxTimeout:   timeout,
		Limits: SandboxLimits{
			CPUS: budget.CPUS, MemoryBytes: budget.MemoryBytes, PidsLimit: DefaultBuildPids,
		},
		Labels: map[string]string{
			"research.campaign_id":         campaign.ID,
			"research.engine":              string(campaign.Engine),
			"research.target_source_id":    campaign.TargetSourceID,
			"research.harness_artifact_id": campaign.HarnessArtifactID,
		},
		CollectOutputDirs: []string{"/out", "/crashes"},
	}
}

func (s *FuzzService) watchCampaignStop(runCtx context.Context, cancel context.CancelFunc, campaignID string, stopRequested *atomic.Bool, done chan<- struct{}) {
	defer close(done)
	interval := s.Heartbeat
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	if interval > time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-runCtx.Done():
			return
		case <-ticker.C:
			cur, err := s.Store.GetFuzzCampaign(context.WithoutCancel(runCtx), campaignID)
			if err == nil && cur != nil && cur.Status == domain.FuzzCampaignStatusStopped {
				stopRequested.Store(true)
				cancel()
				return
			}
		}
	}
}

func isSandboxTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timed out")
}

// ExecuteCampaign runs one queued campaign inside the hardened SandboxRunner
// (network off by default, one CPU default, wall-clock context + container
// timeout), polls for StopCampaign, collects bounded redacted outputs/crashes,
// calls CrashIngest for untrusted crash inputs, persists corpus/coverage
// artifacts after the run, and finalizes the campaign. No LLM/gateway calls
// happen here.
func (s *FuzzService) ExecuteCampaign(ctx context.Context, campaignID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return errors.New("research: fuzz service is not configured")
	}
	campaignID = strings.TrimSpace(campaignID)
	if campaignID == "" {
		return errors.New("research: fuzz campaign id is required")
	}
	campaign, err := s.Store.GetFuzzCampaign(ctx, campaignID)
	if err != nil {
		return err
	}
	if campaign.Status == domain.FuzzCampaignStatusStopped {
		return nil
	}
	if campaign.Status != domain.FuzzCampaignStatusQueued {
		return fmt.Errorf("%w: fuzz campaign %s is %s", store.ErrConflict, campaign.ID, campaign.Status)
	}
	runID := s.campaignRunID(ctx, campaign)
	if s.CrashIngest == nil {
		cause := errors.New("research: fuzz crash ingestor is not configured")
		return s.failCampaign(ctx, campaign, runID, "crash_ingestor_unavailable", cause)
	}
	requestedBudget, err := decodeFuzzBudgetJSON(campaign.BudgetJSON)
	if err != nil {
		return s.failCampaign(ctx, campaign, runID, "invalid_budget", err)
	}
	budget := s.clampBudget(requestedBudget)
	asset, err := s.Store.GetSourceAsset(ctx, campaign.TargetSourceID)
	if err != nil || asset == nil || asset.EngagementID != campaign.EngagementID {
		if err == nil {
			err = fmt.Errorf("%w: fuzz target source outside engagement", ErrScopeDenied)
		}
		return s.failCampaign(ctx, campaign, runID, "target_source_unavailable", err)
	}
	loaded, err := loadHarnessArtifact(ctx, s.Artifacts, campaign.HarnessArtifactID)
	if err != nil {
		return s.failCampaign(ctx, campaign, runID, "harness_unavailable", err)
	}
	if loaded.Draft.Engine != string(campaign.Engine) || loaded.Draft.SourceAssetID != campaign.TargetSourceID ||
		!engineLanguageAllowed(campaign.Engine, loaded.Language) {
		return s.failCampaign(ctx, campaign, runID, "harness_mismatch",
			fmt.Errorf("%w: harness does not match campaign", ErrHarnessInvalid))
	}
	imageRef, err := s.requireFuzzToolAvailable(ctx, campaign.EngagementID, runID, campaign.Engine, loaded.Language, true)
	if err != nil {
		return s.markUnavailable(ctx, campaign, runID, err)
	}
	files, err := s.prepareSandboxFiles(ctx, campaign, loaded)
	if err != nil {
		return s.failCampaign(ctx, campaign, runID, "sandbox_stage_failed", err)
	}
	now := s.nowUTC()
	campaign.Status = domain.FuzzCampaignStatusRunning
	campaign.StartedAt = &now
	campaign.UpdatedAt = now
	if err := s.Store.UpdateFuzzCampaign(ctx, *campaign); err != nil {
		return err
	}
	runTimeout := time.Duration(budget.FuzzTimeSeconds) * time.Second
	runCtx, cancelRun := context.WithTimeout(ctx, runTimeout)
	var stopRequested atomic.Bool
	hbDone := make(chan struct{})
	go s.watchCampaignStop(runCtx, cancelRun, campaign.ID, &stopRequested, hbDone)
	runReq := s.buildSandboxRequest(campaign, loaded, budget, imageRef, files, runTimeout, runID)
	res, runErr := s.Runner.Run(runCtx, runReq)
	runCtxErr := runCtx.Err()
	cancelRun()
	<-hbDone
	stopped := stopRequested.Load()
	if cur, getErr := s.Store.GetFuzzCampaign(context.WithoutCancel(ctx), campaign.ID); getErr == nil &&
		cur != nil && cur.Status == domain.FuzzCampaignStatusStopped {
		stopped = true
	}

	var collected fuzzCollectedOutputs
	collectedLoaded := false
	var summary fuzzRunSummary
	var outputErr error
	if !stopped {
		collected, outputErr = s.collectOutputFiles(res, budget)
		if outputErr == nil {
			collectedLoaded = true
			summary.CorpusFiles = len(collected.corpus)
			summary.CoverageFiles = len(collected.coverage)
			summary.SkippedOversize = collected.skippedOversize
			crashFiles := collected.crash
			if len(crashFiles) > budget.MaxCrashes {
				crashFiles = crashFiles[:budget.MaxCrashes]
				summary.CrashLimitExceeded = true
			}
			ingested, ingestErr := s.ingestCrashFiles(ctx, campaign, crashFiles, res)
			summary.CrashCount = ingested
			if ingestErr != nil {
				outputErr = ingestErr
			}
		}
	}
	status := domain.FuzzCampaignStatusCompleted
	var cause error
	switch {
	case stopped:
		status = domain.FuzzCampaignStatusStopped
	case errors.Is(runCtxErr, context.DeadlineExceeded) || isSandboxTimeoutError(runErr):
		status = domain.FuzzCampaignStatusBudgetExceeded
		cause = runErr
	case runErr != nil:
		status = domain.FuzzCampaignStatusFailed
		cause = runErr
	case res.ExitCode != 0:
		status = domain.FuzzCampaignStatusFailed
		cause = fmt.Errorf("research: fuzz harness exited with code %d", res.ExitCode)
	case outputErr != nil:
		status = domain.FuzzCampaignStatusFailed
		cause = outputErr
	case summary.CrashLimitExceeded:
		status = domain.FuzzCampaignStatusBudgetExceeded
	}
	if outputErr != nil {
		status = domain.FuzzCampaignStatusFailed
		cause = outputErr
	}
	if !stopped && collectedLoaded {
		if storeErr := s.storeOutputArtifacts(ctx, campaign, collected, &summary, status); storeErr != nil {
			status = domain.FuzzCampaignStatusFailed
			cause = errors.Join(cause, storeErr)
		}
	}
	coverageJSON := buildCoverageJSON(status, summary)
	errorText := ""
	if status == domain.FuzzCampaignStatusFailed && cause != nil {
		errorText = cause.Error()
	}
	if finalizeErr := s.finalizeCampaign(ctx, campaign, status, errorText, summary, coverageJSON, runID); finalizeErr != nil {
		if cause != nil {
			return errors.Join(errors.New(sanitizeResearchEventLabel(cause.Error(), 240)), finalizeErr)
		}
		return finalizeErr
	}
	switch status {
	case domain.FuzzCampaignStatusFailed:
		if cause != nil {
			return errors.New(sanitizeResearchEventLabel(cause.Error(), 240))
		}
		return errors.New("research: fuzz campaign failed")
	default:
		return nil
	}
}

// StopCampaign marks a queued/running campaign stopped and appends fuzz_stopped
// once. Repeated calls are idempotent and do not append duplicate events; the
// worker heartbeat observes the status and cancels the sandbox context.
func (s *FuzzService) StopCampaign(ctx context.Context, campaignID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return errors.New("research: fuzz store is not configured")
	}
	campaignID = strings.TrimSpace(campaignID)
	if campaignID == "" {
		return errors.New("research: fuzz campaign id is required")
	}
	campaign, err := s.Store.GetFuzzCampaign(ctx, campaignID)
	if err != nil {
		return err
	}
	if campaign.Status == domain.FuzzCampaignStatusStopped {
		return nil
	}
	if !campaign.Status.CanTransitionTo(domain.FuzzCampaignStatusStopped) {
		return fmt.Errorf("%w: fuzz campaign is %s", store.ErrConflict, campaign.Status)
	}
	now := s.nowUTC()
	res, err := s.Store.DB().ExecContext(ctx,
		`UPDATE fuzz_campaigns SET status=?, ended_at=?, updated_at=? WHERE id=? AND status IN (?, ?)`,
		string(domain.FuzzCampaignStatusStopped), now.Format("2006-01-02T15:04:05.000000000Z"),
		now.Format("2006-01-02T15:04:05.000000000Z"), campaign.ID,
		string(domain.FuzzCampaignStatusQueued), string(domain.FuzzCampaignStatusRunning))
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		current, getErr := s.Store.GetFuzzCampaign(ctx, campaign.ID)
		if getErr != nil {
			return getErr
		}
		if current.Status == domain.FuzzCampaignStatusStopped {
			return nil
		}
		return fmt.Errorf("%w: fuzz campaign is %s", store.ErrConflict, current.Status)
	}
	runID := s.campaignRunID(ctx, campaign)
	payload := fuzzStoppedEventPayload{
		CampaignID: campaign.ID, EngagementID: campaign.EngagementID,
		RunID: runID, NodeID: campaign.NodeID, Status: string(domain.FuzzCampaignStatusStopped),
	}
	return s.appendFuzzEvent(ctx, "fuzz_stopped", payload, runID, campaign.NodeID)
}

// ParseCampaignRequestJSON strictly decodes and validates a campaign request.
func ParseCampaignRequestJSON(data []byte) (CampaignRequest, error) {
	var req CampaignRequest
	if len(data) > MaxCampaignRequestBytes {
		return req, errors.New("research: campaign request exceeds size bound")
	}
	if err := decodeStrictJSONBytes(data, &req, '{'); err != nil {
		return req, fmt.Errorf("research: invalid campaign request: %w", err)
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.TargetSourceID = strings.TrimSpace(req.TargetSourceID)
	req.HarnessArtifactID = strings.TrimSpace(req.HarnessArtifactID)
	req.Engine = strings.ToLower(strings.TrimSpace(req.Engine))
	req.ApprovalID = strings.TrimSpace(req.ApprovalID)
	req.ApprovalHash = strings.TrimSpace(req.ApprovalHash)
	req.CorpusArtifactID = strings.TrimSpace(req.CorpusArtifactID)
	if req.EngagementID == "" || req.RunID == "" || req.TargetSourceID == "" || req.HarnessArtifactID == "" || req.Engine == "" {
		return req, errors.New("research: campaign request is missing required fields")
	}
	if !domain.FuzzEngine(req.Engine).Valid() {
		return req, fmt.Errorf("research: unsupported fuzz engine %q", req.Engine)
	}
	return req, nil
}
