package research

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Services is the concrete V2 U5 wiring struct shared by the API daemon,
// worker engine and tests. Every field is optional and all helpers fail closed
// when a required dependency is nil.
type Services struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Redactor  *vault.Redactor
	Approvals *ResearchApprovals
	Caps      *Caps

	Availability *ToolAvailability

	Ingest       *IngestService
	Index        *IndexService
	Query        *QueryService
	Build        *BuildService
	Static       *StaticService
	Patches      *PatchService
	PatchPack    *PatchPackService
	Variant      *VariantService
	Harness      *HarnessGenerator
	Fuzz         *FuzzService
	Crash        *CrashService
	Hypothesis   *HypothesisService
	Differential *DifferentialService
	Replica      *ReplicaService
	OAST         *OASTAdapter
	Verify       *ResearchVerifier

	UploadTmpDir string
}

// RequireRead returns an error when the minimum local read services are not
// wired. It never panics on nil.
func (s *Services) RequireRead() error {
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return errors.New("research: services are not configured")
	}
	return nil
}

// EnsureDefaults fills Redactor/Approvals/Caps when the top-level store is
// present. It never fabricates a store or sealer.
func (s *Services) EnsureDefaults() {
	if s == nil {
		return
	}
	if s.Redactor == nil {
		s.Redactor = vault.NewRedactor()
	}
	if s.Approvals != nil {
		if s.Approvals.Store == nil {
			s.Approvals.Store = s.Store
		}
		if s.Approvals.Now == nil {
			s.Approvals.Now = time.Now
		}
	}
	if s.Caps != nil {
		if s.Caps.Store == nil {
			s.Caps.Store = s.Store
		}
		if s.Caps.Now == nil {
			s.Caps.Now = time.Now
		}
	}
}

// --- Shared approval helpers ------------------------------------------------

// ConsumedApprovalByRef loads the most recent approval row consumed with ref.
func ConsumedApprovalByRef(ctx context.Context, st *store.Store, ref string) (*domain.Approval, error) {
	if st == nil || st.DB() == nil {
		return nil, errors.New("research: approval store is not configured")
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, fmt.Errorf("%w: consumed_ref is required", store.ErrApprovalInvalid)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var id string
	err := st.DB().QueryRowContext(ctx,
		`SELECT id FROM approvals WHERE consumed_ref=? ORDER BY consumed_at DESC, id LIMIT 1`, ref).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: approval for ref %s not found", store.ErrApprovalInvalid, ref)
	}
	if err != nil {
		return nil, err
	}
	return st.GetApproval(ctx, id)
}

// ApprovalBindingHash computes the canonical hash for a ResearchActionRequest
// using the same binding contract as ResearchApprovals.Request/Consume.
func ApprovalBindingHash(req ResearchActionRequest) (string, error) {
	_, hash, _, err := buildResearchActionBinding(req)
	if err != nil {
		return "", err
	}
	return hash, nil
}

// ValidateConsumedActionApproval verifies a previously consumed
// research_action approval is bound to the exact canonical request and ref.
// It never mutates the approval row.
func ValidateConsumedActionApproval(ctx context.Context, st *store.Store, req ResearchActionRequest, approvalID, approvalHash, ref string) (*domain.Approval, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	approvalID = strings.TrimSpace(approvalID)
	approvalHash = strings.TrimSpace(approvalHash)
	ref = strings.TrimSpace(ref)
	if approvalID == "" || approvalHash == "" || ref == "" {
		return nil, fmt.Errorf("%w: approval_id, approval_hash and approval_ref are required", store.ErrApprovalInvalid)
	}
	binding, expectedHash, _, err := buildResearchActionBinding(req)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(approvalHash), []byte(expectedHash)) != 1 {
		return nil, fmt.Errorf("%w: research action approval hash mismatch", store.ErrApprovalHashMismatch)
	}
	apr, err := st.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: approval not found", store.ErrApprovalInvalid)
		}
		return nil, err
	}
	if apr == nil {
		return nil, fmt.Errorf("%w: approval not found", store.ErrApprovalInvalid)
	}
	if apr.ApprovalKind != domain.ApprovalKindResearchAction {
		return nil, fmt.Errorf("%w: approval kind mismatch", store.ErrApprovalInvalid)
	}
	if !strings.EqualFold(apr.InvocationHash, approvalHash) {
		return nil, fmt.Errorf("%w: stored approval hash mismatch", store.ErrApprovalHashMismatch)
	}
	if apr.EngagementID != "" && apr.EngagementID != binding.EngagementID {
		return nil, fmt.Errorf("%w: approval engagement mismatch", store.ErrApprovalInvalid)
	}
	if apr.RunID != "" && apr.RunID != binding.RunID {
		return nil, fmt.Errorf("%w: approval run mismatch", store.ErrApprovalInvalid)
	}
	if apr.Status != domain.ApprovalApproved {
		return nil, fmt.Errorf("%w: approval is %s", store.ErrApprovalInvalid, apr.Status)
	}
	if apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ConsumedRef) == "" {
		return nil, fmt.Errorf("%w: approval is not consumed", store.ErrApprovalInvalid)
	}
	if strings.TrimSpace(apr.ConsumedRef) != ref {
		return nil, fmt.Errorf("%w: approval consumed_ref mismatch", store.ErrApprovalInvalid)
	}
	if !apr.ExpiresAt.IsZero() {
		if apr.ConsumedAt.After(apr.ExpiresAt) {
			return nil, fmt.Errorf("%w: approval consumed after expiry", store.ErrApprovalExpired)
		}
	}
	return apr, nil
}

// --- Source/index/build/static/variant approval builders --------------------

type sourceBuildApprovalPayload struct {
	SourceAssetID string `json:"source_asset_id"`
	Language      string `json:"language"`
	Profile       string `json:"profile"`
}

func SourceBuildApprovalRequest(engagementID, runID, nodeID, assetID, language, profile string) ResearchActionRequest {
	return ResearchActionRequest{
		EngagementID: strings.TrimSpace(engagementID),
		RunID:        strings.TrimSpace(runID), NodeID: strings.TrimSpace(nodeID),
		ActionClass: "source_build", Risk: "medium",
		Description: "Build indexed source asset",
		Payload: sourceBuildApprovalPayload{
			SourceAssetID: strings.TrimSpace(assetID),
			Language:      strings.ToLower(strings.TrimSpace(language)),
			Profile:       strings.TrimSpace(profile),
		},
		BlastRadiusJSON: `{"actions":1}`,
		CleanupPlanJSON: `{"cleanup":"ephemeral_sandbox_removed"}`,
	}
}

type staticScanApprovalPayload struct {
	SourceAssetID    string `json:"source_asset_id"`
	Analyzer         string `json:"analyzer"`
	CreateHypotheses bool   `json:"create_hypotheses"`
}

func StaticScanApprovalRequest(engagementID, runID, nodeID, assetID, analyzer string, createHypotheses bool) ResearchActionRequest {
	return ResearchActionRequest{
		EngagementID: strings.TrimSpace(engagementID),
		RunID:        strings.TrimSpace(runID), NodeID: strings.TrimSpace(nodeID),
		ActionClass: "static_scan", Risk: "low",
		Description: "Run static analysis on indexed source",
		Payload: staticScanApprovalPayload{
			SourceAssetID:    strings.TrimSpace(assetID),
			Analyzer:         strings.TrimSpace(analyzer),
			CreateHypotheses: createHypotheses,
		},
		BlastRadiusJSON: `{"actions":1}`,
		CleanupPlanJSON: `{"cleanup":"ephemeral_sandbox_removed"}`,
	}
}

type variantApprovalPayload struct {
	PatchID        string   `json:"patch_id,omitempty"`
	CVEID          string   `json:"cve_id,omitempty"`
	SourceAssetIDs []string `json:"source_asset_ids,omitempty"`
}

func VariantApprovalRequest(engagementID, runID, nodeID, patchID, cveID string, sourceAssetIDs []string) ResearchActionRequest {
	return ResearchActionRequest{
		EngagementID: strings.TrimSpace(engagementID),
		RunID:        strings.TrimSpace(runID), NodeID: strings.TrimSpace(nodeID),
		ActionClass: "source_patch_variant", Risk: "low",
		Description: "Search indexed sources for patch variants",
		Payload: variantApprovalPayload{
			PatchID: strings.TrimSpace(patchID), CVEID: strings.TrimSpace(cveID),
			SourceAssetIDs: append([]string(nil), sourceAssetIDs...),
		},
		BlastRadiusJSON: `{"actions":1}`,
		CleanupPlanJSON: `{"cleanup":"no_persistent_state"}`,
	}
}

func PatchImportApprovalRequest(engagementID, cveID, diffSHA256 string) ResearchActionRequest {
	return ResearchActionRequest{
		EngagementID: strings.TrimSpace(engagementID),
		ActionClass:  "source_ingest", Risk: "low",
		Description: "Import advisory patch record",
		Payload: map[string]any{
			"cve_id": strings.TrimSpace(cveID), "diff_sha256": strings.TrimSpace(diffSHA256),
		},
		BlastRadiusJSON: `{"actions":1}`,
		CleanupPlanJSON: `{"cleanup":"no_persistent_state"}`,
	}
}

// --- Fuzz campaign helper ---------------------------------------------------

// FuzzCampaignApprovalRequest reconstructs the canonical fuzz_run approval
// request for an already-created queued campaign so worker jobs can re-check
// the API-consumed binding before side effects.
func FuzzCampaignApprovalRequest(ctx context.Context, svc *FuzzService, campaign domain.FuzzCampaign) (ResearchActionRequest, bool, error) {
	if svc == nil || svc.Store == nil || svc.Artifacts == nil || svc.Approvals == nil {
		return ResearchActionRequest{}, false, errors.New("research: fuzz service is not configured")
	}
	decision, err := svc.Approvals.Evaluate(ctx, campaign.EngagementID, "fuzz_run", "medium", "")
	if err != nil {
		return ResearchActionRequest{}, false, err
	}
	if decision.Decision != policy.DecisionAutoAllow && decision.Decision != policy.DecisionStepUp {
		return ResearchActionRequest{}, false, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, decision.Reason)
	}
	loaded, err := loadHarnessArtifact(ctx, svc.Artifacts, campaign.HarnessArtifactID)
	if err != nil {
		return ResearchActionRequest{}, false, err
	}
	budget, err := decodeFuzzBudgetJSON(campaign.BudgetJSON)
	if err != nil {
		return ResearchActionRequest{}, false, err
	}
	budget = svc.clampBudget(budget)
	networkMode := strings.TrimSpace(svc.NetworkMode)
	if networkMode == "" {
		networkMode = "none"
	}
	payload := fuzzCampaignApprovalPayload{
		TargetSourceID:    campaign.TargetSourceID,
		HarnessArtifactID: campaign.HarnessArtifactID,
		HarnessSHA256:     loaded.Record.SHA256,
		Engine:            string(campaign.Engine),
		Language:          loaded.Language,
		Budget:            budget,
	}
	blastJSON, err := policy.CanonicalApprovalJSON(fuzzBlastRadius{
		NetworkMode: networkMode, CPUS: budget.CPUS, WallClockSeconds: budget.FuzzTimeSeconds,
		MemoryBytes: budget.MemoryBytes, MaxCrashes: budget.MaxCrashes, MaxInputBytes: budget.MaxInputBytes,
	})
	if err != nil {
		return ResearchActionRequest{}, false, err
	}
	runID := svc.campaignRunID(ctx, &campaign)
	return ResearchActionRequest{
		EngagementID: campaign.EngagementID,
		RunID:        strings.TrimSpace(runID), NodeID: campaign.NodeID,
		ActionClass: "fuzz_run", Risk: "medium",
		Description: "Run " + string(campaign.Engine) + " fuzz campaign",
		Payload:     payload, BlastRadiusJSON: string(blastJSON),
		CleanupPlanJSON: fuzzCleanupPlanJSON,
	}, decision.Decision == policy.DecisionStepUp, nil
}

// ValidateFuzzCampaignApproval verifies a campaign's approval was already
// consumed at the API boundary when policy required step-up.
func ValidateFuzzCampaignApproval(ctx context.Context, svc *FuzzService, campaign domain.FuzzCampaign, approvalID, approvalHash, ref string) error {
	req, need, err := FuzzCampaignApprovalRequest(ctx, svc, campaign)
	if err != nil {
		return err
	}
	if !need {
		if strings.TrimSpace(approvalID) != "" || strings.TrimSpace(approvalHash) != "" || strings.TrimSpace(ref) != "" {
			if ref == "" {
				ref = "fuzz_campaign:" + campaign.ID
			}
			_, err := ValidateConsumedActionApproval(ctx, svc.Store, req, approvalID, approvalHash, ref)
			return err
		}
		return nil
	}
	if strings.TrimSpace(ref) == "" {
		ref = "fuzz_campaign:" + campaign.ID
	}
	if strings.TrimSpace(approvalID) == "" || strings.TrimSpace(approvalHash) == "" {
		apr, lerr := ConsumedApprovalByRef(ctx, svc.Store, ref)
		if lerr != nil {
			return lerr
		}
		approvalID, approvalHash = apr.ID, apr.InvocationHash
	}
	_, err = ValidateConsumedActionApproval(ctx, svc.Store, req, approvalID, approvalHash, ref)
	return err
}

// --- Experiments ------------------------------------------------------------

// GetExperiment loads one experiment row (shared helper for API/engine).
func GetExperiment(ctx context.Context, st *store.Store, id string) (*domain.Experiment, error) {
	if st == nil {
		return nil, errors.New("research: store is not configured")
	}
	return getExperimentByID(ctx, st, strings.TrimSpace(id))
}

// ListExperimentsByEngagement lists experiments across every run in an
// engagement in deterministic order.
func ListExperimentsByEngagement(ctx context.Context, st *store.Store, engagementID string) ([]domain.Experiment, error) {
	if st == nil {
		return nil, errors.New("research: store is not configured")
	}
	runs, err := st.ListRunsByEngagement(ctx, strings.TrimSpace(engagementID))
	if err != nil {
		return nil, err
	}
	out := []domain.Experiment{}
	for _, run := range runs {
		exps, err := st.ListExperimentsByRun(ctx, run.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, exps...)
	}
	return out, nil
}

// ExperimentSetupDocument is the canonical API/job experiment setup contract.
// It binds the approved setup hash to the exact normalized request specs.
type ExperimentSetupDocument struct {
	HypothesisID   string      `json:"hypothesis_id,omitempty"`
	Environment    string      `json:"environment"`
	Baseline       RequestSpec `json:"baseline"`
	Test           RequestSpec `json:"test"`
	Compare        CompareSpec `json:"compare"`
	NonDestructive bool        `json:"non_destructive,omitempty"`
	Destructive    bool        `json:"destructive,omitempty"`
}

// ExperimentSetupHash returns the canonical sha256 hex of the stored setup
// document. It is stable across API enqueue and worker validation.
func ExperimentSetupHash(setupJSON string) (string, error) {
	canonicalSetup, err := canonicalHypothesisJSON(setupJSON, MaxHypothesisSetupBytes, true)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(canonicalSetup))
	return hex.EncodeToString(sum[:]), nil
}

// ParseExperimentSetupDocument decodes a stored experiment setup document.
// It rejects missing/invalid required request fields so jobs cannot execute an
// unbound payload.
func ParseExperimentSetupDocument(setupJSON string) (ExperimentSetupDocument, error) {
	canonicalSetup, err := canonicalHypothesisJSON(setupJSON, MaxHypothesisSetupBytes, true)
	if err != nil {
		return ExperimentSetupDocument{}, err
	}
	var doc ExperimentSetupDocument
	if err := json.Unmarshal([]byte(canonicalSetup), &doc); err != nil {
		return ExperimentSetupDocument{}, fmt.Errorf("research: invalid experiment setup document: %w", err)
	}
	if strings.TrimSpace(doc.Baseline.URL) == "" || strings.TrimSpace(doc.Test.URL) == "" {
		return ExperimentSetupDocument{}, fmt.Errorf("%w: experiment setup request specs are incomplete", ErrScopeDenied)
	}
	return doc, nil
}

// experimentSetupDestructive inspects a setup JSON document tolerantly for
// destructive methods or an explicit destructive flag.
func experimentSetupDestructive(setupJSON string) bool {
	trimmed := strings.TrimSpace(setupJSON)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
		return false
	}
	if v, ok := raw["destructive"]; ok {
		var flag bool
		if json.Unmarshal(v, &flag) == nil && flag {
			return true
		}
	}
	for _, key := range []string{"baseline", "test"} {
		v, ok := raw[key]
		if !ok {
			continue
		}
		var spec struct {
			Method string `json:"method"`
		}
		if json.Unmarshal(v, &spec) == nil {
			switch strings.ToUpper(strings.TrimSpace(spec.Method)) {
			case "PUT", "PATCH", "DELETE":
				return true
			}
		}
	}
	return false
}

// ExperimentApprovalRequestForSetupClass builds the canonical shared approval
// request for one experiment approval class using the setup hash binding.
func ExperimentApprovalRequestForSetupClass(engagementID, runID, nodeID, hypothesisID, setupJSON, environment, class string) (ResearchActionRequest, error) {
	canonicalSetup, err := canonicalHypothesisJSON(setupJSON, MaxHypothesisSetupBytes, true)
	if err != nil {
		return ResearchActionRequest{}, err
	}
	sum := sha256.Sum256([]byte(canonicalSetup))
	setupHash := hex.EncodeToString(sum[:])
	env := strings.ToLower(strings.TrimSpace(environment))
	if env == "" {
		env = string(domain.EnvironmentLab)
	}
	class = strings.ToLower(strings.TrimSpace(class))
	risk := "medium"
	desc := "Start hypothesis experiment"
	switch class {
	case "experiment_run":
		risk = "medium"
		desc = "Start hypothesis experiment"
	case "destructive":
		risk = "high"
		desc = "Differential experiment destructive"
	case "live_verification":
		risk = "high"
		desc = "Differential experiment live_verification"
	default:
		return ResearchActionRequest{}, fmt.Errorf("research: unsupported experiment approval class %q", class)
	}
	return ResearchActionRequest{
		EngagementID: strings.TrimSpace(engagementID),
		RunID:        strings.TrimSpace(runID), NodeID: strings.TrimSpace(nodeID),
		ActionClass: class, Risk: risk,
		Description: desc,
		Payload: experimentApprovalPayload{
			HypothesisID: strings.TrimSpace(hypothesisID),
			SetupHash:    setupHash,
			Environment:  env,
		},
		BlastRadiusJSON: `{"actions":1}`,
		CleanupPlanJSON: `{"cleanup":"experiment_record_only"}`,
	}, nil
}

// ExperimentApprovalRequestForRow builds the canonical shared approval request
// for a stored experiment row and class. Caller fills EngagementID.
func ExperimentApprovalRequestForRow(exp domain.Experiment, environment, class string) (ResearchActionRequest, error) {
	return ExperimentApprovalRequestForSetupClass("", exp.RunID, exp.NodeID, exp.HypothesisID, exp.SetupJSON, environment, class)
}

// ExperimentStartApprovalRequest reconstructs the canonical experiment_run
// approval request used by HypothesisService.StartExperiment.
func ExperimentStartApprovalRequest(exp domain.Experiment, environment string) (ResearchActionRequest, error) {
	setupJSON, err := canonicalHypothesisJSON(exp.SetupJSON, MaxHypothesisSetupBytes, false)
	if err != nil {
		return ResearchActionRequest{}, err
	}
	sum := sha256.Sum256([]byte(setupJSON))
	env := strings.ToLower(strings.TrimSpace(environment))
	if env == "" {
		env = string(domain.EnvironmentLab)
	}
	return ResearchActionRequest{
		EngagementID: "", // filled by caller from engagement context
		RunID:        exp.RunID, NodeID: exp.NodeID,
		ActionClass: "experiment_run", Risk: "medium",
		Description: "Start hypothesis experiment",
		Payload: experimentApprovalPayload{
			HypothesisID: exp.HypothesisID,
			SetupHash:    hex.EncodeToString(sum[:]),
			Environment:  env,
		},
		BlastRadiusJSON: `{"actions":1}`,
		CleanupPlanJSON: `{"cleanup":"experiment_record_only"}`,
	}, nil
}

// ExperimentStartApprovalRequestForSetup builds the canonical experiment_run
// approval request for a setup JSON document before the experiment row exists.
func ExperimentStartApprovalRequestForSetup(engagementID, runID, nodeID, hypothesisID, setupJSON, environment string) (ResearchActionRequest, error) {
	return ExperimentApprovalRequestForSetupClass(engagementID, runID, nodeID, hypothesisID, setupJSON, environment, "experiment_run")
}

// ValidateConsumedExperimentApproval verifies the API-consumed experiment_run
// approval matches the experiment row's setup binding.
func ValidateConsumedExperimentApproval(ctx context.Context, st *store.Store, exp domain.Experiment, engagementID, environment, ref string) (*domain.Approval, error) {
	req, err := ExperimentStartApprovalRequest(exp, environment)
	if err != nil {
		return nil, err
	}
	req.EngagementID = strings.TrimSpace(engagementID)
	apr, err := ConsumedApprovalByRef(ctx, st, strings.TrimSpace(ref))
	if err != nil {
		return nil, err
	}
	return ValidateConsumedActionApproval(ctx, st, req, apr.ID, apr.InvocationHash, ref)
}

func ensurePendingResearchApproval(ctx context.Context, st *store.Store, approvals *ResearchApprovals, actionReq ResearchActionRequest, expectedHash string, now time.Time) (*domain.Approval, error) {
	if st == nil || approvals == nil {
		return nil, errors.New("research: approvals store is not configured")
	}
	pendingList, err := st.ListApprovals(ctx, domain.ApprovalPending, actionReq.EngagementID)
	if err == nil {
		for i := range pendingList {
			a := pendingList[i]
			if a.ApprovalKind != domain.ApprovalKindResearchAction || a.InvocationHash != expectedHash {
				continue
			}
			if a.EngagementID != "" && a.EngagementID != strings.TrimSpace(actionReq.EngagementID) {
				continue
			}
			if !a.ExpiresAt.IsZero() && !a.ExpiresAt.After(now) {
				continue
			}
			return &a, nil
		}
	}
	return approvals.Request(ctx, actionReq)
}

// --- Verify approval helpers ------------------------------------------------

type verifyApprovalPayload struct {
	FindingID        string `json:"finding_id"`
	EngagementID     string `json:"engagement_id"`
	RunID            string `json:"run_id,omitempty"`
	Mode             string `json:"mode"`
	RequireMinimized bool   `json:"require_minimized"`
	TargetRef        string `json:"target_ref,omitempty"`
}

// VerifyApprovalRequestForFinding builds the canonical shared-approval request
// for a research verification request (live_verification step-up for
// live_target, experiment_run for lab_replica when policy requires it).
func VerifyApprovalRequestForFinding(ctx context.Context, st *store.Store, finding domain.Finding, runID, mode string, requireMinimized bool, targetRef string) (ResearchActionRequest, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "lab_replica"
	}
	if mode != "lab_replica" && mode != "live_target" {
		return ResearchActionRequest{}, fmt.Errorf("research: invalid verification mode %q", mode)
	}
	if strings.TrimSpace(targetRef) == "" && mode == "live_target" {
		v := &ResearchVerifier{Store: st}
		meta := parseResearchMetadata(finding)
		targetRef = v.resolveLiveTargetRef(ctx, finding, meta, "")
	}
	class := "experiment_run"
	risk := "medium"
	blast := `{"actions":1}`
	desc := "Research verification (lab replica)"
	if mode == "live_target" {
		class = "live_verification"
		risk = "high"
		blast = `{"hosts":1,"actions":1}`
		desc = "Research live verification replay for finding " + finding.ID
	}
	runID = strings.TrimSpace(runID)
	if runID == "" {
		runID = finding.RunID
	}
	return ResearchActionRequest{
		EngagementID: finding.EngagementID,
		RunID:        runID,
		ActionClass:  class,
		Risk:         risk,
		Description:  desc,
		Payload: verifyApprovalPayload{
			FindingID: finding.ID, EngagementID: finding.EngagementID, RunID: runID,
			Mode: mode, RequireMinimized: requireMinimized,
			TargetRef: strings.TrimSpace(targetRef),
		},
		BlastRadiusJSON: blast,
		CleanupPlanJSON: `{"cleanup":"no_persistent_state"}`,
	}, nil
}

// --- OAST async preflight/start --------------------------------------------

// OASTStartPlan is the result of API-side OAST preflight validation. It holds
// only non-secret binding data; the auth token is generated by the worker.
type OASTStartPlan struct {
	TTL           time.Duration
	TTLSeconds    int
	Domain        string
	CallbackMode  string
	NeedApproval  bool
	ActionRequest ResearchActionRequest
}

// PreflightStart validates engagement/run/config/policy for an OAST session
// without requiring a runner or probing images (worker owns dind work). The
// API daemon (rtd) intentionally has Provider nil and Runner nil and is
// accepted once ServerBaseURL is configured; a configured non-nil Runner must
// implement SandboxServiceRunner so misconfiguration fails before approval,
// session row, or job enqueue.
func (s *OASTAdapter) PreflightStart(ctx context.Context, req OASTRequest) (*OASTStartPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Approvals == nil || s.Caps == nil {
		return nil, errors.New("research: oast adapter is not configured")
	}
	engID := strings.TrimSpace(req.EngagementID)
	runID := strings.TrimSpace(req.RunID)
	nodeID := strings.TrimSpace(req.NodeID)
	if err := sanitizeOASTIDField("engagement_id", engID, true); err != nil {
		return nil, err
	}
	if err := sanitizeOASTIDField("run_id", runID, false); err != nil {
		return nil, err
	}
	if err := sanitizeOASTIDField("node_id", nodeID, false); err != nil {
		return nil, err
	}
	cfg := normalizeOASTConfig(s.Config)
	if !cfg.Enabled {
		_ = s.appendToolUnavailable(ctx, engID, runID, "oast_disabled")
		return nil, fmt.Errorf("%w: %w: oast_disabled", ErrOASTNotConfigured, ErrToolUnavailable)
	}
	if cfg.CallbackMode != DefaultOASTCallbackMode {
		_ = s.appendToolUnavailable(ctx, engID, runID, "oast_callback_mode_invalid")
		return nil, fmt.Errorf("%w: %w: oast_callback_mode_invalid", ErrOASTNotConfigured, ErrToolUnavailable)
	}
	if strings.TrimSpace(cfg.Domain) == "" {
		_ = s.appendToolUnavailable(ctx, engID, runID, "oast_domain_missing")
		return nil, fmt.Errorf("%w: %w: oast_domain_missing", ErrOASTNotConfigured, ErrToolUnavailable)
	}
	if err := domain.ValidateOASTDomain(cfg.Domain); err != nil {
		_ = s.appendToolUnavailable(ctx, engID, runID, "oast_domain_invalid")
		return nil, fmt.Errorf("%w: %w: oast_domain_invalid", ErrOASTNotConfigured, ErrToolUnavailable)
	}
	if strings.TrimSpace(cfg.ServerBaseURL) == "" {
		if s.Provider == nil {
			_ = s.appendToolUnavailable(ctx, engID, runID, "oast_server_url_missing")
			return nil, fmt.Errorf("%w: %w: oast_server_url_missing", ErrOASTNotConfigured, ErrToolUnavailable)
		}
	} else {
		normalized, verr := validateOASTServerBaseURL(cfg.ServerBaseURL)
		if verr != nil {
			_ = s.appendToolUnavailable(ctx, engID, runID, "oast_server_url_invalid")
			return nil, fmt.Errorf("%w: %w: oast_server_url_invalid", ErrOASTNotConfigured, ErrToolUnavailable)
		}
		cfg.ServerBaseURL = normalized
	}
	if s.Provider == nil && s.Runner != nil {
		if _, ok := s.Runner.(SandboxServiceRunner); !ok {
			_ = s.appendToolUnavailable(ctx, engID, runID, "oast_runner_unavailable")
			return nil, fmt.Errorf("%w: %w: oast_runner_unavailable", ErrToolUnavailable, ErrOASTNotConfigured)
		}
	}
	if strings.TrimSpace(cfg.ImageRef) == "" {
		_ = s.appendToolUnavailable(ctx, engID, runID, "oast_image_unset")
		return nil, fmt.Errorf("%w: oast_image_unset", ErrToolUnavailable)
	}
	if err := validateSandboxImageRef(cfg.ImageRef); err != nil {
		_ = s.appendToolUnavailable(ctx, engID, runID, "oast_image_invalid")
		return nil, fmt.Errorf("%w: oast_image_invalid", ErrToolUnavailable)
	}
	if s.Sealer == nil {
		_ = s.appendToolUnavailable(ctx, engID, runID, "oast_sealer_unavailable")
		return nil, fmt.Errorf("%w: %w: oast_sealer_unavailable", ErrOASTNotConfigured, ErrToolUnavailable)
	}
	if err := s.validateRunScope(ctx, engID, runID); err != nil {
		return nil, err
	}
	ttl, err := normalizeOASTTTL(req.TTL, cfg)
	if err != nil {
		return nil, err
	}
	_, needApproval, err := s.evaluateOASTPolicy(ctx, engID)
	if err != nil {
		return nil, err
	}
	ttlSeconds := int(ttl / time.Second)
	payload := oastApprovalBinding{
		EngagementID: engID, RunID: runID, NodeID: nodeID,
		Domain: cfg.Domain, TTLSeconds: ttlSeconds,
	}
	blast, err := encodeCanonicalOASTJSON(oastBlastRadius{
		CallbackMode: cfg.CallbackMode, Network: OASTNetworkName,
		TTLSeconds: ttlSeconds, HostPortsOpen: 0,
	})
	if err != nil {
		return nil, err
	}
	actionReq := ResearchActionRequest{
		EngagementID: engID, RunID: runID, NodeID: nodeID,
		ActionClass: "oast_listener", Risk: "high",
		Description: "Start self-hosted OAST listener",
		Payload:     payload, BlastRadiusJSON: string(blast),
		CleanupPlanJSON: oastCleanupPlanJSON,
	}
	return &OASTStartPlan{
		TTL: ttl, TTLSeconds: ttlSeconds, Domain: cfg.Domain,
		CallbackMode: cfg.CallbackMode, NeedApproval: needApproval,
		ActionRequest: actionReq,
	}, nil
}

// RequireOrConsumeStartApproval enforces the API-boundary step-up flow for an
// OAST session and maps the canonical c2_listener step-up class.
func (s *OASTAdapter) RequireOrConsumeStartApproval(ctx context.Context, plan *OASTStartPlan, approvalID, approvalHash, plannedSessionID string) (*domain.Approval, error) {
	if s == nil || s.Approvals == nil || plan == nil {
		return nil, errors.New("research: oast approvals wrapper is not configured")
	}
	if !plan.NeedApproval {
		if strings.TrimSpace(approvalID) != "" || strings.TrimSpace(approvalHash) != "" {
			return nil, fmt.Errorf("%w: approval is not required for this action", store.ErrApprovalInvalid)
		}
		return nil, nil
	}
	consumed, err := s.Approvals.RequireOrConsume(ctx, plan.ActionRequest, approvalID, approvalHash, "operator", "oast_session:"+strings.TrimSpace(plannedSessionID))
	if err != nil {
		return nil, addOASTStepUpApprovalClass(err)
	}
	return consumed, nil
}

// StartPreparedSession starts the listener for an API-created session row in
// status starting. Approvals were consumed at the API boundary; this method
// re-checks the consumed binding, enforces caps and availability, then updates
// the existing row with sealed token/correlation metadata.
func (s *OASTAdapter) StartPreparedSession(ctx context.Context, sessionID, approvalID, approvalHash, approvalRef string) (*domain.OASTSession, *Endpoint, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return nil, nil, errors.New("research: oast adapter is not configured")
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil, nil, errors.New("research: oast session_id is required")
	}
	session, err := s.Store.GetOASTSession(ctx, sessionID)
	if err != nil {
		return nil, nil, err
	}
	if session == nil {
		return nil, nil, fmt.Errorf("research: oast session not found: %w", store.ErrNotFound)
	}
	if session.Status != domain.OASTStatusStarting {
		return nil, nil, fmt.Errorf("%w: oast session %s is %s", store.ErrConflict, session.ID, session.Status)
	}
	if len(session.TokenEncrypted) != 0 {
		return nil, nil, errors.New("research: oast session already initialized")
	}
	engID := session.EngagementID
	runID := session.RunID
	nodeID := session.NodeID
	cfg, err := s.validateStartConfig(ctx, engID, runID)
	if err != nil {
		return nil, nil, err
	}
	if err := s.validateRunScope(ctx, engID, runID); err != nil {
		return nil, nil, err
	}
	if s.Approvals == nil || s.Caps == nil {
		return nil, nil, errors.New("research: oast approvals/caps are not configured")
	}
	ttl, err := normalizeOASTTTL(time.Duration(session.TTLSeconds)*time.Second, cfg)
	if err != nil {
		return nil, nil, err
	}
	ttlSeconds := int(ttl / time.Second)
	_, needApproval, err := s.evaluateOASTPolicy(ctx, engID)
	if err != nil {
		return nil, nil, err
	}
	payload := oastApprovalBinding{
		EngagementID: engID, RunID: runID, NodeID: nodeID,
		Domain: cfg.Domain, TTLSeconds: ttlSeconds,
	}
	blast, err := encodeCanonicalOASTJSON(oastBlastRadius{
		CallbackMode: cfg.CallbackMode, Network: OASTNetworkName,
		TTLSeconds: ttlSeconds, HostPortsOpen: 0,
	})
	if err != nil {
		return nil, nil, err
	}
	actionReq := ResearchActionRequest{
		EngagementID: engID, RunID: runID, NodeID: nodeID,
		ActionClass: "oast_listener", Risk: "high",
		Description: "Start self-hosted OAST listener",
		Payload:     payload, BlastRadiusJSON: string(blast),
		CleanupPlanJSON: oastCleanupPlanJSON,
	}
	if needApproval {
		if strings.TrimSpace(approvalRef) == "" {
			approvalRef = "oast_session:" + session.ID
		}
		if _, err := ValidateConsumedActionApproval(ctx, s.Store, actionReq, approvalID, approvalHash, approvalRef); err != nil {
			return nil, nil, err
		}
	}
	if err := s.Caps.CheckAtCap(ctx, engID, runID, nodeID); err != nil {
		return nil, nil, err
	}
	if err := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricActions, 1); err != nil {
		return nil, nil, err
	}
	if err := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricSessions, 1); err != nil {
		s.releaseOASTCap(ctx, engID, runID, domain.CapMetricActions)
		return nil, nil, err
	}
	token, sealedToken, err := s.newOASTTokenSealed()
	if err != nil {
		s.releaseOASTCaps(ctx, engID, runID)
		return nil, nil, err
	}
	startCtx := withOASTStartContext(ctx, session.ID, token)
	endpoint, err := s.oastProvider().Start(startCtx, StartRequest{
		EngagementID: engID, RunID: runID, NodeID: nodeID,
		ApprovalID: strings.TrimSpace(approvalID), ApprovalHash: strings.TrimSpace(approvalHash),
		TTL: ttl,
	})
	token = ""
	if err != nil {
		s.releaseOASTCaps(ctx, engID, runID)
		return nil, nil, sanitizeOASTProviderError(err)
	}
	if err := validateOASTEndpoint(endpoint, cfg.Domain); err != nil {
		_ = s.oastProvider().Stop(ctx, endpoint.SessionID)
		s.releaseOASTCaps(ctx, engID, runID)
		return nil, nil, err
	}
	// The API-created row id is canonical; built-in provider returns the same
	// id from start context. Normalize provider placeholders to the row id.
	endpoint.SessionID = session.ID
	now := s.nowUTC()
	corrLabel := oastCorrelationHandleFromDomain(endpoint.CorrelationDomain, cfg.Domain)
	updated := domain.OASTSession{
		ID: session.ID, RunID: runID, NodeID: nodeID,
		ServerURL: endpoint.URL, ClientID: corrLabel,
		CorrelationDomain: endpoint.CorrelationDomain,
		Status:            domain.OASTStatusRunning, TokenEncrypted: sealedToken,
		TTLSeconds: ttlSeconds, ExpiresAt: now.Add(ttl), UpdatedAt: now,
	}
	if err := s.Store.UpdateOASTSession(ctx, updated); err != nil {
		_ = s.oastProvider().Stop(ctx, session.ID)
		_ = s.Store.UpdateOASTSession(ctx, domain.OASTSession{ID: session.ID, Status: domain.OASTStatusFailed, UpdatedAt: s.nowUTC()})
		s.releaseOASTCaps(ctx, engID, runID)
		return nil, nil, fmt.Errorf("research: update oast session: %w", err)
	}
	if _, err := s.registerOASTCleanup(ctx, session, cfg.ImageRef); err != nil {
		_ = s.oastProvider().Stop(ctx, session.ID)
		_ = s.Store.UpdateOASTSession(ctx, domain.OASTSession{ID: session.ID, Status: domain.OASTStatusFailed, UpdatedAt: s.nowUTC()})
		s.releaseOASTCaps(ctx, engID, runID)
		return nil, nil, err
	}
	if err := s.appendOASTEvent(ctx, "oast_session_created", oastSessionCreatedEventPayload{
		EngagementID: engID, RunID: runID, NodeID: nodeID, SessionID: session.ID,
	}, runID, nodeID); err != nil {
		_ = s.oastProvider().Stop(ctx, session.ID)
		_ = s.Store.UpdateOASTSession(ctx, domain.OASTSession{ID: session.ID, Status: domain.OASTStatusFailed, UpdatedAt: s.nowUTC()})
		s.releaseOASTCaps(ctx, engID, runID)
		return nil, nil, err
	}
	saved, err := s.Store.GetOASTSession(ctx, session.ID)
	if err != nil {
		saved = &updated
	}
	epCopy := endpoint
	epCopy.SessionID = session.ID
	return saved, &epCopy, nil
}

// ValidateRepoRequest performs the synchronous API-side validation for a repo
// ingest request (allowlist, ref, license/authorization note, active
// engagement) without invoking the cloner or creating any row.
func (s *IngestService) ValidateRepoRequest(ctx context.Context, req RepoRequest) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.requireDeps(); err != nil {
		return err
	}
	if _, err := validateRepoURL(req.URL, s.Allowlist); err != nil {
		return err
	}
	if _, err := validateRepoRef(req.Ref); err != nil {
		return err
	}
	if _, _, err := s.validateAttestation(req.License, req.AuthorizationNote); err != nil {
		return err
	}
	return s.requireAuthorizedEngagement(ctx, req.EngagementID)
}

// ResolveResearchVerifyTargetRef resolves the authorized live verification
// target ref for a finding using the shared verifier rules.
func ResolveResearchVerifyTargetRef(ctx context.Context, st *store.Store, finding domain.Finding) string {
	v := &ResearchVerifier{Store: st}
	meta := parseResearchMetadata(finding)
	return v.resolveLiveTargetRef(ctx, finding, meta, "")
}

// --- Replica preflight ------------------------------------------------------

// ReplicaProvisionPlan holds the canonical approval binding and normalized
// request derived by API-side preflight validation.
type ReplicaProvisionPlan struct {
	NeedApproval    bool
	ActionRequest   ResearchActionRequest
	TTL             time.Duration
	Profile         string
	ImageRef        string
	VM              bool
	ProviderName    string
	BuildArtifactID string
	Version         string
	TargetBindingID string
}

// PreflightProvision validates a replica request (engagement/run/asset/build
// profile/image/capabilities/policy) without touching a runtime. It requires
// the same dependencies as Provision except Runtime (defaults to dind when
// nil) and performs no side effects.
func (s *ReplicaService) PreflightProvision(ctx context.Context, req ReplicaRequest) (*ReplicaProvisionPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, errors.New("research: replica store is not configured")
	}
	if s.Approvals == nil || s.Caps == nil {
		return nil, errors.New("research: replica approvals/caps are not configured")
	}
	if s.artifactsStore() == nil {
		return nil, fmt.Errorf("%w: artifact store is not configured", ErrReplicaUnavailable)
	}
	if s.Build == nil {
		return nil, fmt.Errorf("%w: build service is not configured", ErrReplicaUnavailable)
	}
	engID := strings.TrimSpace(req.EngagementID)
	runID := strings.TrimSpace(req.RunID)
	nodeID := strings.TrimSpace(req.NodeID)
	sourceAssetID := strings.TrimSpace(req.SourceAssetID)
	if err := validateHypothesisID("engagement id", engID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("run id", runID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("node id", nodeID, false); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("source asset id", sourceAssetID, true); err != nil {
		return nil, err
	}
	now := s.nowUTC()
	eng, err := loadHypothesisEngagement(ctx, s.Store, engID, now)
	if err != nil {
		return nil, err
	}
	if _, err := loadHypothesisRun(ctx, s.Store, engID, runID); err != nil {
		return nil, err
	}
	var asset *domain.SourceAsset
	if s.Source != nil {
		asset, err = s.Source.VerifyAssetScope(ctx, engID, sourceAssetID)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrReplicaUnavailable, err)
		}
	} else {
		asset, err = s.Store.GetSourceAsset(ctx, sourceAssetID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("%w: %w: source asset not found", ErrReplicaUnavailable, ErrScopeDenied)
			}
			return nil, err
		}
		if asset == nil || asset.EngagementID != engID {
			return nil, fmt.Errorf("%w: %w: source asset outside engagement", ErrReplicaUnavailable, ErrScopeDenied)
		}
	}
	buildMeta, err := parseReplicaBuildMeta(asset)
	if err != nil {
		return nil, err
	}
	buildProfiles := s.Build.Profiles
	if len(buildProfiles) == 0 {
		buildProfiles = DefaultBuildProfiles()
	}
	buildProfile, ok := buildProfiles[buildMeta.Profile]
	if !ok || strings.TrimSpace(buildProfile.Language) != strings.TrimSpace(buildMeta.Language) {
		return nil, fmt.Errorf("%w: build profile %q/language %q is not configured", ErrReplicaUnavailable, buildMeta.Profile, buildMeta.Language)
	}
	artifactID := strings.TrimSpace(req.BuildArtifactID)
	if artifactID == "" {
		artifactID = buildMeta.LogArtifactID
	}
	if artifactID != buildMeta.LogArtifactID {
		return nil, fmt.Errorf("%w: build artifact does not match source build result", ErrReplicaUnavailable)
	}
	if err := validateReplicaSafeToken("build artifact id", artifactID, 128); err != nil {
		return nil, err
	}
	if _, _, err := s.artifactsStore().Read(ctx, artifactID, MaxBuildLogBytes+1); err != nil {
		return nil, fmt.Errorf("%w: %w: build result artifact unavailable", ErrReplicaUnavailable, ErrToolUnavailable)
	}
	version := strings.TrimSpace(req.Version)
	if version == "" {
		version = strings.TrimSpace(asset.RefCommit)
		if version == "" {
			version = "unknown"
		}
	}
	if err := validateReplicaSafeToken("version", version, 128); err != nil {
		return nil, err
	}
	requestedBindingID := strings.TrimSpace(req.TargetBindingID)
	if requestedBindingID != "" {
		if err := validateReplicaSafeToken("target binding id", requestedBindingID, 128); err != nil {
			return nil, err
		}
	}
	if req.TTL < 0 {
		return nil, fmt.Errorf("%w: ttl must not be negative", ErrReplicaUnavailable)
	}
	profileKey := strings.TrimSpace(buildMeta.Profile)
	profiles := s.profiles()
	profile, ok := profiles[profileKey]
	if !ok {
		profileKey = strings.TrimSpace(buildMeta.Language)
		profile, ok = profiles[profileKey]
	}
	if !ok {
		return nil, fmt.Errorf("%w: no server replica profile for build profile %q", ErrReplicaUnavailable, buildMeta.Profile)
	}
	if profile.Name == "" {
		profile.Name = profileKey
	}
	if profile.BuildProfile != "" && profile.BuildProfile != buildMeta.Profile {
		return nil, fmt.Errorf("%w: replica profile does not match build profile", ErrReplicaUnavailable)
	}
	if profile.TTL <= 0 {
		profile.TTL = DefaultReplicaTTL
	}
	imageRef := strings.TrimSpace(s.getenv(profile.ImageEnv))
	if imageRef == "" {
		for _, fallbackEnv := range replicaImageFallbackEnvs(profile.Language) {
			if v := strings.TrimSpace(s.getenv(fallbackEnv)); v != "" {
				imageRef = v
				break
			}
		}
	}
	if imageRef == "" {
		return nil, fmt.Errorf("%w: %w: %s is not configured", ErrReplicaUnavailable, ErrToolUnavailable, profile.ImageEnv)
	}
	if err := validateSandboxImageRef(imageRef); err != nil {
		return nil, fmt.Errorf("%w: %w: invalid pinned replica image", ErrReplicaUnavailable, ErrToolUnavailable)
	}
	allowedCaps, err := parseReplicaAllowedCapabilities(engPolicyAllowedCaps(ctx, s.Store, engID))
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %v", ErrScopeOrPolicyDenied, ErrReplicaUnavailable, err)
	}
	if err := runtime.ValidateCapabilities(eng.Environment.Effective(), allowedCaps, profile.Capabilities); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrScopeOrPolicyDenied, err)
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = profile.TTL
	}
	if ttl > MaxReplicaTTL {
		ttl = MaxReplicaTTL
	}
	vm := replicaRuntimeIsVM(s.Runtime)
	providerName := replicaRuntimeName(s.Runtime)
	if vm {
		providerName = "qemu"
	} else if providerName == "" {
		providerName = "dind"
	}
	decision, err := s.Approvals.Evaluate(ctx, engID, "experiment_run", "medium", "")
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
	blastRadius, err := policy.CanonicalApprovalJSON(map[string]any{
		"actions": 1, "sessions": 1, "vms": map[bool]int{true: 1, false: 0}[vm],
	})
	if err != nil {
		return nil, err
	}
	actionReq := ResearchActionRequest{
		EngagementID: engID, RunID: runID, NodeID: nodeID,
		ActionClass: "experiment_run", Risk: "medium",
		Description: "Provision isolated lab replica",
		Payload: replicaApprovalPayload{
			SourceAssetID: sourceAssetID, BuildArtifactID: artifactID,
			Version: version, TargetBindingID: requestedBindingID,
			Profile: profile.Name, ImageRef: imageRef,
			TTLSeconds: int(ttl / time.Second), VM: vm,
		},
		BlastRadiusJSON: string(blastRadius),
		CleanupPlanJSON: `{"cleanup":"session_stop_verified"}`,
	}
	return &ReplicaProvisionPlan{
		NeedApproval: needApproval, ActionRequest: actionReq, TTL: ttl,
		Profile: profile.Name, ImageRef: imageRef, VM: vm,
		ProviderName: providerName, BuildArtifactID: artifactID,
		Version: version, TargetBindingID: requestedBindingID,
	}, nil
}

// RequireOrConsumeProvisionApproval consumes the shared experiment_run approval
// at the API boundary for a planned replica session.
func (s *ReplicaService) RequireOrConsumeProvisionApproval(ctx context.Context, plan *ReplicaProvisionPlan, approvalID, approvalHash, plannedSessionID string) (*domain.Approval, error) {
	if s == nil || s.Approvals == nil || plan == nil {
		return nil, errors.New("research: replica approvals wrapper is not configured")
	}
	if !plan.NeedApproval {
		if strings.TrimSpace(approvalID) != "" || strings.TrimSpace(approvalHash) != "" {
			return nil, fmt.Errorf("%w: approval is not required for this action", store.ErrApprovalInvalid)
		}
		return nil, nil
	}
	return s.Approvals.RequireOrConsume(ctx, plan.ActionRequest, approvalID, approvalHash, "operator", "replica:"+strings.TrimSpace(plannedSessionID))
}

// --- Caps helpers -----------------------------------------------------------

// CheckAtCap fails closed when any persisted counter is at or above its
// effective positive cap. Unlike Check (which detects already-exceeded
// counters), this preflight treats value >= limit as blocked so a new job or
// API request never begins a side effect with zero remaining budget. It
// appends a sanitized cap_reached event (IDs/numbers only).
func (c *Caps) CheckAtCap(ctx context.Context, engagementID, runID, nodeID string) error {
	if c == nil || c.Tracker == nil || c.Tracker.Store == nil {
		err := errors.New("research: cap tracker is not configured")
		if c != nil {
			if eventErr := c.appendCounterError(ctx, engagementID, runID, nodeID, ""); eventErr != nil {
				return errors.Join(err, eventErr)
			}
		}
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	eff, err := c.Tracker.EffectiveCaps(ctx, engagementID)
	if err != nil {
		return c.handleCapError(ctx, engagementID, runID, nodeID, "", err)
	}
	limits := map[string]int{
		domain.CapMetricActions:       eff.MaxActions,
		domain.CapMetricHosts:         eff.MaxHosts,
		domain.CapMetricAccounts:      eff.MaxAccounts,
		domain.CapMetricSessions:      eff.MaxSessions,
		domain.CapMetricVMs:           eff.MaxVMs,
		domain.CapMetricCloudResource: eff.MaxCloudResources,
		domain.CapMetricTimeBox:       eff.TimeBoxMinutes,
		domain.CapMetricTokens:        eff.MaxTokens,
	}
	defaults := domain.DefaultCaps()
	fallback := map[string]int{
		domain.CapMetricActions:       defaults.MaxActions,
		domain.CapMetricHosts:         defaults.MaxHosts,
		domain.CapMetricAccounts:      defaults.MaxAccounts,
		domain.CapMetricSessions:      defaults.MaxSessions,
		domain.CapMetricVMs:           defaults.MaxVMs,
		domain.CapMetricCloudResource: defaults.MaxCloudResources,
	}
	order := []string{
		domain.CapMetricActions, domain.CapMetricHosts, domain.CapMetricAccounts,
		domain.CapMetricSessions, domain.CapMetricVMs, domain.CapMetricCloudResource,
		domain.CapMetricTimeBox, domain.CapMetricTokens,
	}
	for _, metric := range order {
		limit := limits[metric]
		if fb, finite := fallback[metric]; finite && limit <= 0 {
			limit = fb
		}
		if limit <= 0 {
			continue
		}
		if metric == domain.CapMetricActions && capsAlreadyReserved(ctx, runID, nodeID, metric) {
			// The engine worker (or an enclosing reserve) already charged the
			// single action for this invocation; an action counter equal to
			// max_actions must not block the call that owns that reservation.
			continue
		}
		value, getErr := c.Tracker.Store.GetCapCounter(ctx, engagementID, runID, metric)
		if getErr != nil {
			return c.handleCapError(ctx, engagementID, runID, nodeID, metric, getErr)
		}
		if value >= limit {
			capErr := &policy.CapExceededError{Metric: metric, Limit: limit, Value: value}
			if eventErr := c.appendCapReached(ctx, engagementID, runID, nodeID, metric, limit, value); eventErr != nil {
				return errors.Join(fmt.Errorf("%w: %w", ErrCapReached, capErr), eventErr)
			}
			return fmt.Errorf("%w: %w", ErrCapReached, capErr)
		}
	}
	return nil
}

// CheckUsageTokens enforces max_tokens against LLM usage_records for runID.
// Positive limits block when summed usage is at or above the cap; zero means
// unlimited. It appends cap_reached (IDs/numbers only) on block.
func (c *Caps) CheckUsageTokens(ctx context.Context, engagementID, runID, nodeID string) error {
	if c == nil || c.Tracker == nil || c.Tracker.Store == nil {
		return errors.New("research: cap tracker is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	eff, err := c.Tracker.EffectiveCaps(ctx, engagementID)
	if err != nil {
		return c.handleCapError(ctx, engagementID, runID, nodeID, domain.CapMetricTokens, err)
	}
	if eff.MaxTokens <= 0 || strings.TrimSpace(runID) == "" {
		return nil
	}
	used, err := c.Tracker.Store.SumUsageTokensByRun(ctx, runID)
	if err != nil {
		return c.handleCapError(ctx, engagementID, runID, nodeID, domain.CapMetricTokens, err)
	}
	value := int(used)
	if value >= eff.MaxTokens {
		capErr := &policy.CapExceededError{Metric: domain.CapMetricTokens, Limit: eff.MaxTokens, Value: value}
		if eventErr := c.appendCapReached(ctx, engagementID, runID, nodeID, domain.CapMetricTokens, eff.MaxTokens, value); eventErr != nil {
			return errors.Join(fmt.Errorf("%w: %w", ErrCapReached, capErr), eventErr)
		}
		return fmt.Errorf("%w: %w", ErrCapReached, capErr)
	}
	return nil
}

// CleanupStaleUploadTemps removes stale regular files and extraction
// workspaces older than one hour under dir. Symlinks are never followed and
// missing dirs are a no-op. It returns the number of removed entries.
func CleanupStaleUploadTemps(ctx context.Context, dir string, now time.Time, maxAge time.Duration) (int, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if maxAge <= 0 {
		maxAge = time.Hour
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	abs, err := filepath.Abs(filepath.Clean(dir))
	if err != nil {
		return 0, err
	}
	info, err := os.Lstat(abs)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, errors.New("research: upload temp dir is invalid")
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return 0, err
	}
	cutoff := now.Add(-maxAge)
	removed := 0
	for _, entry := range entries {
		if ctx.Err() != nil {
			return removed, ctx.Err()
		}
		name := entry.Name()
		if name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		full := filepath.Join(abs, name)
		fi, lerr := os.Lstat(full)
		if lerr != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			// Never follow symlinks; remove stale links only.
			if fi.ModTime().Before(cutoff) {
				if os.Remove(full) == nil {
					removed++
				}
			}
			continue
		}
		if fi.ModTime().After(cutoff) {
			continue
		}
		if err := os.RemoveAll(full); err == nil {
			removed++
		}
	}
	return removed, nil
}

// RecordElapsedMinutes accounts elapsed job wall-clock minutes against the
// time_box_minutes cap (only when the remaining budget is consumed >=1 minute).
// Errors are returned so callers can log them; side effects already happened.
func (c *Caps) RecordElapsedMinutes(ctx context.Context, engagementID, runID, nodeID string, elapsed time.Duration) error {
	if c == nil || c.Tracker == nil || elapsed < time.Minute {
		return nil
	}
	minutes := int((elapsed + time.Minute - time.Nanosecond) / time.Minute)
	if minutes <= 0 {
		return nil
	}
	if err := c.Consume(ctx, engagementID, runID, nodeID, domain.CapMetricTimeBox, minutes); err != nil {
		return err
	}
	return nil
}
