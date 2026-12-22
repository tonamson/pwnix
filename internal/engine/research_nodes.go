package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/emulation"
	"pwnix/internal/research"
	"pwnix/internal/store"
)

const (
	ResearchExperimentKindDifferential = "differential"
	ResearchExperimentKindOAST         = "oast"
	ResearchExperimentKindReplica      = "replica"
	ResearchExperimentKindGeneric      = "generic"
)

// ResearchExperimentKinds returns the additive U5 experiment node kinds.
func ResearchExperimentKinds() []string {
	return []string{
		ResearchExperimentKindDifferential,
		ResearchExperimentKindOAST,
		ResearchExperimentKindReplica,
		ResearchExperimentKindGeneric,
	}
}

func translateResearchStepUp(err error) error {
	var step *research.StepUpRequiredError
	if !errors.As(err, &step) || step == nil {
		return err
	}
	class := ""
	if len(step.RequiredClasses) > 0 {
		class = step.RequiredClasses[0]
	}
	return &emulation.StepUpRequiredError{
		Class:           class,
		ApprovalID:      step.ApprovalID,
		ApprovalHash:    step.ApprovalHash,
		RequiredClasses: append([]string(nil), step.RequiredClasses...),
		Reason:          step.Error(),
	}
}

func decodeResearchNodeInput(inputJSON string, out any) error {
	trimmed := strings.TrimSpace(inputJSON)
	if trimmed == "" {
		trimmed = "{}"
	}
	if len(trimmed) > 256<<10 {
		return errors.New("engine: research node input exceeds size limit")
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("engine: invalid research experiment node input: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("engine: research experiment node input has trailing JSON")
		}
		return fmt.Errorf("engine: invalid research experiment node input trailing data: %w", err)
	}
	return nil
}

func validateResearchNodeScope(run *domain.Run, node *domain.Node, kind, engagementID, runID, nodeID string) (string, string, string, error) {
	if run == nil || node == nil {
		return "", "", "", errors.New("engine: research experiment node requires run and node")
	}
	if kind != ResearchExperimentKindDifferential && kind != ResearchExperimentKindOAST &&
		kind != ResearchExperimentKindReplica && kind != ResearchExperimentKindGeneric {
		return "", "", "", fmt.Errorf("engine: unknown research experiment kind %q", kind)
	}
	engID := strings.TrimSpace(engagementID)
	rid := strings.TrimSpace(runID)
	nid := strings.TrimSpace(nodeID)
	if engID != "" && engID != run.EngagementID {
		return "", "", "", errors.New("engine: research node engagement_id does not match run")
	}
	if rid != "" && rid != run.ID {
		return "", "", "", errors.New("engine: research node run_id does not match run")
	}
	if nid != "" && nid != node.ID {
		return "", "", "", errors.New("engine: research node node_id does not match node")
	}
	return run.EngagementID, run.ID, node.ID, nil
}

// DifferentialExperimentHandler executes a kind=differential experiment node
// through the shared research DifferentialService.
type DifferentialExperimentHandler struct {
	Services *research.Services
}

type researchDifferentialNodeInput struct {
	Kind           string                          `json:"kind"`
	EngagementID   string                          `json:"engagement_id,omitempty"`
	RunID          string                          `json:"run_id,omitempty"`
	NodeID         string                          `json:"node_id,omitempty"`
	ExperimentID   string                          `json:"experiment_id,omitempty"`
	HypothesisID   string                          `json:"hypothesis_id,omitempty"`
	Environment    string                          `json:"environment,omitempty"`
	Baseline       research.RequestSpec            `json:"baseline"`
	Test           research.RequestSpec            `json:"test"`
	Compare        research.CompareSpec            `json:"compare"`
	NonDestructive bool                            `json:"non_destructive,omitempty"`
	ApprovalID     string                          `json:"approval_id,omitempty"`
	ApprovalHash   string                          `json:"approval_hash,omitempty"`
	Approvals      []research.DifferentialApproval `json:"approvals,omitempty"`
}

func (h *DifferentialExperimentHandler) ExecuteExperiment(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
	if h == nil || h.Services == nil || h.Services.Differential == nil {
		return errors.New("engine: research differential service is not configured")
	}
	var in researchDifferentialNodeInput
	if err := decodeResearchNodeInput(inputJSON, &in); err != nil {
		return err
	}
	if in.Kind != "" && in.Kind != ResearchExperimentKindDifferential {
		return fmt.Errorf("engine: differential handler received kind %q", in.Kind)
	}
	engID, runID, nodeID, err := validateResearchNodeScope(run, node, ResearchExperimentKindDifferential, in.EngagementID, in.RunID, in.NodeID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(in.ExperimentID) == "" {
		return errors.New("engine: differential experiment requires experiment_id")
	}
	exp, err := research.GetExperiment(ctx, h.Services.Store, in.ExperimentID)
	if err != nil {
		return err
	}
	if exp == nil || exp.RunID != runID {
		return errors.New("engine: differential experiment not found in run")
	}
	req := research.DifferentialRequest{
		EngagementID: engID, RunID: runID, NodeID: nodeID,
		ExperimentID: exp.ID, Baseline: in.Baseline, Test: in.Test,
		Compare: in.Compare, Environment: in.Environment, NonDestructive: in.NonDestructive,
		ApprovalID: in.ApprovalID, ApprovalHash: in.ApprovalHash, Approvals: in.Approvals,
	}
	_, err = h.Services.Differential.Compare(ctx, req)
	if err != nil {
		return translateResearchStepUp(err)
	}
	return nil
}

// OASTExperimentHandler executes a kind=oast experiment node (listener start).
type OASTExperimentHandler struct {
	Services *research.Services
	RunID    string
	NodeID   string
}

type researchOASTNodeInput struct {
	Kind         string `json:"kind"`
	EngagementID string `json:"engagement_id,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	TTLMinutes   int    `json:"ttl_minutes,omitempty"`
	ApprovalID   string `json:"approval_id,omitempty"`
	ApprovalHash string `json:"approval_hash,omitempty"`
}

func (h *OASTExperimentHandler) ExecuteExperiment(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
	if h == nil || h.Services == nil || h.Services.OAST == nil {
		return errors.New("engine: research oast service is not configured")
	}
	var in researchOASTNodeInput
	if err := decodeResearchNodeInput(inputJSON, &in); err != nil {
		return err
	}
	if in.Kind != "" && in.Kind != ResearchExperimentKindOAST {
		return fmt.Errorf("engine: oast handler received kind %q", in.Kind)
	}
	engID, runID, nodeID, err := validateResearchNodeScope(run, node, ResearchExperimentKindOAST, in.EngagementID, in.RunID, in.NodeID)
	if err != nil {
		return err
	}
	if in.TTLMinutes < 0 || in.TTLMinutes > 240 {
		return errors.New("engine: oast node ttl_minutes is out of range")
	}
	ttl := time.Duration(in.TTLMinutes) * time.Minute
	_, _, err = h.Services.OAST.CreateSession(ctx, research.OASTRequest{
		EngagementID: engID, RunID: runID, NodeID: nodeID, TTL: ttl,
		ApprovalID: in.ApprovalID, ApprovalHash: in.ApprovalHash,
	})
	if err != nil {
		return translateResearchStepUp(err)
	}
	return nil
}

// ReplicaExperimentHandler executes a kind=replica experiment node.
type ReplicaExperimentHandler struct {
	Services *research.Services
}

type researchReplicaNodeInput struct {
	Kind            string `json:"kind"`
	EngagementID    string `json:"engagement_id,omitempty"`
	RunID           string `json:"run_id,omitempty"`
	NodeID          string `json:"node_id,omitempty"`
	SourceAssetID   string `json:"source_asset_id"`
	BuildArtifactID string `json:"build_artifact_id,omitempty"`
	Version         string `json:"version,omitempty"`
	TargetBindingID string `json:"target_binding_id,omitempty"`
	TTLMinutes      int    `json:"ttl_minutes,omitempty"`
	ApprovalID      string `json:"approval_id,omitempty"`
	ApprovalHash    string `json:"approval_hash,omitempty"`
}

func (h *ReplicaExperimentHandler) ExecuteExperiment(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
	if h == nil || h.Services == nil || h.Services.Replica == nil {
		return errors.New("engine: research replica service is not configured")
	}
	var in researchReplicaNodeInput
	if err := decodeResearchNodeInput(inputJSON, &in); err != nil {
		return err
	}
	if in.Kind != "" && in.Kind != ResearchExperimentKindReplica {
		return fmt.Errorf("engine: replica handler received kind %q", in.Kind)
	}
	engID, runID, nodeID, err := validateResearchNodeScope(run, node, ResearchExperimentKindReplica, in.EngagementID, in.RunID, in.NodeID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(in.SourceAssetID) == "" {
		return errors.New("engine: replica experiment requires source_asset_id")
	}
	if in.TTLMinutes < 0 || in.TTLMinutes > 1440 {
		return errors.New("engine: replica node ttl_minutes is out of range")
	}
	_, err = h.Services.Replica.Provision(ctx, research.ReplicaRequest{
		EngagementID: engID, RunID: runID, NodeID: nodeID,
		SourceAssetID: in.SourceAssetID, BuildArtifactID: in.BuildArtifactID,
		Version: in.Version, TargetBindingID: in.TargetBindingID,
		TTL:        time.Duration(in.TTLMinutes) * time.Minute,
		ApprovalID: in.ApprovalID, ApprovalHash: in.ApprovalHash,
	})
	if err != nil {
		return translateResearchStepUp(err)
	}
	return nil
}

// GenericExperimentHandler validates the generic research experiment kind.
type GenericExperimentHandler struct{}

type researchGenericNodeInput struct {
	Kind string `json:"kind"`
}

func (h *GenericExperimentHandler) ExecuteExperiment(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
	_ = ctx
	var in researchGenericNodeInput
	if err := decodeResearchNodeInput(inputJSON, &in); err != nil {
		return err
	}
	if in.Kind != "" && in.Kind != ResearchExperimentKindGeneric {
		return fmt.Errorf("engine: generic handler received kind %q", in.Kind)
	}
	if _, _, _, err := validateResearchNodeScope(run, node, ResearchExperimentKindGeneric, "", "", ""); err != nil {
		return err
	}
	return nil
}

// registerResearchExperimentNodes additively registers U5 research experiment
// kinds without clobbering U3 atomic/chain_analysis or caller-registered kinds.
func (e *Engine) registerResearchExperimentNodes() error {
	if e == nil || e.Research == nil {
		return nil
	}
	e.experimentKindMu.Lock()
	if e.ExperimentKinds == nil {
		e.ExperimentKinds = NewExperimentNodeDispatcher()
	}
	dispatcher := e.ExperimentKinds
	handlers := map[string]ExperimentKindHandler{
		ResearchExperimentKindDifferential: &DifferentialExperimentHandler{Services: e.Research},
		ResearchExperimentKindOAST:         &OASTExperimentHandler{Services: e.Research},
		ResearchExperimentKindReplica:      &ReplicaExperimentHandler{Services: e.Research},
		ResearchExperimentKindGeneric:      &GenericExperimentHandler{},
	}
	for _, kind := range ResearchExperimentKinds() {
		if dispatcher.Has(kind) {
			continue
		}
		_ = dispatcher.Register(kind, handlers[kind])
	}
	e.experimentKindMu.Unlock()
	return nil
}

// RegisterResearchExperimentKinds registers U5 experiment kinds on an existing
// engine. Existing kinds (for example atomic or test fakes) are preserved.
func (e *Engine) RegisterResearchExperimentKinds() error {
	return e.registerResearchExperimentNodes()
}

// --- Research verification node routing ------------------------------------

type researchVerificationNodeInput struct {
	FindingID          string `json:"finding_id,omitempty"`
	ResearchFindingID  string `json:"research_finding_id,omitempty"`
	EngagementID       string `json:"engagement_id,omitempty"`
	RunID              string `json:"run_id,omitempty"`
	Mode               string `json:"mode,omitempty"`
	RequireMinimized   bool   `json:"require_minimized,omitempty"`
	ApprovalID         string `json:"approval_id,omitempty"`
	ApprovalHash       string `json:"approval_hash,omitempty"`
	TargetRef          string `json:"target_ref,omitempty"`
	VerificationPolicy string `json:"verification_policy,omitempty"`
	ResearchPolicy     bool   `json:"research_policy,omitempty"`
	// Generic U1 verification runner fields (ignored for research routing).
	POCID       string `json:"poc_id,omitempty"`
	ModeGeneric string `json:"runner_mode,omitempty"`
}

func researchVerificationFindingID(raw string) string {
	var probe struct {
		ResearchFindingID string `json:"research_finding_id"`
		FindingID         string `json:"finding_id"`
	}
	_ = json.Unmarshal([]byte(strings.TrimSpace(raw)), &probe)
	if id := strings.TrimSpace(probe.ResearchFindingID); id != "" {
		return id
	}
	return strings.TrimSpace(probe.FindingID)
}

func (e *Engine) isResearchVerificationNode(ctx context.Context, node *domain.Node) bool {
	if e == nil || node == nil || node.Type != domain.NodeVerification {
		return false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(node.InputJSON)), &raw); err != nil {
		return false
	}
	if _, ok := raw["research_finding_id"]; ok {
		return true
	}
	if _, ok := raw["research_policy"]; ok {
		var b bool
		if json.Unmarshal(raw["research_policy"], &b) == nil && b {
			return true
		}
	}
	if v, ok := raw["verification_policy"]; ok {
		var p string
		if json.Unmarshal(v, &p) == nil && strings.TrimSpace(p) == domain.VerificationPolicyResearchRepro {
			return true
		}
	}
	findingID := researchVerificationFindingID(node.InputJSON)
	if findingID == "" || e.Store == nil {
		return false
	}
	finding, err := e.Store.GetFinding(ctx, findingID)
	return err == nil && finding != nil && finding.VerificationPolicy == domain.VerificationPolicyResearchRepro
}

// executeResearchVerificationNode returns handled=true when the node targets a
// research_repro finding or explicit research policy. It preserves the U1
// generic VerificationRunner path for non-research nodes.
func (e *Engine) executeResearchVerificationNode(ctx context.Context, run *domain.Run, node *domain.Node) (bool, error) {
	if !e.isResearchVerificationNode(ctx, node) {
		return false, nil
	}
	verifier := e.ResearchVerifier
	if verifier == nil && e.Research != nil {
		verifier = e.Research.Verify
	}
	if verifier == nil {
		return true, e.failNode(ctx, run, node.ID, errors.New("engine: research verifier is not configured"))
	}
	var in researchVerificationNodeInput
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(node.InputJSON)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return true, e.failNode(ctx, run, node.ID, fmt.Errorf("engine: invalid research verification node input: %w", err))
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return true, e.failNode(ctx, run, node.ID, errors.New("engine: research verification node input has trailing JSON"))
	}
	findingID := strings.TrimSpace(in.ResearchFindingID)
	if findingID == "" {
		findingID = strings.TrimSpace(in.FindingID)
	}
	if findingID == "" {
		return true, e.failNode(ctx, run, node.ID, errors.New("engine: research verification node requires finding_id"))
	}
	engID := strings.TrimSpace(in.EngagementID)
	if engID != "" && engID != run.EngagementID {
		return true, e.failNode(ctx, run, node.ID, errors.New("engine: research verification engagement_id does not match run"))
	}
	runID := strings.TrimSpace(in.RunID)
	if runID != "" && runID != run.ID {
		return true, e.failNode(ctx, run, node.ID, errors.New("engine: research verification run_id does not match run"))
	}
	if err := e.markNodeRunning(ctx, run, node); err != nil {
		return true, err
	}
	record, err := verifier.VerifyResearchFinding(ctx, research.VerifyRequest{
		EngagementID: run.EngagementID, RunID: run.ID, FindingID: findingID,
		Mode: in.Mode, RequireMinimized: in.RequireMinimized,
		ApprovalID: in.ApprovalID, ApprovalHash: in.ApprovalHash,
		TargetRef: in.TargetRef,
	})
	if err != nil {
		if record != nil {
			if b, merr := json.Marshal(record); merr == nil {
				node.OutputJSON = string(b)
				node.UpdatedAt = e.now()
				_ = e.Store.UpdateNode(context.WithoutCancel(ctx), *node)
			}
		}
		return true, e.failNode(ctx, run, node.ID, e.sanitizeResearchJobError(err))
	}
	if record == nil {
		return true, e.failNode(ctx, run, node.ID, errors.New("engine: research verifier returned no record"))
	}
	output, err := json.Marshal(record)
	if err != nil {
		return true, e.failNode(ctx, run, node.ID, errors.New("engine: encode research verification output failed"))
	}
	return true, e.markNodeDone(ctx, run, node, string(output), map[string]any{
		"finding_id":        record.FindingID,
		"poc_id":            record.POCID,
		"verification_hash": record.VerificationHash,
		"verification_mode": in.Mode,
		"status":            record.Status,
	})
}

// --- Research cleanup executor ---------------------------------------------

type researchCleanupExecutor struct {
	services *research.Services
	fallback CleanupExecutor
}

type researchOASTCleanupCommand struct {
	Type      string `json:"type"`
	SessionID string `json:"session_id"`
}

func (x *researchCleanupExecutor) Execute(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	isOAST := false
	var cmd researchOASTCleanupCommand
	if strings.TrimSpace(action.CommandJSON) != "" {
		if json.Unmarshal([]byte(action.CommandJSON), &cmd) == nil && cmd.Type == "oast_listener" {
			isOAST = true
		}
	}
	if !isOAST && strings.EqualFold(strings.TrimSpace(action.CommandJSON), "") && strings.TrimSpace(action.TargetRef) != "" {
		isOAST = true
	}
	if !isOAST && strings.TrimSpace(action.TargetRef) != "" && x != nil && x.services != nil && x.services.OAST != nil {
		if sess, err := x.services.OAST.Store.GetOASTSession(ctx, strings.TrimSpace(action.TargetRef)); err == nil && sess != nil {
			isOAST = true
		}
	}
	if !isOAST {
		if x != nil && x.fallback != nil {
			return x.fallback.Execute(ctx, action)
		}
		return "", "", errors.New("cleanup: no research cleanup handler for action")
	}
	if x == nil || x.services == nil || x.services.OAST == nil {
		return "", "", errors.New("cleanup: research oast service is not configured")
	}
	sessionID := strings.TrimSpace(cmd.SessionID)
	if sessionID == "" {
		sessionID = strings.TrimSpace(action.TargetRef)
	}
	if sessionID == "" {
		return "", "", errors.New("cleanup: oast session id is missing")
	}
	if err := x.services.OAST.Stop(ctx, sessionID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			att, _ := json.Marshal(map[string]any{
				"cleanup_verified": true, "already_absent": true,
				"kind": "oast_listener", "session_id": sessionID,
			})
			return "", string(att), nil
		}
		return "", "", err
	}
	att, _ := json.Marshal(map[string]any{
		"cleanup_verified": true, "kind": "oast_listener", "session_id": sessionID,
	})
	return "", string(att), nil
}

// RegisterResearchCleanup wraps the existing "other" cleanup executor so OAST
// listener cleanup actions are handled by OASTAdapter.Stop while preserving
// all existing U3 cleanup kinds.
func (o *CleanupOrchestrator) RegisterResearchCleanup(svc *research.Services) error {
	if o == nil {
		return errors.New("cleanup: orchestrator is nil")
	}
	if svc == nil {
		return errors.New("cleanup: research services are not configured")
	}
	if o.Executors == nil {
		o.Executors = map[domain.CleanupKind]CleanupExecutor{}
	}
	existing := o.Executors[domain.CleanupKindOther]
	if wrapped, ok := existing.(*researchCleanupExecutor); ok {
		wrapped.services = svc
		return nil
	}
	o.Executors[domain.CleanupKindOther] = &researchCleanupExecutor{services: svc, fallback: existing}
	return nil
}
