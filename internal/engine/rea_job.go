package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/agents"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/reaadapter"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// V4 REA analysis engine job. The job loads a queued REAAnalysis row, validates
// the bound provider pins and validated app artifact, invokes the configured
// pinned REA adapter, imports bounded untrusted evidence, captures authorized
// target proof through the encrypted evidence store and records only untested
// coverage hypotheses. It never creates or promotes findings and never writes a
// verified coverage/evidence status.

const (
	reaAnalysisCaptureSource       = "rea_static"
	reaAnalysisErrorFallback       = "rea_analysis_failed"
	reaAnalysisCanceledCode        = "context_canceled"
	reaAnalysisMaxEvidenceIDs      = 256
	reaAnalysisMaxStoredFacts      = 100
	reaAnalysisMaxStoredHypotheses = 20
	reaAnalysisMaxProofCandidates  = 256
	reaAnalysisMaxEventDetail      = 500
	reaAnalysisMaxLimitationBytes  = 4096
	reaAnalysisMaxCoverageJSON     = 256 * 1024
	reaAnalysisTargetJSONLimit     = 240 * 1024
)

// REAAnalysisPayload is the strict queue payload for rea_analysis jobs.
type REAAnalysisPayload struct {
	EngagementID string `json:"engagement_id"`
	AnalysisID   string `json:"analysis_id"`
	ProviderID   string `json:"provider_id,omitempty"`
	ArtifactID   string `json:"artifact_id"`
	TargetKind   string `json:"target_kind"`
	RunID        string `json:"run_id,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
}

// REAAnalyzer is the pinned REA adapter contract consumed by the engine job.
type REAAnalyzer interface {
	Analyze(ctx context.Context, req reaadapter.Request) (reaadapter.Result, error)
}

var _ REAAnalyzer = (*reaadapter.CLIAdapter)(nil)

func decodeREAAnalysisJobPayload(raw []byte) (REAAnalysisPayload, error) {
	var p REAAnalysisPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return REAAnalysisPayload{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return REAAnalysisPayload{}, errors.New("unexpected trailing JSON")
		}
		return REAAnalysisPayload{}, fmt.Errorf("unexpected trailing data: %w", err)
	}
	return validateREAAnalysisPayload(p)
}

func normalizeREAPayloadID(field, value string, required bool) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		if required {
			return "", fmt.Errorf("engine: rea_analysis payload missing %s", field)
		}
		return "", nil
	}
	if len(v) > 128 || !utf8.ValidString(v) {
		return "", fmt.Errorf("engine: rea_analysis payload %s is invalid", field)
	}
	for _, r := range v {
		if r < 0x21 || r > 0x7e {
			return "", fmt.Errorf("engine: rea_analysis payload %s is invalid", field)
		}
	}
	return v, nil
}

func validateREAAnalysisPayload(p REAAnalysisPayload) (REAAnalysisPayload, error) {
	var err error
	if p.EngagementID, err = normalizeREAPayloadID("engagement_id", p.EngagementID, true); err != nil {
		return REAAnalysisPayload{}, err
	}
	if p.AnalysisID, err = normalizeREAPayloadID("analysis_id", p.AnalysisID, true); err != nil {
		return REAAnalysisPayload{}, err
	}
	if p.ProviderID, err = normalizeREAPayloadID("provider_id", p.ProviderID, false); err != nil {
		return REAAnalysisPayload{}, err
	}
	if p.ArtifactID, err = normalizeREAPayloadID("artifact_id", p.ArtifactID, true); err != nil {
		return REAAnalysisPayload{}, err
	}
	if p.RunID, err = normalizeREAPayloadID("run_id", p.RunID, false); err != nil {
		return REAAnalysisPayload{}, err
	}
	if p.NodeID, err = normalizeREAPayloadID("node_id", p.NodeID, false); err != nil {
		return REAAnalysisPayload{}, err
	}
	p.TargetKind = strings.TrimSpace(p.TargetKind)
	if p.TargetKind == "" {
		return REAAnalysisPayload{}, errors.New("engine: rea_analysis payload missing target_kind")
	}
	if !domain.AppTargetKind(p.TargetKind).Valid() {
		return REAAnalysisPayload{}, platform.Errorf(platform.CodeUnsupportedTargetKind, "target kind %q is not supported", p.TargetKind)
	}
	return p, nil
}

// EnqueueREAAnalysis validates payload and enqueues one rea_analysis job.
func (e *Engine) EnqueueREAAnalysis(ctx context.Context, payload REAAnalysisPayload) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	p, err := validateREAAnalysisPayload(payload)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("engine: encode rea_analysis job payload: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	id, err := e.Queue.Enqueue(ctx, JobKindREAAnalysis, raw, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue rea_analysis job: %w", err)
	}
	return id, nil
}

func (e *Engine) reaEvidenceStore() *evidence.Store {
	if e == nil {
		return nil
	}
	if e.EvidenceStore != nil {
		return e.EvidenceStore
	}
	return e.Evidence
}

func (e *Engine) reaOperatorRedactors() []*vault.Redactor {
	if e == nil {
		return nil
	}
	out := make([]*vault.Redactor, 0, 4)
	seen := map[*vault.Redactor]struct{}{}
	add := func(r *vault.Redactor) {
		if r == nil {
			return
		}
		if _, ok := seen[r]; ok {
			return
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	add(e.effectiveRedactor())
	add(e.Redactor)
	if e.Vault != nil {
		add(e.Vault.Redactor)
	}
	if e.LabService != nil {
		add(e.LabService.Redactor)
	}
	return out
}

type reaRequestParams struct {
	ScopeRef       string `json:"scope_ref"`
	ApprovalID     string `json:"approval_id"`
	FindingID      string `json:"finding_id"`
	RunID          string `json:"run_id"`
	NodeID         string `json:"node_id"`
	Command        string `json:"command"`
	MaxBytes       int64  `json:"max_bytes"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

func parseREAAnalysisRequestParams(raw string) reaRequestParams {
	var p reaRequestParams
	if strings.TrimSpace(raw) == "" {
		return p
	}
	_ = json.Unmarshal([]byte(raw), &p)
	return p
}

func reaCommandForTargetKind(kind string) string {
	switch domain.AppTargetKind(kind) {
	case domain.AppTargetMobileAndroid:
		return "inspect-android-package"
	case domain.AppTargetDesktopElectron:
		return "analyze-javascript-application"
	default:
		return "inspect-artifact"
	}
}

func reaWorkArtifactPath(filename string) (string, error) {
	name := strings.TrimSpace(filename)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return "", platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact filename is not a safe mount name")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact filename contains control characters")
		}
	}
	cleaned := path.Join(reaadapter.ArtifactMountPath, name)
	if cleaned == reaadapter.ArtifactMountPath || !strings.HasPrefix(cleaned, reaadapter.ArtifactMountPath+"/") {
		return "", platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact path escapes %s", reaadapter.ArtifactMountPath)
	}
	return cleaned, nil
}

func buildREAAnalysisRequest(analysis *domain.REAAnalysis, payload REAAnalysisPayload, params reaRequestParams, artifactPath, artifactSourcePath string) reaadapter.Request {
	command := strings.TrimSpace(params.Command)
	if command == "" {
		command = reaCommandForTargetKind(payload.TargetKind)
	}
	maxBytes := params.MaxBytes
	if maxBytes <= 0 || maxBytes > reaadapter.MaxEvidenceBytes {
		maxBytes = reaadapter.MaxEvidenceBytes
	}
	timeout := reaadapter.DefaultTimeout
	if params.TimeoutSeconds > 0 {
		timeout = time.Duration(params.TimeoutSeconds) * time.Second
		if timeout > reaadapter.MaxTimeout {
			timeout = reaadapter.MaxTimeout
		}
	}
	return reaadapter.Request{
		AnalysisID:         analysis.ID,
		ArtifactPath:       artifactPath,
		TargetKind:         payload.TargetKind,
		Command:            command,
		MaxBytes:           maxBytes,
		Timeout:            timeout,
		EngagementID:       analysis.EngagementID,
		ArtifactSourcePath: artifactSourcePath,
	}
}

func (e *Engine) resolveREAProvider(ctx context.Context, payload REAAnalysisPayload, analysis *domain.REAAnalysis) (*domain.REAProvider, error) {
	id := strings.TrimSpace(payload.ProviderID)
	if id == "" {
		id = strings.TrimSpace(analysis.ProviderID)
	}
	if id != "" {
		p, err := e.Store.GetREAProvider(ctx, id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, platform.Errorf(platform.CodeREAProviderUnavailable, "REA provider %q is not registered", id)
			}
			return nil, err
		}
		if err := validateREAProviderUsable(p); err != nil {
			return nil, err
		}
		return p, nil
	}
	providersList, err := e.Store.ListREAProviders(ctx)
	if err != nil {
		return nil, err
	}
	for i := range providersList {
		p := providersList[i]
		if p.Status != domain.REAProviderVerified && p.Status != domain.REAProviderAvailable {
			continue
		}
		if err := validateREAProviderUsable(&p); err != nil {
			return nil, err
		}
		return &p, nil
	}
	return nil, platform.NewError(platform.CodeREAProviderUnavailable, "no verified REA provider is configured")
}

func validateREAProviderUsable(p *domain.REAProvider) error {
	if p == nil {
		return platform.NewError(platform.CodeREAProviderUnavailable, "REA provider is not configured")
	}
	switch p.Status {
	case domain.REAProviderDisabled, domain.REAProviderUnavailable, domain.REAProviderSkipped:
		return platform.Errorf(platform.CodeREAProviderUnavailable, "REA provider %q is %s", p.ID, p.Status)
	case domain.REAProviderLicenseGated:
		return platform.Errorf(platform.CodeProviderLicenseUnverified, "REA provider %q is license gated without acknowledgement", p.ID)
	}
	if err := reaadapter.ValidatePins(reaadapter.Pins{
		Version:      p.Version,
		NPMIntegrity: p.NPMIntegrity,
		NodeVersion:  p.NodeVersion,
		ImageRef:     p.ImageRef,
		ImageDigest:  p.ImageDigest,
	}); err != nil {
		return err
	}
	if p.Status != domain.REAProviderVerified && p.Status != domain.REAProviderAvailable {
		return platform.Errorf(platform.CodeREAProviderUnavailable, "REA provider %q status %s is not verified/available", p.ID, p.Status)
	}
	return nil
}

func (e *Engine) requireREACapabilityAvailable(ctx context.Context) error {
	if e == nil || e.Store == nil {
		return nil
	}
	capability, ok, err := e.Store.Capability(ctx, platform.CapREAProvider)
	if err != nil {
		return platform.Wrap(platform.CodeCapabilityProbeFailed, err, "resolve REA capability")
	}
	if !ok || capability.Status == platform.CapabilityAvailable {
		return nil
	}
	return platform.CapabilityUnavailableError(platform.CapREAProvider, capability.Status, capability.Reason)
}

func validateREACaptureBindingValue(field, value string, max int, required bool) (string, error) {
	if value == "" {
		if required {
			return "", platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "target evidence requires %s binding", field)
		}
		return "", nil
	}
	if strings.TrimSpace(value) != value || len(value) > max || !utf8.ValidString(value) || strings.Contains(value, "*") {
		return "", platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "target evidence %s binding is invalid", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return "", platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "target evidence %s binding contains a control character", field)
		}
	}
	return value, nil
}

// reaCaptureBindings validates explicit scope_ref/approval_id/finding_id
// bindings from the analysis request. Synthetic fallbacks are never allowed:
// missing or malformed bindings fail closed with target_evidence_scope_denied.
func (e *Engine) reaCaptureBindings(ctx context.Context, analysis *domain.REAAnalysis, payload REAAnalysisPayload, params reaRequestParams) (scopeRef, approvalID, findingID string, err error) {
	_ = ctx
	_ = analysis
	_ = payload
	scopeRef, err = validateREACaptureBindingValue("scope_ref", params.ScopeRef, 256, true)
	if err != nil {
		return "", "", "", err
	}
	approvalID, err = validateREACaptureBindingValue("approval_id", params.ApprovalID, 256, true)
	if err != nil {
		return "", "", "", err
	}
	findingID, err = validateREACaptureBindingValue("finding_id", params.FindingID, 128, false)
	if err != nil {
		return "", "", "", err
	}
	return scopeRef, approvalID, findingID, nil
}

func (e *Engine) appendREAAnalysisEvent(ctx context.Context, payload REAAnalysisPayload, kind string, body map[string]any) error {
	var runID *string
	if strings.TrimSpace(payload.RunID) != "" {
		id := strings.TrimSpace(payload.RunID)
		runID = &id
	}
	return e.appendEvent(ctx, runID, strings.TrimSpace(payload.NodeID), kind, domain.EventActorSystem, agents.RoleREAAnalyst, body)
}

func reaPersistenceContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent != nil && parent.Err() == nil {
		return parent, func() {}
	}
	base := context.Background()
	if parent != nil {
		base = context.WithoutCancel(parent)
	}
	return context.WithTimeout(base, 5*time.Second)
}

func reaSafeErrorText(red *vault.Redactor, text string, maxBytes int) string {
	if red == nil {
		red = vault.NewRedactor()
	}
	text = strings.ToValidUTF8(text, " ")
	var b strings.Builder
	for _, r := range text {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			// Drop controls.
		default:
			b.WriteRune(r)
		}
	}
	redacted := redactREAProofShapes(red, b.String())
	redacted = strings.TrimSpace(redacted)
	if maxBytes <= 0 {
		return redacted
	}
	return truncateREAUTF8(redacted, maxBytes)
}

func truncateREAUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...[truncated]"
}

func (e *Engine) failREAAnalysisWithError(parent context.Context, analysis *domain.REAAnalysis, payload REAAnalysisPayload, cause error) error {
	code := platform.Code(cause)
	if code == "" {
		code = reaAnalysisErrorFallback
	}
	red := e.effectiveRedactor()
	detail := ""
	if cause != nil {
		detail = reaSafeErrorText(red, cause.Error(), reaAnalysisMaxEventDetail)
	}
	if detail == "" {
		detail = code
	}
	persistCtx, cancel := reaPersistenceContext(parent)
	defer cancel()
	e.clearREAJobOutputs(persistCtx, analysis.ID)
	_ = e.Store.UpdateREAAnalysisStatus(persistCtx, analysis.ID, domain.REAAnalysisFailed, code, detail)
	_ = e.appendREAAnalysisEvent(persistCtx, payload, "rea_analysis_failed", map[string]any{
		"engagement_id": payload.EngagementID,
		"analysis_id":   analysis.ID,
		"artifact_id":   analysis.ArtifactID,
		"provider_id":   analysis.ProviderID,
		"target_kind":   string(analysis.TargetKind),
		"status":        string(domain.REAAnalysisFailed),
		"error_code":    code,
	})
	return platform.Errorf(code, "%s", detail)
}

func (e *Engine) cancelREAAnalysis(parent context.Context, analysis *domain.REAAnalysis, payload REAAnalysisPayload, cause error) error {
	if cause == nil {
		cause = context.Canceled
	}
	persistCtx, cancel := reaPersistenceContext(parent)
	defer cancel()
	e.clearREAJobOutputs(persistCtx, analysis.ID)
	_ = e.Store.UpdateREAAnalysisStatus(persistCtx, analysis.ID, domain.REAAnalysisFailed, reaAnalysisCanceledCode, "analysis canceled")
	_ = e.appendREAAnalysisEvent(persistCtx, payload, "rea_analysis_failed", map[string]any{
		"engagement_id": payload.EngagementID,
		"analysis_id":   analysis.ID,
		"artifact_id":   analysis.ArtifactID,
		"provider_id":   analysis.ProviderID,
		"target_kind":   string(analysis.TargetKind),
		"status":        string(domain.REAAnalysisFailed),
		"error_code":    reaAnalysisCanceledCode,
	})
	return cause
}

type reaJobCheckpoint struct {
	Version              int      `json:"version"`
	Stage                string   `json:"stage"` // capturing|ready
	CapturedEvidenceIDs  []string `json:"captured_evidence_ids,omitempty"`
	EvidenceArtifactID   string   `json:"evidence_artifact_id,omitempty"`
	CoverageItemIDs      []string `json:"coverage_item_ids,omitempty"`
	FinalProviderID      string   `json:"final_provider_id,omitempty"`
	FinalEvidenceIDs     []string `json:"final_evidence_ids,omitempty"`
	FinalLimitations     []string `json:"final_limitations,omitempty"`
	FinalCoverageJSON    string   `json:"final_coverage_json,omitempty"`
	FinalFactCount       int      `json:"final_fact_count,omitempty"`
	FinalHypothesisCount int      `json:"final_hypothesis_count,omitempty"`
	FinalCapturedCount   int      `json:"final_captured_count,omitempty"`
}

type reaJobRollback struct {
	e           *Engine
	analysisID  string
	evidenceIDs []string
	coverageIDs []string
	artifactID  string
}

func (r *reaJobRollback) rollback(parent context.Context) {
	if r == nil || r.e == nil {
		return
	}
	ctx, cancel := reaPersistenceContext(parent)
	defer cancel()
	// Clear this analysis's own checkpoint/coverage JSON before removing the
	// transient summary artifact. The checkpoint records EvidenceArtifactID
	// and is an artifact-bearing JSON registry row; clearing it first avoids
	// self-blocking the rollback while retention still preserves real refs.
	if r.analysisID != "" {
		r.e.clearREAJobOutputs(ctx, r.analysisID)
	}
	if r.artifactID != "" && r.e.Artifacts != nil {
		_, _ = r.e.Artifacts.DeleteIfUnreferenced(ctx, r.artifactID)
	}
	for i := len(r.coverageIDs) - 1; i >= 0; i-- {
		_ = r.e.Store.DeleteCampaignCoverageItem(ctx, r.coverageIDs[i])
	}
	if evStore := r.e.reaEvidenceStore(); evStore != nil {
		for i := len(r.evidenceIDs) - 1; i >= 0; i-- {
			_ = evStore.DeleteCapture(ctx, r.evidenceIDs[i])
		}
	}
}

func (r *reaJobRollback) saveCheckpoint(ctx context.Context, analysis *domain.REAAnalysis, stage string) error {
	cp := reaJobCheckpoint{
		Version:             1,
		Stage:               stage,
		CapturedEvidenceIDs: append([]string(nil), r.evidenceIDs...),
		EvidenceArtifactID:  r.artifactID,
		CoverageItemIDs:     append([]string(nil), r.coverageIDs...),
	}
	return r.e.saveREACheckpoint(ctx, analysis, cp)
}

func (e *Engine) saveREACheckpoint(ctx context.Context, analysis *domain.REAAnalysis, cp reaJobCheckpoint) error {
	raw, err := json.Marshal(map[string]any{"rea_job_checkpoint": cp})
	if err != nil {
		return err
	}
	current, err := e.Store.GetREAAnalysis(ctx, analysis.ID)
	if err != nil {
		return err
	}
	if current.Status != domain.REAAnalysisRunning {
		return fmt.Errorf("engine: cannot checkpoint rea analysis %q in status %s", analysis.ID, current.Status)
	}
	current.CoverageJSON = string(raw)
	if err := e.Store.UpdateREAAnalysis(ctx, *current); err != nil {
		return err
	}
	analysis.CoverageJSON = string(raw)
	return nil
}

func parseREACheckpoint(raw string) (reaJobCheckpoint, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return reaJobCheckpoint{}, false
	}
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &wrapper); err != nil {
		return reaJobCheckpoint{}, false
	}
	nested, ok := wrapper["rea_job_checkpoint"]
	if !ok {
		return reaJobCheckpoint{}, false
	}
	var cp reaJobCheckpoint
	if err := json.Unmarshal(nested, &cp); err != nil {
		return reaJobCheckpoint{}, false
	}
	if cp.Version != 1 || (cp.Stage != "capturing" && cp.Stage != "ready") {
		return reaJobCheckpoint{}, false
	}
	return cp, true
}

func (e *Engine) clearREAJobOutputs(ctx context.Context, analysisID string) {
	if e == nil || e.Store == nil {
		return
	}
	current, err := e.Store.GetREAAnalysis(ctx, analysisID)
	if err != nil || current == nil {
		return
	}
	if current.Status != domain.REAAnalysisRunning && current.Status != domain.REAAnalysisQueued {
		return
	}
	current.CoverageJSON = "{}"
	current.EvidenceIDs = []string{}
	current.EvidenceArtifactID = ""
	current.Limitations = []string{}
	_ = e.Store.UpdateREAAnalysis(ctx, *current)
}

func (e *Engine) finishREAJobCheckpoint(ctx context.Context, analysis *domain.REAAnalysis, payload REAAnalysisPayload, cp reaJobCheckpoint) error {
	if strings.TrimSpace(cp.FinalCoverageJSON) == "" || !json.Valid([]byte(cp.FinalCoverageJSON)) {
		return platform.NewError(platform.CodeTargetEvidenceRedactionFailed, "rea analysis checkpoint has no valid final coverage summary")
	}
	updated := *analysis
	updated.Status = domain.REAAnalysisCompleted
	updated.ProviderID = cp.FinalProviderID
	updated.EvidenceArtifactID = cp.EvidenceArtifactID
	updated.EvidenceIDs = append([]string(nil), cp.FinalEvidenceIDs...)
	updated.Limitations = append([]string(nil), cp.FinalLimitations...)
	updated.CoverageJSON = cp.FinalCoverageJSON
	updated.ErrorCode = ""
	updated.ErrorDetail = ""
	if err := e.Store.UpdateREAAnalysis(ctx, updated); err != nil {
		if ctx.Err() != nil {
			return e.cancelREAAnalysis(ctx, analysis, payload, ctx.Err())
		}
		return e.failREAAnalysisWithError(ctx, analysis, payload, err)
	}
	return e.appendREAAnalysisEvent(ctx, payload, "rea_analysis_completed", map[string]any{
		"engagement_id":           analysis.EngagementID,
		"analysis_id":             analysis.ID,
		"artifact_id":             analysis.ArtifactID,
		"provider_id":             cp.FinalProviderID,
		"target_kind":             string(analysis.TargetKind),
		"status":                  string(domain.REAAnalysisCompleted),
		"fact_count":              cp.FinalFactCount,
		"limitation_count":        len(cp.FinalLimitations),
		"evidence_count":          len(cp.FinalEvidenceIDs),
		"captured_evidence_count": cp.FinalCapturedCount,
		"hypothesis_count":        cp.FinalHypothesisCount,
	})
}

func (e *Engine) handleREAAnalysis(ctx context.Context, payload REAAnalysisPayload) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p, err := validateREAAnalysisPayload(payload)
	if err != nil {
		return err
	}
	analysis, err := e.Store.GetREAAnalysis(ctx, p.AnalysisID)
	if err != nil {
		return fmt.Errorf("engine: load rea analysis %q: %w", p.AnalysisID, err)
	}
	if analysis.EngagementID != p.EngagementID {
		return platform.Errorf(platform.CodeScopeDenied, "rea analysis %q does not belong to engagement %q", analysis.ID, p.EngagementID)
	}
	if analysis.ArtifactID != p.ArtifactID {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "rea analysis %q artifact %q does not match payload artifact %q", analysis.ID, analysis.ArtifactID, p.ArtifactID)
	}
	if analysis.TargetKind != domain.AppTargetKind(p.TargetKind) {
		return platform.Errorf(platform.CodeUnsupportedTargetKind, "rea analysis %q target kind %s does not match payload %s", analysis.ID, analysis.TargetKind, p.TargetKind)
	}
	if _, err := e.Store.GetEngagement(ctx, p.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeScopeDenied, "engagement %q does not exist", p.EngagementID)
		}
		return err
	}

	params := parseREAAnalysisRequestParams(analysis.RequestJSON)
	if p.RunID == "" && params.RunID != "" {
		if strings.TrimSpace(params.RunID) != params.RunID {
			return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "run_id binding is malformed")
		}
		v, idErr := normalizeREAPayloadID("run_id", params.RunID, false)
		if idErr != nil {
			return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "run_id binding is malformed")
		}
		p.RunID = v
	}
	if p.NodeID == "" && params.NodeID != "" {
		if strings.TrimSpace(params.NodeID) != params.NodeID {
			return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "node_id binding is malformed")
		}
		v, idErr := normalizeREAPayloadID("node_id", params.NodeID, false)
		if idErr != nil {
			return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "node_id binding is malformed")
		}
		p.NodeID = v
	}

	switch analysis.Status {
	case domain.REAAnalysisCompleted:
		// Idempotent by analysis ID: terminal completed analyses do not rerun.
		return nil
	case domain.REAAnalysisFailed, domain.REAAnalysisSkipped:
		code := strings.TrimSpace(analysis.ErrorCode)
		if code == "" {
			code = reaAnalysisErrorFallback
		}
		return platform.Errorf(code, "rea analysis %q is already terminal (%s)", analysis.ID, analysis.Status)
	case domain.REAAnalysisQueued:
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := e.Store.UpdateREAAnalysisStatus(ctx, analysis.ID, domain.REAAnalysisRunning, "", ""); err != nil {
			return fmt.Errorf("engine: start rea analysis %q: %w", analysis.ID, err)
		}
		analysis.Status = domain.REAAnalysisRunning
	case domain.REAAnalysisRunning:
		// Idempotent retry by analysis ID: a ready checkpoint is finalized
		// without rerunning the adapter, and stale capturing checkpoints are
		// rolled back before retrying so no evidence/artifact/coverage rows
		// are duplicated.
		if cp, ok := parseREACheckpoint(analysis.CoverageJSON); ok {
			if cp.Stage == "ready" {
				return e.finishREAJobCheckpoint(ctx, analysis, p, cp)
			}
			stale := &reaJobRollback{e: e, analysisID: analysis.ID, evidenceIDs: cp.CapturedEvidenceIDs, coverageIDs: cp.CoverageItemIDs, artifactID: cp.EvidenceArtifactID}
			stale.rollback(ctx)
			e.clearREAJobOutputs(ctx, analysis.ID)
			analysis.CoverageJSON = "{}"
			analysis.EvidenceIDs = []string{}
			analysis.EvidenceArtifactID = ""
			analysis.Limitations = []string{}
		} else if strings.TrimSpace(analysis.CoverageJSON) != "" && analysis.CoverageJSON != "{}" {
			e.clearREAJobOutputs(ctx, analysis.ID)
			analysis.CoverageJSON = "{}"
			analysis.EvidenceIDs = []string{}
			analysis.EvidenceArtifactID = ""
			analysis.Limitations = []string{}
		}
	default:
		return fmt.Errorf("engine: rea analysis %q has invalid status %q", analysis.ID, analysis.Status)
	}

	rb := &reaJobRollback{e: e, analysisID: analysis.ID}
	fail := func(cause error) error {
		rb.rollback(ctx)
		return e.failREAAnalysisWithError(ctx, analysis, p, cause)
	}
	cancel := func(cause error) error {
		rb.rollback(ctx)
		return e.cancelREAAnalysis(ctx, analysis, p, cause)
	}
	if err := e.appendREAAnalysisEvent(ctx, p, "rea_analysis_started", map[string]any{
		"engagement_id": p.EngagementID,
		"analysis_id":   analysis.ID,
		"artifact_id":   analysis.ArtifactID,
		"provider_id":   analysis.ProviderID,
		"target_kind":   string(analysis.TargetKind),
		"run_id":        p.RunID,
		"node_id":       p.NodeID,
	}); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return cancel(err)
	}

	app, err := e.Store.GetAppArtifact(ctx, p.ArtifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fail(platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q does not exist", p.ArtifactID))
		}
		return fail(err)
	}
	if app.EngagementID != p.EngagementID {
		return fail(platform.Errorf(platform.CodeScopeDenied, "app artifact %q belongs to another engagement", app.ID))
	}
	if app.TargetKind != domain.AppTargetKind(p.TargetKind) {
		return fail(platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q target kind %s does not match %s", app.ID, app.TargetKind, p.TargetKind))
	}
	if app.Status != domain.AppArtifactValidated {
		return fail(platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q status %s is not validated", app.ID, app.Status))
	}
	backing, err := e.Store.GetArtifact(ctx, app.ArtifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fail(platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q backing artifact does not exist", app.ID))
		}
		return fail(err)
	}
	if backing.SHA256 != app.SHA256 || backing.Size != app.SizeBytes {
		return fail(platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q hash or size does not match backing artifact", app.ID))
	}
	artifactPath, err := reaWorkArtifactPath(app.Filename)
	if err != nil {
		return fail(err)
	}

	provider, err := e.resolveREAProvider(ctx, p, analysis)
	if err != nil {
		return fail(err)
	}
	if err := e.requireREACapabilityAvailable(ctx); err != nil {
		return fail(err)
	}
	if e.REAAnalyzer == nil {
		return fail(platform.NewError(platform.CodeREAProviderUnavailable, "REA adapter is not configured"))
	}
	analysis.ProviderID = provider.ID

	req := buildREAAnalysisRequest(analysis, p, params, artifactPath, backing.Path)
	if _, err := reaadapter.NewCLIAdapter(nil).Argv(req); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return cancel(err)
	}
	result, err := e.REAAnalyzer.Analyze(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return cancel(ctx.Err())
		}
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return cancel(err)
	}

	var limitations []string
	limitations = append(limitations, result.Limitations...)
	if int64(len(result.EvidenceJSON)) > reaadapter.MaxEvidenceBytes {
		return fail(platform.Errorf(platform.CodeREAEvidenceTooLarge, "REA evidence exceeds %d byte limit", reaadapter.MaxEvidenceBytes))
	}
	facts := result.Facts
	if len(facts) > reaadapter.MaxEvidenceFacts {
		facts = facts[:reaadapter.MaxEvidenceFacts]
		limitations = append(limitations, fmt.Sprintf("evidence truncated to %d facts", reaadapter.MaxEvidenceFacts))
	}

	candidates, err := extractREAProofCandidates(reaadapter.Result{
		Version:      result.Version,
		EvidenceJSON: result.EvidenceJSON,
		Facts:        facts,
		Limitations:  result.Limitations,
		Redactions:   result.Redactions,
		EvidenceIDs:  result.EvidenceIDs,
		RawProofs:    result.RawProofs,
	}, e.reaOperatorRedactors())
	if err != nil {
		return fail(err)
	}

	capturedIDs := make([]string, 0, len(candidates))
	if len(candidates) > 0 {
		evStore := e.reaEvidenceStore()
		if evStore == nil {
			return fail(platform.NewError(platform.CodeTargetEvidenceRedactionFailed, "evidence store is not configured"))
		}
		scopeRef, approvalID, findingID, bindErr := e.reaCaptureBindings(ctx, analysis, p, params)
		if bindErr != nil {
			return fail(bindErr)
		}
		var totalBytes int64
		for _, candidate := range candidates {
			size := int64(len(candidate.Raw))
			if size > reaadapter.MaxEvidenceBytes {
				return fail(platform.Errorf(platform.CodeREAEvidenceTooLarge, "target proof candidate exceeds %d byte limit", reaadapter.MaxEvidenceBytes))
			}
			totalBytes += size
			if totalBytes > reaadapter.MaxEvidenceBytes {
				return fail(platform.Errorf(platform.CodeREAEvidenceTooLarge, "target proof evidence exceeds %d byte limit", reaadapter.MaxEvidenceBytes))
			}
		}
		binder := &evidence.ScopeCaptureBinder{Store: e.Store, Now: e.now}
		template := evidence.Capture{
			EngagementID:  analysis.EngagementID,
			RunID:         p.RunID,
			NodeID:        p.NodeID,
			FindingID:     findingID,
			ArtifactID:    app.ID,
			CaptureSource: reaAnalysisCaptureSource,
			ScopeRef:      scopeRef,
			ApprovalID:    approvalID,
			Class:         candidates[0].Class,
			Kind:          candidates[0].Kind,
			Encoding:      "raw",
			Raw:           candidates[0].Raw,
		}
		if bindErr := binder.ValidateCaptureBinding(ctx, template); bindErr != nil {
			return fail(bindErr)
		}
		for _, candidate := range candidates {
			if err := ctx.Err(); err != nil {
				return cancel(err)
			}
			ev, capErr := evStore.Capture(ctx, evidence.Capture{
				EngagementID:  analysis.EngagementID,
				RunID:         p.RunID,
				NodeID:        p.NodeID,
				FindingID:     findingID,
				ArtifactID:    app.ID,
				CaptureSource: reaAnalysisCaptureSource,
				ScopeRef:      scopeRef,
				ApprovalID:    approvalID,
				Class:         candidate.Class,
				Kind:          candidate.Kind,
				Encoding:      "raw",
				Raw:           candidate.Raw,
			})
			if capErr != nil {
				if ctx.Err() != nil {
					return cancel(ctx.Err())
				}
				return fail(capErr)
			}
			capturedIDs = append(capturedIDs, ev.ID)
			rb.evidenceIDs = append(rb.evidenceIDs, ev.ID)
			if cpErr := rb.saveCheckpoint(ctx, analysis, "capturing"); cpErr != nil {
				if ctx.Err() != nil {
					return cancel(ctx.Err())
				}
				return fail(cpErr)
			}
			if evErr := e.appendREAAnalysisEvent(ctx, p, "target_evidence_captured", map[string]any{
				"engagement_id":     analysis.EngagementID,
				"analysis_id":       analysis.ID,
				"evidence_id":       ev.ID,
				"secret_class":      string(ev.SecretClass),
				"kind":              string(ev.Kind),
				"size_bytes":        ev.SizeBytes,
				"plaintext_sha256":  ev.PlaintextSHA256,
				"ciphertext_sha256": ev.CiphertextSHA256,
				"custody_status":    string(ev.Custody),
				"run_id":            ev.RunID,
				"node_id":           ev.NodeID,
			}); evErr != nil {
				return fail(evErr)
			}
		}
	}

	red := e.effectiveRedactor()
	evidenceIDs := mergeREAEvidenceIDs(result.EvidenceIDs, capturedIDs, red, &limitations)
	if err := ctx.Err(); err != nil {
		return cancel(err)
	}
	evidenceArtifactID := ""
	if len(result.EvidenceJSON) > 0 {
		if e.Artifacts != nil {
			sanitized, sanErr := sanitizeREAEvidenceJSON(result.EvidenceJSON, candidates, red)
			if sanErr != nil {
				return fail(sanErr)
			}
			rec, putErr := e.Artifacts.Put(ctx, p.RunID, "rea_analysis:"+analysis.ID, domain.ArtifactUntrusted, "application/json", sanitized)
			if putErr != nil {
				return fail(putErr)
			}
			evidenceArtifactID = rec.ID
			rb.artifactID = rec.ID
			if cpErr := rb.saveCheckpoint(ctx, analysis, "capturing"); cpErr != nil {
				return fail(cpErr)
			}
		} else {
			limitations = append(limitations, "evidence summary artifact store unavailable; summary not persisted")
		}
	}
	limitations = sanitizeREALimitations(limitations, red, candidates)
	storedFacts, factsTruncated := buildREAStoredFacts(facts, candidates, red)
	if factsTruncated {
		limitations = append(limitations, fmt.Sprintf("analysis coverage facts truncated to %d entries", reaAnalysisMaxStoredFacts))
		limitations = sanitizeREALimitations(limitations, red, candidates)
	}

	if err := ctx.Err(); err != nil {
		return cancel(err)
	}
	hypotheses, createdCoverageIDs, err := e.createREACoverageHypotheses(ctx, analysis, p, facts, evidenceIDs, len(result.Facts), len(limitations))
	rb.coverageIDs = append(rb.coverageIDs, createdCoverageIDs...)
	if err != nil {
		return fail(err)
	}
	if cpErr := rb.saveCheckpoint(ctx, analysis, "capturing"); cpErr != nil {
		return fail(cpErr)
	}
	coverageJSON, err := marshalREACoverageJSON(&reaAnalysisCoverage{
		AnalysisID:      analysis.ID,
		ArtifactID:      analysis.ArtifactID,
		ProviderID:      provider.ID,
		TargetKind:      string(analysis.TargetKind),
		Status:          string(domain.REAAnalysisCompleted),
		FactCount:       len(result.Facts),
		Facts:           storedFacts,
		FactsTruncated:  factsTruncated,
		HypothesisCount: len(hypotheses),
		Hypotheses:      hypotheses,
		EvidenceIDs:     evidenceIDs,
		LimitationCount: len(limitations),
	})
	if err != nil {
		return fail(err)
	}

	// Persist a ready checkpoint before the terminal status update so a crash
	// between these writes resumes completion without rerunning the adapter or
	// duplicating evidence/artifacts/coverage.
	ready := reaJobCheckpoint{
		Version:              1,
		Stage:                "ready",
		CapturedEvidenceIDs:  append([]string(nil), rb.evidenceIDs...),
		EvidenceArtifactID:   evidenceArtifactID,
		CoverageItemIDs:      append([]string(nil), rb.coverageIDs...),
		FinalProviderID:      provider.ID,
		FinalEvidenceIDs:     append([]string(nil), evidenceIDs...),
		FinalLimitations:     append([]string(nil), limitations...),
		FinalCoverageJSON:    coverageJSON,
		FinalFactCount:       len(result.Facts),
		FinalHypothesisCount: len(hypotheses),
		FinalCapturedCount:   len(capturedIDs),
	}
	if cpErr := e.saveREACheckpoint(ctx, analysis, ready); cpErr != nil {
		if ctx.Err() != nil {
			return cancel(ctx.Err())
		}
		return fail(cpErr)
	}
	updated := *analysis
	updated.Status = domain.REAAnalysisCompleted
	updated.ProviderID = provider.ID
	updated.EvidenceArtifactID = evidenceArtifactID
	updated.EvidenceIDs = evidenceIDs
	updated.Limitations = limitations
	updated.CoverageJSON = coverageJSON
	updated.ErrorCode = ""
	updated.ErrorDetail = ""
	if err := e.Store.UpdateREAAnalysis(ctx, updated); err != nil {
		if ctx.Err() != nil {
			return cancel(ctx.Err())
		}
		return fail(err)
	}
	if err := e.appendREAAnalysisEvent(ctx, p, "rea_analysis_completed", map[string]any{
		"engagement_id":           analysis.EngagementID,
		"analysis_id":             analysis.ID,
		"artifact_id":             analysis.ArtifactID,
		"provider_id":             provider.ID,
		"target_kind":             string(analysis.TargetKind),
		"status":                  string(domain.REAAnalysisCompleted),
		"fact_count":              len(result.Facts),
		"limitation_count":        len(limitations),
		"evidence_count":          len(evidenceIDs),
		"captured_evidence_count": len(capturedIDs),
		"hypothesis_count":        len(hypotheses),
	}); err != nil {
		return err
	}
	return nil
}

// --- Bounded proof extraction and capture helpers ---

var (
	reaPEMPrivateKeyRE       = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reaJWTRE                 = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`)
	reaBearerRE              = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	reaBasicAuthRE           = regexp.MustCompile(`(?i)\bbasic\s+[A-Za-z0-9+/=]{8,}`)
	reaAWSKeyRE              = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	reaFlagRE                = regexp.MustCompile(`(?i)(?:flag|ctf)\{[^}\r\n]{1,512}\}`)
	reaSensitiveAssignmentRE = regexp.MustCompile(`(?i)["']?(?:authorization|passcode|masterkey|keymaterial|signingkey|privatekey|password|passwd|pwd|secret|token|api[_-]?key|credential)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)`)
)

func redactREAProofShapes(red *vault.Redactor, text string) string {
	if red == nil {
		red = vault.NewRedactor()
	}
	text = red.RedactString(text)
	for _, re := range []*regexp.Regexp{
		reaPEMPrivateKeyRE, reaJWTRE, reaBearerRE, reaBasicAuthRE,
		reaAWSKeyRE, reaFlagRE, reaSensitiveAssignmentRE,
	} {
		text = re.ReplaceAllString(text, "[REDACTED]")
	}
	return text
}

type reaProofCandidate struct {
	Raw    []byte
	Kind   domain.EvidenceKind
	Class  domain.SecretClass
	Source string
}

func reaNorm(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isREARedactedPlaceholder(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return true
	}
	lower := strings.ToLower(t)
	switch lower {
	case "[redacted]", "[masked]", "redacted", "masked", "[redacted:target_evidence]", "***", "****":
		return true
	}
	return strings.HasPrefix(lower, "[redacted") || strings.HasPrefix(lower, "[masked")
}

func explicitREAClass(kind, key string) (domain.SecretClass, bool) {
	for _, raw := range []string{kind, key} {
		n := reaNorm(raw)
		switch {
		case n == "operator" || strings.Contains(n, "operatorsecret") || strings.Contains(n, "secretclassoperator"):
			return domain.SecretClassOperator, true
		case n == "labseed" || strings.Contains(n, "labseed") || strings.Contains(n, "secretclasslabseed"):
			return domain.SecretClassLabSeed, true
		case strings.Contains(n, "targetevidence") || strings.Contains(n, "secretclasstargetevidence"):
			return domain.SecretClassTargetEvidence, true
		}
	}
	return "", false
}

func reaJSONExplicitClass(m map[string]any) (domain.SecretClass, bool) {
	for _, key := range []string{"secret_class", "secretClass", "class", "classification"} {
		raw, ok := m[key].(string)
		if !ok {
			continue
		}
		switch reaNorm(raw) {
		case "operator", "secretclassoperator":
			return domain.SecretClassOperator, true
		case "labseed", "secretclasslabseed":
			return domain.SecretClassLabSeed, true
		case "targetevidence", "secretclasstargetevidence":
			return domain.SecretClassTargetEvidence, true
		}
	}
	return "", false
}

func classifyREAProofKind(kindHint, hint, raw string) (domain.EvidenceKind, bool) {
	kindNorm := reaNorm(kindHint)
	if kind, ok := classifyREAProofHintNorm(kindNorm); ok {
		return kind, true
	}
	hintNorm := reaNorm(hint)
	if hintNorm != "" {
		if kind, ok := classifyREAProofHintNorm(hintNorm); ok {
			return kind, true
		}
		if kindNorm != "" {
			if kind, ok := classifyREAProofHintNorm(kindNorm + hintNorm); ok {
				return kind, true
			}
		}
	}
	return reaShapeProofKind(raw)
}

func classifyREAProofHintNorm(hintNorm string) (domain.EvidenceKind, bool) {
	if hintNorm == "" || strings.Contains(hintNorm, "publickey") || strings.Contains(hintNorm, "public_key") {
		return "", false
	}
	switch {
	case strings.Contains(hintNorm, "privatekey"), strings.Contains(hintNorm, "signingkey"),
		strings.Contains(hintNorm, "masterkey"), strings.Contains(hintNorm, "keymaterial"),
		strings.Contains(hintNorm, "pemprivate"), strings.Contains(hintNorm, "privatepem"), hintNorm == "pem":
		return domain.EvidenceKindPrivateKey, true
	case strings.Contains(hintNorm, "seedphrase"), strings.Contains(hintNorm, "mnemonic"),
		strings.Contains(hintNorm, "recoveryphrase"), strings.Contains(hintNorm, "seed"):
		return domain.EvidenceKindSeedPhrase, true
	case strings.Contains(hintNorm, "keystore"), strings.Contains(hintNorm, "p12"),
		strings.Contains(hintNorm, "pfx"), strings.Contains(hintNorm, "jks"):
		return domain.EvidenceKindKeystore, true
	case strings.Contains(hintNorm, "flag"):
		return domain.EvidenceKindFlag, true
	case strings.Contains(hintNorm, "dbdump"), strings.Contains(hintNorm, "databasedump"),
		strings.Contains(hintNorm, "sqldump"), strings.Contains(hintNorm, "dumpdatabase"):
		return domain.EvidenceKindDBDump, true
	case strings.Contains(hintNorm, "sourcedump"), strings.Contains(hintNorm, "sourcearchive"),
		strings.Contains(hintNorm, "sourcecode"):
		return domain.EvidenceKindSourceDump, true
	case strings.Contains(hintNorm, "envdump"), strings.Contains(hintNorm, "environmentdump"),
		strings.Contains(hintNorm, "dotenv"), strings.Contains(hintNorm, "envfile"):
		return domain.EvidenceKindEnvDump, true
	case strings.Contains(hintNorm, "sessiontoken"), strings.Contains(hintNorm, "sessioncookie"),
		strings.Contains(hintNorm, "sessionid"), strings.Contains(hintNorm, "cookie"),
		strings.Contains(hintNorm, "csrftoken"), strings.Contains(hintNorm, "xsrf"):
		return domain.EvidenceKindSessionToken, true
	case strings.Contains(hintNorm, "privatemessage"), strings.Contains(hintNorm, "chatmessage"):
		return domain.EvidenceKindPrivateMessage, true
	case strings.Contains(hintNorm, "userdata"), strings.Contains(hintNorm, "pii"),
		strings.Contains(hintNorm, "userprofile"), strings.Contains(hintNorm, "accountdata"):
		return domain.EvidenceKindUserData, true
	case strings.Contains(hintNorm, "cryptobalance"), strings.Contains(hintNorm, "walletbalance"),
		strings.Contains(hintNorm, "balance"):
		return domain.EvidenceKindCryptoBalance, true
	case strings.Contains(hintNorm, "txproof"), strings.Contains(hintNorm, "transactionproof"),
		strings.Contains(hintNorm, "transactionhash"), strings.Contains(hintNorm, "txhash"):
		return domain.EvidenceKindTxProof, true
	case strings.Contains(hintNorm, "receipt"):
		return domain.EvidenceKindReceipt, true
	case strings.Contains(hintNorm, "ledgerstate"), strings.Contains(hintNorm, "ledger"):
		return domain.EvidenceKindLedgerState, true
	case strings.Contains(hintNorm, "authtoken"), strings.Contains(hintNorm, "accesstoken"),
		strings.Contains(hintNorm, "refreshtoken"), strings.Contains(hintNorm, "idtoken"),
		strings.Contains(hintNorm, "bearertoken"), strings.Contains(hintNorm, "jwt"),
		strings.Contains(hintNorm, "apikey"), strings.Contains(hintNorm, "credential"),
		strings.Contains(hintNorm, "password"), strings.Contains(hintNorm, "passwd"),
		strings.Contains(hintNorm, "passphrase"), strings.Contains(hintNorm, "secret"),
		strings.Contains(hintNorm, "accesskey"), strings.Contains(hintNorm, "clientsecret"),
		strings.Contains(hintNorm, "awssecret"), strings.Contains(hintNorm, "bearer"),
		strings.Contains(hintNorm, "authorization"), strings.Contains(hintNorm, "passcode"),
		strings.Contains(hintNorm, "session") && strings.Contains(hintNorm, "token"):
		return domain.EvidenceKindAuthToken, true
	case hintNorm == "key" || hintNorm == "apikey" || hintNorm == "token" || hintNorm == "secret" ||
		hintNorm == "credential" || hintNorm == "credentials":
		return domain.EvidenceKindAuthToken, true
	}
	return "", false
}

func reaShapeProofKind(raw string) (domain.EvidenceKind, bool) {
	switch {
	case reaPEMPrivateKeyRE.MatchString(raw):
		return domain.EvidenceKindPrivateKey, true
	case reaFlagRE.MatchString(raw):
		return domain.EvidenceKindFlag, true
	case reaJWTRE.MatchString(raw), reaBearerRE.MatchString(raw), reaBasicAuthRE.MatchString(raw), reaAWSKeyRE.MatchString(raw):
		return domain.EvidenceKindAuthToken, true
	}
	return "", false
}

func reaRawProofKind(raw string) domain.EvidenceKind {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(domain.EvidenceKindPrivateKey), "key", "pem", "privatekey":
		return domain.EvidenceKindPrivateKey
	case string(domain.EvidenceKindSeedPhrase), "seed", "mnemonic":
		return domain.EvidenceKindSeedPhrase
	case string(domain.EvidenceKindKeystore):
		return domain.EvidenceKindKeystore
	case string(domain.EvidenceKindFlag):
		return domain.EvidenceKindFlag
	case string(domain.EvidenceKindDBDump), "database", "dbdump":
		return domain.EvidenceKindDBDump
	case string(domain.EvidenceKindSourceDump):
		return domain.EvidenceKindSourceDump
	case string(domain.EvidenceKindEnvDump):
		return domain.EvidenceKindEnvDump
	case string(domain.EvidenceKindSessionToken), "session", "cookie":
		return domain.EvidenceKindSessionToken
	case string(domain.EvidenceKindAuthToken), "token", "credential", "password", "authorization", "passcode":
		return domain.EvidenceKindAuthToken
	case string(domain.EvidenceKindPrivateMessage), "message":
		return domain.EvidenceKindPrivateMessage
	case string(domain.EvidenceKindUserData):
		return domain.EvidenceKindUserData
	case string(domain.EvidenceKindCryptoBalance), "balance":
		return domain.EvidenceKindCryptoBalance
	case string(domain.EvidenceKindTxProof):
		return domain.EvidenceKindTxProof
	case string(domain.EvidenceKindReceipt):
		return domain.EvidenceKindReceipt
	case string(domain.EvidenceKindLedgerState), "ledger":
		return domain.EvidenceKindLedgerState
	default:
		if kind, ok := classifyREAProofKind("", raw, ""); ok {
			return kind
		}
		return domain.EvidenceKindOther
	}
}

func reaRawProofClass(raw string) (domain.SecretClass, bool) {
	switch reaNorm(raw) {
	case "operator", "secretclassoperator":
		return domain.SecretClassOperator, true
	case "labseed", "secretclasslabseed":
		return domain.SecretClassLabSeed, true
	case "targetevidence", "secretclasstargetevidence":
		return domain.SecretClassTargetEvidence, true
	}
	return "", false
}

var reaJSONSensitiveKeys = map[string]struct{}{
	"secret": {}, "token": {}, "password": {}, "passwd": {}, "pwd": {}, "apikey": {},
	"privatekey": {}, "privkey": {}, "secretkey": {}, "accesskey": {}, "accesskeyid": {},
	"awssecretaccesskey": {}, "awsaccesskeyid": {}, "clientsecret": {}, "sessiontoken": {},
	"authtoken": {}, "accesstoken": {}, "refreshtoken": {}, "idtoken": {}, "seed": {},
	"seedphrase": {}, "mnemonic": {}, "keystore": {}, "flag": {}, "cookie": {},
	"setcookie": {}, "authorization": {}, "credential": {}, "credentials": {},
	"session": {}, "jwt": {}, "bearer": {}, "passphrase": {}, "recoveryphrase": {},
	"privatekeypem": {}, "keymaterial": {}, "signingkey": {}, "masterkey": {},
	"sessionid": {}, "csrftoken": {}, "xsrf": {}, "pem": {}, "cookievalue": {},
	"passcode": {},
}

var reaJSONSensitiveSuffixes = []string{
	"password", "passwd", "pwd", "secret", "secretkey", "accesskey", "accesskeyid",
	"accesstoken", "refreshtoken", "idtoken", "authtoken", "sessiontoken", "token",
	"apikey", "xapikey", "privatekey", "privkey", "clientsecret", "awssecretaccesskey",
	"awsaccesskeyid", "seedphrase", "seed", "mnemonic", "recoveryphrase", "keystore",
	"cookie", "cookievalue", "setcookie", "credential", "credentials", "authorization",
	"passcode", "masterkey", "keymaterial", "signingkey", "passphrase", "session",
	"sessionid", "csrftoken", "xsrf", "jwt", "bearer", "pem", "flag",
}

func isREASensitiveJSONKey(key string) bool {
	norm := reaNorm(key)
	if _, ok := reaJSONSensitiveKeys[norm]; ok {
		return true
	}
	for _, suffix := range reaJSONSensitiveSuffixes {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func isREAValueLikeJSONKey(key string) bool {
	switch reaNorm(key) {
	case "value", "raw", "rawvalue", "excerpt", "text", "content", "body":
		return true
	}
	return false
}

func extractREAProofCandidates(result reaadapter.Result, redactors []*vault.Redactor) ([]reaProofCandidate, error) {
	var out []reaProofCandidate
	seen := make(map[string]struct{})
	add := func(raw, kindHint, hint string, class domain.SecretClass, explicit, force bool, source string) error {
		if raw == "" || strings.TrimSpace(raw) == "" || isREARedactedPlaceholder(raw) {
			return nil
		}
		if class == "" {
			class = domain.SecretClassTargetEvidence
		}
		if class == domain.SecretClassOperator {
			return platform.NewError(platform.CodeOperatorSecretDetected, "REA evidence marked SecretClassOperator is never captured as target evidence")
		}
		for _, red := range redactors {
			if red != nil && (red.ContainsExactSecret(raw) || red.ContainsExactSecret(strings.TrimSpace(raw))) {
				return platform.NewError(platform.CodeOperatorSecretDetected, "REA evidence matches a protected operator secret")
			}
		}
		// Dedupe before enforcing the bounded candidate count so repeated
		// occurrences of the same secret never trip rea_evidence_too_large.
		key := string(class) + "\x00" + raw
		if _, exists := seen[key]; exists {
			return nil
		}
		kind, ok := classifyREAProofKind(kindHint, hint, raw)
		if !ok {
			if !force && !explicit {
				return nil
			}
			kind = domain.EvidenceKindOther
		}
		if len(out) >= reaAnalysisMaxProofCandidates {
			return platform.Errorf(platform.CodeREAEvidenceTooLarge, "REA target proof candidates exceed %d", reaAnalysisMaxProofCandidates)
		}
		seen[key] = struct{}{}
		out = append(out, reaProofCandidate{Raw: []byte(raw), Kind: kind, Class: class, Source: source})
		return nil
	}

	// 1. Preferred source: bounded raw-proof side channel from the real adapter
	// (captured before model-facing redaction). Missing explicit class defaults
	// to target_evidence; explicit operator/lab_seed classes are preserved.
	for _, rp := range result.RawProofs {
		class, explicit := reaRawProofClass(rp.SecretClass)
		kind := reaRawProofKind(rp.Kind)
		kindHint := strings.TrimSpace(rp.Kind)
		if kindHint == "" {
			kindHint = string(kind)
		}
		hint := strings.Join([]string{rp.Key, rp.Source, rp.EvidenceID, string(kind)}, " ")
		source := strings.TrimSpace(rp.Source)
		if source == "" {
			source = strings.TrimSpace(rp.Key)
		}
		if err := add(rp.Value, kindHint, hint, class, explicit, true, source); err != nil {
			return nil, err
		}
	}

	// 2. Fallback/additional source: raw Facts/EvidenceJSON (fake adapters or
	// adapter results that were not redacted). Real adapters redact these, so
	// only the side channel carries raw values in production.
	for _, fact := range result.Facts {
		class, explicit := explicitREAClass(fact.Kind, fact.Key)
		hint := strings.Join([]string{fact.Key, fact.Summary, fact.ID, fact.EvidenceID}, " ")
		if err := add(fact.Value, fact.Kind, hint, class, explicit, explicit, fact.ID); err != nil {
			return nil, err
		}
		if err := scanREAProofShapes(fact.Summary, func(raw, kindHint, shapeHint string, shapeClass domain.SecretClass, shapeExplicit bool, source string) error {
			return add(raw, kindHint, hint, class, explicit, explicit, fact.ID)
		}); err != nil {
			return nil, err
		}
	}

	if len(result.EvidenceJSON) > 0 {
		root, ok := decodeREAJSONValue(result.EvidenceJSON)
		if !ok {
			if err := scanREAProofShapes(string(result.EvidenceJSON), func(raw, kindHint, hint string, class domain.SecretClass, explicit bool, source string) error {
				return add(raw, kindHint, hint, class, explicit, explicit, source)
			}); err != nil {
				return nil, err
			}
		} else {
			var walk func(v any, parentHint string, parentClass domain.SecretClass, parentExplicit bool, depth int) error
			walk = func(v any, parentHint string, parentClass domain.SecretClass, parentExplicit bool, depth int) error {
				if depth > reaadapter.MaxEvidenceDepth {
					return nil
				}
				switch value := v.(type) {
				case map[string]any:
					class, explicit := reaJSONExplicitClass(value)
					if !explicit {
						class, explicit = parentClass, parentExplicit
					}
					kindHint := ""
					for _, key := range []string{"kind", "type"} {
						if s, ok := value[key].(string); ok && strings.TrimSpace(s) != "" {
							kindHint = s
							break
						}
					}
					parts := []string{parentHint}
					for _, key := range []string{"key", "subject", "summary", "description", "title", "name", "observation_id", "id", "evidence_id"} {
						if s, ok := value[key].(string); ok && strings.TrimSpace(s) != "" {
							parts = append(parts, s)
						}
					}
					localHint := strings.TrimSpace(strings.Join(parts, " "))
					keys := make([]string, 0, len(value))
					for key := range value {
						keys = append(keys, key)
					}
					sort.Strings(keys)
					for _, key := range keys {
						child := value[key]
						switch key {
						case "secret_class", "secretClass", "classification":
							continue
						}
						if isREASensitiveJSONKey(key) {
							if s, ok := child.(string); ok {
								if err := add(s, kindHint, localHint+" "+key, class, explicit, true, key); err != nil {
									return err
								}
							} else if child != nil {
								if encoded, mErr := json.Marshal(child); mErr == nil {
									if err := add(string(encoded), kindHint, localHint+" "+key, class, explicit, true, key); err != nil {
										return err
									}
								}
							}
							continue
						}
						s, isString := child.(string)
						if isString {
							if isREARedactedPlaceholder(s) {
								continue
							}
							proofHint := false
							if _, ok := classifyREAProofKind(kindHint, localHint+" "+key, ""); ok {
								proofHint = true
							}
							shape := false
							if _, ok := reaShapeProofKind(s); ok {
								shape = true
							}
							if (isREAValueLikeJSONKey(key) && (proofHint || shape || explicit)) || shape {
								if err := add(s, kindHint, localHint+" "+key, class, explicit, explicit, key); err != nil {
									return err
								}
							}
							continue
						}
						if err := walk(child, localHint, class, explicit, depth+1); err != nil {
							return err
						}
					}
				case []any:
					for _, item := range value {
						if err := walk(item, parentHint, parentClass, parentExplicit, depth+1); err != nil {
							return err
						}
					}
				}
				return nil
			}
			if err := walk(root, "", "", false, 1); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func decodeREAJSONValue(raw []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return v, true
}

func scanREAProofShapes(text string, add func(raw, kindHint, hint string, class domain.SecretClass, explicit bool, source string) error) error {
	specs := []struct {
		re   *regexp.Regexp
		kind string
	}{
		{reaPEMPrivateKeyRE, string(domain.EvidenceKindPrivateKey)},
		{reaFlagRE, string(domain.EvidenceKindFlag)},
		{reaJWTRE, string(domain.EvidenceKindAuthToken)},
		{reaBearerRE, string(domain.EvidenceKindAuthToken)},
		{reaBasicAuthRE, string(domain.EvidenceKindAuthToken)},
		{reaAWSKeyRE, string(domain.EvidenceKindAuthToken)},
	}
	for _, spec := range specs {
		for _, match := range spec.re.FindAllString(text, -1) {
			if err := add(match, spec.kind, "", domain.SecretClassTargetEvidence, false, "evidence_scan"); err != nil {
				return err
			}
		}
	}
	return nil
}

func reaProofMarker(class domain.SecretClass) string {
	if class == domain.SecretClassLabSeed {
		return "[MASKED:lab_seed]"
	}
	return "[REDACTED]"
}

func replaceREAProofStrings(text string, candidates []reaProofCandidate) string {
	out := text
	for _, cand := range candidates {
		raw := string(cand.Raw)
		if raw == "" {
			continue
		}
		marker := reaProofMarker(cand.Class)
		out = strings.ReplaceAll(out, raw, marker)
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" && trimmed != raw {
			out = strings.ReplaceAll(out, trimmed, marker)
		}
	}
	return out
}

func redactREAText(red *vault.Redactor, text string, candidates []reaProofCandidate, maxBytes int) string {
	if red == nil {
		red = vault.NewRedactor()
	}
	text = replaceREAProofStrings(text, candidates)
	text = redactREAProofShapes(red, text)
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(text, " ") {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			// Drop controls.
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if maxBytes > 0 {
		out = truncateREAUTF8(out, maxBytes)
	}
	return out
}

func sanitizeREALimitations(input []string, red *vault.Redactor, candidates []reaProofCandidate) []string {
	out := make([]string, 0, min(len(input), reaadapter.MaxEvidenceLimitations))
	seen := make(map[string]struct{}, len(input))
	truncated := false
	for _, raw := range input {
		lim := redactREAText(red, raw, candidates, reaAnalysisMaxLimitationBytes)
		if lim == "" {
			continue
		}
		if _, dup := seen[lim]; dup {
			continue
		}
		if len(out) >= reaadapter.MaxEvidenceLimitations {
			truncated = true
			break
		}
		seen[lim] = struct{}{}
		out = append(out, lim)
	}
	if truncated && len(out) > 0 {
		out[len(out)-1] = "additional limitations truncated"
	}
	if out == nil {
		return []string{}
	}
	return out
}

func mergeREAEvidenceIDs(input, captured []string, red *vault.Redactor, limitations *[]string) []string {
	out := make([]string, 0, len(input)+len(captured))
	seen := make(map[string]struct{}, len(input)+len(captured))
	truncated := false
	appendID := func(raw string) {
		id := strings.TrimSpace(raw)
		if id == "" || len(id) > 256 || !utf8.ValidString(id) {
			return
		}
		for _, r := range id {
			if r < 0x20 || r == 0x7f {
				return
			}
		}
		if red != nil {
			id = red.RedactString(id)
		}
		if _, dup := seen[id]; dup {
			return
		}
		if len(out) >= reaAnalysisMaxEvidenceIDs {
			truncated = true
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	// Prioritize locally captured evidence IDs so a large adapter evidence-ID
	// list can never truncate away the encrypted target proof references.
	for _, id := range captured {
		appendID(id)
	}
	for _, id := range input {
		appendID(id)
	}
	if truncated {
		*limitations = append(*limitations, fmt.Sprintf("evidence IDs truncated to %d entries", reaAnalysisMaxEvidenceIDs))
	}
	if out == nil {
		return []string{}
	}
	return out
}

func sanitizeREAEvidenceJSON(data []byte, candidates []reaProofCandidate, red *vault.Redactor) ([]byte, error) {
	if red == nil {
		red = vault.NewRedactor()
	}
	root, ok := decodeREAJSONValue(data)
	if !ok {
		return nil, platform.NewError(platform.CodeTargetEvidenceRedactionFailed, "REA evidence summary is not valid JSON; refusing to persist unsanitized summary")
	}
	cleaned, ok := redactREAJSONValue(root, candidates)
	if !ok {
		return nil, platform.NewError(platform.CodeTargetEvidenceRedactionFailed, "REA evidence summary contains an unsanitizable sensitive value")
	}
	out, err := json.Marshal(cleaned)
	if err != nil {
		return nil, platform.Wrap(platform.CodeTargetEvidenceRedactionFailed, err, "encode sanitized REA summary")
	}
	out = red.RedactBytes(out)
	for _, cand := range candidates {
		if len(cand.Raw) > 0 && bytes.Contains(out, cand.Raw) {
			return nil, platform.NewError(platform.CodeTargetEvidenceRedactionFailed, "REA evidence summary still contains a captured raw proof value")
		}
	}
	return out, nil
}

func redactREAJSONValue(v any, candidates []reaProofCandidate) (any, bool) {
	switch value := v.(type) {
	case string:
		return replaceREAProofStrings(value, candidates), true
	case map[string]any:
		out := make(map[string]any, len(value))
		for k, item := range value {
			key := replaceREAProofStrings(k, candidates)
			if isREASensitiveJSONKey(k) {
				// Fail closed: every sensitive-key value is masked in the
				// summary artifact regardless of whether a candidate was
				// classified from it.
				out[key] = "[REDACTED]"
				continue
			}
			cleaned, ok := redactREAJSONValue(item, candidates)
			if !ok {
				return nil, false
			}
			out[key] = cleaned
		}
		return out, true
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			cleaned, ok := redactREAJSONValue(item, candidates)
			if !ok {
				return nil, false
			}
			out[i] = cleaned
		}
		return out, true
	default:
		return v, true
	}
}

type reaCoverageFact struct {
	ID         string `json:"id,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Key        string `json:"key,omitempty"`
	Summary    string `json:"summary,omitempty"`
	Source     string `json:"source,omitempty"`
	EvidenceID string `json:"evidence_id,omitempty"`
	Confidence string `json:"confidence,omitempty"`
}

type reaCoverageHypothesis struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	DedupeKey string `json:"dedupe_key"`
	Status    string `json:"status"`
}

type reaAnalysisCoverage struct {
	AnalysisID      string                  `json:"analysis_id"`
	ArtifactID      string                  `json:"artifact_id"`
	ProviderID      string                  `json:"provider_id,omitempty"`
	TargetKind      string                  `json:"target_kind"`
	Status          string                  `json:"status"`
	FactCount       int                     `json:"fact_count"`
	Facts           []reaCoverageFact       `json:"facts,omitempty"`
	FactsTruncated  bool                    `json:"facts_truncated,omitempty"`
	HypothesisCount int                     `json:"hypothesis_count"`
	Hypotheses      []reaCoverageHypothesis `json:"hypotheses,omitempty"`
	EvidenceIDs     []string                `json:"evidence_ids,omitempty"`
	LimitationCount int                     `json:"limitation_count"`
}

func buildREAStoredFacts(facts []reaadapter.Fact, candidates []reaProofCandidate, red *vault.Redactor) ([]reaCoverageFact, bool) {
	truncated := len(facts) > reaAnalysisMaxStoredFacts
	limit := len(facts)
	if limit > reaAnalysisMaxStoredFacts {
		limit = reaAnalysisMaxStoredFacts
	}
	out := make([]reaCoverageFact, 0, limit)
	for i := 0; i < limit; i++ {
		f := facts[i]
		out = append(out, reaCoverageFact{
			ID:         redactREAText(red, f.ID, candidates, 160),
			Kind:       redactREAText(red, f.Kind, candidates, 96),
			Key:        redactREAText(red, f.Key, candidates, 160),
			Summary:    redactREAText(red, f.Summary, candidates, 256),
			Source:     redactREAText(red, f.Source, candidates, 160),
			EvidenceID: redactREAText(red, f.EvidenceID, candidates, 160),
			Confidence: redactREAText(red, f.Confidence, candidates, 64),
		})
	}
	return out, truncated
}

func reaFactKindSlug(raw string) string {
	norm := reaNorm(raw)
	if norm == "" {
		return "other"
	}
	if len(norm) > 32 {
		norm = norm[:32]
	}
	return norm
}

func (e *Engine) createREACoverageHypotheses(ctx context.Context, analysis *domain.REAAnalysis, payload REAAnalysisPayload, facts []reaadapter.Fact, evidenceIDs []string, factCount, limitationCount int) ([]reaCoverageHypothesis, []string, error) {
	cov := e.effectiveCoverageService()
	if cov == nil {
		return nil, nil, errors.New("engine: coverage service is not configured")
	}
	refs := evidenceIDs
	if len(refs) > 200 {
		refs = refs[:200]
	}
	out := make([]reaCoverageHypothesis, 0, 1+reaAnalysisMaxStoredHypotheses)
	createdIDs := make([]string, 0, 1+reaAnalysisMaxStoredHypotheses)
	add := func(dedupeKey, title string, metadata map[string]any) error {
		created := false
		if _, getErr := e.Store.GetCampaignCoverageItemByDedupe(ctx, analysis.EngagementID, domain.CoverageHypothesis, dedupeKey); errors.Is(getErr, store.ErrNotFound) {
			created = true
		} else if getErr != nil {
			return getErr
		}
		item, err := cov.AddCandidate(ctx, campaign.CoverageCandidate{
			EngagementID: analysis.EngagementID,
			RunID:        payload.RunID,
			NodeID:       payload.NodeID,
			Kind:         domain.CoverageHypothesis,
			DedupeKey:    dedupeKey,
			Title:        title,
			Source:       "engine",
			EvidenceRefs: append([]string(nil), refs...),
			Metadata:     metadata,
		})
		if err != nil {
			return err
		}
		if created && item.ID != "" {
			createdIDs = append(createdIDs, item.ID)
		}
		out = append(out, reaCoverageHypothesis{
			ID: item.ID, Kind: string(item.Kind), DedupeKey: item.DedupeKey, Status: string(item.Status),
		})
		return nil
	}
	baseMeta := map[string]any{
		"origin":           "rea_analysis",
		"analysis_id":      analysis.ID,
		"artifact_id":      analysis.ArtifactID,
		"provider_id":      analysis.ProviderID,
		"target_kind":      string(analysis.TargetKind),
		"fact_count":       factCount,
		"limitation_count": limitationCount,
		"evidence_count":   len(evidenceIDs),
	}
	if err := add("rea_analysis:"+analysis.ID, "REA static analysis "+string(analysis.TargetKind), baseMeta); err != nil {
		return out, createdIDs, err
	}
	counts := map[string]int{}
	for _, fact := range facts {
		slug := reaFactKindSlug(fact.Kind)
		counts[slug]++
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > reaAnalysisMaxStoredHypotheses {
		keys = keys[:reaAnalysisMaxStoredHypotheses]
	}
	for _, slug := range keys {
		meta := map[string]any{
			"origin":      "rea_fact",
			"analysis_id": analysis.ID,
			"artifact_id": analysis.ArtifactID,
			"target_kind": string(analysis.TargetKind),
			"fact_kind":   slug,
			"fact_count":  counts[slug],
		}
		if err := add("rea_fact:"+analysis.ID+":"+slug, "REA "+slug+" lead", meta); err != nil {
			return out, createdIDs, err
		}
	}
	return out, createdIDs, nil
}

func marshalREACoverageJSON(c *reaAnalysisCoverage) (string, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("encode REA coverage summary: %w", err)
	}
	for len(b) > reaAnalysisTargetJSONLimit && len(c.Facts) > 0 {
		next := len(c.Facts) / 2
		if next == len(c.Facts) {
			next--
		}
		if next < 0 {
			next = 0
		}
		c.Facts = c.Facts[:next]
		c.FactsTruncated = true
		b, err = json.Marshal(c)
		if err != nil {
			return "", fmt.Errorf("encode REA coverage summary: %w", err)
		}
	}
	for len(b) > reaAnalysisTargetJSONLimit && len(c.Hypotheses) > 1 {
		c.Hypotheses = c.Hypotheses[:len(c.Hypotheses)-1]
		c.HypothesisCount = len(c.Hypotheses)
		b, err = json.Marshal(c)
		if err != nil {
			return "", fmt.Errorf("encode REA coverage summary: %w", err)
		}
	}
	if len(b) > reaAnalysisMaxCoverageJSON {
		return "", platform.Errorf(platform.CodeREAEvidenceTooLarge, "REA coverage summary exceeds %d byte limit", reaAnalysisMaxCoverageJSON)
	}
	return string(b), nil
}
