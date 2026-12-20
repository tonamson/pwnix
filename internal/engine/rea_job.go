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
	"pwnix/internal/providers"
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

func reaAnalystRoleToolSpecs() []providers.ToolSpec {
	return []providers.ToolSpec{
		{
			Name:        "rea_analyze_artifact",
			Description: "Analyze an owner-authorized app artifact with the pinned offline REA adapter (approval rea_static; offline artifact only).",
			InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["artifact_id"],"properties":{"artifact_id":{"type":"string","minLength":1,"maxLength":128},"target_kind":{"type":"string","enum":["mobile_android","mobile_ios","desktop_electron","desktop_native","game_iap"]}}}`),
		},
		{
			Name:        "rea_query_evidence",
			Description: "Query REA evidence metadata and bounded scoped excerpts (read-only; raw target proof remains in the encrypted evidence pipeline).",
			InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"analysis_id":{"type":"string","minLength":1,"maxLength":128},"evidence_id":{"type":"string","minLength":1,"maxLength":128},"limit":{"type":"integer","minimum":1,"maximum":100}}}`),
		},
		{
			Name:        "app_capability_status",
			Description: "Read persisted V4 platform capability status and honest skip/license reasons (read-only).",
			InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"capability":{"type":"string","minLength":1,"maxLength":64}}}`),
		},
	}
}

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
	out := make([]*vault.Redactor, 0, 3)
	if e.Redactor != nil {
		out = append(out, e.Redactor)
	}
	if e.Vault != nil && e.Vault.Redactor != nil {
		out = append(out, e.Vault.Redactor)
	}
	if e.LabService != nil && e.LabService.Redactor != nil {
		out = append(out, e.LabService.Redactor)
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

func buildREAAnalysisRequest(analysis *domain.REAAnalysis, payload REAAnalysisPayload, params reaRequestParams, artifactPath string) reaadapter.Request {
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
		AnalysisID:   analysis.ID,
		ArtifactPath: artifactPath,
		TargetKind:   payload.TargetKind,
		Command:      command,
		MaxBytes:     maxBytes,
		Timeout:      timeout,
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

func (e *Engine) reaCaptureBindings(ctx context.Context, analysis *domain.REAAnalysis, payload REAAnalysisPayload, params reaRequestParams) (scopeRef, approvalID, findingID string) {
	scopeRef = sanitizeREABinding(params.ScopeRef, "", 256)
	if scopeRef == "" {
		if brief, err := e.Store.GetLatestApprovedCampaignBrief(ctx, analysis.EngagementID); err == nil && brief != nil {
			scopeRef = sanitizeREABinding(brief.ID, "", 256)
		}
	}
	if scopeRef == "" {
		scopeRef = sanitizeREABinding("engagement:"+analysis.EngagementID, analysis.EngagementID, 256)
	}
	approvalID = sanitizeREABinding(params.ApprovalID, "", 256)
	if approvalID == "" && strings.TrimSpace(payload.RunID) != "" {
		if approvals, err := e.Store.ListApprovalsByRun(ctx, strings.TrimSpace(payload.RunID)); err == nil {
			for _, apr := range approvals {
				if apr.Status == domain.ApprovalApproved {
					approvalID = sanitizeREABinding(apr.ID, "", 256)
					break
				}
			}
		}
	}
	if approvalID == "" {
		approvalID = sanitizeREABinding(reaAnalysisCaptureSource+":"+analysis.ID, analysis.ID, 256)
	}
	findingID = sanitizeREABinding(params.FindingID, "", 128)
	return scopeRef, approvalID, findingID
}

func sanitizeREABinding(value, fallback string, max int) string {
	v := strings.TrimSpace(value)
	if v == "" || len(v) > max || strings.Contains(v, "*") || !utf8.ValidString(v) {
		return fallback
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return fallback
		}
	}
	return v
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
	redacted := red.RedactString(b.String())
	for _, re := range []*regexp.Regexp{reaPEMPrivateKeyRE, reaJWTRE, reaBearerRE, reaAWSKeyRE, reaFlagRE} {
		redacted = re.ReplaceAllString(redacted, "[REDACTED]")
	}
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
	if p.RunID == "" {
		if v, idErr := normalizeREAPayloadID("run_id", params.RunID, false); idErr == nil {
			p.RunID = v
		}
	}
	if p.NodeID == "" {
		if v, idErr := normalizeREAPayloadID("node_id", params.NodeID, false); idErr == nil {
			p.NodeID = v
		}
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
		// Continue an interrupted run; the store prevents duplicate terminal writes.
	default:
		return fmt.Errorf("engine: rea analysis %q has invalid status %q", analysis.ID, analysis.Status)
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
		return e.failREAAnalysisWithError(ctx, analysis, p, err)
	}
	fail := func(cause error) error {
		return e.failREAAnalysisWithError(ctx, analysis, p, cause)
	}
	if err := ctx.Err(); err != nil {
		return e.cancelREAAnalysis(ctx, analysis, p, err)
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

	req := buildREAAnalysisRequest(analysis, p, params, artifactPath)
	if _, err := reaadapter.NewCLIAdapter(nil).Argv(req); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return e.cancelREAAnalysis(ctx, analysis, p, err)
	}
	result, err := e.REAAnalyzer.Analyze(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return e.cancelREAAnalysis(ctx, analysis, p, ctx.Err())
		}
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return e.cancelREAAnalysis(ctx, analysis, p, err)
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
		scopeRef, approvalID, findingID := e.reaCaptureBindings(ctx, analysis, p, params)
		var totalBytes int64
		for _, candidate := range candidates {
			if err := ctx.Err(); err != nil {
				return e.cancelREAAnalysis(ctx, analysis, p, err)
			}
			size := int64(len(candidate.Raw))
			if size > reaadapter.MaxEvidenceBytes {
				return fail(platform.Errorf(platform.CodeREAEvidenceTooLarge, "target proof candidate exceeds %d byte limit", reaadapter.MaxEvidenceBytes))
			}
			totalBytes += size
			if totalBytes > reaadapter.MaxEvidenceBytes {
				return fail(platform.Errorf(platform.CodeREAEvidenceTooLarge, "target proof evidence exceeds %d byte limit", reaadapter.MaxEvidenceBytes))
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
					return e.cancelREAAnalysis(ctx, analysis, p, ctx.Err())
				}
				return fail(capErr)
			}
			capturedIDs = append(capturedIDs, ev.ID)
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
		return e.cancelREAAnalysis(ctx, analysis, p, err)
	}
	evidenceArtifactID := ""
	if len(result.EvidenceJSON) > 0 {
		if e.Artifacts != nil {
			sanitized := sanitizeREAEvidenceJSON(result.EvidenceJSON, candidates, red)
			rec, putErr := e.Artifacts.Put(ctx, p.RunID, "rea_analysis:"+analysis.ID, domain.ArtifactUntrusted, "application/json", sanitized)
			if putErr != nil {
				return fail(putErr)
			}
			evidenceArtifactID = rec.ID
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
		return e.cancelREAAnalysis(ctx, analysis, p, err)
	}
	hypotheses, err := e.createREACoverageHypotheses(ctx, analysis, p, facts, evidenceIDs, len(result.Facts), len(limitations))
	if err != nil {
		return fail(err)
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
			return e.cancelREAAnalysis(ctx, analysis, p, ctx.Err())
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
	reaPEMPrivateKeyRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reaJWTRE           = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`)
	reaBearerRE        = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	reaAWSKeyRE        = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	reaFlagRE          = regexp.MustCompile(`(?i)(?:flag|ctf)\{[^}\r\n]{1,512}\}`)
)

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
		strings.Contains(hintNorm, "keymaterial") && strings.Contains(hintNorm, "private"),
		strings.Contains(hintNorm, "pemprivate"), strings.Contains(hintNorm, "privatepem"):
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
		strings.Contains(hintNorm, "session") && strings.Contains(hintNorm, "token"):
		return domain.EvidenceKindAuthToken, true
	case hintNorm == "key" || hintNorm == "apikey" || hintNorm == "token" || hintNorm == "secret":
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
	case reaJWTRE.MatchString(raw), reaBearerRE.MatchString(raw), reaAWSKeyRE.MatchString(raw):
		return domain.EvidenceKindAuthToken, true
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
	"token", "secret", "password", "passwd", "privatekey", "apikey", "accesskey",
	"secretkey", "seedphrase", "mnemonic", "keystore", "passphrase", "credential",
	"authorization", "cookie",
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
	add := func(raw, kindHint, hint string, class domain.SecretClass, explicit bool, source string) error {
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
			if red != nil && (red.HasExactSecret(raw) || red.HasExactSecret(strings.TrimSpace(raw))) {
				return platform.NewError(platform.CodeOperatorSecretDetected, "REA evidence matches a protected operator secret")
			}
		}
		kind, ok := classifyREAProofKind(kindHint, hint, raw)
		if !ok {
			if !explicit {
				return nil
			}
			kind = domain.EvidenceKindOther
		}
		if len(out) >= reaAnalysisMaxProofCandidates {
			return platform.Errorf(platform.CodeREAEvidenceTooLarge, "REA target proof candidates exceed %d", reaAnalysisMaxProofCandidates)
		}
		key := string(class) + "\x00" + string(raw)
		if _, exists := seen[key]; exists {
			return nil
		}
		seen[key] = struct{}{}
		out = append(out, reaProofCandidate{Raw: []byte(raw), Kind: kind, Class: class, Source: source})
		return nil
	}

	for _, fact := range result.Facts {
		class, explicit := explicitREAClass(fact.Kind, fact.Key)
		hint := strings.Join([]string{fact.Key, fact.Summary, fact.ID, fact.EvidenceID}, " ")
		if err := add(fact.Value, fact.Kind, hint, class, explicit, fact.ID); err != nil {
			return nil, err
		}
		if err := scanREAProofShapes(fact.Summary, func(raw, kindHint, shapeHint string, shapeClass domain.SecretClass, shapeExplicit bool, source string) error {
			return add(raw, fact.Kind, hint, class, explicit, fact.ID)
		}); err != nil {
			return nil, err
		}
	}

	if len(result.EvidenceJSON) > 0 {
		root, ok := decodeREAJSONValue(result.EvidenceJSON)
		if !ok {
			if err := scanREAProofShapes(string(result.EvidenceJSON), add); err != nil {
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
							if isREASensitiveJSONKey(key) || (isREAValueLikeJSONKey(key) && (proofHint || shape || explicit)) || shape {
								if err := add(s, kindHint, localHint+" "+key, class, explicit, key); err != nil {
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
	for _, re := range []*regexp.Regexp{reaPEMPrivateKeyRE, reaFlagRE, reaJWTRE, reaBearerRE, reaAWSKeyRE} {
		for _, match := range re.FindAllString(text, -1) {
			if err := add(match, "", "", domain.SecretClassTargetEvidence, false, "evidence_scan"); err != nil {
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
	text = red.RedactString(text)
	for _, re := range []*regexp.Regexp{reaPEMPrivateKeyRE, reaJWTRE, reaBearerRE, reaAWSKeyRE, reaFlagRE} {
		text = re.ReplaceAllString(text, "[REDACTED]")
	}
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
	for _, id := range input {
		appendID(id)
	}
	for _, id := range captured {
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

func sanitizeREAEvidenceJSON(data []byte, candidates []reaProofCandidate, red *vault.Redactor) []byte {
	if red == nil {
		red = vault.NewRedactor()
	}
	if root, ok := decodeREAJSONValue(data); ok {
		cleaned := redactREAJSONValue(root, candidates)
		if out, err := json.Marshal(cleaned); err == nil {
			return red.RedactBytes(out)
		}
	}
	text := replaceREAProofStrings(string(data), candidates)
	for _, cand := range candidates {
		raw := string(cand.Raw)
		if raw == "" {
			continue
		}
		if escaped, err := json.Marshal(raw); err == nil {
			esc := strings.Trim(string(escaped), `"`)
			if esc != "" && esc != raw {
				text = strings.ReplaceAll(text, esc, reaProofMarker(cand.Class))
			}
		}
	}
	text = red.RedactString(text)
	return []byte(text)
}

func redactREAJSONValue(v any, candidates []reaProofCandidate) any {
	switch value := v.(type) {
	case string:
		return replaceREAProofStrings(value, candidates)
	case map[string]any:
		out := make(map[string]any, len(value))
		for k, item := range value {
			key := replaceREAProofStrings(k, candidates)
			out[key] = redactREAJSONValue(item, candidates)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = redactREAJSONValue(item, candidates)
		}
		return out
	default:
		return v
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

func (e *Engine) createREACoverageHypotheses(ctx context.Context, analysis *domain.REAAnalysis, payload REAAnalysisPayload, facts []reaadapter.Fact, evidenceIDs []string, factCount, limitationCount int) ([]reaCoverageHypothesis, error) {
	cov := e.effectiveCoverageService()
	if cov == nil {
		return nil, errors.New("engine: coverage service is not configured")
	}
	refs := evidenceIDs
	if len(refs) > 200 {
		refs = refs[:200]
	}
	out := make([]reaCoverageHypothesis, 0, 1+reaAnalysisMaxStoredHypotheses)
	add := func(dedupeKey, title string, metadata map[string]any) error {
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
		return nil, err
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
			return nil, err
		}
	}
	return out, nil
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
