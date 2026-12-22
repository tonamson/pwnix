package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/policy"
	"pwnix/internal/research"
	"pwnix/internal/store"
)

// ResearchJobEnqueuer enqueues validated research jobs on the shared queue.
// *engine.Engine implements it.
type ResearchJobEnqueuer interface {
	EnqueueResearchJob(ctx context.Context, kind string, payload json.RawMessage) (string, error)
}

// researchSnapshot returns a shallow copy of the configured research services
// with missing top-level dependencies filled from API Deps. It returns nil
// when no research services were wired (handlers fail closed with 503).
func (s *Server) researchSnapshot() *research.Services {
	if s == nil || s.deps.Research == nil {
		return nil
	}
	rs := *s.deps.Research
	if rs.Store == nil {
		rs.Store = s.deps.Store
	}
	if rs.Artifacts == nil {
		rs.Artifacts = s.deps.Artifacts
	}
	if rs.Redactor == nil {
		rs.Redactor = s.apiRedactor()
	}
	if rs.Approvals == nil && rs.Store != nil {
		rs.Approvals = &research.ResearchApprovals{
			Store: rs.Store, Service: s.approvalsService(), Now: s.deps.Now,
		}
	}
	if rs.Approvals != nil {
		if rs.Approvals.Store == nil {
			rs.Approvals.Store = rs.Store
		}
		if rs.Approvals.Now == nil {
			rs.Approvals.Now = s.deps.Now
		}
	}
	if rs.Caps == nil && rs.Store != nil && s.deps.Caps != nil {
		rs.Caps = &research.Caps{Tracker: s.deps.Caps, Store: rs.Store, Now: s.deps.Now}
	}
	if rs.Caps != nil {
		if rs.Caps.Store == nil {
			rs.Caps.Store = rs.Store
		}
		if rs.Caps.Now == nil {
			rs.Caps.Now = s.deps.Now
		}
	}
	// Fill common local read service defaults on copies so API tests/callers can
	// wire minimal Services without racing on shared structs.
	if rs.Query != nil {
		q := *rs.Query
		if q.Store == nil {
			q.Store = rs.Store
		}
		if q.Artifacts == nil {
			q.Artifacts = rs.Artifacts
		}
		if q.Redactor == nil {
			q.Redactor = rs.Redactor
		}
		if q.Now == nil {
			q.Now = s.deps.Now
		}
		rs.Query = &q
	}
	if rs.Patches != nil {
		p := *rs.Patches
		if p.Store == nil {
			p.Store = rs.Store
		}
		if p.Artifacts == nil {
			p.Artifacts = rs.Artifacts
		}
		if p.Redactor == nil {
			p.Redactor = rs.Redactor
		}
		if p.Now == nil {
			p.Now = s.deps.Now
		}
		rs.Patches = &p
	}
	if rs.Variant != nil {
		v := *rs.Variant
		if v.Store == nil {
			v.Store = rs.Store
		}
		if v.Source == nil {
			v.Source = rs.Query
		}
		if v.Patches == nil {
			v.Patches = rs.Patches
		}
		if v.Caps == nil {
			v.Caps = rs.Caps
		}
		if v.Now == nil {
			v.Now = s.deps.Now
		}
		rs.Variant = &v
	}
	if rs.Harness != nil {
		h := *rs.Harness
		if h.Store == nil {
			h.Store = rs.Store
		}
		if h.Artifacts == nil {
			h.Artifacts = rs.Artifacts
		}
		if h.Source == nil {
			h.Source = rs.Query
		}
		if h.Redactor == nil {
			h.Redactor = rs.Redactor
		}
		if h.Now == nil {
			h.Now = s.deps.Now
		}
		rs.Harness = &h
	}
	if rs.Hypothesis != nil {
		h := *rs.Hypothesis
		if h.Store == nil {
			h.Store = rs.Store
		}
		if h.Caps == nil {
			h.Caps = rs.Caps
		}
		if h.Approvals == nil {
			h.Approvals = rs.Approvals
		}
		if h.Redactor == nil {
			h.Redactor = rs.Redactor
		}
		if h.Now == nil {
			h.Now = s.deps.Now
		}
		rs.Hypothesis = &h
	}
	if rs.UploadTmpDir == "" && rs.Ingest != nil {
		rs.UploadTmpDir = rs.Ingest.UploadTmpDir
	}
	if rs.Ingest != nil {
		ing := *rs.Ingest
		if ing.Store == nil {
			ing.Store = rs.Store
		}
		if ing.Artifacts == nil {
			ing.Artifacts = rs.Artifacts
		}
		if ing.Redactor == nil {
			ing.Redactor = rs.Redactor
		}
		if ing.Now == nil {
			ing.Now = s.deps.Now
		}
		if ing.UploadTmpDir == "" {
			ing.UploadTmpDir = rs.UploadTmpDir
		}
		rs.Ingest = &ing
	}
	return &rs
}

func (s *Server) requireResearch(w http.ResponseWriter) (*research.Services, bool) {
	rs := s.researchSnapshot()
	if rs == nil || rs.Store == nil || rs.Artifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research services are not configured")
		return nil, false
	}
	return rs, true
}

func (s *Server) researchEnqueuer(w http.ResponseWriter) (ResearchJobEnqueuer, bool) {
	if s.deps.ResearchJobs != nil {
		return s.deps.ResearchJobs, true
	}
	if e, ok := s.deps.Engine.(ResearchJobEnqueuer); ok && e != nil {
		return e, true
	}
	writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueuer is not configured")
	return nil, false
}

func (s *Server) requireResearchApprovals(w http.ResponseWriter, rs *research.Services) (*research.ResearchApprovals, bool) {
	if rs == nil || rs.Approvals == nil || (rs.Approvals.Store == nil && rs.Approvals.Service == nil) {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research approvals are not configured")
		return nil, false
	}
	return rs.Approvals, true
}

func (s *Server) requireResearchCaps(w http.ResponseWriter, rs *research.Services) (*research.Caps, bool) {
	if rs == nil || rs.Caps == nil || rs.Caps.Tracker == nil || rs.Caps.Tracker.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research caps are not configured")
		return nil, false
	}
	return rs.Caps, true
}

func (s *Server) precheckResearchCaps(w http.ResponseWriter, rs *research.Services, engagementID, runID, nodeID string) bool {
	caps, ok := s.requireResearchCaps(w, rs)
	if !ok {
		return false
	}
	if err := caps.CheckAtCap(context.Background(), engagementID, runID, nodeID); err != nil {
		s.writeResearchError(w, engagementID, runID, err)
		return false
	}
	if err := caps.CheckUsageTokens(context.Background(), engagementID, runID, nodeID); err != nil {
		s.writeResearchError(w, engagementID, runID, err)
		return false
	}
	return true
}

func (s *Server) precheckResearchCapsCtx(ctx context.Context, w http.ResponseWriter, rs *research.Services, engagementID, runID, nodeID string) bool {
	caps, ok := s.requireResearchCaps(w, rs)
	if !ok {
		return false
	}
	if err := caps.CheckAtCap(ctx, engagementID, runID, nodeID); err != nil {
		s.writeResearchError(w, engagementID, runID, err)
		return false
	}
	if err := caps.CheckUsageTokens(ctx, engagementID, runID, nodeID); err != nil {
		s.writeResearchError(w, engagementID, runID, err)
		return false
	}
	return true
}

func (s *Server) precheckResearchCrashCaps(ctx context.Context, w http.ResponseWriter, rs *research.Services, crash *domain.FuzzCrash, campaign *domain.FuzzCampaign, runID, nodeID string) bool {
	caps, ok := s.requireResearchCaps(w, rs)
	if !ok {
		return false
	}
	block := func(err error) {
		if crash == nil || campaign == nil || err == nil {
			return
		}
		if errors.Is(err, research.ErrCapReached) || errors.Is(err, policy.ErrCapExceeded) {
			_ = research.PauseRunAndBlockCampaignForCap(ctx, rs.Store, runID, campaign, s.deps.Now().UTC())
		}
	}
	if err := caps.CheckAtCap(ctx, crash.EngagementID, runID, nodeID); err != nil {
		block(err)
		s.writeResearchError(w, crash.EngagementID, runID, err)
		return false
	}
	if err := caps.CheckUsageTokens(ctx, crash.EngagementID, runID, nodeID); err != nil {
		block(err)
		s.writeResearchError(w, crash.EngagementID, runID, err)
		return false
	}
	return true
}

func (s *Server) writeResearchStepUp(w http.ResponseWriter, step *research.StepUpRequiredError) {
	if step == nil {
		writeError(w, http.StatusConflict, "step_up_required", "step-up approval required")
		return
	}
	classes := append([]string(nil), step.RequiredClasses...)
	if len(classes) == 0 {
		classes = []string{"research_action"}
	}
	body := map[string]any{
		"error":            "step_up_required",
		"approval_id":      step.ApprovalID,
		"approval_hash":    step.ApprovalHash,
		"approval_kind":    string(domain.ApprovalKindResearchAction),
		"required_classes": classes,
		"reason":           s.apiRedactor().RedactString(step.Error()),
	}
	if len(step.RequiredApprovals) > 0 {
		items := make([]map[string]any, 0, len(step.RequiredApprovals))
		for _, item := range step.RequiredApprovals {
			items = append(items, map[string]any{
				"action_class":  item.ActionClass,
				"approval_id":   item.ApprovalID,
				"approval_hash": item.ApprovalHash,
			})
		}
		body["required_approvals"] = items
	}
	writeJSON(w, http.StatusConflict, body)
}

func (s *Server) writeResearchError(w http.ResponseWriter, engagementID, runID string, err error) {
	if err == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	var step *research.StepUpRequiredError
	if errors.As(err, &step) {
		// Sanitize any step reason text defensively.
		s.writeResearchStepUp(w, step)
		return
	}
	if errors.Is(err, research.ErrCapReached) || errors.Is(err, policy.ErrCapExceeded) {
		capErr := &policy.CapExceededError{}
		metric := "actions"
		limit, value := 0, 0
		if errors.As(err, &capErr) && capErr != nil {
			if capErr.Metric != "" {
				metric = capErr.Metric
			}
			limit, value = capErr.Limit, capErr.Value
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":         "cap_reached",
			"metric":        metric,
			"limit":         limit,
			"value":         value,
			"engagement_id": engagementID,
			"run_id":        runID,
		})
		return
	}
	if errors.Is(err, approval.ErrApprovalConsumed) || errors.Is(err, store.ErrApprovalConsumed) {
		writeError(w, http.StatusConflict, "approval_consumed", "approval already consumed")
		return
	}
	if errors.Is(err, approval.ErrApprovalExpired) || errors.Is(err, store.ErrApprovalExpired) {
		writeError(w, http.StatusConflict, "approval_expired", "approval has expired")
		return
	}
	if errors.Is(err, approval.ErrApprovalHashMismatch) || errors.Is(err, store.ErrApprovalHashMismatch) {
		writeError(w, http.StatusBadRequest, "approval_hash_mismatch", "approval hash mismatch")
		return
	}
	if errors.Is(err, approval.ErrApprovalInvalid) || errors.Is(err, store.ErrApprovalInvalid) {
		writeError(w, http.StatusConflict, "approval_invalid", "approval is invalid or not approved")
		return
	}
	if errors.Is(err, research.ErrEngagementNotAuthorized) {
		writeError(w, http.StatusConflict, "engagement_not_authorized", "engagement is not active or authorized")
		return
	}
	if errors.Is(err, research.ErrScopeDenied) {
		writeError(w, http.StatusForbidden, "scope_denied", "resource is outside engagement scope")
		return
	}
	if errors.Is(err, research.ErrScopeOrPolicyDenied) {
		writeError(w, http.StatusForbidden, "policy_denied", "research policy denied the request")
		return
	}
	if errors.Is(err, research.ErrBuildDisabled) {
		writeError(w, http.StatusConflict, "tool_unavailable", "research source build is disabled")
		return
	}
	if errors.Is(err, research.ErrOASTNotConfigured) {
		writeError(w, http.StatusConflict, "tool_unavailable", "research OAST is not configured")
		return
	}
	if errors.Is(err, research.ErrToolUnavailable) || errors.Is(err, research.ErrReplicaUnavailable) || errors.Is(err, research.ErrClonerUnavailable) {
		writeError(w, http.StatusConflict, "tool_unavailable", "research tool is unavailable")
		return
	}
	if errors.Is(err, research.ErrArchiveTooLarge) || errors.Is(err, research.ErrPatchTooLarge) || errors.Is(err, research.ErrHarnessTooLarge) || errors.Is(err, research.ErrPatchPackTooLarge) || errors.Is(err, research.ErrDifferentialRequestTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "request payload exceeds size limits")
		return
	}
	if errors.Is(err, research.ErrDifferentialHeaderRejected) || errors.Is(err, research.ErrDifferentialMethodDenied) {
		writeError(w, http.StatusBadRequest, "bad_request", "research differential request is invalid")
		return
	}
	if errors.Is(err, research.ErrArchiveRejected) || errors.Is(err, research.ErrLicenseRequired) ||
		errors.Is(err, research.ErrRepoNotAllowed) || errors.Is(err, research.ErrPatchInvalid) ||
		errors.Is(err, research.ErrPatchDiffRejected) || errors.Is(err, research.ErrHarnessInvalid) {
		writeError(w, http.StatusBadRequest, "bad_request", "research request is invalid")
		return
	}
	if errors.Is(err, research.ErrHarnessEntrypointNotFound) || errors.Is(err, research.ErrQueryNotConfigured) {
		if errors.Is(err, research.ErrHarnessEntrypointNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "entrypoint not found")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research service is not configured")
		return
	}
	if errors.Is(err, research.ErrVariantNotConfigured) || errors.Is(err, research.ErrVariantRequestInvalid) {
		if errors.Is(err, research.ErrVariantRequestInvalid) {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid variant request")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "variant service is not configured")
		return
	}
	if errors.Is(err, research.ErrHypothesisLoopBound) {
		writeError(w, http.StatusConflict, "hypothesis_loop_bound", "hypothesis experiment loop bound reached")
		return
	}
	if errors.Is(err, research.ErrHypothesisCycle) {
		writeError(w, http.StatusBadRequest, "hypothesis_cycle", "hypothesis parent cycle rejected")
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "conflict", "conflict")
		return
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "not configured") || strings.Contains(msg, "unavailable") {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research service is not configured")
		return
	}
	writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
}

func decodeResearchJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func decodeResearchJSONAllowEmpty(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func isMaxBytesErr(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr) || strings.Contains(strings.ToLower(err.Error()), "request body too large")
}

func writeDecodeErr(w http.ResponseWriter, err error) {
	if isMaxBytesErr(err) {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "request body exceeds size limit")
		return
	}
	writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
}

// --- Patches ---------------------------------------------------------------

type researchPatchImportRequest struct {
	EngagementID   string `json:"engagement_id,omitempty"`
	CVEID          string `json:"cve_id,omitempty"`
	Source         string `json:"source,omitempty"`
	Title          string `json:"title,omitempty"`
	RepoURL        string `json:"repo_url,omitempty"`
	License        string `json:"license"`
	LicenseNote    string `json:"license_note,omitempty"`
	PatchRef       string `json:"patch_ref,omitempty"`
	Trust          string `json:"trust,omitempty"`
	Provenance     string `json:"provenance,omitempty"`
	ProvenanceJSON string `json:"provenance_json,omitempty"`
	Diff           string `json:"diff,omitempty"`
	DiffBase64     string `json:"diff_base64,omitempty"`
	ArtifactID     string `json:"artifact_id,omitempty"`
	ApprovalID     string `json:"approval_id,omitempty"`
	ApprovalHash   string `json:"approval_hash,omitempty"`
}

func (s *Server) researchPatchView(rs *research.Services, p domain.PatchRecord) map[string]any {
	red := s.apiRedactor()
	provenance := redactJSONStrict(p.ProvenanceJSON, red)
	return map[string]any{
		"id":               p.ID,
		"cve_id":           p.CVEID,
		"source":           red.RedactString(p.Source),
		"title":            red.RedactString(p.Title),
		"repo_url":         red.RedactString(p.RepoURL),
		"license":          p.License,
		"license_note":     red.RedactString(p.LicenseNote),
		"trust":            string(p.Trust),
		"patch_ref":        red.RedactString(p.PatchRef),
		"diff_sha256":      p.DiffSHA256,
		"diff_artifact_id": p.DiffArtifactID,
		"provenance_json":  provenance,
		"created_at":       p.CreatedAt,
		"updated_at":       p.UpdatedAt,
	}
}

func (s *Server) postResearchPatch(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Patches == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research patch service is not configured")
		return
	}
	var req researchPatchImportRequest
	if err := decodeResearchJSON(w, r, &req, 2<<20); err != nil {
		writeDecodeErr(w, err)
		return
	}
	license := strings.TrimSpace(req.License)
	if license == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "license is required")
		return
	}
	prov := strings.TrimSpace(req.ProvenanceJSON)
	if prov == "" {
		prov = strings.TrimSpace(req.Provenance)
	}
	if prov == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "provenance is required")
		return
	}
	sources := 0
	if strings.TrimSpace(req.Diff) != "" {
		sources++
	}
	if strings.TrimSpace(req.DiffBase64) != "" {
		sources++
	}
	if strings.TrimSpace(req.ArtifactID) != "" {
		sources++
	}
	if sources != 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "exactly one of diff, diff_base64 or artifact_id is required")
		return
	}
	var diffBytes []byte
	if strings.TrimSpace(req.DiffBase64) != "" {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.DiffBase64))
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "diff_base64 is invalid")
			return
		}
		diffBytes = decoded
	} else if strings.TrimSpace(req.Diff) != "" {
		diffBytes = []byte(req.Diff)
	}
	if int64(len(diffBytes)) > research.MaxPatchDiffBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "diff exceeds size limit")
		return
	}
	diffBindingBytes := diffBytes
	if len(diffBindingBytes) == 0 && strings.TrimSpace(req.ArtifactID) != "" {
		if data, _, rerr := rs.Artifacts.Read(r.Context(), strings.TrimSpace(req.ArtifactID), research.MaxPatchDiffBytes+1); rerr == nil {
			diffBindingBytes = data
		}
	}
	diffBindingSHA := ""
	if len(diffBindingBytes) > 0 {
		sum := sha256.Sum256(diffBindingBytes)
		diffBindingSHA = hex.EncodeToString(sum[:])
	}
	engID := strings.TrimSpace(req.EngagementID)
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	if engID != "" {
		if !s.precheckResearchCapsCtx(r.Context(), w, rs, engID, "", "") {
			return
		}
		approvals, ok := s.requireResearchApprovals(w, rs)
		if !ok {
			return
		}
		decision, err := approvals.Evaluate(r.Context(), engID, "source_ingest", "low", "")
		if err != nil {
			s.writeResearchError(w, engID, "", err)
			return
		}
		if decision.Decision == policy.DecisionDeny {
			writeError(w, http.StatusForbidden, "policy_denied", "research policy denied the request")
			return
		}
		if decision.Decision == policy.DecisionStepUp || approvalID != "" || approvalHash != "" {
			actionReq := research.PatchImportApprovalRequest(engID, strings.TrimSpace(req.CVEID), diffBindingSHA)
			plannedRef := "research_patch_import:" + uuid.NewString()
			targetRef := plannedRef
			if approvalID == "" && approvalHash == "" {
				targetRef = ""
			}
			if _, err := approvals.RequireOrConsume(r.Context(), actionReq, approvalID, approvalHash, "operator", targetRef); err != nil {
				s.writeResearchError(w, engID, "", err)
				return
			}
		}
	}
	imp := research.PatchImport{
		CVEID: req.CVEID, Source: req.Source, Title: req.Title, RepoURL: req.RepoURL,
		License: license, LicenseNote: req.LicenseNote, PatchRef: req.PatchRef,
		Trust: req.Trust, ProvenanceJSON: prov, Diff: diffBytes, DiffArtifactID: req.ArtifactID,
	}
	rec, created, err := rs.Patches.ImportPatchIfNew(r.Context(), imp)
	if err != nil {
		s.writeResearchError(w, engID, "", err)
		return
	}
	if rec == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	s.recordOperatorAuditEvent(r, "research_patch_imported", map[string]any{
		"patch_id": rec.ID, "cve_id": rec.CVEID, "created": created,
		"diff_sha256": rec.DiffSHA256, "license_set": rec.License != "",
		"trust": string(rec.Trust), "engagement_id": engID,
	}, s.deps.Now().UTC())
	view := s.researchPatchView(rs, *rec)
	view["created"] = created
	writeJSON(w, status, view)
}

func (s *Server) listResearchPatches(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Patches == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research patch service is not configured")
		return
	}
	limit := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > 50 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be between 1 and 50")
			return
		}
		limit = n
	}
	query := strings.TrimSpace(r.URL.Query().Get("query"))
	cve := strings.TrimSpace(r.URL.Query().Get("cve"))
	if cve == "" {
		cve = strings.TrimSpace(r.URL.Query().Get("cve_id"))
	}
	if query != "" {
		hits, err := rs.Patches.SearchPatchesFTS(r.Context(), query, limit)
		if err != nil {
			s.writeResearchError(w, "", "", err)
			return
		}
		out := make([]map[string]any, 0, len(hits))
		for _, hit := range hits {
			view := s.researchPatchView(rs, hit.PatchRecord)
			view["snippet"] = s.apiRedactor().RedactString(hit.Snippet)
			view["score"] = hit.Score
			out = append(out, view)
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": out})
		return
	}
	if cve != "" {
		rec, err := rs.Patches.FindPatchByCVE(r.Context(), cve)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusOK, map[string]any{"data": []any{}})
				return
			}
			s.writeResearchError(w, "", "", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": []map[string]any{s.researchPatchView(rs, *rec)}})
		return
	}
	recs, err := rs.Store.ListPatches(r.Context())
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	if len(recs) > limit {
		recs = recs[:limit]
	}
	out := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		out = append(out, s.researchPatchView(rs, rec))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) postResearchPatchRefresh(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireResearch(w); !ok {
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var req struct{}
	if err := decodeResearchJSONAllowEmpty(w, r, &req, 512); err != nil {
		writeDecodeErr(w, err)
		return
	}
	raw, _ := json.Marshal(engine.ResearchPatchRefreshPayload{})
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchPatchRefresh, raw)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_patch_refresh_requested", map[string]any{"job_id": jobID}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID})
}

// --- Fuzz ------------------------------------------------------------------

type researchFuzzHarnessRequest struct {
	EngagementID  string `json:"engagement_id"`
	SourceAssetID string `json:"source_asset_id"`
	Entrypoint    string `json:"entrypoint"`
	Engine        string `json:"engine"`
}

func (s *Server) postFuzzHarness(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Harness == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "fuzz harness service is not configured")
		return
	}
	var req researchFuzzHarnessRequest
	if err := decodeResearchJSON(w, r, &req, research.MaxHarnessRequestBytes); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.SourceAssetID = strings.TrimSpace(req.SourceAssetID)
	req.Entrypoint = strings.TrimSpace(req.Entrypoint)
	req.Engine = strings.ToLower(strings.TrimSpace(req.Engine))
	if req.EngagementID == "" || req.SourceAssetID == "" || req.Entrypoint == "" || req.Engine == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id, source_asset_id, entrypoint and engine are required")
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, req.EngagementID, "", "") {
		return
	}
	draft, err := rs.Harness.Generate(r.Context(), research.HarnessRequest{
		EngagementID: req.EngagementID, SourceAssetID: req.SourceAssetID,
		Entrypoint: req.Entrypoint, Engine: req.Engine,
	})
	if err != nil {
		s.writeResearchError(w, req.EngagementID, "", err)
		return
	}
	s.recordOperatorAuditEvent(r, "research_fuzz_harness_generated", map[string]any{
		"engagement_id": req.EngagementID, "source_asset_id": req.SourceAssetID,
		"artifact_id": draft.ArtifactID, "sha256": draft.SHA256,
		"engine": draft.Engine, "files": len(draft.Files),
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusCreated, map[string]any{
		"source_asset_id": draft.SourceAssetID,
		"entrypoint":      draft.Entrypoint,
		"engine":          draft.Engine,
		"artifact_id":     draft.ArtifactID,
		"sha256":          draft.SHA256,
		"files":           draft.Files,
		"metadata_json":   redactJSONRaw(draft.MetadataJSON, s.apiRedactor()),
	})
}

type researchFuzzCampaignRequest struct {
	EngagementID      string          `json:"engagement_id"`
	RunID             string          `json:"run_id,omitempty"`
	NodeID            string          `json:"node_id,omitempty"`
	TargetSourceID    string          `json:"target_source_id"`
	HarnessArtifactID string          `json:"harness_artifact_id"`
	Engine            string          `json:"engine"`
	Budget            research.Budget `json:"budget"`
	ApprovalID        string          `json:"approval_id,omitempty"`
	ApprovalHash      string          `json:"approval_hash,omitempty"`
}

func (s *Server) researchFuzzCampaignView(c domain.FuzzCampaign) map[string]any {
	red := s.apiRedactor()
	return map[string]any{
		"id":                  c.ID,
		"engagement_id":       c.EngagementID,
		"node_id":             c.NodeID,
		"target_source_id":    c.TargetSourceID,
		"harness_artifact_id": c.HarnessArtifactID,
		"engine":              string(c.Engine),
		"status":              string(c.Status),
		"budget_json":         redactJSONRaw(c.BudgetJSON, red),
		"corpus_artifact_id":  c.CorpusArtifactID,
		"coverage_json":       redactJSONRaw(c.CoverageJSON, red),
		"error":               red.RedactString(c.Error),
		"started_at":          c.StartedAt,
		"ended_at":            c.EndedAt,
		"created_at":          c.CreatedAt,
		"updated_at":          c.UpdatedAt,
	}
}

func (s *Server) postFuzzCampaign(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Fuzz == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research fuzz service is not configured")
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var req researchFuzzCampaignRequest
	if err := decodeResearchJSON(w, r, &req, research.MaxCampaignRequestBytes); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.TargetSourceID = strings.TrimSpace(req.TargetSourceID)
	req.HarnessArtifactID = strings.TrimSpace(req.HarnessArtifactID)
	req.Engine = strings.ToLower(strings.TrimSpace(req.Engine))
	req.ApprovalID = strings.TrimSpace(req.ApprovalID)
	req.ApprovalHash = strings.TrimSpace(req.ApprovalHash)
	if req.EngagementID == "" || req.RunID == "" || req.TargetSourceID == "" || req.HarnessArtifactID == "" || req.Engine == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id, run_id, target_source_id, harness_artifact_id and engine are required")
		return
	}
	if (req.ApprovalID == "") != (req.ApprovalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return
	}
	if _, err := research.ValidateEngagementRunScope(r.Context(), rs.Store, req.EngagementID, req.RunID); err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, req.EngagementID, req.RunID, req.NodeID) {
		return
	}
	// API queues campaigns without probing/requiring a sandbox runner; the
	// worker re-probes the pinned fuzz image and marks unavailable honestly.
	fuzz := *rs.Fuzz
	fuzz.DeferAvailabilityProbe = true
	campaign, err := fuzz.StartCampaign(r.Context(), research.CampaignRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetSourceID: req.TargetSourceID, HarnessArtifactID: req.HarnessArtifactID,
		Engine: req.Engine, Budget: req.Budget,
		ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
	})
	if err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return
	}
	if campaign == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	approvalRef := ""
	if req.ApprovalID != "" || req.ApprovalHash != "" {
		approvalRef = "fuzz_campaign:" + campaign.ID
	}
	payload := engine.FuzzCampaignJobPayload{
		CampaignID: campaign.ID, EngagementID: campaign.EngagementID,
		RunID: req.RunID, NodeID: campaign.NodeID,
		ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
		ApprovalRef: approvalRef,
	}
	raw, _ := json.Marshal(payload)
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindFuzzCampaign, raw)
	if err != nil {
		now := s.deps.Now().UTC()
		campaign.Status = domain.FuzzCampaignStatusFailed
		campaign.Error = "enqueue_failed"
		campaign.EndedAt = &now
		campaign.UpdatedAt = now
		_ = rs.Store.UpdateFuzzCampaign(context.WithoutCancel(r.Context()), *campaign)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_fuzz_campaign_requested", map[string]any{
		"campaign_id": campaign.ID, "engagement_id": campaign.EngagementID,
		"job_id": jobID, "engine": string(campaign.Engine),
		"target_source_id": campaign.TargetSourceID, "harness_artifact_id": campaign.HarnessArtifactID,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"campaign_id": campaign.ID, "job_id": jobID})
}

func (s *Server) listFuzzCampaigns(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	engID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if engID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	campaigns, err := rs.Store.ListFuzzCampaignsByEngagement(r.Context(), engID)
	if err != nil {
		s.writeResearchError(w, engID, "", err)
		return
	}
	out := make([]map[string]any, 0, len(campaigns))
	for _, c := range campaigns {
		out = append(out, s.researchFuzzCampaignView(c))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getFuzzCampaign(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	c, err := rs.Store.GetFuzzCampaign(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	writeJSON(w, http.StatusOK, s.researchFuzzCampaignView(*c))
}

func (s *Server) stopFuzzCampaign(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Fuzz == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research fuzz service is not configured")
		return
	}
	var body struct{}
	if err := decodeResearchJSONAllowEmpty(w, r, &body, 512); err != nil {
		writeDecodeErr(w, err)
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	c, err := rs.Store.GetFuzzCampaign(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	if err := rs.Fuzz.StopCampaign(r.Context(), id); err != nil {
		s.writeResearchError(w, c.EngagementID, "", err)
		return
	}
	updated, err := rs.Store.GetFuzzCampaign(r.Context(), id)
	if err != nil || updated == nil {
		updated = c
	}
	s.recordOperatorAuditEvent(r, "research_fuzz_campaign_stopped", map[string]any{
		"campaign_id": id, "engagement_id": c.EngagementID, "status": string(updated.Status),
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusOK, s.researchFuzzCampaignView(*updated))
}

func (s *Server) researchCrashView(rs *research.Services, c domain.FuzzCrash) map[string]any {
	red := s.apiRedactor()
	return map[string]any{
		"id":                          c.ID,
		"campaign_id":                 c.CampaignID,
		"engagement_id":               c.EngagementID,
		"stack_hash":                  c.StackHash,
		"crash_input_artifact_id":     c.CrashInputArtifactID,
		"minimized_input_artifact_id": c.MinimizedInputArtifactID,
		"triage_json":                 redactJSONRaw(c.TriageJSON, red),
		"status":                      string(c.Status),
		"finding_id":                  c.FindingID,
		"created_at":                  c.CreatedAt,
		"updated_at":                  c.UpdatedAt,
	}
}

func (s *Server) listFuzzCrashes(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	campaignID := strings.TrimSpace(r.URL.Query().Get("campaign_id"))
	if campaignID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "campaign_id is required")
		return
	}
	if _, err := rs.Store.GetFuzzCampaign(r.Context(), campaignID); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	crashes, err := rs.Store.ListFuzzCrashesByCampaign(r.Context(), campaignID)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	out := make([]map[string]any, 0, len(crashes))
	for _, c := range crashes {
		out = append(out, s.researchCrashView(rs, c))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getFuzzCrash(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	c, err := rs.Store.GetFuzzCrash(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	writeJSON(w, http.StatusOK, s.researchCrashView(rs, *c))
}

func (s *Server) minimizeFuzzCrash(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var body struct{}
	if err := decodeResearchJSONAllowEmpty(w, r, &body, 512); err != nil {
		writeDecodeErr(w, err)
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	crash, err := rs.Store.GetFuzzCrash(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	campaign, err := rs.Store.GetFuzzCampaign(r.Context(), crash.CampaignID)
	if err != nil {
		s.writeResearchError(w, crash.EngagementID, "", err)
		return
	}
	runID, err := research.ResolveCrashRunScope(r.Context(), rs.Store, crash, campaign, "")
	if err != nil {
		s.writeResearchError(w, crash.EngagementID, "", err)
		return
	}
	nodeID := campaign.NodeID
	if !s.precheckResearchCrashCaps(r.Context(), w, rs, crash, campaign, runID, nodeID) {
		return
	}
	raw, _ := json.Marshal(engine.ResearchCrashMinimizePayload{CrashID: id})
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchCrashMinimize, raw)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_crash_minimize_requested", map[string]any{
		"crash_id": id, "campaign_id": crash.CampaignID, "engagement_id": crash.EngagementID, "job_id": jobID,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID})
}

type fuzzCrashConvertRequest struct {
	research.FindingDraft
	Nested *research.FindingDraft `json:"finding_draft,omitempty"`
}

func (s *Server) convertFuzzCrash(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Crash == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research crash service is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	crash, err := rs.Store.GetFuzzCrash(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	campaign, err := rs.Store.GetFuzzCampaign(r.Context(), crash.CampaignID)
	if err != nil {
		s.writeResearchError(w, crash.EngagementID, "", err)
		return
	}
	var wire fuzzCrashConvertRequest
	if err := decodeResearchJSONAllowEmpty(w, r, &wire, 64<<10); err != nil {
		writeDecodeErr(w, err)
		return
	}
	draft := wire.FindingDraft
	if wire.Nested != nil {
		draft = *wire.Nested
	}
	if strings.TrimSpace(string(draft.Severity)) == "" {
		draft.Severity = domain.SeverityMedium
	} else if !draft.Severity.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "severity is invalid")
		return
	}
	if math.IsNaN(draft.Confidence) || math.IsInf(draft.Confidence, 0) || draft.Confidence < 0 || draft.Confidence > 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "confidence must be between 0 and 1")
		return
	}
	if meta := strings.TrimSpace(draft.MetadataJSON); meta != "" && meta != "{}" {
		var obj map[string]any
		if err := json.Unmarshal([]byte(meta), &obj); err != nil || obj == nil {
			writeError(w, http.StatusBadRequest, "bad_request", "metadata_json must be a JSON object")
			return
		}
	}
	runID, err := research.ResolveCrashRunScope(r.Context(), rs.Store, crash, campaign, draft.RunID)
	if err != nil {
		s.writeResearchError(w, crash.EngagementID, draft.RunID, err)
		return
	}
	nodeID := strings.TrimSpace(draft.NodeID)
	if nodeID == "" {
		nodeID = campaign.NodeID
	}
	if !s.precheckResearchCrashCaps(r.Context(), w, rs, crash, campaign, runID, nodeID) {
		return
	}
	finding, err := rs.Crash.ConvertToFinding(r.Context(), id, research.ConvertRequest{FindingDraft: draft})
	if err != nil {
		s.writeResearchError(w, crash.EngagementID, "", err)
		return
	}
	if finding == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordOperatorAuditEvent(r, "research_crash_converted", map[string]any{
		"crash_id": id, "finding_id": finding.ID, "engagement_id": finding.EngagementID,
		"status": string(finding.Status), "verification_policy": finding.VerificationPolicy,
	}, s.deps.Now().UTC())
	view := s.researchFindingView(*finding, false)
	writeJSON(w, http.StatusCreated, view)
}

func (s *Server) researchFindingView(f domain.Finding, includeMetadata bool) map[string]any {
	red := s.apiRedactor()
	view := map[string]any{
		"id":                  f.ID,
		"engagement_id":       f.EngagementID,
		"run_id":              f.RunID,
		"node_id":             f.NodeID,
		"title":               red.RedactString(f.Title),
		"severity":            string(f.Severity),
		"vuln_class":          red.RedactString(f.VulnClass),
		"status":              string(f.Status),
		"verification_policy": f.VerificationPolicy,
		"summary":             red.RedactString(f.Summary),
		"impact":              red.RedactString(f.Impact),
		"remediation":         red.RedactString(f.Remediation),
		"confidence":          f.Confidence,
		"provenance_agent":    f.ProvenanceAgent,
		"provenance_node":     f.ProvenanceNode,
		"created_at":          f.CreatedAt,
		"updated_at":          f.UpdatedAt,
	}
	if includeMetadata {
		view["metadata_json"] = redactJSONRaw(f.MetadataJSON, red)
		view["verification_record_json"] = redactJSONRaw(f.VerificationRecordJSON, red)
	}
	return view
}

// --- Experiments -----------------------------------------------------------

type researchExperimentCreateRequest struct {
	EngagementID   string                          `json:"engagement_id"`
	RunID          string                          `json:"run_id"`
	NodeID         string                          `json:"node_id,omitempty"`
	HypothesisID   string                          `json:"hypothesis_id"`
	Environment    string                          `json:"environment,omitempty"`
	Baseline       research.RequestSpec            `json:"baseline"`
	Test           research.RequestSpec            `json:"test"`
	Compare        research.CompareSpec            `json:"compare"`
	NonDestructive bool                            `json:"non_destructive"`
	ApprovalID     string                          `json:"approval_id,omitempty"`
	ApprovalHash   string                          `json:"approval_hash,omitempty"`
	Approvals      []research.DifferentialApproval `json:"approvals,omitempty"`
}

func allowedExperimentMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func experimentMethodDestructive(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func (s *Server) postResearchExperiment(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Hypothesis == nil || rs.Differential == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research experiment services are not configured")
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var req researchExperimentCreateRequest
	if err := decodeResearchJSON(w, r, &req, 256<<10); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.HypothesisID = strings.TrimSpace(req.HypothesisID)
	req.Environment = strings.ToLower(strings.TrimSpace(req.Environment))
	req.ApprovalID = strings.TrimSpace(req.ApprovalID)
	req.ApprovalHash = strings.TrimSpace(req.ApprovalHash)
	if req.EngagementID == "" || req.RunID == "" || req.HypothesisID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id, run_id and hypothesis_id are required")
		return
	}
	if (req.ApprovalID == "") != (req.ApprovalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return
	}
	if (req.ApprovalID != "" || req.ApprovalHash != "") && len(req.Approvals) > 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "use either approval_id/approval_hash or approvals, not both")
		return
	}
	for i := range req.Approvals {
		req.Approvals[i].ActionClass = strings.ToLower(strings.TrimSpace(req.Approvals[i].ActionClass))
		req.Approvals[i].ApprovalID = strings.TrimSpace(req.Approvals[i].ApprovalID)
		req.Approvals[i].ApprovalHash = strings.TrimSpace(req.Approvals[i].ApprovalHash)
		if req.Approvals[i].ApprovalID == "" || req.Approvals[i].ApprovalHash == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "approvals require approval_id and approval_hash")
			return
		}
	}
	req.Baseline.Method = strings.ToUpper(strings.TrimSpace(req.Baseline.Method))
	req.Test.Method = strings.ToUpper(strings.TrimSpace(req.Test.Method))
	if !allowedExperimentMethod(req.Baseline.Method) || !allowedExperimentMethod(req.Test.Method) {
		writeError(w, http.StatusBadRequest, "bad_request", "experiment methods must be one of GET, HEAD, POST, PUT, PATCH, DELETE")
		return
	}
	if strings.TrimSpace(req.Baseline.URL) == "" || strings.TrimSpace(req.Test.URL) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "baseline and test urls are required")
		return
	}
	if err := research.ValidateExperimentRequestSpecs(req.Baseline, req.Test, rs.Redactor); err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return
	}
	destructive := experimentMethodDestructive(req.Baseline.Method) || experimentMethodDestructive(req.Test.Method)
	if destructive && req.NonDestructive {
		writeError(w, http.StatusBadRequest, "bad_request", "destructive methods contradict non_destructive=true")
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, req.EngagementID, req.RunID, req.NodeID) {
		return
	}
	if req.Environment == "" {
		if eng, gerr := rs.Store.GetEngagement(r.Context(), req.EngagementID); gerr == nil && eng != nil {
			req.Environment = strings.ToLower(string(eng.Environment.Effective()))
		}
	}
	setupDoc := map[string]any{
		"hypothesis_id":   req.HypothesisID,
		"environment":     req.Environment,
		"baseline":        req.Baseline,
		"test":            req.Test,
		"compare":         req.Compare,
		"non_destructive": req.NonDestructive,
		"destructive":     destructive,
	}
	setupRaw, err := json.Marshal(setupDoc)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid experiment request")
		return
	}
	approvals, ok := s.requireResearchApprovals(w, rs)
	if !ok {
		return
	}
	decision, err := approvals.Evaluate(r.Context(), req.EngagementID, "experiment_run", "medium", "")
	if err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return
	}
	if decision.Decision == policy.DecisionDeny {
		writeError(w, http.StatusForbidden, "policy_denied", "research policy denied the request")
		return
	}
	exp, err := rs.Hypothesis.StartExperiment(r.Context(), research.ExperimentRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		HypothesisID: req.HypothesisID, SetupJSON: string(setupRaw),
		Environment: req.Environment, ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
		Approvals: req.Approvals,
	})
	if err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return
	}
	if exp == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	setupHash, herr := research.ExperimentSetupHash(exp.SetupJSON)
	if herr != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	consumedCreds := append([]research.DifferentialApproval(nil), req.Approvals...)
	if req.ApprovalID != "" || req.ApprovalHash != "" {
		consumedCreds = append(consumedCreds, research.DifferentialApproval{
			ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
		})
	}
	payload := engine.ResearchExperimentRunPayload{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		HypothesisID: req.HypothesisID, ExperimentID: exp.ID, Environment: req.Environment,
		SetupHash:  setupHash,
		ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
		Approvals: consumedCreds,
	}
	if len(consumedCreds) > 0 {
		payload.ApprovalRef = "experiment:" + exp.ID
	}
	raw, _ := json.Marshal(payload)
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchExperimentRun, raw)
	if err != nil {
		now := s.deps.Now().UTC()
		exp.Status = domain.ExperimentStatusFailed
		exp.UpdatedAt = now
		_ = rs.Store.UpdateExperiment(context.WithoutCancel(r.Context()), *exp)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_experiment_requested", map[string]any{
		"experiment_id": exp.ID, "engagement_id": req.EngagementID, "run_id": req.RunID,
		"hypothesis_id": req.HypothesisID, "job_id": jobID, "destructive": destructive,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{
		"experiment_id": exp.ID, "id": exp.ID, "job_id": jobID, "status": string(exp.Status),
	})
}

func (s *Server) researchExperimentView(e domain.Experiment) map[string]any {
	red := s.apiRedactor()
	return map[string]any{
		"id":                e.ID,
		"run_id":            e.RunID,
		"node_id":           e.NodeID,
		"hypothesis_id":     e.HypothesisID,
		"setup_json":        redactJSONRaw(e.SetupJSON, red),
		"result_json":       redactJSONRaw(e.ResultJSON, red),
		"evidence_ids_json": redactJSONRaw(e.EvidenceIDsJSON, red),
		"status":            string(e.Status),
		"created_at":        e.CreatedAt,
		"updated_at":        e.UpdatedAt,
	}
}

func (s *Server) listResearchExperiments(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	runID := strings.TrimSpace(r.URL.Query().Get("run_id"))
	engID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if runID == "" && engID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "run_id or engagement_id is required")
		return
	}
	var exps []domain.Experiment
	var err error
	if runID != "" {
		if engID != "" {
			run, rerr := rs.Store.GetRun(r.Context(), runID)
			if rerr != nil {
				s.writeResearchError(w, engID, runID, rerr)
				return
			}
			if run.EngagementID != engID {
				writeError(w, http.StatusBadRequest, "bad_request", "run_id belongs to another engagement")
				return
			}
		}
		exps, err = rs.Store.ListExperimentsByRun(r.Context(), runID)
	} else {
		exps, err = research.ListExperimentsByEngagement(r.Context(), rs.Store, engID)
	}
	if err != nil {
		s.writeResearchError(w, engID, runID, err)
		return
	}
	out := make([]map[string]any, 0, len(exps))
	for _, e := range exps {
		out = append(out, s.researchExperimentView(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

// --- Replicas --------------------------------------------------------------

type researchReplicaCreateRequest struct {
	EngagementID    string `json:"engagement_id"`
	RunID           string `json:"run_id"`
	NodeID          string `json:"node_id,omitempty"`
	SourceAssetID   string `json:"source_asset_id"`
	BuildArtifactID string `json:"build_artifact_id,omitempty"`
	Version         string `json:"version,omitempty"`
	TargetBindingID string `json:"target_binding_id,omitempty"`
	TTLMinutes      int    `json:"ttl_minutes,omitempty"`
	ApprovalID      string `json:"approval_id,omitempty"`
	ApprovalHash    string `json:"approval_hash,omitempty"`
}

func (s *Server) researchReplicaView(sess *domain.Session) map[string]any {
	if sess == nil {
		return map[string]any{}
	}
	meta := map[string]any{}
	if strings.TrimSpace(sess.MetadataJSON) != "" {
		_ = json.Unmarshal([]byte(sess.MetadataJSON), &meta)
	}
	getStr := func(key string) string {
		if v, ok := meta[key].(string); ok {
			return v
		}
		return ""
	}
	// Never expose internal URL, container/VM ids, image refs, network names
	// or raw metadata.
	return map[string]any{
		"replica_id":        sess.ID,
		"id":                sess.ID,
		"engagement_id":     sess.EngagementID,
		"run_id":            sess.RunID,
		"node_id":           sess.NodeID,
		"status":            string(sess.Status),
		"source_asset_id":   getStr("source_asset_id"),
		"build_artifact_id": getStr("build_artifact_id"),
		"version":           getStr("version"),
		"target_binding_id": getStr("target_binding_id"),
		"expires_at":        sess.ExpiresAt,
		"created_at":        sess.CreatedAt,
		"updated_at":        sess.UpdatedAt,
	}
}

func isReplicaSession(sess *domain.Session) bool {
	if sess == nil {
		return false
	}
	meta := map[string]any{}
	if strings.TrimSpace(sess.MetadataJSON) != "" {
		_ = json.Unmarshal([]byte(sess.MetadataJSON), &meta)
	}
	if v, ok := meta["replica"].(bool); ok && v {
		return true
	}
	if v, ok := meta["replica_pending"].(bool); ok && v {
		return true
	}
	return false
}

func (s *Server) postResearchReplica(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Replica == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research replica service is not configured")
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var req researchReplicaCreateRequest
	if err := decodeResearchJSON(w, r, &req, 64<<10); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.SourceAssetID = strings.TrimSpace(req.SourceAssetID)
	req.BuildArtifactID = strings.TrimSpace(req.BuildArtifactID)
	req.Version = strings.TrimSpace(req.Version)
	req.TargetBindingID = strings.TrimSpace(req.TargetBindingID)
	req.ApprovalID = strings.TrimSpace(req.ApprovalID)
	req.ApprovalHash = strings.TrimSpace(req.ApprovalHash)
	if req.EngagementID == "" || req.RunID == "" || req.SourceAssetID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id, run_id and source_asset_id are required")
		return
	}
	if req.TTLMinutes < 0 || req.TTLMinutes > 1440 {
		writeError(w, http.StatusBadRequest, "bad_request", "ttl_minutes must be between 0 and 1440")
		return
	}
	if (req.ApprovalID == "") != (req.ApprovalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, req.EngagementID, req.RunID, req.NodeID) {
		return
	}
	ttl := time.Duration(req.TTLMinutes) * time.Minute
	plan, err := rs.Replica.PreflightProvision(r.Context(), research.ReplicaRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		SourceAssetID: req.SourceAssetID, BuildArtifactID: req.BuildArtifactID,
		Version: req.Version, TargetBindingID: req.TargetBindingID, TTL: ttl,
	})
	if err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return
	}
	if plan == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	plannedID := "repl_" + uuid.NewString()
	approvalRef := ""
	if plan.NeedApproval || req.ApprovalID != "" || req.ApprovalHash != "" {
		approvalRef = "replica:" + plannedID
		if _, err := rs.Replica.RequireOrConsumeProvisionApproval(r.Context(), plan, req.ApprovalID, req.ApprovalHash, plannedID); err != nil {
			s.writeResearchError(w, req.EngagementID, req.RunID, err)
			return
		}
	}
	provider := domain.SessionProviderDind
	kind := domain.SessionKindService
	if plan.VM || plan.ProviderName == "qemu" {
		provider = domain.SessionProviderQemu
		kind = domain.SessionKindVM
	}
	meta, _ := json.Marshal(map[string]any{
		"replica_pending":   true,
		"source_asset_id":   req.SourceAssetID,
		"build_artifact_id": plan.BuildArtifactID,
		"version":           plan.Version,
		"target_binding_id": plan.TargetBindingID,
	})
	now := s.deps.Now().UTC()
	sess := domain.Session{
		ID: plannedID, EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		Provider: provider, Kind: kind, Status: domain.SessionStatusCreating,
		ImageRef: plan.ImageRef, ExpiresAt: now.Add(plan.TTL),
		CleanupSpecJSON: "{}", MetadataJSON: string(meta),
		CreatedAt: now, UpdatedAt: now,
	}
	if err := rs.Store.CreateSession(r.Context(), sess); err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return
	}
	payload := engine.ResearchReplicaProvisionPayload{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		ReplicaID: plannedID, SourceAssetID: req.SourceAssetID,
		BuildArtifactID: req.BuildArtifactID, Version: req.Version,
		TargetBindingID: req.TargetBindingID, TTLMinutes: req.TTLMinutes,
		ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash, ApprovalRef: approvalRef,
	}
	raw, _ := json.Marshal(payload)
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchReplicaProvision, raw)
	if err != nil {
		_ = rs.Store.UpdateSessionStatus(context.WithoutCancel(r.Context()), plannedID, domain.SessionStatusFailed, "", "")
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_replica_requested", map[string]any{
		"replica_id": plannedID, "engagement_id": req.EngagementID, "run_id": req.RunID,
		"source_asset_id": req.SourceAssetID, "job_id": jobID,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{
		"replica_id": plannedID, "id": plannedID, "job_id": jobID, "status": string(domain.SessionStatusCreating),
	})
}

func (s *Server) getResearchReplica(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	sess, err := rs.Store.GetSession(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	if !isReplicaSession(sess) {
		writeError(w, http.StatusNotFound, "not_found", "replica not found")
		return
	}
	writeJSON(w, http.StatusOK, s.researchReplicaView(sess))
}

func (s *Server) stopResearchReplica(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var body struct{}
	if err := decodeResearchJSONAllowEmpty(w, r, &body, 512); err != nil {
		writeDecodeErr(w, err)
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	sess, err := rs.Store.GetSession(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	if !isReplicaSession(sess) {
		writeError(w, http.StatusNotFound, "not_found", "replica not found")
		return
	}
	raw, _ := json.Marshal(engine.ResearchReplicaStopPayload{
		SessionID: id, EngagementID: sess.EngagementID, RunID: sess.RunID, NodeID: sess.NodeID,
	})
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchReplicaStop, raw)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_replica_stop_requested", map[string]any{
		"replica_id": id, "engagement_id": sess.EngagementID, "job_id": jobID,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"replica_id": id, "job_id": jobID})
}

// --- OAST ------------------------------------------------------------------

type researchOASTCreateRequest struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	TTLMinutes   int    `json:"ttl_minutes,omitempty"`
	ApprovalID   string `json:"approval_id,omitempty"`
	ApprovalHash string `json:"approval_hash,omitempty"`
}

func (s *Server) researchOASTSessionView(sess *domain.OASTSession) map[string]any {
	if sess == nil {
		return map[string]any{}
	}
	// Never expose token_encrypted, server URL, client id or correlation
	// domain (server-side correlation metadata).
	return map[string]any{
		"id":            sess.ID,
		"session_id":    sess.ID,
		"engagement_id": sess.EngagementID,
		"run_id":        sess.RunID,
		"node_id":       sess.NodeID,
		"status":        string(sess.Status),
		"ttl_seconds":   sess.TTLSeconds,
		"expires_at":    sess.ExpiresAt,
		"created_at":    sess.CreatedAt,
		"updated_at":    sess.UpdatedAt,
	}
}

func (s *Server) postOASTSession(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.OAST == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research OAST service is not configured")
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var req researchOASTCreateRequest
	if err := decodeResearchJSON(w, r, &req, 64<<10); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.NodeID = strings.TrimSpace(req.NodeID)
	req.ApprovalID = strings.TrimSpace(req.ApprovalID)
	req.ApprovalHash = strings.TrimSpace(req.ApprovalHash)
	if req.EngagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	if req.TTLMinutes < 0 || req.TTLMinutes > 240 {
		writeError(w, http.StatusBadRequest, "bad_request", "ttl_minutes must be between 0 and 240")
		return
	}
	if (req.ApprovalID == "") != (req.ApprovalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, req.EngagementID, req.RunID, req.NodeID) {
		return
	}
	ttl := time.Duration(req.TTLMinutes) * time.Minute
	plan, err := rs.OAST.PreflightStart(r.Context(), research.OASTRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID, TTL: ttl,
	})
	if err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return
	}
	if plan == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	plannedID := uuid.NewString()
	approvalRef := ""
	if plan.NeedApproval || req.ApprovalID != "" || req.ApprovalHash != "" {
		approvalRef = "oast_session:" + plannedID
		if _, err := rs.OAST.RequireOrConsumeStartApproval(r.Context(), plan, req.ApprovalID, req.ApprovalHash, plannedID); err != nil {
			s.writeResearchError(w, req.EngagementID, req.RunID, err)
			return
		}
	}
	now := s.deps.Now().UTC()
	sess := domain.OASTSession{
		ID: plannedID, EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		Status: domain.OASTStatusStarting, TTLSeconds: plan.TTLSeconds,
		ExpiresAt: now.Add(plan.TTL), CreatedAt: now, UpdatedAt: now,
	}
	if err := rs.Store.CreateOASTSession(r.Context(), sess); err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return
	}
	payload := engine.ResearchOASTStartPayload{
		SessionID: plannedID, EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TTLSeconds: plan.TTLSeconds, ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
		ApprovalRef: approvalRef,
	}
	raw, _ := json.Marshal(payload)
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchOASTStart, raw)
	if err != nil {
		_ = rs.Store.UpdateOASTSession(context.WithoutCancel(r.Context()), domain.OASTSession{
			ID: plannedID, Status: domain.OASTStatusFailed, UpdatedAt: s.deps.Now().UTC(),
		})
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_oast_session_requested", map[string]any{
		"session_id": plannedID, "engagement_id": req.EngagementID, "run_id": req.RunID,
		"job_id": jobID, "ttl_seconds": plan.TTLSeconds,
	}, s.deps.Now().UTC())
	view := s.researchOASTSessionView(&sess)
	view["session_id"] = plannedID
	// Include job_id at top level for enqueue-centric clients.
	view["job_id"] = jobID
	writeJSON(w, http.StatusAccepted, view)
}

func (s *Server) listOASTSessions(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	engID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if engID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	sessions, err := rs.Store.ListOASTSessionsByEngagement(r.Context(), engID)
	if err != nil {
		s.writeResearchError(w, engID, "", err)
		return
	}
	out := make([]map[string]any, 0, len(sessions))
	for i := range sessions {
		out = append(out, s.researchOASTSessionView(&sessions[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) postOASTPoll(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var body struct{}
	if err := decodeResearchJSONAllowEmpty(w, r, &body, 512); err != nil {
		writeDecodeErr(w, err)
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	sess, err := rs.Store.GetOASTSession(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, sess.EngagementID, sess.RunID, sess.NodeID) {
		return
	}
	raw, _ := json.Marshal(engine.ResearchOASTPollPayload{SessionID: id})
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchOASTPoll, raw)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_oast_poll_requested", map[string]any{
		"session_id": id, "engagement_id": sess.EngagementID, "job_id": jobID,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"session_id": id, "job_id": jobID})
}

func (s *Server) postOASTStop(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var body struct{}
	if err := decodeResearchJSONAllowEmpty(w, r, &body, 512); err != nil {
		writeDecodeErr(w, err)
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	sess, err := rs.Store.GetOASTSession(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	raw, _ := json.Marshal(engine.ResearchOASTStopPayload{SessionID: id})
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchOASTStop, raw)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_oast_stop_requested", map[string]any{
		"session_id": id, "engagement_id": sess.EngagementID, "job_id": jobID,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"session_id": id, "job_id": jobID})
}

func (s *Server) getOASTInteractions(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetOASTSession(r.Context(), id); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	items, err := rs.Store.ListOASTInteractionsBySession(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	if len(items) > 100 {
		items = items[:100]
	}
	red := s.apiRedactor()
	out := make([]map[string]any, 0, len(items))
	for _, in := range items {
		content := ""
		truncated := false
		if strings.TrimSpace(in.RawArtifactID) != "" {
			data, _, rerr := rs.Artifacts.Read(r.Context(), in.RawArtifactID, 4096+1)
			if rerr == nil {
				if len(data) > 4096 {
					data = data[:4096]
					truncated = true
				}
				content = sanitizeResearchPlainText(red.RedactString(string(data)))
				if len(content) > 4096 {
					content = content[:4096]
					truncated = true
				}
			}
		}
		out = append(out, map[string]any{
			"id":                    in.ID,
			"interaction_id":        in.ID,
			"session_id":            in.SessionID,
			"correlation_id":        red.RedactString(in.CorrelationID),
			"protocol":              red.RedactString(in.Protocol),
			"remote_addr":           red.RedactString(in.RemoteAddr),
			"raw_sha256":            in.RawSHA256,
			"matched_experiment_id": in.MatchedExperimentID,
			"created_at":            in.CreatedAt,
			"content":               content,
			"truncated":             truncated,
			"trust":                 "untrusted",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func sanitizeResearchPlainText(s string) string {
	s = strings.ToValidUTF8(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// --- Verify / CVE candidate ------------------------------------------------

type researchVerifyCreateRequest struct {
	Mode             string `json:"mode"`
	RequireMinimized bool   `json:"require_minimized,omitempty"`
	ApprovalID       string `json:"approval_id,omitempty"`
	ApprovalHash     string `json:"approval_hash,omitempty"`
}

func (s *Server) postResearchVerify(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Verify == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research verifier is not configured")
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	findingID := strings.TrimSpace(chi.URLParam(r, "id"))
	finding, err := rs.Store.GetFinding(r.Context(), findingID)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	var req researchVerifyCreateRequest
	if err := decodeResearchJSON(w, r, &req, 64<<10); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	if req.Mode != "lab_replica" && req.Mode != "live_target" {
		writeError(w, http.StatusBadRequest, "bad_request", "mode must be lab_replica or live_target")
		return
	}
	req.ApprovalID = strings.TrimSpace(req.ApprovalID)
	req.ApprovalHash = strings.TrimSpace(req.ApprovalHash)
	if (req.ApprovalID == "") != (req.ApprovalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return
	}
	if finding.VerificationPolicy != domain.VerificationPolicyResearchRepro {
		writeError(w, http.StatusBadRequest, "bad_request", "finding is not research_repro")
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, finding.EngagementID, finding.RunID, finding.NodeID) {
		return
	}
	targetRef := ""
	if req.Mode == "live_target" {
		targetRef = research.ResolveResearchVerifyTargetRef(r.Context(), rs.Store, *finding)
	}
	approvals, ok := s.requireResearchApprovals(w, rs)
	if !ok {
		return
	}
	actionReq, err := research.VerifyApprovalRequestForFinding(r.Context(), rs.Store, *finding, finding.RunID, req.Mode, req.RequireMinimized, targetRef)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid verification request")
		return
	}
	decision, err := approvals.Evaluate(r.Context(), finding.EngagementID, actionReq.ActionClass, actionReq.Risk, "")
	if err != nil {
		s.writeResearchError(w, finding.EngagementID, finding.RunID, err)
		return
	}
	if decision.Decision == policy.DecisionDeny {
		writeError(w, http.StatusForbidden, "policy_denied", "research policy denied the request")
		return
	}
	approvalRef := ""
	if decision.Decision == policy.DecisionStepUp || req.ApprovalID != "" || req.ApprovalHash != "" {
		plannedRef := "research_verify:" + finding.ID + ":" + req.Mode + ":" + uuid.NewString()
		consumeRef := plannedRef
		if req.ApprovalID == "" && req.ApprovalHash == "" {
			consumeRef = ""
		}
		if _, err := approvals.RequireOrConsume(r.Context(), actionReq, req.ApprovalID, req.ApprovalHash, "operator", consumeRef); err != nil {
			s.writeResearchError(w, finding.EngagementID, finding.RunID, err)
			return
		}
		approvalRef = plannedRef
	}
	payload := engine.ResearchVerifyPayload{
		EngagementID: finding.EngagementID, RunID: finding.RunID, FindingID: finding.ID,
		Mode: req.Mode, RequireMinimized: req.RequireMinimized, TargetRef: targetRef,
		ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash, ApprovalRef: approvalRef,
	}
	raw, _ := json.Marshal(payload)
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchVerify, raw)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_verify_requested", map[string]any{
		"finding_id": finding.ID, "engagement_id": finding.EngagementID,
		"job_id": jobID, "mode": req.Mode, "require_minimized": req.RequireMinimized,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"finding_id": finding.ID, "job_id": jobID, "mode": req.Mode})
}

func (s *Server) getResearchCVECandidate(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	findingID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetFinding(r.Context(), findingID); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	evidence, err := rs.Store.ListEvidenceByFinding(r.Context(), findingID)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	var artifactID string
	for i := len(evidence) - 1; i >= 0; i-- {
		ev := evidence[i]
		if strings.HasPrefix(ev.Citation, "research_cve_candidate:") || strings.Contains(ev.ProvenanceJSON, `"kind":"research_cve_candidate"`) {
			artifactID = strings.TrimSpace(ev.ArtifactID)
			if artifactID != "" {
				break
			}
		}
	}
	if artifactID == "" {
		writeError(w, http.StatusNotFound, "not_found", "CVE candidate report not built")
		return
	}
	data, _, err := rs.Artifacts.Read(r.Context(), artifactID, 2<<20)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "CVE candidate report artifact unavailable")
		return
	}
	var report map[string]any
	if err := json.Unmarshal(data, &report); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "CVE candidate report invalid")
		return
	}
	// Final defensive redaction of all string values before returning preview.
	writeJSON(w, http.StatusOK, redactJSONValueForResponse(string(data), s.apiRedactor()))
}

func (s *Server) postResearchCVECandidate(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Verify == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research verifier is not configured")
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var req struct{}
	if err := decodeResearchJSONAllowEmpty(w, r, &req, 512); err != nil {
		writeDecodeErr(w, err)
		return
	}
	findingID := strings.TrimSpace(chi.URLParam(r, "id"))
	finding, err := rs.Store.GetFinding(r.Context(), findingID)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	if finding.VerificationPolicy != domain.VerificationPolicyResearchRepro {
		writeError(w, http.StatusBadRequest, "bad_request", "finding is not research_repro")
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, finding.EngagementID, finding.RunID, finding.NodeID) {
		return
	}
	raw, _ := json.Marshal(engine.ResearchCVECandidatePayload{
		EngagementID: finding.EngagementID, FindingID: finding.ID,
	})
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchCVECandidate, raw)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_cve_candidate_requested", map[string]any{
		"finding_id": finding.ID, "engagement_id": finding.EngagementID, "job_id": jobID,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"finding_id": finding.ID, "job_id": jobID})
}

// --- Experiments -----------------------------------------------------------
