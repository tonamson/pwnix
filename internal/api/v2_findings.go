package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/chaingraph"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/evidence"
	"pwnix/internal/poc"
	"pwnix/internal/store"
)

// retestFinding re-runs a finding's http PoC against the in-scope target to
// check whether the issue is still exploitable. For a lab engagement with the
// auto-approve policy the replay is enqueued immediately; a real target leaves
// the approval pending for the operator (pending=true, no replay yet).
func (s *Server) retestFinding(w http.ResponseWriter, r *http.Request) {
	if s.deps.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "run engine is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	res, err := s.deps.Engine.RetestFinding(r.Context(), id)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "finding not found")
		case errors.Is(err, engine.ErrRetestNoPOC):
			writeError(w, http.StatusUnprocessableEntity, "retest_no_poc", err.Error())
		case errors.Is(err, engine.ErrRetestNoTarget):
			writeError(w, http.StatusUnprocessableEntity, "retest_no_target", err.Error())
		default:
			writeStoreErr(w, err, "finding not found")
		}
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"approval_id":       res.ApprovalID,
		"replay_request_id": res.ReplayRequestID,
		"pending":           res.Pending,
	})
}

func (s *Server) requireVerify(w http.ResponseWriter) bool {
	if s.deps.Verify == nil || s.deps.Verify.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "verification service is not configured")
		return false
	}
	return true
}

type findingTrafficEvidenceRequest struct {
	Request         evidence.TrafficPayload `json:"request"`
	Response        evidence.TrafficPayload `json:"response"`
	CaptureSource   string                  `json:"capture_source,omitempty"`
	ScopeRef        string                  `json:"scope_ref,omitempty"`
	ApprovalID      string                  `json:"approval_id,omitempty"`
	ArtifactID      string                  `json:"artifact_id,omitempty"`
	ExemptionScopes []string                `json:"exemption_scopes,omitempty"`
}

type findingCreateRequest struct {
	EngagementID           string                         `json:"engagement_id"`
	RunID                  string                         `json:"run_id"`
	NodeID                 string                         `json:"node_id"`
	Title                  string                         `json:"title"`
	Severity               domain.Severity                `json:"severity"`
	VulnClass              string                         `json:"vuln_class"`
	Status                 domain.FindingStatus           `json:"status"`
	CWEIDsJSON             json.RawMessage                `json:"cwe_ids_json"`
	CVEIDsJSON             json.RawMessage                `json:"cve_ids_json"`
	AttackTechniqueIDsJSON json.RawMessage                `json:"attack_technique_ids_json"`
	AffectedAssetIDsJSON   json.RawMessage                `json:"affected_asset_ids_json"`
	Summary                string                         `json:"summary"`
	Impact                 string                         `json:"impact"`
	Remediation            string                         `json:"remediation"`
	Confidence             float64                        `json:"confidence"`
	ProvenanceAgent        string                         `json:"provenance_agent"`
	ProvenanceNode         string                         `json:"provenance_node"`
	VerificationPolicy     domain.VerificationPolicy      `json:"verification_policy"`
	MetadataJSON           json.RawMessage                `json:"metadata_json"`
	TrafficEvidence        *findingTrafficEvidenceRequest `json:"traffic_evidence,omitempty"`
}

type findingResponse struct {
	domain.Finding
	TrafficEvidence *evidence.TrafficEvidence `json:"traffic_evidence,omitempty"`
}

func (s *Server) findingResponseOf(f domain.Finding) findingResponse {
	out := findingResponse{Finding: f}
	if traffic, ok := evidence.ParseTrafficEvidenceMetadata(f.MetadataJSON); ok {
		out.TrafficEvidence = &traffic
	}
	return out
}

func (s *Server) listRunFindings(w http.ResponseWriter, r *http.Request) {
	if !s.requireVerify(w) {
		return
	}
	runID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetRun(r.Context(), runID); err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	findings, err := s.deps.Store.ListFindingsByRun(r.Context(), runID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	out := make([]findingResponse, 0, len(findings))
	for _, finding := range findings {
		out = append(out, s.findingResponseOf(finding))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

// engagementFindingRow is a finding plus the derived fields the Findings tab
// orders and acts on. Canonical Status is left as stored.
type engagementFindingRow struct {
	findingResponse
	Lifecycle   chaingraph.Lifecycle `json:"lifecycle"`
	Active      bool                 `json:"active"`
	RunnablePOC bool                 `json:"runnable_poc"`
}

// listEngagementFindings serves GET /api/v1/engagements/{id}/findings.
func (s *Server) listEngagementFindings(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	ctx, st := r.Context(), s.deps.Store
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := st.GetEngagement(ctx, engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	findings, err := st.ListFindingsByEngagement(ctx, engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	// Same lifecycle inputs as chaingraph.BuildImpactGraph (the map).
	assets, err := st.ListAssetsByEngagement(ctx, engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	assetSegments := make(map[string]string, len(assets))
	for _, a := range assets {
		assetSegments[a.ID] = a.SegmentID
	}
	sightings, err := st.ListAssetSightingsByEngagement(ctx, engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	coverage, err := st.ListReconCoverageByEngagement(ctx, engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	now := time.Now().UTC()
	if s.deps.Now != nil {
		now = s.deps.Now()
	}
	out := make([]engagementFindingRow, 0, len(findings))
	// ponytail: two queries per finding (as the map does); batch by engagement if lists get large.
	for _, f := range findings {
		outcomes, err := st.ListFindingRetestOutcomesByFinding(ctx, f.ID)
		if err != nil {
			writeStoreErr(w, err, "finding not found")
			return
		}
		pocs, err := st.ListPOCsByFinding(ctx, f.ID)
		if err != nil {
			writeStoreErr(w, err, "finding not found")
			return
		}
		lifecycle, active := chaingraph.DeriveFindingLifecycle(f, outcomes, sightings, coverage, assetSegments, now)
		out = append(out, engagementFindingRow{
			findingResponse: s.findingResponseOf(f),
			Lifecycle:       lifecycle,
			Active:          active,
			// Engine.RetestFinding replays only the newest PoC (the list is
			// oldest first) and needs the finding's run; target and approval
			// are checked at retest.
			RunnablePOC: f.RunID != "" && len(pocs) > 0 && poc.Replayable(f, pocs[len(pocs)-1]),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	finding, err := s.deps.Store.GetFinding(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "finding not found")
		return
	}
	if err != nil {
		writeStoreErr(w, err, "finding not found")
		return
	}
	writeJSON(w, http.StatusOK, s.findingResponseOf(*finding))
}

func (s *Server) createFinding(w http.ResponseWriter, r *http.Request) {
	if !s.requireVerify(w) {
		return
	}
	var req findingCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	cwe, err := normalizeOptionalJSON(req.CWEIDsJSON, "cwe_ids_json", "array", "[]")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	cve, err := normalizeOptionalJSON(req.CVEIDsJSON, "cve_ids_json", "array", "[]")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	attack, err := normalizeOptionalJSON(req.AttackTechniqueIDsJSON, "attack_technique_ids_json", "array", "[]")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	assets, err := normalizeOptionalJSON(req.AffectedAssetIDsJSON, "affected_asset_ids_json", "array", "[]")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	metadata, err := normalizeOptionalJSON(req.MetadataJSON, "metadata_json", "object", "{}")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	runID := strings.TrimSpace(req.RunID)
	if !s.validateEngagementRunRef(w, r, engagementID, runID) {
		return
	}
	if req.TrafficEvidence != nil {
		if s.deps.Evidence == nil {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "evidence service is not configured")
			return
		}
		if _, err := req.TrafficEvidence.Request.Bytes(); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "traffic_evidence.request payload is required")
			return
		}
		if _, err := req.TrafficEvidence.Response.Bytes(); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "traffic_evidence.response payload is required")
			return
		}
		for _, scopeName := range req.TrafficEvidence.ExemptionScopes {
			switch scopeName {
			case domain.EvidenceScopeUI, domain.EvidenceScopeVerifier,
				domain.EvidenceScopeReport, domain.EvidenceScopeExport:
			default:
				writeError(w, http.StatusBadRequest, "bad_request", "traffic_evidence.exemption_scopes is invalid")
				return
			}
		}
	}
	now := s.deps.Now().UTC()
	finding := domain.Finding{
		ID:                     uuid.NewString(),
		EngagementID:           engagementID,
		RunID:                  runID,
		NodeID:                 strings.TrimSpace(req.NodeID),
		Title:                  strings.TrimSpace(req.Title),
		Severity:               req.Severity,
		VulnClass:              strings.TrimSpace(req.VulnClass),
		Status:                 req.Status,
		CWEIDsJSON:             cwe,
		CVEIDsJSON:             cve,
		AttackTechniqueIDsJSON: attack,
		AffectedAssetIDsJSON:   assets,
		Summary:                req.Summary,
		Impact:                 req.Impact,
		Remediation:            req.Remediation,
		Confidence:             req.Confidence,
		ProvenanceAgent:        strings.TrimSpace(req.ProvenanceAgent),
		ProvenanceNode:         strings.TrimSpace(req.ProvenanceNode),
		VerificationPolicy:     domain.EffectiveVerificationPolicy(req.VerificationPolicy),
		MetadataJSON:           metadata,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	if finding.Status == "" {
		finding.Status = domain.FindingStatusCandidate
	}
	if err := finding.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	created, err := s.deps.Verify.CreateFinding(r.Context(), finding)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var traffic *evidence.TrafficEvidence
	if req.TrafficEvidence != nil {
		captured, terr := s.deps.Evidence.CaptureFindingTraffic(r.Context(), evidence.TrafficBindingRequest{
			EngagementID:    engagementID,
			RunID:           runID,
			NodeID:          finding.NodeID,
			FindingID:       created.ID,
			Request:         req.TrafficEvidence.Request,
			Response:        req.TrafficEvidence.Response,
			CaptureSource:   req.TrafficEvidence.CaptureSource,
			ScopeRef:        req.TrafficEvidence.ScopeRef,
			ApprovalID:      req.TrafficEvidence.ApprovalID,
			ArtifactID:      req.TrafficEvidence.ArtifactID,
			ExemptionScopes: req.TrafficEvidence.ExemptionScopes,
			CapturedBy:      requestActor(r),
		})
		if terr != nil {
			if errors.Is(terr, evidence.ErrTrafficRollbackFailed) {
				// Rollback did not complete: keep the finding so the evidence
				// linkage is not silently lost, and fail closed with a static
				// error that contains no raw material.
				writeError(w, http.StatusInternalServerError, "traffic_evidence_rollback_failed",
					"traffic evidence rollback failed; finding retained for operator remediation")
				return
			}
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
			delErr := s.deps.Store.DeleteFinding(cleanupCtx, created.ID)
			cancel()
			if delErr != nil && !errors.Is(delErr, store.ErrNotFound) {
				writeError(w, http.StatusInternalServerError, "traffic_evidence_cleanup_failed",
					"traffic evidence cleanup failed; finding retained for operator remediation")
				return
			}
			s.writeCryptoErr(w, terr)
			return
		}
		traffic = &captured
		if updated, gerr := s.deps.Store.GetFinding(r.Context(), created.ID); gerr == nil {
			created = *updated
		}
	}
	resp := s.findingResponseOf(created)
	if traffic != nil {
		resp.TrafficEvidence = traffic
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) listFindingEvidence(w http.ResponseWriter, r *http.Request) {
	if !s.requireVerify(w) {
		return
	}
	id := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetFinding(r.Context(), id); err != nil {
		writeStoreErr(w, err, "finding not found")
		return
	}
	items, err := s.deps.Store.ListEvidenceByFinding(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "finding not found")
		return
	}
	if items == nil {
		items = []domain.Evidence{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items})
}

type evidenceCreateRequest struct {
	EngagementID   string               `json:"engagement_id"`
	RunID          string               `json:"run_id"`
	Kind           domain.EvidenceKind  `json:"kind"`
	Title          string               `json:"title"`
	ArtifactID     string               `json:"artifact_id"`
	SHA256         string               `json:"sha256"`
	ProvenanceJSON json.RawMessage      `json:"provenance_json"`
	Trust          domain.EvidenceTrust `json:"trust"`
	Citation       string               `json:"citation"`
}

func (s *Server) createFindingEvidence(w http.ResponseWriter, r *http.Request) {
	if !s.requireVerify(w) {
		return
	}
	id := chi.URLParam(r, "id")
	finding, err := s.deps.Store.GetFinding(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "finding not found")
		return
	}
	var req evidenceCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	if engagementID == "" {
		engagementID = finding.EngagementID
	}
	if engagementID != finding.EngagementID {
		writeError(w, http.StatusBadRequest, "bad_request", "evidence engagement does not match finding engagement")
		return
	}
	prov, err := normalizeOptionalJSON(req.ProvenanceJSON, "provenance_json", "object", "{}")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		runID = finding.RunID
	}
	if !s.validateEngagementRunRef(w, r, engagementID, runID) {
		return
	}
	now := s.deps.Now().UTC()
	ev := domain.Evidence{
		ID:             uuid.NewString(),
		EngagementID:   engagementID,
		RunID:          runID,
		FindingID:      finding.ID,
		Kind:           req.Kind,
		Title:          strings.TrimSpace(req.Title),
		ArtifactID:     strings.TrimSpace(req.ArtifactID),
		SHA256:         strings.TrimSpace(req.SHA256),
		ProvenanceJSON: prov,
		Trust:          req.Trust,
		Citation:       strings.TrimSpace(req.Citation),
		CreatedAt:      now,
	}
	if ev.Trust == "" {
		ev.Trust = domain.EvidenceTrustUntrusted
	}
	if err := ev.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	created, err := s.deps.Verify.AddEvidence(r.Context(), ev)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}
