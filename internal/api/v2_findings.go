package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"rtresearch/internal/domain"
)

func (s *Server) requireVerify(w http.ResponseWriter) bool {
	if s.deps.Verify == nil || s.deps.Verify.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "verification service is not configured")
		return false
	}
	return true
}

type findingCreateRequest struct {
	EngagementID           string                    `json:"engagement_id"`
	RunID                  string                    `json:"run_id"`
	NodeID                 string                    `json:"node_id"`
	Title                  string                    `json:"title"`
	Severity               domain.Severity           `json:"severity"`
	VulnClass              string                    `json:"vuln_class"`
	Status                 domain.FindingStatus      `json:"status"`
	CWEIDsJSON             json.RawMessage           `json:"cwe_ids_json"`
	CVEIDsJSON             json.RawMessage           `json:"cve_ids_json"`
	AttackTechniqueIDsJSON json.RawMessage           `json:"attack_technique_ids_json"`
	AffectedAssetIDsJSON   json.RawMessage           `json:"affected_asset_ids_json"`
	Summary                string                    `json:"summary"`
	Impact                 string                    `json:"impact"`
	Remediation            string                    `json:"remediation"`
	Confidence             float64                   `json:"confidence"`
	ProvenanceAgent        string                    `json:"provenance_agent"`
	ProvenanceNode         string                    `json:"provenance_node"`
	VerificationPolicy     domain.VerificationPolicy `json:"verification_policy"`
	MetadataJSON           json.RawMessage           `json:"metadata_json"`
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
	if findings == nil {
		findings = []domain.Finding{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": findings})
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
	writeJSON(w, http.StatusCreated, created)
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
