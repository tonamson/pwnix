package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

type evidenceView struct {
	ID               string    `json:"id"`
	EngagementID     string    `json:"engagement_id"`
	RunID            string    `json:"run_id,omitempty"`
	NodeID           string    `json:"node_id,omitempty"`
	FindingID        string    `json:"finding_id,omitempty"`
	ArtifactID       string    `json:"artifact_id,omitempty"`
	Kind             string    `json:"kind"`
	SecretClass      string    `json:"secret_class"`
	Encoding         string    `json:"encoding"`
	PlaintextSHA256  string    `json:"plaintext_sha256"`
	CiphertextSHA256 string    `json:"ciphertext_sha256"`
	SizeBytes        int64     `json:"size_bytes"`
	CaptureSource    string    `json:"capture_source"`
	Custody          string    `json:"custody"`
	AccessPolicy     string    `json:"access_policy"`
	Exempt           bool      `json:"exempt"`
	RetentionUntil   time.Time `json:"retention_until,omitempty"`
	MaskedPreview    string    `json:"masked_preview"`
	RawAvailable     bool      `json:"raw_available"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

func evidenceRawAvailable(ev domain.TargetEvidence) bool {
	return ev.SecretClass == domain.SecretClassTargetEvidence &&
		ev.Custody != domain.CustodyPurged &&
		strings.TrimSpace(ev.StorageRef) != "" &&
		strings.TrimSpace(ev.KeyVersion) != ""
}

func maskedEvidencePreview(ev domain.TargetEvidence) string {
	switch ev.SecretClass {
	case domain.SecretClassLabSeed:
		return "[MASKED:lab_seed]"
	case domain.SecretClassOperator:
		return "[MASKED:operator]"
	}
	if ev.Custody == domain.CustodyPurged {
		return "[PURGED]"
	}
	return "[MASKED:" + string(ev.Kind) + "]"
}

func (s *Server) evidenceViewOf(ev domain.TargetEvidence) evidenceView {
	r := s.v4Redactor()
	return evidenceView{
		ID:               ev.ID,
		EngagementID:     ev.EngagementID,
		RunID:            ev.RunID,
		NodeID:           ev.NodeID,
		FindingID:        ev.FindingID,
		ArtifactID:       ev.ArtifactID,
		Kind:             string(ev.Kind),
		SecretClass:      string(ev.SecretClass),
		Encoding:         r.RedactString(ev.Encoding),
		PlaintextSHA256:  ev.PlaintextSHA256,
		CiphertextSHA256: ev.CiphertextSHA256,
		SizeBytes:        ev.SizeBytes,
		CaptureSource:    r.RedactString(ev.CaptureSource),
		Custody:          string(ev.Custody),
		AccessPolicy:     r.RedactString(ev.AccessPolicy),
		Exempt:           ev.Exempt,
		RetentionUntil:   ev.RetentionUntil,
		MaskedPreview:    maskedEvidencePreview(ev),
		RawAvailable:     evidenceRawAvailable(ev),
		CreatedAt:        ev.CreatedAt,
		UpdatedAt:        ev.UpdatedAt,
	}
}

func (s *Server) listEvidence(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	rows, err := s.deps.Store.ListTargetEvidence(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "evidence not found")
		return
	}
	out := make([]evidenceView, 0, len(rows))
	for _, row := range rows {
		out = append(out, s.evidenceViewOf(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getEvidence(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	ev, err := s.deps.Store.GetTargetEvidence(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeV4Code(w, http.StatusNotFound, platform.CodeTargetEvidenceMissing)
		return
	}
	if err != nil {
		writeV4Err(w, err, "evidence not found")
		return
	}
	writeJSON(w, http.StatusOK, s.evidenceViewOf(*ev))
}

// getEvidenceRaw streams raw authorized target evidence only with operator
// authentication and the evidence_raw:read permission. It always sends
// Cache-Control: no-store, audits target_evidence_read with IDs/sizes/hashes
// only, and never echoes plaintext in errors.
func (s *Server) getEvidenceRaw(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if !requestHasPermission(r, v4EvidenceRawPermission) {
		s.recordOperatorAuditEvent(r, "target_evidence_read_denied", map[string]any{
			"evidence_id": id, "error_code": platform.CodeTargetEvidenceUnauthorized,
		}, s.v4Now())
		writeV4Code(w, http.StatusForbidden, platform.CodeTargetEvidenceUnauthorized)
		return
	}
	if s.deps.EvidenceStore == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "evidence store is not configured")
		return
	}
	actor := requestActor(r)
	rc, ev, err := s.deps.EvidenceStore.OpenRaw(r.Context(), id, actor)
	if err != nil {
		writeV4Err(w, err, "evidence not found")
		return
	}
	defer rc.Close()
	name := artifactFilenameSanitizer.ReplaceAllString(ev.ID, "_")
	if name == "" || name == "." || name == ".." {
		name = "evidence"
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	s.recordOperatorAuditEventContext(auditCtx, "target_evidence_read", map[string]any{
		"evidence_id":       ev.ID,
		"engagement_id":     ev.EngagementID,
		"kind":              string(ev.Kind),
		"secret_class":      string(ev.SecretClass),
		"size_bytes":        ev.SizeBytes,
		"plaintext_sha256":  ev.PlaintextSHA256,
		"ciphertext_sha256": ev.CiphertextSHA256,
		"custody":           string(ev.Custody),
		"actor":             actor,
	}, s.v4Now())
	cancel()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="evidence-`+name+`.bin"`)
	w.Header().Set("Content-Length", strconv.FormatInt(ev.SizeBytes, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

type evidenceVerifyRequest struct {
	VerifierID string `json:"verifier_id,omitempty"`
	Verifier   string `json:"verifier,omitempty"`
	Decision   string `json:"decision,omitempty"`
}

type evidenceVerifyResponse struct {
	evidenceView
	Verified bool   `json:"verified"`
	Decision string `json:"decision"`
}

func validEvidenceActor(v string) bool {
	if v == "" || strings.TrimSpace(v) != v || len(v) > 128 {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (s *Server) postEvidenceVerify(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var req evidenceVerifyRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	verifier := strings.TrimSpace(req.VerifierID)
	if verifier == "" {
		verifier = strings.TrimSpace(req.Verifier)
	}
	if verifier == "" {
		verifier = "verifier"
	}
	if !validEvidenceActor(verifier) {
		writeError(w, http.StatusBadRequest, "bad_request", "verifier_id is invalid")
		return
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if decision == "" {
		decision = "verified"
	}
	if decision != "verified" && decision != "rejected" {
		writeError(w, http.StatusBadRequest, "bad_request", "decision must be verified or rejected")
		return
	}
	ev, err := s.deps.Store.GetTargetEvidence(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeV4Code(w, http.StatusNotFound, platform.CodeTargetEvidenceMissing)
		return
	}
	if err != nil {
		writeV4Err(w, err, "evidence not found")
		return
	}
	if ev.Custody == domain.CustodyPurged {
		writeV4Code(w, http.StatusConflict, platform.CodeTargetEvidenceMissing)
		return
	}
	if decision == "rejected" {
		s.recordOperatorAuditEvent(r, "target_evidence_verify_rejected", map[string]any{
			"evidence_id": ev.ID, "engagement_id": ev.EngagementID,
			"kind": string(ev.Kind), "custody": string(ev.Custody),
		}, s.v4Now())
		writeJSON(w, http.StatusOK, evidenceVerifyResponse{
			evidenceView: s.evidenceViewOf(*ev), Verified: false, Decision: "rejected",
		})
		return
	}
	if s.deps.EvidenceStore == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "evidence store is not configured")
		return
	}
	rc, current, err := s.deps.EvidenceStore.OpenRaw(r.Context(), id, verifier)
	if err != nil {
		writeV4Err(w, err, "evidence not found")
		return
	}
	_, copyErr := io.Copy(io.Discard, rc)
	closeErr := rc.Close()
	if copyErr != nil || closeErr != nil {
		writeV4Code(w, http.StatusConflict, platform.CodeTargetEvidenceMissing)
		return
	}
	if current.Custody == domain.CustodyCaptured {
		if err := s.deps.EvidenceStore.TransitionCustody(r.Context(), id, verifier, domain.CustodyVerified); err != nil {
			writeV4Err(w, err, "evidence not found")
			return
		}
	}
	updated, err := s.deps.Store.GetTargetEvidence(r.Context(), id)
	if err != nil {
		writeV4Err(w, err, "evidence not found")
		return
	}
	s.recordOperatorAuditEvent(r, "target_evidence_verified", map[string]any{
		"evidence_id": updated.ID, "engagement_id": updated.EngagementID,
		"kind": string(updated.Kind), "secret_class": string(updated.SecretClass),
		"custody": string(updated.Custody),
	}, s.v4Now())
	writeJSON(w, http.StatusOK, evidenceVerifyResponse{
		evidenceView: s.evidenceViewOf(*updated), Verified: true, Decision: "verified",
	})
}

func (s *Server) listImpactProofs(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	proofs, err := s.deps.Store.ListImpactProofs(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "impact proofs not found")
		return
	}
	r2 := s.v4Redactor()
	out := make([]map[string]any, 0, len(proofs))
	for _, proof := range proofs {
		linked := make([]evidenceView, 0, len(proof.EvidenceIDs))
		for _, evID := range proof.EvidenceIDs {
			ev, gerr := s.deps.Store.GetTargetEvidence(r.Context(), evID)
			if gerr != nil || ev == nil || ev.EngagementID != engagementID {
				continue
			}
			linked = append(linked, s.evidenceViewOf(*ev))
		}
		out = append(out, map[string]any{
			"id":              proof.ID,
			"engagement_id":   proof.EngagementID,
			"goal":            string(proof.Goal),
			"kind":            r2.RedactString(proof.Kind),
			"target_ref":      r2.RedactString(proof.TargetRef),
			"before_json":     redactJSONValueForResponse(proof.BeforeJSON, r2),
			"after_json":      redactJSONValueForResponse(proof.AfterJSON, r2),
			"proof_sha256":    proof.ProofSHA256,
			"evidence_ids":    append([]string{}, proof.EvidenceIDs...),
			"exploit_actor":   r2.RedactString(proof.ExploitActor),
			"verified_by":     r2.RedactString(proof.VerifiedBy),
			"status":          string(proof.Status),
			"evidence":        linked,
			"linked_evidence": linked,
			"created_at":      proof.CreatedAt,
			"updated_at":      proof.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}
