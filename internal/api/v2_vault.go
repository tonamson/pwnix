package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
	"rtresearch/internal/vault"
)

const (
	vaultAuditCredentialAdded   = "credential_added"
	vaultAuditCredentialRevoked = "credential_revoked"
)

func (s *Server) requireVault(w http.ResponseWriter) bool {
	if s.deps.Vault == nil || s.deps.Vault.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "vault service is not configured")
		return false
	}
	return true
}

func (s *Server) vaultRedactor() *vault.Redactor {
	if s.deps.Vault != nil && s.deps.Vault.Redactor != nil {
		return s.deps.Vault.Redactor.Clone()
	}
	return vault.NewRedactor()
}

func (s *Server) maskedCredentialView(c domain.Credential) vault.MaskedCredential {
	r := s.vaultRedactor()
	hasSecret := len(c.SecretEncrypted) > 0
	out := vault.MaskedCredential{
		ID:           c.ID,
		EngagementID: c.EngagementID,
		Kind:         c.Kind,
		Principal:    c.Principal,
		Domain:       c.Domain,
		Target:       c.Target,
		MetadataJSON: r.RedactString(c.MetadataJSON),
		Status:       c.Status,
		ValidUntil:   c.ValidUntil,
		HasSecret:    hasSecret,
		CreatedAt:    c.CreatedAt,
		UpdatedAt:    c.UpdatedAt,
	}
	if hasSecret {
		out.SecretMasked = r.MaskSecret("")
	}
	return out
}

type credentialCreateRequest struct {
	Kind                   domain.CredentialKind `json:"kind"`
	Principal              string                `json:"principal"`
	Domain                 string                `json:"domain"`
	Target                 string                `json:"target"`
	Secret                 string                `json:"secret"`
	MetadataJSON           json.RawMessage       `json:"metadata_json"`
	ProvenanceInvocationID string                `json:"provenance_invocation_id"`
	ProvenanceArtifactID   string                `json:"provenance_artifact_id"`
	SourceHost             string                `json:"source_host"`
	Confidence             float64               `json:"confidence"`
	ValidUntil             string                `json:"valid_until"`
}

func (s *Server) listCredentials(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireEngagement(w, r)
	if !ok {
		return
	}
	if !s.requireVault(w) {
		return
	}
	creds, err := s.deps.Vault.ListMasked(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if creds == nil {
		creds = []vault.MaskedCredential{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": creds})
}

func (s *Server) createCredential(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireEngagement(w, r)
	if !ok {
		return
	}
	if !s.requireVault(w) {
		return
	}
	if s.deps.Vault.Sealer == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "vault sealer is not configured")
		return
	}
	var req credentialCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Secret == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "secret is required")
		return
	}
	if !req.Kind.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown credential kind")
		return
	}
	if req.Confidence < 0 || req.Confidence > 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "confidence must be between 0 and 1")
		return
	}
	metadata, err := normalizeOptionalJSON(req.MetadataJSON, "metadata_json", "object", "{}")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	metadata, err = redactJSONDocumentValues(metadata, []byte(req.Secret))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "metadata_json is not valid JSON")
		return
	}
	var validUntil time.Time
	if strings.TrimSpace(req.ValidUntil) != "" {
		t, perr := time.Parse(time.RFC3339, strings.TrimSpace(req.ValidUntil))
		if perr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "valid_until must be RFC3339")
			return
		}
		validUntil = t.UTC()
	}
	now := s.deps.Now().UTC()
	candidate := domain.Credential{
		ID:                     uuid.NewString(),
		EngagementID:           engagementID,
		Kind:                   req.Kind,
		Principal:              strings.TrimSpace(req.Principal),
		Domain:                 strings.TrimSpace(req.Domain),
		Target:                 strings.TrimSpace(req.Target),
		SecretEncrypted:        []byte("x"),
		MetadataJSON:           metadata,
		ProvenanceInvocationID: strings.TrimSpace(req.ProvenanceInvocationID),
		ProvenanceArtifactID:   strings.TrimSpace(req.ProvenanceArtifactID),
		SourceHost:             strings.TrimSpace(req.SourceHost),
		Confidence:             req.Confidence,
		ValidUntil:             validUntil,
		Status:                 domain.CredentialStatusActive,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	if err := candidate.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if !s.enforceCap(w, r, engagementID, domain.CapMetricAccounts) {
		return
	}
	cred, err := s.deps.Vault.AddCredential(r.Context(), vault.AddCredentialInput{
		ID:                     candidate.ID,
		EngagementID:           engagementID,
		Kind:                   candidate.Kind,
		Principal:              candidate.Principal,
		Domain:                 candidate.Domain,
		Target:                 candidate.Target,
		Secret:                 []byte(req.Secret),
		MetadataJSON:           metadata,
		ProvenanceInvocationID: candidate.ProvenanceInvocationID,
		ProvenanceArtifactID:   candidate.ProvenanceArtifactID,
		SourceHost:             candidate.SourceHost,
		Confidence:             candidate.Confidence,
		ValidUntil:             candidate.ValidUntil,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "credential already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to store credential")
		return
	}
	s.recordOperatorAuditEvent(r, vaultAuditCredentialAdded, map[string]any{
		"engagement_id": engagementID,
		"credential_id": cred.ID,
		"kind":          string(cred.Kind),
		"status":        string(cred.Status),
		"has_secret":    true,
	}, now)
	writeJSON(w, http.StatusCreated, s.maskedCredentialView(*cred))
}

func (s *Server) revokeCredential(w http.ResponseWriter, r *http.Request) {
	if !s.requireVault(w) {
		return
	}
	id := chi.URLParam(r, "id")
	cred, err := s.deps.Store.GetCredential(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "credential not found")
		return
	}
	if err := s.deps.Vault.Revoke(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "credential not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to revoke credential")
		return
	}
	now := s.deps.Now().UTC()
	s.recordOperatorAuditEvent(r, vaultAuditCredentialRevoked, map[string]any{
		"engagement_id": cred.EngagementID,
		"credential_id": id,
		"status":        string(domain.CredentialStatusRevoked),
	}, now)
	writeJSON(w, http.StatusOK, map[string]any{
		"id":            id,
		"credential_id": id,
		"engagement_id": cred.EngagementID,
		"status":        string(domain.CredentialStatusRevoked),
	})
}
