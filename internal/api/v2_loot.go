package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
	"rtresearch/internal/vault"
)

const (
	lootAuditAdded   = "loot_added"
	lootAuditUpdated = "loot_updated"
)

// redactJSONDocumentValues applies exact-secret + pattern redaction to JSON
// string values (never keys) so metadata stays valid JSON even when a value
// itself looks like a password=... assignment.
func redactJSONDocumentValues(raw string, exact ...[]byte) (string, error) {
	r := vault.NewRedactor()
	for i := range exact {
		r.AddSecretBytes(exact[i])
	}
	return redactJSONWith(raw, r)
}

func redactJSONWith(raw string, r *vault.Redactor) (string, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "", err
	}
	value = redactJSONValue(value, r)
	b, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func redactJSONValue(value any, r *vault.Redactor) any {
	switch v := value.(type) {
	case string:
		return r.RedactString(v)
	case []any:
		for i := range v {
			v[i] = redactJSONValue(v[i], r)
		}
		return v
	case map[string]any:
		for k, item := range v {
			v[k] = redactJSONValue(item, r)
		}
		return v
	default:
		return v
	}
}

func (s *Server) lootViewFromDomain(l domain.LootItem) map[string]any {
	r := s.vaultRedactor()
	hasSecret := len(l.SecretEncrypted) > 0 || l.HasSecret
	masked := ""
	if hasSecret {
		masked = r.MaskSecret("")
	}
	return map[string]any{
		"id":                       l.ID,
		"engagement_id":            l.EngagementID,
		"kind":                     l.Kind,
		"title":                    r.RedactString(l.Title),
		"asset_id":                 l.AssetID,
		"artifact_id":              l.ArtifactID,
		"provenance_invocation_id": l.ProvenanceInvocationID,
		"metadata_json":            r.RedactString(l.MetadataJSON),
		"secret_kind":              l.SecretKind,
		"has_secret":               hasSecret,
		"secret_masked":            masked,
		"created_at":               l.CreatedAt,
		"updated_at":               l.UpdatedAt,
	}
}

type lootCreateRequest struct {
	EngagementID           string          `json:"engagement_id"`
	Kind                   string          `json:"kind"`
	Title                  string          `json:"title"`
	AssetID                string          `json:"asset_id"`
	ArtifactID             string          `json:"artifact_id"`
	ProvenanceInvocationID string          `json:"provenance_invocation_id"`
	MetadataJSON           json.RawMessage `json:"metadata_json"`
	Secret                 string          `json:"secret"`
	SecretKind             string          `json:"secret_kind"`
}

func (s *Server) listLoot(w http.ResponseWriter, r *http.Request) {
	if !s.requireVault(w) {
		return
	}
	engagementID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	items, err := s.deps.Vault.ListLootMasked(r.Context(), engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if items == nil {
		items = []vault.MaskedLootItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items})
}

func (s *Server) createLoot(w http.ResponseWriter, r *http.Request) {
	if !s.requireVault(w) {
		return
	}
	var req lootCreateRequest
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
	assetID := strings.TrimSpace(req.AssetID)
	artifactID := strings.TrimSpace(req.ArtifactID)
	if !s.validateEngagementAssetRef(w, r, engagementID, assetID) {
		return
	}
	if !s.validateEngagementArtifactRef(w, r, engagementID, artifactID) {
		return
	}
	metadata, err := normalizeOptionalJSON(req.MetadataJSON, "metadata_json", "object", "{}")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	secretKind := strings.TrimSpace(req.SecretKind)
	if req.Secret != "" && secretKind == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "secret_kind is required when secret is provided")
		return
	}
	var secret []byte
	if req.Secret != "" {
		secret = []byte(req.Secret)
	}
	metadata, err = redactJSONDocumentValues(metadata, secret)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "metadata_json is not valid JSON")
		return
	}
	item := domain.LootItem{
		ID:                     "",
		EngagementID:           engagementID,
		Kind:                   strings.TrimSpace(req.Kind),
		Title:                  strings.TrimSpace(req.Title),
		AssetID:                assetID,
		ArtifactID:             artifactID,
		ProvenanceInvocationID: strings.TrimSpace(req.ProvenanceInvocationID),
		MetadataJSON:           metadata,
		SecretKind:             secretKind,
	}
	// Validate a candidate with a temporary ID before sealing/writing anything.
	candidate := item
	candidate.ID = "candidate"
	if err := candidate.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	created, err := s.deps.Vault.AddLootItem(r.Context(), vault.AddLootInput{
		EngagementID:           engagementID,
		Kind:                   item.Kind,
		Title:                  item.Title,
		AssetID:                item.AssetID,
		ArtifactID:             item.ArtifactID,
		ProvenanceInvocationID: item.ProvenanceInvocationID,
		MetadataJSON:           metadata,
		SecretKind:             secretKind,
		Secret:                 secret,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "loot item already exists")
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	view := s.lootViewFromDomain(*created)
	s.recordOperatorAuditEvent(r, lootAuditAdded, map[string]any{
		"engagement_id": engagementID,
		"loot_id":       created.ID,
		"kind":          created.Kind,
		"title":         view["title"],
		"asset_id":      created.AssetID,
		"artifact_id":   created.ArtifactID,
		"secret_kind":   created.SecretKind,
		"has_secret":    len(secret) > 0,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusCreated, view)
}

type lootUpdateRequest struct {
	EngagementID string           `json:"engagement_id"`
	Title        *string          `json:"title"`
	MetadataJSON *json.RawMessage `json:"metadata_json"`
	Secret       *string          `json:"secret"`
	SecretKind   *string          `json:"secret_kind"`
}

func (s *Server) updateLoot(w http.ResponseWriter, r *http.Request) {
	if !s.requireVault(w) {
		return
	}
	id := chi.URLParam(r, "id")
	existing, err := s.deps.Store.GetLootItem(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "loot item not found")
			return
		}
		writeStoreErr(w, err, "loot item not found")
		return
	}
	var req lootUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	queryEng := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	bodyEng := strings.TrimSpace(req.EngagementID)
	cross := false
	if queryEng != "" && queryEng != existing.EngagementID {
		cross = true
	}
	if bodyEng != "" && bodyEng != existing.EngagementID {
		cross = true
	}
	if queryEng != "" && bodyEng != "" && queryEng != bodyEng {
		cross = true
	}
	if cross {
		writeError(w, http.StatusNotFound, "not_found", "loot item not found")
		return
	}
	upd := vault.UpdateLootInput{ID: id}
	candidate := *existing
	if req.Title != nil {
		title := strings.TrimSpace(*req.Title)
		if title == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "title must not be empty")
			return
		}
		upd.Title = title
		candidate.Title = title
	}
	if req.MetadataJSON != nil {
		metadata, nerr := normalizeOptionalJSON(*req.MetadataJSON, "metadata_json", "object", "{}")
		if nerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", nerr.Error())
			return
		}
		upd.MetadataJSON = metadata
		candidate.MetadataJSON = metadata
	}
	if req.SecretKind != nil {
		kind := strings.TrimSpace(*req.SecretKind)
		upd.SecretKind = kind
		if kind == "" {
			upd.ClearSecretKind = true
		}
		candidate.SecretKind = kind
	}
	if req.Secret != nil {
		if *req.Secret == "" {
			upd.Secret = make([]byte, 0)
			if req.SecretKind == nil {
				upd.SecretKind = ""
				upd.ClearSecretKind = true
				candidate.SecretKind = ""
			}
		} else {
			upd.Secret = []byte(*req.Secret)
			if candidate.SecretKind == "" {
				writeError(w, http.StatusBadRequest, "bad_request", "secret_kind is required when secret is provided")
				return
			}
		}
	} else if len(existing.SecretEncrypted) > 0 && candidate.SecretKind == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "secret_kind is required when secret is provided")
		return
	}
	if upd.MetadataJSON != "" {
		r := s.vaultRedactor()
		if upd.Secret != nil && len(upd.Secret) > 0 {
			r.AddSecretBytes(upd.Secret)
		}
		safeMeta, merr := redactJSONWith(upd.MetadataJSON, r)
		if merr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "metadata_json is not valid JSON")
			return
		}
		upd.MetadataJSON = safeMeta
		candidate.MetadataJSON = safeMeta
	}
	// Ensure exact existing/new secrets are also covered before validation.
	if upd.Title != "" {
		// Title redaction is performed by vault.UpdateLootItem; keep candidate
		// title synchronized for validation of the updated document.
		candidate.Title = upd.Title
	}
	if err := candidate.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	updated, err := s.deps.Vault.UpdateLootItem(r.Context(), upd)
	if err != nil {
		if errors.Is(err, vault.ErrLootNotFound) || errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "loot item not found")
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", "failed to update loot item")
		return
	}
	view := s.lootViewFromDomain(*updated)
	s.recordOperatorAuditEvent(r, lootAuditUpdated, map[string]any{
		"engagement_id": existing.EngagementID,
		"loot_id":       id,
		"kind":          updated.Kind,
		"title":         view["title"],
		"secret_kind":   updated.SecretKind,
		"has_secret":    view["has_secret"],
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusOK, view)
}
