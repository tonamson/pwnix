package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// Cloud resources, vault-backed cloud-kind credential alias and shared cloud
// credential response views. Every response masks secret material: only
// credential_ref IDs, non-secret scope metadata and masked secrets leave the
// API.

type cloudCredentialScopeView struct {
	CredentialRef string   `json:"credential_ref"`
	Provider      string   `json:"provider"`
	AccountID     string   `json:"account_id"`
	Regions       []string `json:"regions"`
	Projects      []string `json:"projects"`
	Scopes        []string `json:"scopes"`
	ReadOnly      bool     `json:"read_only"`
}

// cloudCredentialView flattens cloudbroker.MaskedCredential and adds the
// canonical vault credential_ref plus non-secret scope metadata.
type cloudCredentialView struct {
	cloudbroker.MaskedCredential
	CredentialRef string                    `json:"credential_ref"`
	Scope         *cloudCredentialScopeView `json:"scope,omitempty"`
}

type vaultCloudCredentialView struct {
	ID            string                  `json:"id"`
	CredentialRef string                  `json:"credential_ref"`
	EngagementID  string                  `json:"engagement_id"`
	Kind          domain.CredentialKind   `json:"kind"`
	Principal     string                  `json:"principal"`
	Domain        string                  `json:"domain"`
	Target        string                  `json:"target"`
	MetadataJSON  string                  `json:"metadata_json"`
	Status        domain.CredentialStatus `json:"status"`
	ValidUntil    time.Time               `json:"valid_until,omitempty"`
	HasSecret     bool                    `json:"has_secret"`
	SecretMasked  string                  `json:"secret_masked"`
	CreatedAt     time.Time               `json:"created_at"`
	UpdatedAt     time.Time               `json:"updated_at"`
}

func cloudScopeViews(ctx context.Context, s *Server, engagementID string) map[string]cloudCredentialScopeView {
	out := map[string]cloudCredentialScopeView{}
	if s == nil || s.deps.CloudBroker == nil || s.deps.Store == nil {
		return out
	}
	scopes, err := s.deps.CloudBroker.ListVaultScopes(ctx, engagementID)
	if err != nil || len(scopes) == 0 {
		return out
	}
	r := s.apiRedactor()
	for _, sc := range scopes {
		if strings.TrimSpace(sc.CredentialRef) == "" || sc.EngagementID != engagementID {
			continue
		}
		out[sc.CredentialRef] = cloudCredentialScopeView{
			CredentialRef: sc.CredentialRef,
			Provider:      r.RedactString(sc.Provider),
			AccountID:     r.RedactString(sc.AccountID),
			Regions:       parseJSONStringList(sc.RegionsJSON, r),
			Projects:      parseJSONStringList(sc.ProjectsJSON, r),
			Scopes:        parseJSONStringList(sc.ScopesJSON, r),
			ReadOnly:      sc.ReadOnly,
		}
	}
	return out
}

func (s *Server) cloudCredentialViewFrom(cred cloudbroker.MaskedCredential, scopes map[string]cloudCredentialScopeView) cloudCredentialView {
	r := s.apiRedactor()
	cred.SecretSet = true
	cred.SecretMasked = cloudbroker.SecretMasked
	cred.Label = r.RedactString(cred.Label)
	if len(cred.MetadataJSON) > 0 {
		cred.MetadataJSON = json.RawMessage(redactJSONRaw(string(cred.MetadataJSON), r))
	}
	view := cloudCredentialView{CredentialRef: cred.ID, MaskedCredential: cred}
	if view.CredentialRef == "" {
		view.CredentialRef = cred.ID
	}
	if sc, ok := scopes[cred.ID]; ok {
		copied := sc
		view.Scope = &copied
	} else if len(cred.MetadataJSON) > 0 {
		// Legacy metadata may still carry provider/account/regions scope fields;
		// expose them as non-secret scope only when present.
		var meta struct {
			Provider  string   `json:"provider"`
			AccountID string   `json:"account_id"`
			Regions   []string `json:"regions"`
			Projects  []string `json:"projects"`
			Scopes    []string `json:"scopes"`
			ReadOnly  *bool    `json:"read_only"`
		}
		if json.Unmarshal(cred.MetadataJSON, &meta) == nil && (meta.Provider != "" || meta.AccountID != "") {
			ro := true
			if meta.ReadOnly != nil {
				ro = *meta.ReadOnly
			}
			view.Scope = &cloudCredentialScopeView{
				CredentialRef: cred.ID,
				Provider:      r.RedactString(meta.Provider),
				AccountID:     r.RedactString(meta.AccountID),
				Regions:       append([]string{}, meta.Regions...),
				Projects:      append([]string{}, meta.Projects...),
				Scopes:        append([]string{}, meta.Scopes...),
				ReadOnly:      ro,
			}
		}
	}
	return view
}

type cloudResourceView struct {
	ID                  string         `json:"id"`
	EngagementID        string         `json:"engagement_id"`
	RunID               string         `json:"run_id"`
	Provider            string         `json:"provider"`
	Account             string         `json:"account"`
	Region              string         `json:"region"`
	ResourceID          string         `json:"resource_id"`
	ARN                 string         `json:"arn"`
	Kind                string         `json:"kind"`
	Name                string         `json:"name"`
	Tags                map[string]any `json:"tags"`
	Status              string         `json:"status"`
	CleanupActionID     string         `json:"cleanup_action_id"`
	CleanupActionStatus string         `json:"cleanup_action_status"`
	FirstSeen           time.Time      `json:"first_seen"`
	LastSeen            time.Time      `json:"last_seen"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

func (s *Server) cloudResourceView(ctx context.Context, res domain.CloudResource) cloudResourceView {
	r := s.apiRedactor()
	tags := map[string]any{}
	if raw := strings.TrimSpace(res.TagsJSON); raw != "" {
		safe := redactJSONRaw(raw, r)
		if err := json.Unmarshal([]byte(safe), &tags); err != nil || tags == nil {
			tags = map[string]any{}
		}
	}
	cleanupStatus := ""
	if strings.TrimSpace(res.CleanupActionID) != "" && s.deps.Store != nil {
		if action, err := s.deps.Store.GetCleanupAction(ctx, res.CleanupActionID); err == nil && action != nil {
			cleanupStatus = string(action.Status)
		}
	}
	return cloudResourceView{
		ID:                  res.ID,
		EngagementID:        res.EngagementID,
		RunID:               res.RunID,
		Provider:            r.RedactString(res.Provider),
		Account:             r.RedactString(res.Account),
		Region:              r.RedactString(res.Region),
		ResourceID:          r.RedactString(res.ResourceID),
		ARN:                 r.RedactString(res.ARN),
		Kind:                r.RedactString(res.Kind),
		Name:                r.RedactString(res.Name),
		Tags:                tags,
		Status:              res.Status,
		CleanupActionID:     res.CleanupActionID,
		CleanupActionStatus: cleanupStatus,
		FirstSeen:           res.FirstSeen,
		LastSeen:            res.LastSeen,
		CreatedAt:           res.CreatedAt,
		UpdatedAt:           res.UpdatedAt,
	}
}

func (s *Server) listCloudResources(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	statusFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	if statusFilter != "" {
		switch statusFilter {
		case domain.CloudResourceStatusDiscovered, domain.CloudResourceStatusCreated,
			domain.CloudResourceStatusDeleted, domain.CloudResourceStatusOrphaned:
		default:
			writeError(w, http.StatusBadRequest, "bad_request", "status must be discovered, created, deleted or orphaned")
			return
		}
	}
	providerFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
	if providerFilter != "" && !domain.CloudProvider(providerFilter).Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "provider must be aws, azure or gcp")
		return
	}
	resources, err := s.deps.Store.ListCloudResourcesByEngagement(r.Context(), engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	out := make([]cloudResourceView, 0, len(resources))
	for _, res := range resources {
		if statusFilter != "" && res.Status != statusFilter {
			continue
		}
		if providerFilter != "" && strings.ToLower(res.Provider) != providerFilter {
			continue
		}
		out = append(out, s.cloudResourceView(r.Context(), res))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

// listCloudCredentialsVault is the vault-backed masked cloud credential list
// alias for U3. M7 /engagements/{id}/cloud/credentials remains broker-backed
// and U1 /engagements/{id}/credentials lists all vault kinds; this alias
// filters the U1 vault masked list to kind "cloud" and never returns secrets.
func (s *Server) listCloudCredentialsVault(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if !s.requireVault(w) {
		return
	}
	creds, err := s.deps.Vault.ListMasked(r.Context(), engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "engagement not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list cloud credentials")
		return
	}
	redactor := s.apiRedactor()
	out := make([]vaultCloudCredentialView, 0, len(creds))
	for _, c := range creds {
		if c.EngagementID != engagementID || c.Kind != domain.CredentialCloud {
			continue
		}
		out = append(out, vaultCloudCredentialView{
			ID:            c.ID,
			CredentialRef: c.ID,
			EngagementID:  c.EngagementID,
			Kind:          c.Kind,
			Principal:     redactor.RedactString(c.Principal),
			Domain:        redactor.RedactString(c.Domain),
			Target:        redactor.RedactString(c.Target),
			MetadataJSON:  redactor.RedactString(c.MetadataJSON),
			Status:        c.Status,
			ValidUntil:    c.ValidUntil,
			HasSecret:     c.HasSecret,
			SecretMasked:  c.SecretMasked,
			CreatedAt:     c.CreatedAt,
			UpdatedAt:     c.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}
