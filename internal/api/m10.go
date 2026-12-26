package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/attcoverage"
	"pwnix/internal/domain"
	"pwnix/internal/endpointtarget"
	"pwnix/internal/identitytarget"
	"pwnix/internal/k8starget"
	"pwnix/internal/mobile"
	"pwnix/internal/platformtarget"
	"pwnix/internal/vault"
)

func (s *Server) assignedTargetService() *platformtarget.Service {
	if s.deps.AssignedPlatformTargets != nil {
		return s.deps.AssignedPlatformTargets
	}
	if s.deps.Store == nil {
		return nil
	}
	return &platformtarget.Service{Store: s.deps.Store, Now: s.deps.Now}
}

func (s *Server) mobileAuthService() *mobile.AuthorizationService {
	if s.deps.MobileAuth != nil {
		return s.deps.MobileAuth
	}
	if s.deps.Store == nil {
		return nil
	}
	return &mobile.AuthorizationService{Store: s.deps.Store, Now: s.deps.Now}
}

func (s *Server) auditM10Event(r *http.Request, kind string, payload map[string]any) {
	if s.deps.Store == nil {
		return
	}
	_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
		Kind: kind, PayloadJSON: m10JSONString(payload),
	})
}

func m10JSONString(v any) string {
	encoded, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

type m10PlatformTargetRequest struct {
	Platform           string            `json:"platform"`
	ProviderKind       string            `json:"provider_kind"`
	TenantID           string            `json:"tenant_id"`
	Endpoint           string            `json:"endpoint"`
	AllowedHosts       []string          `json:"allowed_hosts"`
	ClusterFingerprint string            `json:"cluster_fingerprint"`
	HostKeyFingerprint string            `json:"host_key_fingerprint"`
	NamespaceAllowlist []string          `json:"namespace_allowlist"`
	LabelAllowlist     map[string]string `json:"label_allowlist"`
	AssignedBy         string            `json:"assigned_by"`
	AuthorizationNote  string            `json:"authorization_note"`
	CredentialID       string            `json:"credential_id"`
}

func (s *Server) listPlatformTargets(w http.ResponseWriter, r *http.Request) {
	svc := s.assignedTargetService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "platform target service is not configured")
		return
	}
	rows, err := svc.List(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows})
}

func (s *Server) createPlatformTarget(w http.ResponseWriter, r *http.Request) {
	svc := s.assignedTargetService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "platform target service is not configured")
		return
	}
	engID := chi.URLParam(r, "id")
	var req m10PlatformTargetRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if s.deps.Vault == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "vault is not configured")
		return
	}
	creds, err := s.deps.Vault.ListMasked(r.Context(), engID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "credential check failed")
		return
	}
	owned := false
	for _, c := range creds {
		if c.ID == strings.TrimSpace(req.CredentialID) {
			owned = true
			break
		}
	}
	if !owned {
		writeError(w, http.StatusBadRequest, "invalid_request", "credential_id is not owned by the engagement")
		return
	}
	t := domain.AssignedPlatformTarget{
		EngagementID: engID, Platform: strings.TrimSpace(req.Platform),
		TargetMode: domain.TargetModeAssignedSandbox, ProviderKind: strings.ToLower(strings.TrimSpace(req.ProviderKind)),
		TenantID: strings.TrimSpace(req.TenantID), Endpoint: strings.TrimSpace(req.Endpoint),
		AllowedHosts: req.AllowedHosts, ClusterFingerprint: strings.TrimSpace(req.ClusterFingerprint),
		HostKeyFingerprint: strings.TrimSpace(req.HostKeyFingerprint),
		NamespaceAllowlist: req.NamespaceAllowlist, LabelAllowlist: req.LabelAllowlist,
		CredentialRef: strings.TrimSpace(req.CredentialID), Status: "active",
		AssignedBy: strings.TrimSpace(req.AssignedBy), AuthorizationNote: strings.TrimSpace(req.AuthorizationNote),
	}
	eng, gerr := s.deps.Store.GetEngagement(r.Context(), engID)
	if gerr != nil {
		writeStoreErr(w, gerr, "engagement not found")
		return
	}
	switch t.Platform {
	case "identity":
		if verr := identitytarget.ValidateIdentityTarget(t, *eng); verr != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", verr.Error())
			return
		}
	case "kubernetes":
		if verr := k8starget.ValidateKubernetesTarget(t, *eng); verr != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", verr.Error())
			return
		}
	case "endpoint":
		if verr := endpointtarget.ValidateEndpointTarget(t, *eng); verr != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", verr.Error())
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid_request", "platform must be identity|kubernetes|endpoint")
		return
	}
	created, err := svc.Create(r.Context(), t)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	s.auditM10Event(r, "platform_target_created", map[string]any{"engagement_id": engID, "target_id": created.ID, "platform": created.Platform})
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) setPlatformTargetStatus(w http.ResponseWriter, r *http.Request) {
	svc := s.assignedTargetService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "platform target service is not configured")
		return
	}
	engID := chi.URLParam(r, "id")
	targetID := chi.URLParam(r, "targetID")
	var req struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	current, err := svc.Get(r.Context(), targetID)
	if err != nil || current.EngagementID != engID {
		writeError(w, http.StatusNotFound, "not_found", "platform target not found")
		return
	}
	updated, err := svc.SetStatus(r.Context(), targetID, req.Status)
	if err != nil {
		if errors.Is(err, platformtarget.ErrInvalidTransition) {
			writeError(w, http.StatusConflict, "conflict", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	s.auditM10Event(r, "platform_target_status", map[string]any{"engagement_id": engID, "target_id": targetID, "status": updated.Status})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) listMobileDevices(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	rows, err := s.deps.Store.ListMobileDevices(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows})
}

func (s *Server) createMobileDevice(w http.ResponseWriter, r *http.Request) {
	svc := s.mobileAuthService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "mobile authorization service is not configured")
		return
	}
	var req struct {
		Platform          string `json:"platform"`
		DeviceKind        string `json:"device_kind"`
		Endpoint          string `json:"endpoint"`
		ADBSerial         string `json:"adb_serial"`
		DeviceUDID        string `json:"device_udid"`
		AuthorizedBy      string `json:"authorized_by"`
		AuthorizationNote string `json:"authorization_note"`
		AttributesJSON    string `json:"attributes_json"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	dev, err := svc.AuthorizeDevice(r.Context(), mobile.AuthorizeDeviceInput{
		EngagementID: chi.URLParam(r, "id"), Platform: req.Platform, DeviceKind: req.DeviceKind,
		Endpoint: req.Endpoint, ADBSerial: req.ADBSerial, DeviceUDID: req.DeviceUDID,
		AuthorizedBy: req.AuthorizedBy, AuthorizationNote: req.AuthorizationNote, AttributesJSON: req.AttributesJSON,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	s.auditM10Event(r, "mobile_device_authorized", map[string]any{"engagement_id": dev.EngagementID, "device_id": dev.ID})
	writeJSON(w, http.StatusCreated, dev)
}

func (s *Server) revokeMobileDevice(w http.ResponseWriter, r *http.Request) {
	svc := s.mobileAuthService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "mobile authorization service is not configured")
		return
	}
	dev, err := svc.SetDeviceStatus(r.Context(), chi.URLParam(r, "deviceID"), domain.MobileDeviceRevoked)
	if err != nil {
		writeError(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	s.auditM10Event(r, "mobile_device_revoked", map[string]any{"engagement_id": dev.EngagementID, "device_id": dev.ID})
	writeJSON(w, http.StatusOK, dev)
}

func (s *Server) listMobileApps(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	rows, err := s.deps.Store.ListMobileAppAuthorizations(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows})
}

func (s *Server) createMobileApp(w http.ResponseWriter, r *http.Request) {
	svc := s.mobileAuthService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "mobile authorization service is not configured")
		return
	}
	var req struct {
		ArtifactID        string `json:"artifact_id"`
		Platform          string `json:"platform"`
		PackageID         string `json:"package_id"`
		BundleID          string `json:"bundle_id"`
		SHA256            string `json:"sha256"`
		SourceNote        string `json:"source_note"`
		AuthorizedBy      string `json:"authorized_by"`
		AuthorizationNote string `json:"authorization_note"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	app, err := svc.AuthorizeApp(r.Context(), mobile.AuthorizeAppInput{
		EngagementID: chi.URLParam(r, "id"), ArtifactID: req.ArtifactID, Platform: req.Platform,
		PackageID: req.PackageID, BundleID: req.BundleID, SHA256: req.SHA256,
		SourceNote: req.SourceNote, AuthorizedBy: req.AuthorizedBy, AuthorizationNote: req.AuthorizationNote,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	s.auditM10Event(r, "mobile_app_authorized", map[string]any{"engagement_id": app.EngagementID, "app_id": app.ID})
	writeJSON(w, http.StatusCreated, app)
}

func (s *Server) revokeMobileApp(w http.ResponseWriter, r *http.Request) {
	svc := s.mobileAuthService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "mobile authorization service is not configured")
		return
	}
	app, err := svc.SetAppStatus(r.Context(), chi.URLParam(r, "appID"), domain.MobileAppAuthorizationRevoked)
	if err != nil {
		writeError(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	s.auditM10Event(r, "mobile_app_revoked", map[string]any{"engagement_id": app.EngagementID, "app_id": app.ID})
	writeJSON(w, http.StatusOK, app)
}

func (s *Server) bootstrapK8sKubeconfig(w http.ResponseWriter, r *http.Request) {
	engID := chi.URLParam(r, "id")
	var req struct {
		TargetID string `json:"target_id"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	path := strings.TrimSpace(s.deps.K8sKubeconfigPath)
	if path == "" {
		writeError(w, http.StatusBadRequest, "kubeconfig_not_configured", "kubeconfig bootstrap path is not configured")
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 || len(raw) > 256*1024 {
		writeError(w, http.StatusBadRequest, "kubeconfig_not_configured", "kubeconfig file is not readable")
		return
	}
	svc := s.assignedTargetService()
	if svc == nil || s.deps.Vault == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "services are not configured")
		return
	}
	target, err := svc.Get(r.Context(), strings.TrimSpace(req.TargetID))
	if err != nil || target.EngagementID != engID {
		writeError(w, http.StatusNotFound, "not_found", "platform target not found")
		return
	}
	if target.Platform != "kubernetes" || target.Status != "active" {
		writeError(w, http.StatusConflict, "conflict", "target must be an active kubernetes target")
		return
	}
	if err := k8starget.ValidateKubeconfig(*target, raw); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "kubeconfig validation failed")
		return
	}
	cred, err := s.deps.Vault.AddCredential(r.Context(), vault.AddCredentialInput{
		EngagementID: engID, Kind: domain.CredentialAPIToken, Principal: "k8s:" + target.ID,
		Domain: target.Endpoint, Target: target.ID, Secret: raw,
		MetadataJSON: `{"format":"kubeconfig"}`,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "credential sealing failed")
		return
	}
	if _, err := svc.UpdateCredentialRef(r.Context(), target.ID, cred.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "target update failed")
		return
	}
	s.auditM10Event(r, "k8s_kubeconfig_bootstrapped", map[string]any{"engagement_id": engID, "target_id": target.ID, "credential_ref": cred.ID})
	writeJSON(w, http.StatusOK, map[string]any{"target_id": target.ID, "credential_ref": cred.ID, "kind": cred.Kind, "status": cred.Status})
}

func (s *Server) platformCapabilities(w http.ResponseWriter, r *http.Request) {
	skips := make([]map[string]string, 0)
	for _, skip := range attcoverage.AllDocumentedSkips() {
		skips = append(skips, map[string]string{"name": skip.Name, "reason": skip.Reason})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_mode": "assigned_sandbox",
		"platforms":   []string{"mobile", "identity", "kubernetes", "endpoint"},
		"skips":       skips,
	})
}
