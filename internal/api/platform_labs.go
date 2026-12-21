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

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/mitm"
	"pwnix/internal/platform"
	"pwnix/internal/platformapp"
	"pwnix/internal/store"
)

// --- App targets, devices and authorizations ---

type v4MetadataRequest struct {
	Metadata     json.RawMessage `json:"metadata,omitempty"`
	MetadataJSON string          `json:"metadata_json,omitempty"`
}

func normalizeV4Metadata(meta json.RawMessage, metaJSON string, redactRaw func(string) string) (string, error) {
	trimmedRaw := strings.TrimSpace(string(meta))
	if trimmedRaw == "null" {
		trimmedRaw = ""
	}
	metaJSON = strings.TrimSpace(metaJSON)
	if trimmedRaw != "" && metaJSON != "" {
		return "", errors.New("provide either metadata or metadata_json, not both")
	}
	raw := metaJSON
	if trimmedRaw != "" {
		raw = trimmedRaw
	}
	if raw == "" {
		return "{}", nil
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return "", errors.New("metadata is invalid")
		}
		raw = strings.TrimSpace(s)
		if raw == "" {
			raw = "{}"
		}
	}
	if len(raw) > 256*1024 {
		return "", errors.New("metadata exceeds size limit")
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return "", errors.New("metadata must be a JSON object")
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return "", errors.New("metadata must contain a single JSON object")
	}
	return redactRaw(raw), nil
}

func platformTargetView(t domain.PlatformTarget, r interface{ RedactString(string) string }) map[string]any {
	return map[string]any{
		"id":                 t.ID,
		"engagement_id":      t.EngagementID,
		"target_kind":        string(t.TargetKind),
		"name":               r.RedactString(t.Name),
		"platform":           r.RedactString(t.Platform),
		"endpoint":           r.RedactString(t.Endpoint),
		"package_id":         r.RedactString(t.PackageID),
		"artifact_id":        t.ArtifactID,
		"device_id":          t.DeviceID,
		"authorization_note": r.RedactString(t.AuthorizationNote),
		"authorized_by":      r.RedactString(t.AuthorizedBy),
		"status":             string(t.Status),
		"metadata_json":      r.RedactString(t.MetadataJSON),
		"created_at":         t.CreatedAt,
		"updated_at":         t.UpdatedAt,
	}
}

func deviceView(d domain.MobileDevice, r interface{ RedactString(string) string }) map[string]any {
	return map[string]any{
		"id":                 d.ID,
		"engagement_id":      d.EngagementID,
		"platform":           r.RedactString(d.Platform),
		"profile":            r.RedactString(d.Profile),
		"endpoint":           r.RedactString(d.Endpoint),
		"adb_serial":         r.RedactString(d.ADBSerial),
		"device_udid":        r.RedactString(d.DeviceUDID),
		"status":             string(d.Status),
		"authorized_by":      r.RedactString(d.AuthorizedBy),
		"authorization_note": r.RedactString(d.AuthorizationNote),
		"metadata_json":      r.RedactString(d.MetadataJSON),
		"created_at":         d.CreatedAt,
		"updated_at":         d.UpdatedAt,
	}
}

func appAuthorizationView(a domain.MobileAppAuthorization, r interface{ RedactString(string) string }) map[string]any {
	return map[string]any{
		"id":                 a.ID,
		"engagement_id":      a.EngagementID,
		"artifact_id":        a.ArtifactID,
		"platform":           r.RedactString(a.Platform),
		"package_id":         r.RedactString(a.PackageID),
		"bundle_id":          r.RedactString(a.BundleID),
		"sha256":             a.SHA256,
		"status":             string(a.Status),
		"authorized_by":      r.RedactString(a.AuthorizedBy),
		"authorization_note": r.RedactString(a.AuthorizationNote),
		"created_at":         a.CreatedAt,
		"updated_at":         a.UpdatedAt,
	}
}

func (s *Server) listAppTargets(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	rows, err := s.deps.Store.ListPlatformTargets(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "platform targets not found")
		return
	}
	red := s.v4Redactor()
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, platformTargetView(row, red))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

type platformTargetCreateRequest struct {
	TargetKind        string          `json:"target_kind"`
	Name              string          `json:"name"`
	Platform          string          `json:"platform"`
	Endpoint          string          `json:"endpoint"`
	PackageID         string          `json:"package_id"`
	ArtifactID        string          `json:"artifact_id"`
	DeviceID          string          `json:"device_id"`
	AuthorizationNote string          `json:"authorization_note"`
	Metadata          json.RawMessage `json:"metadata,omitempty"`
	MetadataJSON      string          `json:"metadata_json,omitempty"`
}

func (s *Server) postAppTarget(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	var req platformTargetCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	red := s.v4Redactor()
	metadata, err := normalizeV4Metadata(req.Metadata, req.MetadataJSON, func(raw string) string {
		return redactJSONRaw(raw, red)
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	artifactID := strings.TrimSpace(req.ArtifactID)
	if artifactID != "" {
		app, gerr := s.deps.Store.GetAppArtifact(r.Context(), artifactID)
		if errors.Is(gerr, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "app artifact not found")
			return
		}
		if gerr != nil {
			writeV4Err(w, gerr, "app artifact not found")
			return
		}
		if app.EngagementID != engagementID {
			writeV4Code(w, http.StatusForbidden, platform.CodeScopeDenied)
			return
		}
		if app.Status != domain.AppArtifactValidated {
			writeV4Code(w, http.StatusBadRequest, platform.CodeAppArtifactInvalid)
			return
		}
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID != "" {
		dev, gerr := s.deps.Store.GetMobileDevice(r.Context(), deviceID)
		if errors.Is(gerr, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "device not found")
			return
		}
		if gerr != nil {
			writeV4Err(w, gerr, "device not found")
			return
		}
		if dev.EngagementID != engagementID {
			writeV4Code(w, http.StatusForbidden, platform.CodeScopeDenied)
			return
		}
	}
	now := s.v4Now()
	target := domain.PlatformTarget{
		ID: uuid.NewString(), EngagementID: engagementID,
		TargetKind: domain.AppTargetKind(strings.TrimSpace(req.TargetKind)),
		Name:       strings.TrimSpace(red.RedactString(req.Name)),
		Platform:   red.RedactString(strings.TrimSpace(req.Platform)),
		Endpoint:   red.RedactString(strings.TrimSpace(req.Endpoint)),
		PackageID:  red.RedactString(strings.TrimSpace(req.PackageID)),
		ArtifactID: artifactID, DeviceID: deviceID,
		AuthorizationNote: strings.TrimSpace(red.RedactString(req.AuthorizationNote)),
		AuthorizedBy:      "operator", Status: domain.PlatformTargetAuthorized,
		MetadataJSON: metadata, CreatedAt: now, UpdatedAt: now,
	}
	service := s.deps.PlatformTargets
	if service == nil {
		service = &platformapp.TargetService{Store: s.deps.Store}
	}
	created, err := service.Create(r.Context(), target)
	if err != nil {
		writeV4RequestErr(w, err, "platform target not found")
		return
	}
	s.recordOperatorAuditEvent(r, "platform_target_created", map[string]any{
		"engagement_id": engagementID, "target_id": created.ID,
		"target_kind": string(created.TargetKind), "status": string(created.Status),
	}, now)
	writeJSON(w, http.StatusCreated, platformTargetView(created, red))
}

type mobileDeviceCreateRequest struct {
	Platform          string          `json:"platform"`
	Profile           string          `json:"profile"`
	Endpoint          string          `json:"endpoint"`
	ADBSerial         string          `json:"adb_serial"`
	DeviceUDID        string          `json:"device_udid"`
	AuthorizationNote string          `json:"authorization_note"`
	Metadata          json.RawMessage `json:"metadata,omitempty"`
	MetadataJSON      string          `json:"metadata_json,omitempty"`
}

func (s *Server) postDevice(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	var req mobileDeviceCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	red := s.v4Redactor()
	metadata, err := normalizeV4Metadata(req.Metadata, req.MetadataJSON, func(raw string) string {
		return redactJSONRaw(raw, red)
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.v4Now()
	device := domain.MobileDevice{
		ID: uuid.NewString(), EngagementID: engagementID,
		Platform:   red.RedactString(strings.TrimSpace(req.Platform)),
		Profile:    red.RedactString(strings.TrimSpace(req.Profile)),
		Endpoint:   red.RedactString(strings.TrimSpace(req.Endpoint)),
		ADBSerial:  red.RedactString(strings.TrimSpace(req.ADBSerial)),
		DeviceUDID: red.RedactString(strings.TrimSpace(req.DeviceUDID)),
		Status:     domain.MobileDeviceAuthorized, AuthorizedBy: "operator",
		AuthorizationNote: strings.TrimSpace(red.RedactString(req.AuthorizationNote)),
		MetadataJSON:      metadata, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.deps.Store.CreateMobileDevice(r.Context(), device); err != nil {
		writeV4RequestErr(w, err, "device not found")
		return
	}
	saved, err := s.deps.Store.GetMobileDevice(r.Context(), device.ID)
	if err != nil {
		writeV4Err(w, err, "device not found")
		return
	}
	s.recordOperatorAuditEvent(r, "mobile_device_registered", map[string]any{
		"engagement_id": engagementID, "device_id": saved.ID,
		"platform": saved.Platform, "status": string(saved.Status),
	}, now)
	writeJSON(w, http.StatusCreated, deviceView(*saved, red))
}

type mobileAppAuthorizationCreateRequest struct {
	ArtifactID        string `json:"artifact_id"`
	Platform          string `json:"platform"`
	PackageID         string `json:"package_id"`
	BundleID          string `json:"bundle_id"`
	SHA256            string `json:"sha256,omitempty"`
	AuthorizationNote string `json:"authorization_note"`
}

func (s *Server) postAppAuthorization(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	var req mobileAppAuthorizationCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	artifactID := strings.TrimSpace(req.ArtifactID)
	if artifactID == "" || artifactID != req.ArtifactID {
		writeV4Code(w, http.StatusBadRequest, platform.CodeAppArtifactInvalid)
		return
	}
	app, err := s.deps.Store.GetAppArtifact(r.Context(), artifactID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "app artifact not found")
		return
	}
	if err != nil {
		writeV4Err(w, err, "app artifact not found")
		return
	}
	if app.EngagementID != engagementID {
		writeError(w, http.StatusNotFound, "not_found", "app artifact not found")
		return
	}
	if app.Status != domain.AppArtifactValidated {
		writeV4Code(w, http.StatusBadRequest, platform.CodeAppArtifactInvalid)
		return
	}
	originalApp := *app
	updatedApp, uerr := s.updateAppArtifactIdentity(r.Context(), *app, req.PackageID, req.BundleID, "")
	if uerr != nil {
		writeV4RequestErr(w, uerr, "app artifact not found")
		return
	}
	identityChanged := updatedApp.PackageID != originalApp.PackageID ||
		updatedApp.BundleID != originalApp.BundleID || updatedApp.Version != originalApp.Version
	app = &updatedApp
	sha := strings.TrimSpace(req.SHA256)
	if sha == "" {
		sha = app.SHA256
	}
	red := s.v4Redactor()
	now := s.v4Now()
	auth := domain.MobileAppAuthorization{
		ID: uuid.NewString(), EngagementID: engagementID, ArtifactID: artifactID,
		Platform:  red.RedactString(strings.TrimSpace(req.Platform)),
		PackageID: red.RedactString(strings.TrimSpace(req.PackageID)),
		BundleID:  red.RedactString(strings.TrimSpace(req.BundleID)),
		SHA256:    strings.ToLower(sha), Status: domain.MobileAppAuthorizationActive,
		AuthorizedBy:      "operator",
		AuthorizationNote: strings.TrimSpace(red.RedactString(req.AuthorizationNote)),
		CreatedAt:         now, UpdatedAt: now,
	}
	if err := s.deps.Store.CreateMobileAppAuthorization(r.Context(), auth); err != nil {
		if identityChanged {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
			restoreErr := s.restoreAppArtifactIdentity(cleanupCtx, originalApp)
			cancel()
			if restoreErr != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
		}
		writeV4RequestErr(w, err, "app authorization not found")
		return
	}
	saved, err := s.deps.Store.GetMobileAppAuthorization(r.Context(), auth.ID)
	if err != nil {
		writeV4Err(w, err, "app authorization not found")
		return
	}
	s.recordOperatorAuditEvent(r, "mobile_app_authorization_created", map[string]any{
		"engagement_id": engagementID, "app_authorization_id": saved.ID,
		"artifact_id": saved.ArtifactID, "platform": saved.Platform,
		"status": string(saved.Status),
	}, now)
	writeJSON(w, http.StatusCreated, appAuthorizationView(*saved, red))
}

// --- Platform campaign labs ---

type platformLabCreateRequest struct {
	Kind          string             `json:"kind"`
	TargetID      string             `json:"target_id,omitempty"`
	AppArtifactID string             `json:"app_artifact_id,omitempty"`
	Profile       string             `json:"profile,omitempty"`
	IAPFixtureID  string             `json:"iap_fixture_id,omitempty"`
	Steps         []campaign.LabStep `json:"steps,omitempty"`
	RequiredGoals []string           `json:"required_goals,omitempty"`
	// Additive V3 lab spec fields (when kind is one of campaign.LabKind*).
	SourceArtifactID      string                 `json:"source_artifact_id,omitempty"`
	SourcePath            string                 `json:"source_path,omitempty"`
	ServiceName           string                 `json:"service_name,omitempty"`
	Port                  *int                   `json:"port,omitempty"`
	SeedAccounts          []campaign.SeedAccount `json:"seed_accounts,omitempty"`
	VictimBrowserRequired bool                   `json:"victim_browser_required,omitempty"`
	Notes                 string                 `json:"notes,omitempty"`
	PlanID                string                 `json:"plan_id,omitempty"`
}

func (s *Server) prevalidatePlatformLabBindings(r *http.Request, engagementID string, spec campaign.PlatformLabSpec) error {
	if spec.TargetID != "" {
		target, err := s.deps.Store.GetPlatformTarget(r.Context(), spec.TargetID)
		if errors.Is(err, store.ErrNotFound) {
			return &httpStatusError{status: http.StatusNotFound, code: "not_found", message: "platform target not found"}
		}
		if err != nil {
			return err
		}
		if target.EngagementID != engagementID {
			return platform.NewError(platform.CodeScopeDenied, "platform target belongs to another engagement")
		}
	}
	if spec.AppArtifactID != "" {
		app, err := s.deps.Store.GetAppArtifact(r.Context(), spec.AppArtifactID)
		if errors.Is(err, store.ErrNotFound) {
			return &httpStatusError{status: http.StatusNotFound, code: "not_found", message: "app artifact not found"}
		}
		if err != nil {
			return err
		}
		if app.EngagementID != engagementID {
			return platform.NewError(platform.CodeScopeDenied, "app artifact belongs to another engagement")
		}
		if app.Status != domain.AppArtifactValidated {
			return platform.NewError(platform.CodeAppArtifactInvalid, "app artifact is not validated")
		}
	}
	if spec.IAPFixtureID != "" {
		fixture, err := s.deps.Store.GetIAPFixture(r.Context(), spec.IAPFixtureID)
		if errors.Is(err, store.ErrNotFound) {
			return &httpStatusError{status: http.StatusNotFound, code: "not_found", message: "iap fixture not found"}
		}
		if err != nil {
			return err
		}
		if fixture.EngagementID != engagementID {
			return platform.NewError(platform.CodeScopeDenied, "iap fixture belongs to another engagement")
		}
	}
	return nil
}

func (s *Server) postPlatformLab(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	var req platformLabCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if campaign.ValidLabKind(req.Kind) {
		s.postV3CampaignLab(w, r, engagementID, req)
		return
	}
	spec := campaign.PlatformLabSpec{
		Kind: req.Kind, TargetID: req.TargetID, AppArtifactID: req.AppArtifactID,
		Profile: req.Profile, IAPFixtureID: req.IAPFixtureID,
		Steps: req.Steps, RequiredGoals: req.RequiredGoals,
	}
	if err := campaign.ValidatePlatformLabSpec(spec); err != nil {
		writeV4Code(w, http.StatusBadRequest, platform.CodeLabReplayUnavailable)
		return
	}
	red := s.v4Redactor()
	for i := range spec.Steps {
		spec.Steps[i].Expect = red.RedactString(spec.Steps[i].Expect)
	}
	if err := s.prevalidatePlatformLabBindings(r, engagementID, spec); err != nil {
		writeV4Err(w, err, "platform lab not found")
		return
	}
	handler := &campaign.PlatformChainHandler{
		Store: s.deps.Store, Evidence: s.deps.EvidenceStore, EvidenceStore: s.deps.EvidenceStore,
		Redactor: s.v4Redactor(), Now: s.deps.Now, EngagementID: engagementID,
	}
	chain, err := handler.Start(r.Context(), spec)
	if err != nil {
		writeV4Err(w, err, "platform lab not found")
		return
	}
	specOut, _ := json.Marshal(chain.Spec)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":            chain.LabID,
		"lab_id":        chain.LabID,
		"engagement_id": chain.EngagementID,
		"status":        chain.Status,
		"spec":          redactJSONValueForResponse(string(specOut), red),
	})
}

func (s *Server) listPlatformLabs(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	labs, err := s.deps.Store.ListCampaignLabsByEngagement(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "platform labs not found")
		return
	}
	red := s.v4Redactor()
	out := make([]map[string]any, 0, len(labs))
	for _, lab := range labs {
		specView, specJSONView := campaignLabResponseSpec(lab.SpecJSON, red)
		credRefs := parseJSONStringList(lab.CredentialsRefsJSON, red)
		masked := make([]string, len(credRefs))
		for i := range masked {
			masked[i] = "[MASKED:lab_seed]"
		}
		out = append(out, map[string]any{
			"id":                      lab.ID,
			"engagement_id":           lab.EngagementID,
			"plan_id":                 lab.PlanID,
			"source_artifact_id":      lab.SourceArtifactID,
			"status":                  string(lab.Status),
			"spec":                    specView,
			"spec_json":               specJSONView,
			"credentials_refs_masked": masked,
			"runtime_refs":            redactJSONValueForResponse(lab.RuntimeRefsJSON, red),
			"evidence_refs":           redactJSONValueForResponse(lab.EvidenceRefsJSON, red),
			"created_at":              lab.CreatedAt,
			"updated_at":              lab.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

type platformLabActionRequest struct {
	PlanID string `json:"plan_id,omitempty"`
}

func (s *Server) postPlatformLabAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.deps.Store == nil {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
			return
		}
		engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
		if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
			writeV4Err(w, err, "engagement not found")
			return
		}
		labID := strings.TrimSpace(chi.URLParam(r, "lab_id"))
		lab, err := s.deps.Store.GetCampaignLab(r.Context(), labID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "platform lab not found")
			return
		}
		if err != nil {
			writeV4Err(w, err, "platform lab not found")
			return
		}
		if lab.EngagementID != engagementID {
			writeError(w, http.StatusNotFound, "not_found", "platform lab not found")
			return
		}
		var req platformLabActionRequest
		if err := decodeOptionalJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		enq := s.deps.CampaignLabEnqueuer
		if enq == nil {
			if candidate, ok := s.deps.Engine.(CampaignLabEnqueuer); ok {
				enq = candidate
			}
		}
		if enq == nil {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "platform lab enqueuer is not configured")
			return
		}
		payload := engine.LabReplayPayload{
			EngagementID: engagementID, LabID: lab.ID,
			PlanID: strings.TrimSpace(req.PlanID), Action: action,
		}
		platformSpec := false
		if spec, perr := campaign.ParsePlatformLabSpec(lab.SpecJSON); perr == nil {
			platformSpec = true
			canonical, merr := campaign.MarshalPlatformLabSpec(spec)
			if merr != nil {
				writeV4Err(w, platform.Wrap(platform.CodeLabReplayUnavailable, merr, "invalid platform lab spec"), "platform lab not found")
				return
			}
			payload.LabKind = spec.Kind
			payload.PlatformSpecJSON = canonical
		}
		// V3 lab replay requires an approved/running plan and a ready lab. V4
		// platform labs keep their own chain preconditions inside the engine.
		if action == "replay" && !platformSpec {
			switch lab.Status {
			case domain.LabReady, domain.LabRunning, domain.LabVerified:
			default:
				writeError(w, http.StatusConflict, "campaign_conflict", "campaign lab replay requires a ready lab")
				return
			}
			planID := strings.TrimSpace(lab.PlanID)
			if requested := strings.TrimSpace(req.PlanID); requested != "" {
				if planID != "" && planID != requested {
					writeError(w, http.StatusConflict, "campaign_conflict", "campaign lab plan_id does not match the stored lab plan")
					return
				}
				planID = requested
			}
			if planID == "" {
				writeError(w, http.StatusConflict, "campaign_conflict", "campaign lab replay requires an approved plan")
				return
			}
			plan, perr := s.deps.Store.GetCampaignPlan(r.Context(), planID)
			if errors.Is(perr, store.ErrNotFound) {
				writeError(w, http.StatusConflict, "campaign_conflict", "campaign lab replay requires an approved plan")
				return
			}
			if perr != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
				return
			}
			if plan.EngagementID != engagementID || (plan.Status != domain.CampaignPlanApproved && plan.Status != domain.CampaignPlanRunning) {
				writeError(w, http.StatusConflict, "campaign_conflict", "campaign lab replay requires an approved plan")
				return
			}
			payload.PlanID = planID
		}
		jobID, err := enq.EnqueueCampaignLab(r.Context(), payload)
		if err != nil {
			writeV4Err(w, err, "platform lab not found")
			return
		}
		s.recordOperatorAuditEvent(r, "platform_lab_action_requested", map[string]any{
			"engagement_id": engagementID, "lab_id": lab.ID, "action": action, "job_id": jobID,
		}, s.v4Now())
		writeJSON(w, http.StatusAccepted, map[string]any{
			"lab_id": lab.ID, "engagement_id": engagementID, "action": action,
			"job_id": jobID, "status": "queued",
		})
	}
}

// --- MITM sessions ---

// ProxyMITMSessionManager adapts a configured mitm.Proxy to the API's
// MITMSessionManager seam. Production deployments that wire a scoped lab proxy
// runtime can inject this manager; nil/failed runtimes fail closed.
type ProxyMITMSessionManager struct {
	Proxy *mitm.Proxy
}

func (m *ProxyMITMSessionManager) StartSession(ctx context.Context, req MITMSessionRequest) (domain.MITMSession, error) {
	if m == nil || m.Proxy == nil {
		return domain.MITMSession{}, platform.NewError(platform.CodeMITMProxyUnavailable, "MITM proxy is not configured")
	}
	s, err := m.Proxy.Start(ctx, mitm.Session{
		ID: req.SessionID, EngagementID: req.EngagementID, TargetID: req.TargetID,
		AppArtifactID: req.AppArtifactID, TargetURL: req.TargetURL,
		Profile: req.Profile, ApprovalID: req.ApprovalID,
	})
	if err != nil {
		return domain.MITMSession{}, err
	}
	return domain.MITMSession{
		ID: s.ID, EngagementID: s.EngagementID, TargetID: s.TargetID,
		AppArtifactID: s.AppArtifactID, Status: domain.MITMSessionStatus(s.Status),
		Profile: s.Profile, CARef: s.CARef,
	}, nil
}

func (m *ProxyMITMSessionManager) StopSession(ctx context.Context, _ string, sessionID string) error {
	if m == nil || m.Proxy == nil {
		return platform.NewError(platform.CodeMITMProxyUnavailable, "MITM proxy is not configured")
	}
	return m.Proxy.Stop(ctx, sessionID)
}

type mitmSessionCreateRequest struct {
	TargetID      string `json:"target_id,omitempty"`
	AppArtifactID string `json:"app_artifact_id,omitempty"`
	Profile       string `json:"profile,omitempty"`
	TargetURL     string `json:"target_url,omitempty"`
	ApprovalID    string `json:"approval_id,omitempty"`
}

func mitmSessionView(m domain.MITMSession, r interface{ RedactString(string) string }) map[string]any {
	return map[string]any{
		"id":                  m.ID,
		"engagement_id":       m.EngagementID,
		"target_id":           m.TargetID,
		"app_artifact_id":     m.AppArtifactID,
		"status":              string(m.Status),
		"profile":             r.RedactString(m.Profile),
		"ca_ref":              r.RedactString(m.CARef),
		"capture_artifact_id": m.CaptureArtifactID,
		"error_code":          r.RedactString(m.ErrorCode),
		"created_at":          m.CreatedAt,
		"updated_at":          m.UpdatedAt,
	}
}

func (s *Server) postMITMSession(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	engagement, err := s.deps.Store.GetEngagement(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	if !engagement.Authorized(s.v4Now()) {
		writeV4Code(w, http.StatusForbidden, platform.CodeScopeDenied)
		return
	}
	var req mitmSessionCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	targetID := strings.TrimSpace(req.TargetID)
	if targetID != "" {
		target, err := s.deps.Store.GetPlatformTarget(r.Context(), targetID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "platform target not found")
			return
		}
		if err != nil {
			writeV4Err(w, err, "platform target not found")
			return
		}
		if target.EngagementID != engagementID {
			writeV4Code(w, http.StatusForbidden, platform.CodeScopeDenied)
			return
		}
	}
	artifactID := strings.TrimSpace(req.AppArtifactID)
	if artifactID != "" {
		app, err := s.deps.Store.GetAppArtifact(r.Context(), artifactID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "app artifact not found")
			return
		}
		if err != nil {
			writeV4Err(w, err, "app artifact not found")
			return
		}
		if app.EngagementID != engagementID {
			writeV4Code(w, http.StatusForbidden, platform.CodeScopeDenied)
			return
		}
	}
	if s.deps.MITMSessionManager == nil {
		writeV4Code(w, http.StatusConflict, platform.CodeMITMProxyUnavailable)
		return
	}
	profile := strings.TrimSpace(req.Profile)
	if profile == "" {
		profile = "lab-mitm"
	}
	started, err := s.deps.MITMSessionManager.StartSession(r.Context(), MITMSessionRequest{
		EngagementID: engagementID, TargetID: targetID, AppArtifactID: artifactID,
		Profile: profile, TargetURL: req.TargetURL, ApprovalID: strings.TrimSpace(req.ApprovalID),
	})
	if err != nil {
		if platform.Code(err) == "" {
			err = platform.Wrap(platform.CodeMITMProxyUnavailable, err, "MITM session start failed")
		}
		writeV4Err(w, err, "MITM session not found")
		return
	}
	now := s.v4Now()
	session := domain.MITMSession{
		ID: started.ID, EngagementID: engagementID, TargetID: targetID,
		AppArtifactID: artifactID, Status: started.Status,
		Profile: profile, CARef: started.CARef, CaptureArtifactID: started.CaptureArtifactID,
		ErrorCode: started.ErrorCode, CreatedAt: now, UpdatedAt: now,
	}
	if session.ID == "" {
		session.ID = "mitm_" + uuid.NewString()
	}
	if session.Profile == "" {
		session.Profile = profile
	}
	if session.Status == "" {
		session.Status = domain.MITMSessionRunning
	}
	if err := s.deps.Store.CreateMITMSession(r.Context(), session); err != nil {
		// The runtime started before the metadata row could be persisted.
		// Roll back the proxy session so no running session is leaked, even if
		// the request context is already canceled.
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		stopErr := s.deps.MITMSessionManager.StopSession(cleanupCtx, engagementID, session.ID)
		cancel()
		rollbackPayload := map[string]any{
			"engagement_id": engagementID, "session_id": session.ID,
		}
		if stopErr != nil {
			code := platform.Code(stopErr)
			if code == "" {
				code = platform.CodeMITMProxyUnavailable
			}
			rollbackPayload["error_code"] = code
			s.recordOperatorAuditEvent(r, "mitm_session_rollback_failed", rollbackPayload, s.v4Now())
		} else {
			s.recordOperatorAuditEvent(r, "mitm_session_rolled_back", rollbackPayload, s.v4Now())
		}
		writeV4Err(w, err, "MITM session not found")
		return
	}
	saved, err := s.deps.Store.GetMITMSession(r.Context(), session.ID)
	if err != nil {
		writeV4Err(w, err, "MITM session not found")
		return
	}
	red := s.v4Redactor()
	s.recordOperatorAuditEvent(r, "mitm_session_started", map[string]any{
		"engagement_id": engagementID, "session_id": saved.ID,
		"status": string(saved.Status), "target_id": saved.TargetID,
		"app_artifact_id": saved.AppArtifactID,
	}, now)
	writeJSON(w, http.StatusCreated, mitmSessionView(*saved, red))
}

func (s *Server) listMITMSessions(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	rows, err := s.deps.Store.ListMITMSessions(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "MITM sessions not found")
		return
	}
	red := s.v4Redactor()
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, mitmSessionView(row, red))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) postMITMStop(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	session, err := s.deps.Store.GetMITMSession(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "MITM session not found")
		return
	}
	if err != nil {
		writeV4Err(w, err, "MITM session not found")
		return
	}
	if session.Status == domain.MITMSessionStopped || session.Status == domain.MITMSessionFailed {
		writeJSON(w, http.StatusOK, mitmSessionView(*session, s.v4Redactor()))
		return
	}
	if s.deps.MITMSessionManager == nil {
		writeV4Code(w, http.StatusConflict, platform.CodeMITMProxyUnavailable)
		return
	}
	if err := s.deps.MITMSessionManager.StopSession(r.Context(), session.EngagementID, session.ID); err != nil {
		if platform.Code(err) == "" {
			err = platform.Wrap(platform.CodeMITMProxyUnavailable, err, "MITM session stop failed")
		}
		writeV4Err(w, err, "MITM session not found")
		return
	}
	if session.Status == domain.MITMSessionStarting {
		if err := s.deps.Store.UpdateMITMSessionStatus(r.Context(), session.ID, domain.MITMSessionRunning); err != nil {
			writeV4Err(w, err, "MITM session not found")
			return
		}
		session.Status = domain.MITMSessionRunning
	}
	if session.Status == domain.MITMSessionRunning {
		if err := s.deps.Store.UpdateMITMSessionStatus(r.Context(), session.ID, domain.MITMSessionStopping); err != nil {
			writeV4Err(w, err, "MITM session not found")
			return
		}
		session.Status = domain.MITMSessionStopping
	}
	if session.Status == domain.MITMSessionStopping {
		if err := s.deps.Store.UpdateMITMSessionStatus(r.Context(), session.ID, domain.MITMSessionStopped); err != nil {
			writeV4Err(w, err, "MITM session not found")
			return
		}
	}
	updated, err := s.deps.Store.GetMITMSession(r.Context(), session.ID)
	if err != nil {
		writeV4Err(w, err, "MITM session not found")
		return
	}
	s.recordOperatorAuditEvent(r, "mitm_session_stopped", map[string]any{
		"engagement_id": updated.EngagementID, "session_id": updated.ID,
		"status": string(updated.Status),
	}, s.v4Now())
	writeJSON(w, http.StatusOK, mitmSessionView(*updated, s.v4Redactor()))
}
