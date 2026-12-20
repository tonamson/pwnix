package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/labservice"
	"pwnix/internal/phase3"
	"pwnix/internal/store"
)

// M7 Phase 3 lab operator API: global lab settings with persisted availability
// overlays, engagement-scoped lab service metadata, operator stop requests
// queued through rtd's SQLite-backed lab commander, and service action
// metadata. rtd never talks to dind or the lab runners; availability comes
// only from lab_availability rows persisted by rtw. Missing availability rows
// fail closed as unavailable/unknown.

const (
	labAuditSettingsUpdated             = "lab_settings_updated"
	labAuditServiceStoppedByOperator    = "lab_service_stopped_by_operator"
	labCommanderActorID                 = "operator"
	labAvailabilityUnknownReasonPrefix  = "availability unknown: no persisted lab_availability row for "
	labRequiresPrivilegedNetworkPrefix  = "requires a privileged network/TUN; baseline lab runner is unavailable"
	labDescriptorImageUnknownReasonText = "image availability unknown"
)

var labDescriptorLicenseNotes = map[string]string{
	"sliver":    "Sliver upstream BishopFox/sliver LICENSE (GPL-3.0); internal-only, not redistributed",
	"caldera":   "Caldera upstream apache/caldera LICENSE (Apache-2.0); optional descriptor unavailable in M7 baseline",
	"mythic":    "Mythic upstream its-a-feature/Mythic LICENSE (BSD-3-Clause); optional descriptor unavailable in M7 baseline",
	"empire":    "Empire upstream BC-SECURITY/Empire LICENSE (BSD-3-Clause); optional descriptor unavailable in M7 baseline",
	"responder": "Responder upstream lgandx/Responder LICENSE (GPL-3.0-only); internal-only, not redistributed; descriptor unavailable in M7 baseline",
	"chisel":    "chisel upstream jpillora/chisel LICENSE (MIT); internal-only, not redistributed",
	"ligolo-ng": "ligolo-ng upstream nicocha30/ligolo-ng LICENSE (GPL-3.0); internal-only, not redistributed; privileged network adapter unavailable in M7 baseline",
}

var labSkippedToolLicenses = map[string]struct {
	License     string
	LicenseNote string
}{
	"hashcat_crack": {
		License:     "MIT",
		LicenseNote: "hashcat upstream hashcat/hashcat docs/license.txt (MIT); manifest and CPU-only wrapper omitted until a pinned build is verified",
	},
	"rubeus_action": {
		License:     "BSD-3-Clause",
		LicenseNote: "Rubeus upstream GhostPack/Rubeus LICENSE (BSD-3-Clause); manifest omitted until a verified Wine runtime and pinned binary are available",
	},
	"mimikatz_action": {
		License:     "CC-BY-4.0",
		LicenseNote: "Mimikatz upstream gentilkiwi/mimikatz README (CC-BY-4.0); manifest omitted until a verified Wine runtime and pinned binaries are available",
	},
}

// ---------------------------------------------------------------------------
// Global lab settings
// ---------------------------------------------------------------------------

type labSettingsRequest struct {
	AllowedLabProfiles []string `json:"allowed_lab_profiles"`
	EnabledServices    []string `json:"enabled_services"`
	Confirm            bool     `json:"confirm"`
}

type labDescriptorActionResponse struct {
	Name             string          `json:"name"`
	Risk             string          `json:"risk"`
	RequiresApproval bool            `json:"requires_approval"`
	Mutating         bool            `json:"mutating"`
	InputSchema      json.RawMessage `json:"input_schema,omitempty"`
}

type labDescriptorResponse struct {
	Name                      string                        `json:"name"`
	Title                     string                        `json:"title"`
	Version                   string                        `json:"version"`
	License                   string                        `json:"license"`
	LicenseNote               string                        `json:"license_note,omitempty"`
	LabProfile                string                        `json:"lab_profile"`
	LabOnly                   bool                          `json:"lab_only"`
	ProductionAllowable       bool                          `json:"production_allowable"`
	ApprovalClass             string                        `json:"approval_class"`
	Risk                      string                        `json:"risk"`
	NetworkProfile            string                        `json:"network_profile"`
	RequiresPrivilegedNetwork bool                          `json:"requires_privileged_network"`
	Capabilities              []string                      `json:"capabilities"`
	Optional                  bool                          `json:"optional"`
	Actions                   []labDescriptorActionResponse `json:"actions"`
	Image                     string                        `json:"image"`
	Availability              bool                          `json:"availability"`
	AvailabilityReason        string                        `json:"availability_reason"`
	MaxInstancesPerEngagement int                           `json:"max_instances_per_engagement"`
}

type labAvailabilityResponse struct {
	Name      string    `json:"name"`
	Available bool      `json:"available"`
	Reason    string    `json:"reason"`
	UpdatedAt time.Time `json:"updated_at"`
}

type labSkippedToolResponse struct {
	Name        string `json:"name"`
	ImageRef    string `json:"image_ref"`
	Reason      string `json:"reason"`
	License     string `json:"license,omitempty"`
	LicenseNote string `json:"license_note,omitempty"`
}

type labSettingsResponse struct {
	AllowedLabProfiles []string                  `json:"allowed_lab_profiles"`
	EnabledServices    []string                  `json:"enabled_services"`
	UpdatedAt          time.Time                 `json:"updated_at"`
	Descriptors        []labDescriptorResponse   `json:"descriptors"`
	RunnerAvailability []labAvailabilityResponse `json:"runner_availability"`
	ImageBuildStatus   []labAvailabilityResponse `json:"image_build_status"`
	SkippedTools       []labSkippedToolResponse  `json:"skipped_tools"`
}

func labDescriptorRisk(d labservice.ServiceDescriptor) string {
	rank := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}
	best := ""
	bestRank := 0
	for _, a := range d.AllowedActions {
		r := rank[a.Risk]
		if r > bestRank {
			best = a.Risk
			bestRank = r
		}
	}
	if best == "" {
		return "high"
	}
	return best
}

func labDescriptorActions(d labservice.ServiceDescriptor) []labDescriptorActionResponse {
	out := make([]labDescriptorActionResponse, 0, len(d.AllowedActions))
	for _, a := range d.AllowedActions {
		schema := append(json.RawMessage(nil), a.InputSchema...)
		out = append(out, labDescriptorActionResponse{
			Name:             a.Name,
			Risk:             a.Risk,
			RequiresApproval: a.RequiresApproval,
			Mutating:         a.Mutating,
			InputSchema:      schema,
		})
	}
	return out
}

func labAvailabilityKnown(row *domain.LabAvailability, kind, name string) (bool, string, time.Time) {
	if row == nil {
		return false, labAvailabilityUnknownReasonPrefix + kind + " " + name, time.Time{}
	}
	if row.Available {
		return true, "", row.UpdatedAt
	}
	reason := strings.TrimSpace(row.Reason)
	if reason == "" {
		reason = kind + " unavailable"
	}
	return false, reason, row.UpdatedAt
}

func labDescriptorAvailability(d labservice.ServiceDescriptor, imageRows map[string]domain.LabAvailability) (bool, string) {
	if reason := strings.TrimSpace(d.UnavailableReason); reason != "" {
		return false, reason
	}
	if d.RequiresPrivilegedNetwork {
		return false, fmt.Sprintf("%s %s", d.Name, labRequiresPrivilegedNetworkPrefix)
	}
	row, ok := imageRows[d.Image]
	if !ok {
		return false, labAvailabilityUnknownReasonPrefix + "image " + d.Image
	}
	if row.Available {
		return true, ""
	}
	reason := strings.TrimSpace(row.Reason)
	if reason == "" {
		reason = labDescriptorImageUnknownReasonText + ": " + d.Image
	}
	return false, reason
}

// buildLabSettingsPayload combines persisted settings with the canonical
// descriptor list and the persisted rtw availability rows. It performs no
// runner or dind calls; absent rows fail closed unavailable.
func buildLabSettingsPayload(settings *domain.LabSettings, rows []domain.LabAvailability) labSettingsResponse {
	out := labSettingsResponse{
		AllowedLabProfiles: []string{},
		EnabledServices:    []string{},
		Descriptors:        []labDescriptorResponse{},
		RunnerAvailability: []labAvailabilityResponse{},
		ImageBuildStatus:   []labAvailabilityResponse{},
		SkippedTools:       []labSkippedToolResponse{},
	}
	if settings != nil {
		if settings.AllowedLabProfiles != nil {
			out.AllowedLabProfiles = append(out.AllowedLabProfiles, settings.AllowedLabProfiles...)
		}
		if settings.EnabledServices != nil {
			out.EnabledServices = append(out.EnabledServices, settings.EnabledServices...)
		}
		out.UpdatedAt = settings.UpdatedAt
	}

	runnerRows := map[string]domain.LabAvailability{}
	imageRows := map[string]domain.LabAvailability{}
	for _, row := range rows {
		switch row.Kind {
		case domain.LabAvailabilityKindRunner:
			runnerRows[row.Name] = row
		case domain.LabAvailabilityKindImage:
			imageRows[row.Name] = row
		}
	}

	for _, d := range labservice.Phase3Descriptors() {
		available, reason := labDescriptorAvailability(d, imageRows)
		caps := append([]string{}, d.Capabilities...)
		actions := labDescriptorActions(d)
		out.Descriptors = append(out.Descriptors, labDescriptorResponse{
			Name:                      d.Name,
			Title:                     d.Title,
			Version:                   d.Version,
			License:                   d.License,
			LicenseNote:               labDescriptorLicenseNotes[d.Name],
			LabProfile:                string(d.LabProfile),
			LabOnly:                   d.LabOnly,
			ProductionAllowable:       d.ProductionAllowable,
			ApprovalClass:             d.ApprovalClass,
			Risk:                      labDescriptorRisk(d),
			NetworkProfile:            d.NetworkProfile,
			RequiresPrivilegedNetwork: d.RequiresPrivilegedNetwork,
			Capabilities:              caps,
			Optional:                  d.Optional,
			Actions:                   actions,
			Image:                     d.Image,
			Availability:              available,
			AvailabilityReason:        reason,
			MaxInstancesPerEngagement: d.MaxInstancesPerEngagement,
		})
	}

	// Runner availability always includes the baseline wine/qemu rows (missing
	// rows fail closed unknown) plus any other persisted runner row.
	runnerNames := map[string]bool{"wine": true, "qemu": true}
	for name := range runnerRows {
		runnerNames[name] = true
	}
	sortedRunnerNames := make([]string, 0, len(runnerNames))
	for name := range runnerNames {
		sortedRunnerNames = append(sortedRunnerNames, name)
	}
	sort.Strings(sortedRunnerNames)
	for _, name := range sortedRunnerNames {
		var rowPtr *domain.LabAvailability
		if row, ok := runnerRows[name]; ok {
			copied := row
			rowPtr = &copied
		}
		available, reason, updatedAt := labAvailabilityKnown(rowPtr, string(domain.LabAvailabilityKindRunner), name)
		out.RunnerAvailability = append(out.RunnerAvailability, labAvailabilityResponse{
			Name:      name,
			Available: available,
			Reason:    reason,
			UpdatedAt: updatedAt,
		})
	}

	// Image build status covers every descriptor image, the known skipped
	// wine runner image, and any persisted pwnix-lab-* image rows (the legacy
	// rt-lab-* prefix is still honored for rows written before the rename).
	// Missing rows fail closed unknown.
	imageNames := map[string]bool{phase3.ImageLabWine: true}
	for _, ref := range labservice.DescriptorImageRefs() {
		imageNames[ref] = true
	}
	for name := range imageRows {
		if strings.HasPrefix(name, "pwnix-lab-") || strings.HasPrefix(name, "rt-lab-") {
			imageNames[name] = true
		}
	}
	sortedImageNames := make([]string, 0, len(imageNames))
	for name := range imageNames {
		sortedImageNames = append(sortedImageNames, name)
	}
	sort.Strings(sortedImageNames)
	for _, name := range sortedImageNames {
		var rowPtr *domain.LabAvailability
		if row, ok := imageRows[name]; ok {
			copied := row
			rowPtr = &copied
		}
		available, reason, updatedAt := labAvailabilityKnown(rowPtr, string(domain.LabAvailabilityKindImage), name)
		out.ImageBuildStatus = append(out.ImageBuildStatus, labAvailabilityResponse{
			Name:      name,
			Available: available,
			Reason:    reason,
			UpdatedAt: updatedAt,
		})
	}

	for _, skip := range phase3.SkippedManifests() {
		lic := labSkippedToolLicenses[skip.Name]
		out.SkippedTools = append(out.SkippedTools, labSkippedToolResponse{
			Name:        skip.Name,
			ImageRef:    skip.ImageRef,
			Reason:      skip.Reason,
			License:     lic.License,
			LicenseNote: lic.LicenseNote,
		})
	}
	return out
}

func (s *Server) buildLabSettingsResponse(ctx context.Context) (*labSettingsResponse, error) {
	if s.deps.Store == nil {
		return nil, errors.New("store is not configured")
	}
	settings, err := s.deps.Store.GetLabSettings(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.deps.Store.ListLabAvailability(ctx)
	if err != nil {
		return nil, err
	}
	payload := buildLabSettingsPayload(settings, rows)
	return &payload, nil
}

func validateLabSettingsRequest(req labSettingsRequest) (domain.LabSettings, error) {
	if req.AllowedLabProfiles == nil {
		return domain.LabSettings{}, errors.New("allowed_lab_profiles must be a JSON array")
	}
	if req.EnabledServices == nil {
		return domain.LabSettings{}, errors.New("enabled_services must be a JSON array")
	}
	if err := domain.ValidateLabProfiles(req.AllowedLabProfiles); err != nil {
		return domain.LabSettings{}, err
	}
	if len(req.EnabledServices) > 64 {
		return domain.LabSettings{}, errors.New("enabled_services exceeds 64 entries")
	}
	seenServices := make(map[string]bool, len(req.EnabledServices))
	for _, name := range req.EnabledServices {
		if _, ok := labservice.LookupDescriptor(name); !ok {
			return domain.LabSettings{}, fmt.Errorf("unknown lab service %q", name)
		}
		if seenServices[name] {
			return domain.LabSettings{}, fmt.Errorf("duplicate lab service %q", name)
		}
		seenServices[name] = true
	}
	if !req.Confirm && (len(req.AllowedLabProfiles) > 0 || len(req.EnabledServices) > 0) {
		return domain.LabSettings{}, errors.New("confirm must be true to enable lab profiles or services")
	}
	return domain.LabSettings{
		AllowedLabProfiles: append([]string{}, req.AllowedLabProfiles...),
		EnabledServices:    append([]string{}, req.EnabledServices...),
	}, nil
}

func (s *Server) getLabSettings(w http.ResponseWriter, r *http.Request) {
	payload, err := s.buildLabSettingsResponse(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) updateLabSettings(w http.ResponseWriter, r *http.Request) {
	var req labSettingsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	settings, err := validateLabSettingsRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	settings.UpdatedAt = now
	if s.deps.Store == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.deps.Store.UpsertLabSettings(r.Context(), settings); err != nil {
		// Settings were already validated; a persistence failure is an internal
		// error whose details must not be echoed to the client.
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordOperatorAuditEvent(r, labAuditSettingsUpdated, map[string]any{
		"allowed_lab_profiles":       append([]string{}, settings.AllowedLabProfiles...),
		"allowed_lab_profiles_count": len(settings.AllowedLabProfiles),
		"enabled_services":           append([]string{}, settings.EnabledServices...),
		"enabled_services_count":     len(settings.EnabledServices),
		"confirm":                    req.Confirm,
	}, now)
	payload, err := s.buildLabSettingsResponse(r.Context())
	if err != nil {
		// Settings were persisted, but the response must not fabricate an empty
		// catalog or availability overlay; fail closed with a generic error.
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

// ---------------------------------------------------------------------------
// Engagement lab services
// ---------------------------------------------------------------------------

type labServiceResponse struct {
	ID           string            `json:"id"`
	EngagementID string            `json:"engagement_id"`
	RunID        string            `json:"run_id"`
	NodeID       string            `json:"node_id"`
	ServiceName  string            `json:"service_name"`
	ImageRef     string            `json:"image_ref"`
	Status       string            `json:"status"`
	Health       string            `json:"health"`
	CleanupState string            `json:"cleanup_state"`
	LastError    string            `json:"last_error"`
	LabProfile   string            `json:"lab_profile"`
	ContainerID  string            `json:"container_id"`
	ExpiresAt    time.Time         `json:"expires_at"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
	StoppedAt    time.Time         `json:"stopped_at"`
	Labels       map[string]string `json:"labels"`
}

func labServiceLabels(svc domain.LabService) map[string]string {
	labels := map[string]string{
		"service_id":   svc.ID,
		"service_name": svc.ServiceName,
	}
	if svc.RunID != "" {
		labels["run_id"] = svc.RunID
	}
	if svc.LabProfile != "" {
		labels["lab_profile"] = string(svc.LabProfile)
	}
	return labels
}

func labServiceResponseFrom(svc domain.LabService) labServiceResponse {
	return labServiceResponse{
		ID:           svc.ID,
		EngagementID: svc.EngagementID,
		RunID:        svc.RunID,
		NodeID:       svc.NodeID,
		ServiceName:  svc.ServiceName,
		ImageRef:     svc.ImageRef,
		Status:       string(svc.Status),
		Health:       string(svc.Health),
		CleanupState: string(svc.CleanupState),
		LastError:    svc.LastError,
		LabProfile:   string(svc.LabProfile),
		ContainerID:  svc.ContainerID,
		ExpiresAt:    svc.ExpiresAt,
		CreatedAt:    svc.CreatedAt,
		UpdatedAt:    svc.UpdatedAt,
		StoppedAt:    svc.StoppedAt,
		Labels:       labServiceLabels(svc),
	}
}

func (s *Server) requireLabEngagement(w http.ResponseWriter, r *http.Request) (string, bool) {
	engagementID := chi.URLParam(r, "id")
	if s.deps.Store == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return "", false
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return "", false
	}
	return engagementID, true
}

func writeLabStoreErr(w http.ResponseWriter, err error, notFoundMsg string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", notFoundMsg)
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "conflict")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

const (
	labListDefaultLimit = 100
	labListMaxLimit     = 500
	labListMaxOffset    = 1_000_000
)

func parseLabListPage(r *http.Request) (limit, offset int, err error) {
	q := r.URL.Query()
	limit, err = parseCuratorPositiveIntParam(q.Get("limit"), "limit", 1, labListMaxLimit)
	if err != nil {
		return 0, 0, err
	}
	if limit == 0 {
		limit = labListDefaultLimit
	}
	offset, err = parseCuratorPositiveIntParam(q.Get("offset"), "offset", 0, labListMaxOffset)
	if err != nil {
		return 0, 0, err
	}
	return limit, offset, nil
}

func labPageBounds(total, limit, offset int) (start, end int) {
	if offset >= total {
		return total, total
	}
	start = offset
	end = start + limit
	if end > total {
		end = total
	}
	return start, end
}

func (s *Server) listLabServices(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireLabEngagement(w, r)
	if !ok {
		return
	}
	limit, offset, err := parseLabListPage(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	services, err := s.deps.Store.ListLabServicesByEngagement(r.Context(), engagementID)
	if err != nil {
		writeLabStoreErr(w, err, "lab services not found")
		return
	}
	start, end := labPageBounds(len(services), limit, offset)
	out := make([]labServiceResponse, 0, end-start)
	for _, svc := range services[start:end] {
		out = append(out, labServiceResponseFrom(svc))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": out, "limit": limit, "offset": offset, "truncated": end < len(services),
	})
}

func (s *Server) stopLabService(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireLabEngagement(w, r)
	if !ok {
		return
	}
	if s.deps.LabCommander == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "lab commander is not configured")
		return
	}
	serviceID := strings.TrimSpace(chi.URLParam(r, "serviceID"))
	if serviceID == "" || len(serviceID) > 256 || strings.ContainsAny(serviceID, "\r\n\x00") {
		writeError(w, http.StatusBadRequest, "bad_request", "service id is required")
		return
	}
	svc, err := s.deps.Store.GetLabService(r.Context(), serviceID)
	if err != nil {
		writeLabStoreErr(w, err, "lab service not found")
		return
	}
	if svc.EngagementID != engagementID {
		writeError(w, http.StatusNotFound, "not_found", "lab service not found")
		return
	}

	now := s.deps.Now().UTC()
	idempotent := false
	transitioned := false
	previousStatus := svc.Status
	previousCleanupState := svc.CleanupState
	switch svc.Status {
	case domain.LabServiceStatusCreating, domain.LabServiceStatusRunning:
		if err := s.deps.Store.RequestLabServiceStop(r.Context(), svc.ID, now); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "lab service not found")
				return
			}
			if errors.Is(err, store.ErrConflict) {
				reloaded, loadErr := s.deps.Store.GetLabService(r.Context(), svc.ID)
				if loadErr != nil {
					writeLabStoreErr(w, loadErr, "lab service not found")
					return
				}
				if reloaded.EngagementID != engagementID {
					writeError(w, http.StatusNotFound, "not_found", "lab service not found")
					return
				}
				if reloaded.Status == domain.LabServiceStatusStopping {
					idempotent = true
					svc = reloaded
					break
				}
				writeError(w, http.StatusConflict, "conflict", "lab service is not in a stoppable state")
				return
			}
			writeLabStoreErr(w, err, "lab service not found")
			return
		}
		transitioned = true
	case domain.LabServiceStatusStopping:
		idempotent = true
	default:
		writeError(w, http.StatusConflict, "conflict", "lab service is not in a stoppable state")
		return
	}

	jobID, err := s.deps.LabCommander.EnqueueLabServiceStop(r.Context(), engagementID, svc.ID, labCommanderActorID)
	if err != nil || strings.TrimSpace(jobID) == "" {
		if transitioned {
			// Roll back our fresh stop transition so a transient enqueue
			// failure does not strand an active container in stopping with no
			// job. The rollback is guarded against concurrent state changes;
			// if it loses the race rtw maintenance still recovers stopping
			// rows idempotently.
			rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
			defer cancel()
			_, _ = s.deps.Store.RollbackLabServiceStop(
				rollbackCtx, svc.ID, previousStatus, previousCleanupState,
				now, s.deps.Now().UTC(),
			)
		}
		writeError(w, http.StatusServiceUnavailable, "unavailable", "lab service stop job could not be queued")
		return
	}
	s.recordOperatorAuditEvent(r, labAuditServiceStoppedByOperator, map[string]any{
		"engagement_id": engagementID,
		"service_id":    svc.ID,
		"service_name":  svc.ServiceName,
		"run_id":        svc.RunID,
		"status":        string(domain.LabServiceStatusStopping),
		"cleanup_state": string(domain.LabServiceCleanupStateRequested),
		"job_id":        jobID,
		"idempotent":    idempotent,
	}, now)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id": jobID,
		"status": string(domain.LabServiceStatusStopping),
	})
}

// ---------------------------------------------------------------------------
// Service action metadata
// ---------------------------------------------------------------------------

type labRecordedServiceActionResponse struct {
	ID               string    `json:"id"`
	Action           string    `json:"action"`
	Status           string    `json:"status"`
	ApprovalID       string    `json:"approval_id"`
	OutputArtifactID string    `json:"output_artifact_id"`
	CreatedAt        time.Time `json:"created_at"`
	EndedAt          time.Time `json:"ended_at"`
}

type labServiceActionsResponse struct {
	ServiceID         string                             `json:"service_id"`
	ServiceName       string                             `json:"service_name"`
	LabProfile        string                             `json:"lab_profile"`
	ApprovalClass     string                             `json:"approval_class"`
	Actions           []labDescriptorActionResponse      `json:"actions"`
	RecordedActions   []labRecordedServiceActionResponse `json:"recorded_actions"`
	RecordedLimit     int                                `json:"recorded_limit"`
	RecordedOffset    int                                `json:"recorded_offset"`
	RecordedTruncated bool                               `json:"recorded_truncated"`
}

func (s *Server) listLabServiceActions(w http.ResponseWriter, r *http.Request) {
	engagementID, ok := s.requireLabEngagement(w, r)
	if !ok {
		return
	}
	serviceID := strings.TrimSpace(chi.URLParam(r, "serviceID"))
	if serviceID == "" || len(serviceID) > 256 || strings.ContainsAny(serviceID, "\r\n\x00") {
		writeError(w, http.StatusBadRequest, "bad_request", "service id is required")
		return
	}
	svc, err := s.deps.Store.GetLabService(r.Context(), serviceID)
	if err != nil {
		writeLabStoreErr(w, err, "lab service not found")
		return
	}
	if svc.EngagementID != engagementID {
		writeError(w, http.StatusNotFound, "not_found", "lab service not found")
		return
	}
	descriptor, ok := labservice.LookupDescriptor(svc.ServiceName)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "lab service descriptor not found")
		return
	}
	limit, offset, err := parseLabListPage(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	recorded, err := s.deps.Store.ListLabServiceActions(r.Context(), svc.ID)
	if err != nil {
		writeLabStoreErr(w, err, "lab service actions not found")
		return
	}
	start, end := labPageBounds(len(recorded), limit, offset)
	history := make([]labRecordedServiceActionResponse, 0, end-start)
	for _, action := range recorded[start:end] {
		history = append(history, labRecordedServiceActionResponse{
			ID:               action.ID,
			Action:           action.Action,
			Status:           string(action.Status),
			ApprovalID:       action.ApprovalID,
			OutputArtifactID: action.OutputArtifactID,
			CreatedAt:        action.CreatedAt,
			EndedAt:          action.EndedAt,
		})
	}
	writeJSON(w, http.StatusOK, labServiceActionsResponse{
		ServiceID:         svc.ID,
		ServiceName:       svc.ServiceName,
		LabProfile:        string(descriptor.LabProfile),
		ApprovalClass:     descriptor.ApprovalClass,
		Actions:           labDescriptorActions(descriptor),
		RecordedActions:   history,
		RecordedLimit:     limit,
		RecordedOffset:    offset,
		RecordedTruncated: end < len(recorded),
	})
}
