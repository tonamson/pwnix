package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/labservice"
	"pwnix/internal/phase3"
	"pwnix/internal/store"
)

var m7LabTestNow = time.Date(2026, 12, 19, 4, 5, 6, 0, time.UTC)

type labStopCall struct {
	EngagementID string
	ServiceID    string
	ActorID      string
}

type fakeLabCommander struct {
	calls []labStopCall
	jobID string
	err   error
}

func (f *fakeLabCommander) EnqueueLabServiceStop(_ context.Context, engagementID, serviceID, actorID string) (string, error) {
	f.calls = append(f.calls, labStopCall{EngagementID: engagementID, ServiceID: serviceID, ActorID: actorID})
	if f.err != nil {
		return "", f.err
	}
	jobID := f.jobID
	if jobID == "" {
		jobID = "job-lab-stop-1"
	}
	return jobID, nil
}

type m7LabEnv struct {
	TS        *httptest.Server
	Store     *store.Store
	Token     string
	Commander *fakeLabCommander
	Dir       string
}

func newM7LabEnv(t *testing.T) *m7LabEnv {
	t.Helper()
	commander := &fakeLabCommander{jobID: "job-lab-stop-1"}
	env := newM7LabEnvWith(t, nil, commander)
	env.Commander = commander
	return env
}

func newM7LabEnvWith(t *testing.T, middleware func(http.Handler) http.Handler, commander LabCommander) *m7LabEnv {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	deps := Deps{
		Store:        st,
		Auth:         NewAuth(token),
		Now:          func() time.Time { return m7LabTestNow },
		LabCommander: commander,
	}
	handler := New(deps).Handler()
	if middleware != nil {
		handler = middleware(handler)
	}
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return &m7LabEnv{TS: ts, Store: st, Token: token, Dir: dir}
}

func (e *m7LabEnv) createEngagement(t *testing.T, name string) string {
	t.Helper()
	return createTestEngagement(t, e.TS, e.Token, map[string]any{"name": name})
}

func seedLabAvailability(t *testing.T, st *store.Store, kind domain.LabAvailabilityKind, name string, available bool, reason string) {
	t.Helper()
	require.NoError(t, st.UpsertLabAvailability(context.Background(), domain.LabAvailability{
		ID:        "avail-" + string(kind) + "-" + name,
		Kind:      kind,
		Name:      name,
		Available: available,
		Reason:    reason,
		UpdatedAt: m7LabTestNow,
	}))
}

func seedLabService(t *testing.T, st *store.Store, svc domain.LabService) domain.LabService {
	t.Helper()
	if svc.ServiceName == "" {
		svc.ServiceName = "sliver"
	}
	if svc.ImageRef == "" {
		svc.ImageRef = "pwnix-lab-sliver:local"
	}
	if svc.Status == "" {
		svc.Status = domain.LabServiceStatusRunning
	}
	if svc.Health == "" {
		svc.Health = domain.LabServiceHealthHealthy
	}
	if svc.CleanupState == "" {
		svc.CleanupState = domain.LabServiceCleanupStateNone
	}
	if svc.LabProfile == "" {
		svc.LabProfile = domain.LabProfileIsolated
	}
	if len(svc.LimitsJSON) == 0 {
		svc.LimitsJSON = json.RawMessage(`{"memory_bytes":536870912,"nano_cpus":0.5,"pids_limit":256,"ttl_seconds":1800,"timeout_seconds":60}`)
	}
	if len(svc.CleanupSpecJSON) == 0 {
		svc.CleanupSpecJSON = json.RawMessage(`{"containers":["service"],"volumes":["service"],"networks":["service"],"timeout_seconds":30}`)
	}
	if len(svc.MetadataJSON) == 0 {
		svc.MetadataJSON = json.RawMessage(`{"networks":["rt-lab-net"],"volumes":["rt-lab-vol"]}`)
	}
	if svc.CreatedAt.IsZero() {
		svc.CreatedAt = m7LabTestNow
	}
	if svc.UpdatedAt.IsZero() {
		svc.UpdatedAt = m7LabTestNow
	}
	require.NoError(t, st.CreateLabService(context.Background(), svc))
	return svc
}

func seedLabRun(t *testing.T, st *store.Store, engagementID, runID string, status domain.RunStatus) {
	t.Helper()
	require.NoError(t, st.CreateRun(context.Background(), domain.Run{
		ID:               runID,
		EngagementID:     engagementID,
		Goal:             "lab test run",
		Origin:           domain.OriginAPI,
		Status:           status,
		ModelRoutingJSON: "{}",
		CreatedAt:        m7LabTestNow,
	}))
}

func labDescriptorByName(t *testing.T, body []byte, name string) map[string]any {
	t.Helper()
	resp := decodeObject(t, body)
	list, ok := resp["descriptors"].([]any)
	require.True(t, ok, "descriptors array present: %s", string(body))
	for _, item := range list {
		desc, ok := item.(map[string]any)
		require.True(t, ok)
		if desc["name"] == name {
			return desc
		}
	}
	t.Fatalf("descriptor %q not found in response: %s", name, string(body))
	return nil
}

func labAvailabilityByName(t *testing.T, body []byte, key, name string) map[string]any {
	t.Helper()
	resp := decodeObject(t, body)
	list, ok := resp[key].([]any)
	require.True(t, ok, "%s array present: %s", key, string(body))
	for _, item := range list {
		row, ok := item.(map[string]any)
		require.True(t, ok)
		if row["name"] == name {
			return row
		}
	}
	t.Fatalf("%s entry %q not found in response: %s", key, name, string(body))
	return nil
}

func labActionNames(t *testing.T, desc map[string]any) []string {
	t.Helper()
	raw, ok := desc["actions"].([]any)
	require.True(t, ok, "actions array present")
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		action, ok := item.(map[string]any)
		require.True(t, ok)
		name, _ := action["name"].(string)
		out = append(out, name)
	}
	return out
}

func TestM7LabRoutesRequireAuth(t *testing.T) {
	env := newM7LabEnv(t)
	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/settings/lab"},
		{http.MethodPut, "/api/v1/settings/lab"},
		{http.MethodGet, "/api/v1/engagements/some-id/lab/services"},
		{http.MethodPost, "/api/v1/engagements/some-id/lab/services/some-service/stop"},
		{http.MethodGet, "/api/v1/engagements/some-id/lab/services/some-service/actions"},
	}
	for _, tc := range cases {
		resp, data := doJSON(t, tc.method, env.TS.URL+tc.path, "", nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, tc.method+" "+tc.path+": "+string(data))
		require.Equal(t, "unauthorized", errorCode(t, data))
	}
}

func TestM7LabSettingsDefaultsCatalogAndFailClosedAvailability(t *testing.T) {
	env := newM7LabEnv(t)
	base := env.TS.URL + "/api/v1/settings/lab"

	// No persisted availability rows: every image/runner/descriptor must fail
	// closed unavailable with a clear reason. Settings default to deny-all.
	resp, data := doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	obj := decodeObject(t, data)
	require.Equal(t, []any{}, obj["allowed_lab_profiles"])
	require.Equal(t, []any{}, obj["enabled_services"])
	descriptors, ok := obj["descriptors"].([]any)
	require.True(t, ok)
	require.Len(t, descriptors, len(labservice.Phase3Descriptors()))

	sliver := labDescriptorByName(t, data, "sliver")
	require.Equal(t, "Sliver C2 Server", sliver["title"])
	require.Equal(t, "GPL-3.0", sliver["license"])
	require.Contains(t, sliver["license_note"], "BishopFox/sliver")
	require.Equal(t, "lab-isolated", sliver["lab_profile"])
	require.Equal(t, true, sliver["lab_only"])
	require.Equal(t, "c2_listener", sliver["approval_class"])
	require.Equal(t, "high", sliver["risk"])
	require.Equal(t, "pwnix-lab-sliver:local", sliver["image"])
	require.Equal(t, false, sliver["availability"])
	require.Contains(t, sliver["availability_reason"], "availability unknown")
	require.Contains(t, sliver["availability_reason"], "pwnix-lab-sliver:local")
	require.ElementsMatch(t, []string{"start_listener", "stop_listener", "list_sessions"}, labActionNames(t, sliver))

	responder := labDescriptorByName(t, data, "responder")
	require.Equal(t, "GPL-3.0-only", responder["license"])
	require.Contains(t, responder["license_note"], "Responder")
	require.Equal(t, false, responder["availability"])
	require.Contains(t, responder["availability_reason"], "availability unknown: no persisted lab_availability row for image pwnix-lab-tools:local")

	for name, reason := range map[string]string{
		"caldera": phase3.CalderaUnavailableReason,
		"mythic":  phase3.MythicUnavailableReason,
		"empire":  phase3.EmpireUnavailableReason,
	} {
		desc := labDescriptorByName(t, data, name)
		require.Equal(t, false, desc["availability"], name)
		require.Equal(t, reason, desc["availability_reason"], name)
	}

	ligolo := labDescriptorByName(t, data, "ligolo-ng")
	require.Equal(t, true, ligolo["requires_privileged_network"])
	require.Equal(t, false, ligolo["availability"])
	require.Contains(t, ligolo["availability_reason"], "privileged network")

	// Runner availability always includes wine and qemu; missing rows fail
	// closed unknown.
	for _, name := range []string{"wine", "qemu"} {
		row := labAvailabilityByName(t, data, "runner_availability", name)
		require.Equal(t, false, row["available"], name)
		require.Contains(t, row["reason"], "availability unknown", name)
		require.Contains(t, row["reason"], name, name)
	}
	// Image build status always includes descriptor images + skipped wine
	// image even when no availability rows exist.
	for _, name := range []string{"pwnix-lab-sliver:local", "pwnix-lab-tools:local", "pwnix-lab-pivot:local", "pwnix-lab-wine:local"} {
		row := labAvailabilityByName(t, data, "image_build_status", name)
		require.Equal(t, false, row["available"], name)
		require.Contains(t, row["reason"], "availability unknown", name)
	}

	skippedRaw, ok := obj["skipped_tools"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, skippedRaw)
	bySkipped := map[string]map[string]any{}
	for _, item := range skippedRaw {
		row := item.(map[string]any)
		bySkipped[row["name"].(string)] = row
	}
	require.Equal(t, phase3.HashcatUnavailableReason, bySkipped["hashcat_crack"]["reason"])
	require.Equal(t, "MIT", bySkipped["hashcat_crack"]["license"])
	require.Contains(t, bySkipped["hashcat_crack"]["license_note"], "hashcat")
	_, rubeusSkipped := bySkipped["rubeus_action"]
	require.False(t, rubeusSkipped, "U3 windows-native manifest is no longer skipped")
	_, mimikatzSkipped := bySkipped["mimikatz_action"]
	require.False(t, mimikatzSkipped, "U3 windows-native manifest is no longer skipped")

	// Persisted availability overlays override missing rows while descriptor
	// unavailable reasons and fail-closed privileged/runner rules still win.
	seedLabAvailability(t, env.Store, domain.LabAvailabilityKindRunner, "wine", false, "pwnix-lab-wine:local skipped: exact wine reason")
	seedLabAvailability(t, env.Store, domain.LabAvailabilityKindRunner, "qemu", false, "qemu runtime not installed")
	seedLabAvailability(t, env.Store, domain.LabAvailabilityKindRunner, "dind", true, "")
	seedLabAvailability(t, env.Store, domain.LabAvailabilityKindImage, "pwnix-lab-sliver:local", true, "")
	seedLabAvailability(t, env.Store, domain.LabAvailabilityKindImage, "pwnix-lab-pivot:local", true, "")
	seedLabAvailability(t, env.Store, domain.LabAvailabilityKindImage, "pwnix-lab-custom:local", false, "custom image unavailable")

	resp, data = doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	sliver = labDescriptorByName(t, data, "sliver")
	require.Equal(t, true, sliver["availability"])
	require.Equal(t, "", sliver["availability_reason"])
	chisel := labDescriptorByName(t, data, "chisel")
	require.Equal(t, true, chisel["availability"])
	require.Equal(t, "", chisel["availability_reason"])
	// Descriptor-specific unavailability still wins over an available image
	// row (pwnix-lab-tools is available for Metasploit/Atomic but Responder is not).
	seedLabAvailability(t, env.Store, domain.LabAvailabilityKindImage, "pwnix-lab-tools:local", true, "")
	resp, data = doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, true, labDescriptorByName(t, data, "responder")["availability"])
	require.Equal(t, "", labDescriptorByName(t, data, "responder")["availability_reason"])
	ligolo = labDescriptorByName(t, data, "ligolo-ng")
	require.Equal(t, false, ligolo["availability"])
	require.Contains(t, ligolo["availability_reason"], "privileged network")

	wine := labAvailabilityByName(t, data, "runner_availability", "wine")
	require.Equal(t, false, wine["available"])
	require.Equal(t, "pwnix-lab-wine:local skipped: exact wine reason", wine["reason"])
	qemu := labAvailabilityByName(t, data, "runner_availability", "qemu")
	require.Equal(t, false, qemu["available"])
	require.Equal(t, "qemu runtime not installed", qemu["reason"])
	dind := labAvailabilityByName(t, data, "runner_availability", "dind")
	require.Equal(t, true, dind["available"])
	require.Equal(t, "", dind["reason"])

	sliverImage := labAvailabilityByName(t, data, "image_build_status", "pwnix-lab-sliver:local")
	require.Equal(t, true, sliverImage["available"])
	require.Equal(t, "", sliverImage["reason"])
	customImage := labAvailabilityByName(t, data, "image_build_status", "pwnix-lab-custom:local")
	require.Equal(t, false, customImage["available"])
	require.Equal(t, "custom image unavailable", customImage["reason"])
	wineImage := labAvailabilityByName(t, data, "image_build_status", "pwnix-lab-wine:local")
	require.Equal(t, false, wineImage["available"])
	require.Contains(t, wineImage["reason"], "availability unknown")

	// No secrets/credentials material is ever part of the catalog response.
	for _, forbidden := range []string{"secret_encrypted", "password", "AKIA", "token"} {
		require.NotContains(t, strings.ToLower(string(data)), strings.ToLower(forbidden))
	}
}

func TestM7LabSettingsPutValidationConfirmAndAudit(t *testing.T) {
	env := newM7LabEnv(t)
	base := env.TS.URL + "/api/v1/settings/lab"

	// Enabling non-empty profiles/services requires confirm:true.
	noConfirm := map[string]any{
		"allowed_lab_profiles": []string{"lab-isolated"},
		"enabled_services":     []string{"sliver"},
		"confirm":              false,
	}
	resp, data := doJSON(t, http.MethodPut, base, env.Token, noConfirm)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))
	resp, data = doJSON(t, http.MethodPut, base, env.Token, map[string]any{
		"allowed_lab_profiles": []string{"lab-isolated"},
		"enabled_services":     []string{},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPut, base, env.Token, map[string]any{
		"allowed_lab_profiles": []string{},
		"enabled_services":     []string{"sliver"},
		"confirm":              false,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	// Failed requests never persist settings or write audit events.
	stored, err := env.Store.GetLabSettings(context.Background())
	require.NoError(t, err)
	require.Empty(t, stored.AllowedLabProfiles)
	require.Empty(t, stored.EnabledServices)
	require.Empty(t, listEventsByKind(t, env.Store, labAuditSettingsUpdated))

	valid := map[string]any{
		"allowed_lab_profiles": []string{"lab-isolated", "lab-windows"},
		"enabled_services":     []string{"sliver", "chisel"},
		"confirm":              true,
	}
	resp, data = doJSON(t, http.MethodPut, base, env.Token, valid)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	saved := decodeObject(t, data)
	require.Equal(t, []any{"lab-isolated", "lab-windows"}, saved["allowed_lab_profiles"])
	require.Equal(t, []any{"sliver", "chisel"}, saved["enabled_services"])
	require.NotEmpty(t, saved["descriptors"])
	require.Contains(t, saved, "runner_availability")
	require.Contains(t, saved, "image_build_status")

	stored, err = env.Store.GetLabSettings(context.Background())
	require.NoError(t, err)
	require.Equal(t, []string{"lab-isolated", "lab-windows"}, stored.AllowedLabProfiles)
	require.Equal(t, []string{"sliver", "chisel"}, stored.EnabledServices)
	require.Equal(t, m7LabTestNow, stored.UpdatedAt)

	resp, data = doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, []any{"lab-isolated", "lab-windows"}, decodeObject(t, data)["allowed_lab_profiles"])
	require.Equal(t, []any{"sliver", "chisel"}, decodeObject(t, data)["enabled_services"])

	invalid := []struct {
		name string
		body any
	}{
		{"unknown profile", map[string]any{"allowed_lab_profiles": []string{"lab-home"}, "enabled_services": []string{}, "confirm": true}},
		{"duplicate profile", map[string]any{"allowed_lab_profiles": []string{"lab-isolated", "lab-isolated"}, "enabled_services": []string{}, "confirm": true}},
		{"unknown service", map[string]any{"allowed_lab_profiles": []string{"lab-isolated"}, "enabled_services": []string{"hashcat_crack"}, "confirm": true}},
		{"duplicate service", map[string]any{"allowed_lab_profiles": []string{"lab-isolated"}, "enabled_services": []string{"sliver", "sliver"}, "confirm": true}},
		{"missing profiles field", map[string]any{"enabled_services": []string{}, "confirm": true}},
		{"missing services field", map[string]any{"allowed_lab_profiles": []string{}, "confirm": true}},
		{"null profiles", map[string]any{"allowed_lab_profiles": nil, "enabled_services": []string{}, "confirm": true}},
		{"null services", map[string]any{"allowed_lab_profiles": []string{}, "enabled_services": nil, "confirm": true}},
		{"wrong type", map[string]any{"allowed_lab_profiles": []string{"lab-isolated"}, "enabled_services": "sliver", "confirm": true}},
		{"unknown top-level field", map[string]any{"allowed_lab_profiles": []string{}, "enabled_services": []string{}, "confirm": false, "secret": "nope"}},
	}
	for _, tc := range invalid {
		resp, data := doJSON(t, http.MethodPut, base, env.Token, tc.body)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, tc.name+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data), tc.name)
		require.NotContains(t, string(data), "nope")
	}

	// Disabling everything is safe without confirmation.
	resp, data = doJSON(t, http.MethodPut, base, env.Token, map[string]any{
		"allowed_lab_profiles": []string{},
		"enabled_services":     []string{},
		"confirm":              false,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, []any{}, decodeObject(t, data)["allowed_lab_profiles"])
	require.Equal(t, []any{}, decodeObject(t, data)["enabled_services"])

	events := listEventsByKind(t, env.Store, labAuditSettingsUpdated)
	require.Len(t, events, 2)
	require.Equal(t, domain.EventActorOperator, events[0].ActorType)
	require.Contains(t, events[0].PayloadJSON, "sliver")
	require.Contains(t, events[0].PayloadJSON, "lab-isolated")
	require.Contains(t, events[0].PayloadJSON, `"confirm":true`)
	for _, event := range events {
		low := strings.ToLower(event.PayloadJSON)
		for _, forbidden := range []string{"password", "secret", "token", "akia"} {
			require.NotContains(t, low, forbidden)
		}
	}
}

func TestM7LabSettingsStoreErrorsGeneric500(t *testing.T) {
	env := newM7LabEnv(t)
	base := env.TS.URL + "/api/v1/settings/lab"
	require.NoError(t, env.Store.Close())

	resp, data := doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	for _, leak := range []string{"sql", "database", "lab_settings", "lab_availability"} {
		require.NotContains(t, strings.ToLower(string(data)), leak)
	}

	resp, data = doJSON(t, http.MethodPut, base, env.Token, map[string]any{
		"allowed_lab_profiles": []string{},
		"enabled_services":     []string{},
		"confirm":              false,
	})
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
	require.NotContains(t, strings.ToLower(string(data)), "sql")

	resp, data = doJSON(t, http.MethodGet, env.TS.URL+"/api/v1/engagements/eng-closed/lab/services", env.Token, nil)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode, string(data))
	require.Equal(t, "internal_error", errorCode(t, data))
}

func TestM7LabServicesListOwnershipAndMetadata(t *testing.T) {
	env := newM7LabEnv(t)
	engagementID := env.createEngagement(t, "Lab services")
	otherEngagementID := env.createEngagement(t, "Other lab services")

	expires := m7LabTestNow.Add(30 * time.Minute)
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-running", EngagementID: engagementID, RunID: "run-1", NodeID: "node-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone, ContainerID: "container-running",
		LastError: "none", ExpiresAt: expires,
	})
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-stopping", EngagementID: engagementID, RunID: "run-2", NodeID: "node-2",
		ServiceName: "chisel", ImageRef: "pwnix-lab-pivot:local", LabProfile: domain.LabProfileIsolated,
		Status: domain.LabServiceStatusStopping, Health: domain.LabServiceHealthUnhealthy,
		CleanupState: domain.LabServiceCleanupStateRequested, ContainerID: "container-stopping",
	})
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-other", EngagementID: otherEngagementID, RunID: "run-3",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthUnknown,
		CleanupState: domain.LabServiceCleanupStateNone,
	})

	base := env.TS.URL + "/api/v1/engagements/" + engagementID + "/lab/services"
	resp, data := doJSON(t, http.MethodGet, base, env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var envelope struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &envelope))
	require.Len(t, envelope.Data, 2)
	byID := map[string]map[string]any{}
	for _, svc := range envelope.Data {
		byID[svc["id"].(string)] = svc
	}
	require.Contains(t, byID, "svc-running")
	require.Contains(t, byID, "svc-stopping")
	require.NotContains(t, byID, "svc-other")

	running := byID["svc-running"]
	require.Equal(t, "running", running["status"])
	require.Equal(t, "healthy", running["health"])
	require.Equal(t, "none", running["cleanup_state"])
	require.Equal(t, "container-running", running["container_id"])
	require.Equal(t, engagementID, running["engagement_id"])
	require.Equal(t, "run-1", running["run_id"])
	require.Equal(t, "pwnix-lab-sliver:local", running["image_ref"])
	labels, ok := running["labels"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "svc-running", labels["service_id"])
	require.Equal(t, "sliver", labels["service_name"])
	require.NotEmpty(t, running["expires_at"])
	require.NotEmpty(t, running["created_at"])

	stopping := byID["svc-stopping"]
	require.Equal(t, "stopping", stopping["status"])
	require.Equal(t, "unhealthy", stopping["health"])
	require.Equal(t, "requested", stopping["cleanup_state"])

	// Internal JSON columns and free-form metadata are not echoed.
	for _, forbidden := range []string{"metadata_json", "cleanup_spec_json", "limits_json", "approval_id", "rt-lab-net", "rt-lab-vol"} {
		require.NotContains(t, string(data), forbidden)
	}

	// Other engagement only lists its own service.
	resp, data = doJSON(t, http.MethodGet, env.TS.URL+"/api/v1/engagements/"+otherEngagementID+"/lab/services", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NoError(t, json.Unmarshal(data, &envelope))
	require.Len(t, envelope.Data, 1)
	require.Equal(t, "svc-other", envelope.Data[0]["id"])

	// Unknown engagement is 404.
	resp, data = doJSON(t, http.MethodGet, env.TS.URL+"/api/v1/engagements/missing/lab/services", env.Token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestM7LabStopTransitionsEnqueuesAndAudits(t *testing.T) {
	env := newM7LabEnv(t)
	engagementID := env.createEngagement(t, "Lab stop")
	otherEngagementID := env.createEngagement(t, "Other lab stop")
	seedLabRun(t, env.Store, engagementID, "run-paused", domain.RunPaused)
	seedLabRun(t, env.Store, engagementID, "run-stopped", domain.RunStopped)

	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-running", EngagementID: engagementID, RunID: "run-paused",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-creating", EngagementID: engagementID, RunID: "run-stopped",
		ServiceName: "chisel", ImageRef: "pwnix-lab-pivot:local",
		Status: domain.LabServiceStatusCreating, Health: domain.LabServiceHealthUnknown,
		CleanupState: domain.LabServiceCleanupStateNone,
	})
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-stopped", EngagementID: engagementID, RunID: "run-paused",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusStopped, Health: domain.LabServiceHealthUnknown,
		CleanupState: domain.LabServiceCleanupStateDone,
	})
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-other", EngagementID: otherEngagementID, RunID: "run-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})

	stopURL := env.TS.URL + "/api/v1/engagements/" + engagementID + "/lab/services/"
	resp, data := doJSON(t, http.MethodPost, stopURL+"svc-running/stop", env.Token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	body := decodeObject(t, data)
	require.Equal(t, "job-lab-stop-1", body["job_id"])
	require.Equal(t, "stopping", body["status"])
	require.Len(t, env.Commander.calls, 1)
	require.Equal(t, labStopCall{EngagementID: engagementID, ServiceID: "svc-running", ActorID: "operator"}, env.Commander.calls[0])

	svc, err := env.Store.GetLabService(context.Background(), "svc-running")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, svc.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, svc.CleanupState)
	require.Equal(t, m7LabTestNow, svc.UpdatedAt)

	// Stopping a paused run's service works and never changes run state.
	run, err := env.Store.GetRun(context.Background(), "run-paused")
	require.NoError(t, err)
	require.Equal(t, domain.RunPaused, run.Status)

	// Repeated stop while stopping is idempotent and queues a stop job again
	// for the idempotent rtw handler.
	resp, data = doJSON(t, http.MethodPost, stopURL+"svc-running/stop", env.Token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, "stopping", decodeObject(t, data)["status"])
	require.Len(t, env.Commander.calls, 2)

	// Creating service on a stopped run transitions too.
	resp, data = doJSON(t, http.MethodPost, stopURL+"svc-creating/stop", env.Token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	creating, err := env.Store.GetLabService(context.Background(), "svc-creating")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, creating.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, creating.CleanupState)
	stoppedRun, err := env.Store.GetRun(context.Background(), "run-stopped")
	require.NoError(t, err)
	require.Equal(t, domain.RunStopped, stoppedRun.Status)

	// Terminal services conflict (409) and are never enqueued.
	beforeCalls := len(env.Commander.calls)
	resp, data = doJSON(t, http.MethodPost, stopURL+"svc-stopped/stop", env.Token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "conflict", errorCode(t, data))
	require.Len(t, env.Commander.calls, beforeCalls)

	// Ownership: other engagement service and unknown service are 404.
	resp, data = doJSON(t, http.MethodPost, stopURL+"svc-other/stop", env.Token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, stopURL+"missing-service/stop", env.Token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, env.TS.URL+"/api/v1/engagements/missing/lab/services/svc-running/stop", env.Token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPost, stopURL+"%20/stop", env.Token, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.Equal(t, "bad_request", errorCode(t, data))

	// Enqueue failure on a fresh transition rolls the row back (guarded) and
	// fails closed with 503; never audits a successful stop.
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-enqueue-fail", EngagementID: engagementID, RunID: "run-paused",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})
	eventsBefore := len(listEventsByKind(t, env.Store, labAuditServiceStoppedByOperator))
	env.Commander.err = errors.New("queue exploded")
	resp, data = doJSON(t, http.MethodPost, stopURL+"svc-enqueue-fail/stop", env.Token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	require.NotContains(t, string(data), "queue exploded")
	require.Len(t, listEventsByKind(t, env.Store, labAuditServiceStoppedByOperator), eventsBefore)
	failedRow, err := env.Store.GetLabService(context.Background(), "svc-enqueue-fail")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, failedRow.Status, "failed fresh enqueue rolls the service back to running")
	require.Equal(t, domain.LabServiceCleanupStateNone, failedRow.CleanupState)
	env.Commander.err = nil

	// Retrying the stop after the transient queue failure succeeds.
	resp, data = doJSON(t, http.MethodPost, stopURL+"svc-enqueue-fail/stop", env.Token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.Equal(t, "stopping", decodeObject(t, data)["status"])

	// Enqueue failure while already stopping cannot roll back (the row may
	// already be queued/owned elsewhere): it stays stopping/requested for
	// rtw maintenance recovery, and still never audits.
	eventsBefore = len(listEventsByKind(t, env.Store, labAuditServiceStoppedByOperator))
	env.Commander.err = errors.New("queue exploded again")
	resp, data = doJSON(t, http.MethodPost, stopURL+"svc-enqueue-fail/stop", env.Token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "queue exploded again")
	require.Len(t, listEventsByKind(t, env.Store, labAuditServiceStoppedByOperator), eventsBefore)
	failedRow, err = env.Store.GetLabService(context.Background(), "svc-enqueue-fail")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusStopping, failedRow.Status)
	require.Equal(t, domain.LabServiceCleanupStateRequested, failedRow.CleanupState)
	env.Commander.err = nil

	// Audit events carry identifiers/status only, never secret material.
	events := listEventsByKind(t, env.Store, labAuditServiceStoppedByOperator)
	require.Len(t, events, 4)
	for _, event := range events {
		require.Equal(t, domain.EventActorOperator, event.ActorType)
		require.Contains(t, event.PayloadJSON, `"status":"stopping"`)
		require.Contains(t, event.PayloadJSON, `"cleanup_state":"requested"`)
		require.Contains(t, event.PayloadJSON, `"job_id":"job-lab-stop-1"`)
		low := strings.ToLower(event.PayloadJSON)
		for _, forbidden := range []string{"password", "secret", "token", "akia"} {
			require.NotContains(t, low, forbidden)
		}
	}
}

func TestM7LabStopFailsClosedWithoutCommander(t *testing.T) {
	env := newM7LabEnvWith(t, nil, nil)
	engagementID := env.createEngagement(t, "No commander")
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-1", EngagementID: engagementID, RunID: "run-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})
	base := env.TS.URL + "/api/v1/engagements/" + engagementID + "/lab/services/svc-1/stop"
	resp, data := doJSON(t, http.MethodPost, base, env.Token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, string(data))
	require.Equal(t, "unavailable", errorCode(t, data))
	require.Contains(t, string(data), "lab commander")
	svc, err := env.Store.GetLabService(context.Background(), "svc-1")
	require.NoError(t, err)
	require.Equal(t, domain.LabServiceStatusRunning, svc.Status)
	require.Empty(t, listEventsByKind(t, env.Store, labAuditServiceStoppedByOperator))
}

func TestM7LabServiceActionsMetadata(t *testing.T) {
	env := newM7LabEnv(t)
	engagementID := env.createEngagement(t, "Lab actions")
	otherEngagementID := env.createEngagement(t, "Other lab actions")
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-sliver", EngagementID: engagementID, RunID: "run-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-unknown", EngagementID: engagementID, RunID: "run-1",
		ServiceName: "unknownsvc", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-other", EngagementID: otherEngagementID, RunID: "run-2",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})

	descriptor, ok := labservice.LookupDescriptor("sliver")
	require.True(t, ok)
	action, ok := descriptor.LookupAction("list_sessions")
	require.True(t, ok)
	require.NoError(t, env.Store.CreateLabServiceAction(context.Background(), domain.LabServiceAction{
		ID: "act-1", ServiceID: "svc-sliver", EngagementID: engagementID, RunID: "run-1",
		Action: "list_sessions", InputJSON: json.RawMessage(`{}`),
		Status: domain.LabServiceActionStatusDone, ApprovalID: "appr-1",
		OutputArtifactID: "artifact-1", CreatedAt: m7LabTestNow,
	}, action.InputSchema))

	base := env.TS.URL + "/api/v1/engagements/" + engagementID + "/lab/services/"
	resp, data := doJSON(t, http.MethodGet, base+"svc-sliver/actions", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	body := decodeObject(t, data)
	require.Equal(t, "svc-sliver", body["service_id"])
	require.Equal(t, "sliver", body["service_name"])
	require.Equal(t, "lab-isolated", body["lab_profile"])
	require.Equal(t, "c2_listener", body["approval_class"])
	actionsRaw, ok := body["actions"].([]any)
	require.True(t, ok)
	require.Len(t, actionsRaw, 3)
	names := []string{}
	for _, item := range actionsRaw {
		record := item.(map[string]any)
		names = append(names, record["name"].(string))
		require.Contains(t, record, "risk")
		require.Contains(t, record, "requires_approval")
		require.Contains(t, record, "mutating")
		require.Contains(t, record, "input_schema")
	}
	require.ElementsMatch(t, []string{"start_listener", "stop_listener", "list_sessions"}, names)

	recordedRaw, ok := body["recorded_actions"].([]any)
	require.True(t, ok)
	require.Len(t, recordedRaw, 1)
	recorded := recordedRaw[0].(map[string]any)
	require.Equal(t, "act-1", recorded["id"])
	require.Equal(t, "list_sessions", recorded["action"])
	require.Equal(t, "done", recorded["status"])
	require.Equal(t, "appr-1", recorded["approval_id"])
	require.Equal(t, "artifact-1", recorded["output_artifact_id"])
	require.NotContains(t, string(data), "input_json")
	require.NotContains(t, string(data), "password")
	require.NotContains(t, string(data), "secret")

	// Ownership and descriptor lookups fail closed.
	for _, path := range []string{
		base + "svc-other/actions",
		base + "missing/actions",
		env.TS.URL + "/api/v1/engagements/missing/lab/services/svc-sliver/actions",
	} {
		resp, data := doJSON(t, http.MethodGet, path, env.Token, nil)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, path+": "+string(data))
	}
	resp, data = doJSON(t, http.MethodGet, base+"svc-unknown/actions", env.Token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestM7LabRequestLogsRedactBodiesAndTokens(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	commander := &fakeLabCommander{jobID: "job-log-1"}
	env := newM7LabEnvWith(t, RequestLoggingMiddleware(logger), commander)
	engagementID := env.createEngagement(t, "Lab logs")
	seedLabService(t, env.Store, domain.LabService{
		ID: "svc-log", EngagementID: engagementID, RunID: "run-1",
		ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
		Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
		CleanupState: domain.LabServiceCleanupStateNone,
	})

	// Rejected strict body carries secret-like material; response/logs must
	// never contain it.
	resp, data := doJSON(t, http.MethodPut, env.TS.URL+"/api/v1/settings/lab?token=QUERYSECRET", env.Token, map[string]any{
		"allowed_lab_profiles": []string{},
		"enabled_services":     []string{},
		"confirm":              false,
		"secret":               "SUPERSECRETBODY",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "SUPERSECRETBODY")
	require.NotContains(t, string(data), "QUERYSECRET")

	resp, data = doJSON(t, http.MethodPost, env.TS.URL+"/api/v1/engagements/"+engagementID+"/lab/services/svc-log/stop", env.Token, map[string]any{
		"password": "hunter2-lab-body",
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "hunter2-lab-body")
	require.NotContains(t, string(data), env.Token)

	resp, data = doJSON(t, http.MethodGet, env.TS.URL+"/api/v1/engagements/"+engagementID+"/lab/services", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	out := logs.String()
	require.Contains(t, out, `"method":"PUT"`)
	require.Contains(t, out, `"path":"/api/v1/settings/lab"`)
	require.Contains(t, out, `"path":"/api/v1/engagements/`+engagementID+`/lab/services/svc-log/stop"`)
	require.Contains(t, out, `"status":202`)
	for _, forbidden := range []string{
		"SUPERSECRETBODY", "QUERYSECRET", "token=", "hunter2-lab-body", "password", env.Token, `"body"`, "Authorization",
	} {
		require.NotContains(t, out, forbidden, "request logs must never contain %q", forbidden)
	}
}

func TestM7LabListPaginationCapsAndValidation(t *testing.T) {
	env := newM7LabEnv(t)
	engagementID := env.createEngagement(t, "Paged lab lists")
	for i, id := range []string{"svc-page-a", "svc-page-b", "svc-page-c"} {
		seedLabService(t, env.Store, domain.LabService{
			ID: id, EngagementID: engagementID, RunID: "run-page",
			ServiceName: "sliver", ImageRef: "pwnix-lab-sliver:local",
			Status: domain.LabServiceStatusRunning, Health: domain.LabServiceHealthHealthy,
			CleanupState: domain.LabServiceCleanupStateNone,
			CreatedAt:    m7LabTestNow.Add(time.Duration(i) * time.Minute),
			UpdatedAt:    m7LabTestNow.Add(time.Duration(i) * time.Minute),
		})
	}
	base := env.TS.URL + "/api/v1/engagements/" + engagementID + "/lab/services"
	resp, data := doJSON(t, http.MethodGet, base+"?limit=2", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	page := decodeObject(t, data)
	require.Len(t, page["data"].([]any), 2)
	require.Equal(t, float64(2), page["limit"])
	require.Equal(t, float64(0), page["offset"])
	require.Equal(t, true, page["truncated"])
	resp, data = doJSON(t, http.MethodGet, base+"?limit=2&offset=2", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	page = decodeObject(t, data)
	require.Len(t, page["data"].([]any), 1)
	require.Equal(t, false, page["truncated"])
	for _, query := range []string{"limit=0", "limit=501", "offset=-1", "limit=abc", "offset=abc"} {
		resp, data := doJSON(t, http.MethodGet, base+"?"+query, env.Token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}

	descriptor, ok := labservice.LookupDescriptor("sliver")
	require.True(t, ok)
	actionSpec, ok := descriptor.LookupAction("list_sessions")
	require.True(t, ok)
	for i, id := range []string{"act-page-a", "act-page-b"} {
		require.NoError(t, env.Store.CreateLabServiceAction(context.Background(), domain.LabServiceAction{
			ID: id, ServiceID: "svc-page-a", EngagementID: engagementID, RunID: "run-page",
			Action: "list_sessions", InputJSON: json.RawMessage(`{}`),
			Status: domain.LabServiceActionStatusDone, CreatedAt: m7LabTestNow.Add(time.Duration(i) * time.Minute),
		}, actionSpec.InputSchema))
	}
	actionsBase := base + "/svc-page-a/actions"
	resp, data = doJSON(t, http.MethodGet, actionsBase+"?limit=1", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	actionsPage := decodeObject(t, data)
	require.Len(t, actionsPage["recorded_actions"].([]any), 1)
	require.Equal(t, float64(1), actionsPage["recorded_limit"])
	require.Equal(t, float64(0), actionsPage["recorded_offset"])
	require.Equal(t, true, actionsPage["recorded_truncated"])
	resp, data = doJSON(t, http.MethodGet, actionsBase+"?limit=1&offset=1", env.Token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	actionsPage = decodeObject(t, data)
	require.Len(t, actionsPage["recorded_actions"].([]any), 1)
	require.Equal(t, false, actionsPage["recorded_truncated"])
	require.Equal(t, "act-page-b", actionsPage["recorded_actions"].([]any)[0].(map[string]any)["id"])
	for _, query := range []string{"limit=0", "limit=501", "offset=-1", "limit=abc"} {
		resp, data := doJSON(t, http.MethodGet, actionsBase+"?"+query, env.Token, nil)
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, query+": "+string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
	}
}
