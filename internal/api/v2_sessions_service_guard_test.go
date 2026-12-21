package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestV2GenericSessionAPIDoesNotAcceptServiceMetadata(t *testing.T) {
	env := newV2TestEnv(t)
	engagementID := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, domain.EngagementPolicy{
		EngagementID: engagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		LabProfiles: []string{"lab-isolated"}, Phase3Enabled: true,
		AllowedCapabilitiesJSON: `["NET_RAW","NET_ADMIN"]`, UpdatedAt: *env.now,
	}))
	require.NoError(t, env.st.CreateSegment(env.ctx, domain.Segment{
		ID: "seg-api", EngagementID: engagementID, Name: "rt-api", Zone: domain.ZoneInternal,
		CIDR: "10.50.0.0/24", Profile: domain.SegmentProfileL3,
		AttributesJSON: "{}", CreatedAt: *env.now, UpdatedAt: *env.now,
	}))
	for _, metadata := range []map[string]any{
		{"service_profile": "responder"},
		{"service_profile": "sliver"},
		{"service_profile": "sliver", "service_managed": true},
	} {
		resp, data := env.do(http.MethodPost, "/api/v1/sessions", map[string]any{
			"engagement_id": engagementID,
			"kind":          "service",
			"image_ref":     "pwnix-lab-tools:local",
			"segment_id":    "seg-api",
			"metadata":      metadata,
		})
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
		require.Equal(t, "bad_request", errorCode(t, data))
		require.Contains(t, string(data), "service")
	}
	// No session rows were created by any rejected request.
	sessions, err := env.st.ListSessionsByEngagement(env.ctx, engagementID)
	require.NoError(t, err)
	require.Empty(t, sessions)
	// Generic non-service session creation itself still works and does not get
	// routed to services.Manager.
	resp, data := env.do(http.MethodPost, "/api/v1/sessions", map[string]any{
		"engagement_id": engagementID,
		"kind":          "shell",
		"provider":      "dind",
		"image_ref":     "pwnix-sandbox-web:local",
		"segment_id":    "seg-api",
	})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	sessions, err = env.st.ListSessionsByEngagement(env.ctx, engagementID)
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	require.False(t, servicesManagedForTest(sessions[0].MetadataJSON))
}

func servicesManagedForTest(metadata string) bool {
	var obj map[string]any
	if err := jsonUnmarshalTest(metadata, &obj); err != nil {
		return false
	}
	_, ok := obj["service_managed"]
	return ok
}

func jsonUnmarshalTest(raw string, dst any) error {
	return json.Unmarshal([]byte(raw), dst)
}
