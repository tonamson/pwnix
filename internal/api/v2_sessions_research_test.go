package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestV2SessionListDoesNotLeakReplicaInternalURLMetadata(t *testing.T) {
	env := newV2TestEnv(t)
	engID := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileResearch, domain.EnvironmentLab)
	internalURL := "http://replica-0123456789abcdef:8080"
	require.NoError(t, env.st.CreateSession(env.ctx, domain.Session{
		ID: "repl-api-leak-test", EngagementID: engID, Provider: domain.SessionProviderDind,
		Kind: domain.SessionKindService, Status: domain.SessionStatusRunning,
		ImageRef:     "replica@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		MetadataJSON: `{"replica":true,"base_url_internal":"` + internalURL + `","source":"lab"}`,
		CreatedAt:    *env.now, UpdatedAt: *env.now, ExpiresAt: env.now.Add(15 * time.Minute),
	}))
	resp, data := env.do(http.MethodGet, "/api/v1/sessions?engagement_id="+engID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), "base_url_internal")
	require.NotContains(t, string(data), internalURL)
	require.Contains(t, string(data), "repl-api-leak-test")
	require.Contains(t, string(data), `\"source\":\"lab\"`)
}
