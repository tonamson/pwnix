package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestRescanCreatesNewRun(t *testing.T) {
	fake := &fakeRunController{startResult: &domain.Run{ID: "rescan-new-run"}}
	ts, st, token := newM3Env(t, fake)
	eng := seedActiveEngagement(t, st)
	now := time.Now().UTC()
	require.NoError(t, st.CreateRun(context.Background(), domain.Run{
		ID: "prior-run", EngagementID: eng.ID, Goal: "scan http://abc.com",
		Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+eng.ID+"/rescan", token, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	obj := decodeObject(t, data)
	require.Equal(t, "rescan-new-run", obj["run_id"])

	// The new run reuses the most recent run's goal.
	calls := fake.startCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, eng.ID, calls[0].EngagementID)
	require.Equal(t, "scan http://abc.com", calls[0].Goal)
}

func TestRescanNoPriorRun(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	eng := seedActiveEngagement(t, st)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/campaigns/"+eng.ID+"/rescan", token, nil)
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "rescan_no_prior_run", errorCode(t, data))
}
