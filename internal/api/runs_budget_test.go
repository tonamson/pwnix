package api

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRunCreateAcceptsBudget: the create-run route accepts an optional
// budget_tokens override and rejects a negative value.
func TestRunCreateAcceptsBudget(t *testing.T) {
	fake := &fakeRunController{}
	ts, st, token := newM3Env(t, fake)
	eng := seedActiveEngagement(t, st)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, map[string]any{
		"goal":          "assess example.com",
		"budget_tokens": 200000,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	created := decodeObject(t, data)
	require.EqualValues(t, 200000, created["budget_tokens"])

	calls := fake.startCallsSnapshot()
	require.Len(t, calls, 1)
	require.Equal(t, 200000, calls[0].Budget)

	resp2, data2 := doJSON(t, http.MethodPost, ts.URL+"/api/v1/engagements/"+eng.ID+"/runs", token, map[string]any{
		"goal":          "x",
		"budget_tokens": -5,
	})
	require.Equal(t, http.StatusBadRequest, resp2.StatusCode, string(data2))
}
