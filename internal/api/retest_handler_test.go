package api

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/engine"
	"pwnix/internal/store"
)

func TestRetestHandlerLabEnqueues(t *testing.T) {
	fake := &fakeRunController{retestResult: engine.RetestResult{ApprovalID: "appr-1", ReplayRequestID: "rr-1"}}
	ts, _, token := newM3Env(t, fake)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/findings/f-1/retest", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	obj := decodeObject(t, data)
	require.Equal(t, false, obj["pending"])
	require.Equal(t, "rr-1", obj["replay_request_id"])
	require.Equal(t, "appr-1", obj["approval_id"])
}

func TestRetestHandlerRealTargetPending(t *testing.T) {
	fake := &fakeRunController{retestResult: engine.RetestResult{ApprovalID: "appr-2", Pending: true}}
	ts, _, token := newM3Env(t, fake)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/findings/f-1/retest", token, nil)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, string(data))
	obj := decodeObject(t, data)
	require.Equal(t, true, obj["pending"])
	require.Equal(t, "", obj["replay_request_id"])
}

func TestRetestHandlerFindingNotFound(t *testing.T) {
	fake := &fakeRunController{retestErr: store.ErrNotFound}
	ts, _, token := newM3Env(t, fake)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/findings/missing/retest", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	require.Equal(t, "not_found", errorCode(t, data))
}

func TestRetestHandlerNoPOC(t *testing.T) {
	fake := &fakeRunController{retestErr: engine.ErrRetestNoPOC}
	ts, _, token := newM3Env(t, fake)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/findings/f-1/retest", token, nil)
	require.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, string(data))
	require.Equal(t, "retest_no_poc", errorCode(t, data))
}

func TestRetestHandlerNonHTTP(t *testing.T) {
	fake := &fakeRunController{retestErr: engine.ErrRetestPOCNotHTTP}
	ts, _, token := newM3Env(t, fake)
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/findings/f-1/retest", token, nil)
	require.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, string(data))
	require.Equal(t, "retest_poc_not_http", errorCode(t, data))
}
