package providers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDoRequestReturnsRedirectAsHTTPError(t *testing.T) {
	followed := false
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/target", http.StatusFound)
	})
	mux.HandleFunc("/target", func(w http.ResponseWriter, r *http.Request) {
		followed = true
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/redirect", nil)
	require.NoError(t, err)
	_, err = doRequest(req)
	var he *HTTPError
	require.ErrorAs(t, err, &he)
	require.Equal(t, http.StatusFound, he.StatusCode)
	require.False(t, followed)
}

func TestDoRequestCapturesRetryAfterHeader(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/limited", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("slow down"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/limited", nil)
	require.NoError(t, err)
	_, err = doRequest(req)
	var he *HTTPError
	require.ErrorAs(t, err, &he)
	require.Equal(t, http.StatusTooManyRequests, he.StatusCode)
	require.Equal(t, "slow down", he.Body)
	require.Equal(t, "7", he.RetryAfter)
}
