package providers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestDoRequestAbortsStalledBodyRead reproduces the worker wedge: a streaming
// response whose socket dies mid-stream (as after a host sleep) must make the
// body read fail within the idle timeout, not block forever.
func TestDoRequestAbortsStalledBodyRead(t *testing.T) {
	old := streamIdleTimeout
	streamIdleTimeout = 150 * time.Millisecond
	defer func() { streamIdleTimeout = old }()

	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("x"))
		w.(http.Flusher).Flush()
		<-release // hold the connection open, send nothing more (dead socket)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer close(release)

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/stream", nil)
	require.NoError(t, err)
	resp, err := doRequest(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	done := make(chan error, 1)
	go func() {
		_, readErr := io.ReadAll(resp.Body)
		done <- readErr
	}()
	select {
	case readErr := <-done:
		require.Error(t, readErr, "stalled body read must abort")
	case <-time.After(5 * time.Second):
		t.Fatal("body read did not abort on stall — worker would wedge")
	}
}
