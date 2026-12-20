package runtime_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/runtime"
)

func TestDindRuntimeEnsureLabNetworkCreatesAndVerifiesInternalNetwork(t *testing.T) {
	var mu sync.Mutex
	networks := map[string]map[string]any{}
	var creates int
	var createReq map[string]any
	var createName string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/") {
			name := strings.TrimPrefix(r.URL.Path, "/networks/")
			net, ok := networks[name]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(net)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/networks/create" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.Unmarshal(body, &createReq)
			creates++
			name, _ := createReq["Name"].(string)
			createName = name
			networks[name] = map[string]any{
				"Id": "net-1", "Name": name, "Driver": "bridge", "Internal": true,
				"Labels": createReq["Labels"],
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"net-1"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	engine := newRuntimeDindEngine(t, server)
	rt := &runtime.DindRuntime{Engine: engine}

	name, err := rt.EnsureLabNetwork(context.Background(), "eng-1", "lab-1")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(name, "rt-labnet-eng-1-lab-1-"))
	require.Equal(t, 1, creates)
	require.Equal(t, name, createName)
	require.Equal(t, true, createReq["Internal"])
	require.Equal(t, "bridge", createReq["Driver"])
	labels, _ := createReq["Labels"].(map[string]any)
	require.Equal(t, "true", labels["rt.campaign_lab"])
	require.Equal(t, "eng-1", labels["rt.engagement"])
	require.Equal(t, "lab-1", labels["rt.lab_id"])
	options, _ := createReq["Options"].(map[string]any)
	require.Equal(t, "false", options["com.docker.network.bridge.enable_ip_masquerade"])
	require.Equal(t, "none", options["com.docker.network.bridge.gateway_mode_ipv4"])
	require.Equal(t, "none", options["com.docker.network.bridge.gateway_mode_ipv6"])

	// Existing verified internal network is reused without recreation.
	name2, err := rt.EnsureLabNetwork(context.Background(), "eng-1", "lab-1")
	require.NoError(t, err)
	require.Equal(t, name, name2)
	require.Equal(t, 1, creates)

	// Existing non-internal network fails closed.
	mu.Lock()
	networks[name]["Internal"] = false
	mu.Unlock()
	_, err = rt.EnsureLabNetwork(context.Background(), "eng-1", "lab-1")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not internal")

	// Missing engine / invalid ids fail closed.
	_, err = (&runtime.DindRuntime{}).EnsureLabNetwork(context.Background(), "eng-1", "lab-1")
	require.Error(t, err)
	_, err = rt.EnsureLabNetwork(context.Background(), "", "lab-1")
	require.Error(t, err)
}
