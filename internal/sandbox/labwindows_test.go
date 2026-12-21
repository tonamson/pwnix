package sandbox

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEnsureLabWindowsNetworkIsolatedDeterministicAndCollisionFree(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine(t)
	m := NewManager(fe.client(t), t.TempDir())
	net, err := m.EnsureLabWindowsNetwork(ctx, "eng-win-1")
	require.NoError(t, err)
	require.Equal(t, "rt-labwin-eng-win-1", net.Name)
	require.Regexp(t, `^172\.32\.\d+\.0/24$`, net.Subnet)
	require.True(t, strings.HasSuffix(net.RunnerIP, ".10"))
	require.True(t, strings.HasPrefix(net.RunnerIP, strings.TrimSuffix(net.Subnet, ".0/24")+"."))

	creates := fe.requestsFor("network-create")
	require.Len(t, creates, 1)
	body := decodeBodyMap(t, creates[0].Body)
	require.Equal(t, net.Name, body["Name"])
	require.Equal(t, "bridge", body["Driver"])
	require.Equal(t, true, body["Internal"])
	labels := body["Labels"].(map[string]any)
	require.Equal(t, "lab-windows", labels["rt.profile"])
	require.Equal(t, "eng-win-1", labels["rt.engagement"])
	require.Equal(t, net.Subnet, labels["rt.segment_cidr"])
	require.Equal(t, net.RunnerIP, labels["rt.runner_ip"])
	opts := body["Options"].(map[string]any)
	require.Equal(t, "false", opts["com.docker.network.bridge.enable_ip_masquerade"])
	require.NotContains(t, body, "PortBindings")
	require.NotContains(t, body, "ExposedPorts")
	raw := string(creates[0].Body)
	require.NotContains(t, raw, "control")
	require.NotContains(t, raw, "dind-net")

	// Idempotent reuse.
	again, err := m.EnsureLabWindowsNetwork(ctx, "eng-win-1")
	require.NoError(t, err)
	require.Equal(t, net, again)
	require.Len(t, fe.requestsFor("network-create"), 1)

	// Different engagement gets a distinct non-overlapping subnet.
	other, err := m.EnsureLabWindowsNetwork(ctx, "eng-win-2")
	require.NoError(t, err)
	require.NotEqual(t, net.Subnet, other.Subnet)
	require.NotEqual(t, net.Name, other.Name)

	// Concurrent callers converge on one network.
	fe2 := newFakeEngine(t)
	m2 := NewManager(fe2.client(t), t.TempDir())
	var wg sync.WaitGroup
	results := make([]LabWindowsNetwork, 6)
	errs := make([]error, 6)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = m2.EnsureLabWindowsNetwork(ctx, "eng-concurrent")
		}(i)
	}
	wg.Wait()
	for i := range results {
		require.NoError(t, errs[i])
		require.Equal(t, results[0], results[i])
	}
	require.Len(t, fe2.requestsFor("network-create"), 1)

	// Invalid ids rejected before Docker calls.
	for _, id := range []string{"", "../escape", "eng/1", "eng name", strings.Repeat("a", 101)} {
		_, err := m2.EnsureLabWindowsNetwork(ctx, id)
		require.Error(t, err, id)
	}

	// Removal is idempotent and label-checked.
	require.NoError(t, m.RemoveLabWindowsNetwork(ctx, "eng-win-1"))
	require.NoError(t, m.RemoveLabWindowsNetwork(ctx, "eng-win-1"))
}

func TestEnsureLabWindowsNetworkRejectsMismatchedExistingNetwork(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine(t)
	addFakeNetwork(t, fe, "rt-labwin-eng-bad", "", "", map[string]string{
		"rt.profile": "l2", "rt.engagement": "eng-bad",
	}, true)
	m := NewManager(fe.client(t), t.TempDir())
	_, err := m.EnsureLabWindowsNetwork(ctx, "eng-bad")
	require.Error(t, err)
	require.Contains(t, err.Error(), "mismatched")
	require.Empty(t, fe.requestsFor("network-create"))
}
