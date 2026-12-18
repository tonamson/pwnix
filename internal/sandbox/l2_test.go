package sandbox

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/dind"
	"rtresearch/internal/domain"
)

func TestEnsureL2SegmentLabOnly(t *testing.T) {
	ctx := context.Background()

	t.Run("production and unknown environments require lab approval", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		for _, env := range []domain.Environment{domain.EnvironmentProduction, "", "staging"} {
			_, err := m.EnsureL2Segment(ctx, "eng-1", "seg-1", env)
			require.ErrorIs(t, err, ErrL2RequiresLabApproval)
		}
		require.Empty(t, fe.requestsFor("network-inspect"))
		require.Empty(t, fe.requestsFor("network-create"))
	})

	t.Run("invalid segment and engagement ids rejected", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		for _, segID := range []string{"", "bad/segment", "-leading", "seg name", strings.Repeat("a", 65)} {
			_, err := m.EnsureL2Segment(ctx, "eng-1", segID, domain.EnvironmentLab)
			require.Error(t, err, segID)
		}
		for _, engID := range []string{"", "eng/1", "eng name"} {
			_, err := m.EnsureL2Segment(ctx, engID, "seg-1", domain.EnvironmentLab)
			require.Error(t, err, engID)
		}
		require.Empty(t, fe.requestsFor("network-inspect"))
		require.Empty(t, fe.requestsFor("network-create"))
	})

	t.Run("lab creates isolated network with labels and no gateway", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		id, err := m.EnsureL2Segment(ctx, "eng-l2", "seg-l2", domain.EnvironmentLab)
		require.NoError(t, err)
		require.Equal(t, "net-1", id)

		createReqs := fe.requestsFor("network-create")
		require.Len(t, createReqs, 1)
		require.Equal(t, "POST", createReqs[0].Method)
		require.Equal(t, "/networks/create", createReqs[0].Path)
		body := decodeBodyMap(t, createReqs[0].Body)
		require.Equal(t, l2NetworkName("eng-l2", "seg-l2"), body["Name"])
		require.True(t, strings.HasPrefix(body["Name"].(string), "rt-l2-"))
		require.Equal(t, "bridge", body["Driver"])
		require.Equal(t, true, body["Internal"])
		require.Equal(t, map[string]any{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
		}, body["Options"])
		require.Equal(t, map[string]any{
			"rt.engagement": "eng-l2",
			"rt.segment":    "seg-l2",
			"rt.profile":    "l2",
		}, body["Labels"])
		_, hasIPAM := body["IPAM"]
		require.False(t, hasIPAM, "L2 network must not configure a default gateway/IPAM")
		raw := string(createReqs[0].Body)
		for _, forbidden := range []string{"Gateway", "HostConfig", "Privileged", "secret", "token", "/var/run/docker.sock"} {
			require.NotContains(t, raw, forbidden)
		}

		// Idempotent reuse returns the existing network ID without creating a
		// second network.
		second, err := m.EnsureL2Segment(ctx, "eng-l2", "seg-l2", domain.EnvironmentLab)
		require.NoError(t, err)
		require.Equal(t, id, second)
		require.Len(t, fe.requestsFor("network-create"), 1)

		// Concurrent callers converge on the same existing network.
		var wg sync.WaitGroup
		ids := make([]string, 6)
		errs := make([]error, 6)
		for i := range ids {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				ids[idx], errs[idx] = m.EnsureL2Segment(ctx, "eng-l2", "seg-l2", domain.EnvironmentLab)
			}(i)
		}
		wg.Wait()
		for i := range ids {
			require.NoError(t, errs[i])
			require.Equal(t, id, ids[i])
		}
		require.Len(t, fe.requestsFor("network-create"), 1)

		// A conflicting network with the deterministic name fails closed.
		conflict := newFakeEngine(t)
		addFakeNetwork(t, conflict, l2NetworkName("eng-x", "seg-x"), "", "", map[string]string{
			"rt.profile":    "l3",
			"rt.engagement": "eng-x",
			"rt.segment":    "seg-x",
		}, true)
		mConflict := NewManager(conflict.client(t), t.TempDir())
		_, err = mConflict.EnsureL2Segment(ctx, "eng-x", "seg-x", domain.EnvironmentLab)
		require.Error(t, err)
	})
}

func TestNetworkCreateWithOptionsSerialization(t *testing.T) {
	ctx := context.Background()
	fe := newFakeEngine(t)
	client := fe.client(t)

	id, err := client.NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{
		Name:     "rt-opt-net",
		Driver:   "bridge",
		Internal: true,
		Subnet:   "10.55.0.0/24",
		Gateway:  "10.55.0.1",
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
		},
		Labels: map[string]string{
			"rt.engagement": "eng-opt",
			"rt.segment":    "seg-opt",
			"rt.profile":    "l2",
		},
	})
	require.NoError(t, err)
	require.Equal(t, "net-1", id)

	reqs := fe.requestsFor("network-create")
	require.Len(t, reqs, 1)
	require.Equal(t, "POST", reqs[0].Method)
	require.Equal(t, "/networks/create", reqs[0].Path)
	body := decodeBodyMap(t, reqs[0].Body)
	require.Equal(t, "rt-opt-net", body["Name"])
	require.Equal(t, "bridge", body["Driver"])
	require.Equal(t, true, body["Internal"])
	require.Equal(t, map[string]any{
		"com.docker.network.bridge.enable_ip_masquerade": "false",
	}, body["Options"])
	require.Equal(t, map[string]any{
		"rt.engagement": "eng-opt",
		"rt.segment":    "seg-opt",
		"rt.profile":    "l2",
	}, body["Labels"])
	ipam := body["IPAM"].(map[string]any)
	conf := ipam["Config"].([]any)[0].(map[string]any)
	require.Equal(t, "10.55.0.0/24", conf["Subnet"])
	require.Equal(t, "10.55.0.1", conf["Gateway"])

	_, err = client.NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{})
	require.Error(t, err)
	require.Len(t, fe.requestsFor("network-create"), 1)
}
