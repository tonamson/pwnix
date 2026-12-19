package sandbox

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEnsureL3NetworkLoadsStoredSegmentAndReusesNetwork(t *testing.T) {
	ctx := context.Background()
	st := newContractStore(t)
	const engID = "eng-l3-network"
	const segID = "seg-l3-network"
	seedContractEngagement(t, st, engID)
	seedContractSegment(t, st, engID, segID, "internal", "10.44.0.0/24")
	fe := newFakeEngine(t)
	m := newManualL3Manager(t, fe)

	info, err := m.EnsureL3Network(ctx, st, engID, segID)
	require.NoError(t, err)
	require.Equal(t, engID, info.EngagementID)
	require.Equal(t, segID, info.SegmentID)
	require.Equal(t, "internal", info.SegmentName)
	require.Equal(t, "10.44.0.0/24", info.SegmentCIDR)
	require.Equal(t, "10.44.0.1", info.GatewayIP)
	require.Equal(t, "10.44.0.2", info.DNSIP)
	require.Equal(t, l3SegmentNetworkName(engID, segID), info.Name)
	require.Regexp(t, `^rt-l3-[a-z0-9-]+-[a-z0-9-]+$`, info.Name)
	require.LessOrEqual(t, len(info.Name), 25)

	creates := fe.requestsFor("network-create")
	require.Len(t, creates, 1)
	body := decodeBodyMap(t, creates[0].Body)
	require.Equal(t, info.Name, body["Name"])
	require.Equal(t, "bridge", body["Driver"])
	require.Equal(t, true, body["Internal"])
	require.Equal(t, map[string]any{"com.docker.network.bridge.enable_ip_masquerade": "false"}, body["Options"])
	labels := body["Labels"].(map[string]any)
	require.Equal(t, "l3", labels["rt.profile"])
	require.Equal(t, engID, labels["rt.engagement"])
	require.Equal(t, segID, labels["rt.segment"])
	require.Equal(t, "10.44.0.0/24", labels["rt.segment_cidr"])
	require.NotContains(t, body, "PortBindings")
	require.NotContains(t, body, "ExposedPorts")
	require.Empty(t, fe.requestsFor("container-create"))

	connects := fe.requestsFor("network-connect")
	require.Len(t, connects, 1)
	connectBody := decodeBodyMap(t, connects[0].Body)
	require.Equal(t, "rtnet-existing", connectBody["Container"])
	ep := connectBody["EndpointConfig"].(map[string]any)
	require.Equal(t, "10.44.0.2", ep["IPAMConfig"].(map[string]any)["IPv4Address"])

	second, err := m.EnsureL3Network(ctx, st, engID, segID)
	require.NoError(t, err)
	require.Equal(t, info, second)
	require.Len(t, fe.requestsFor("network-create"), 1)
}

func TestEnsureL3NetworkFailsClosed(t *testing.T) {
	ctx := context.Background()
	st := newContractStore(t)
	const engID = "eng-l3-fail"
	const segID = "seg-l3-fail"
	seedContractEngagement(t, st, engID)
	seedContractEngagement(t, st, "eng-other")
	seedContractSegment(t, st, engID, segID, "internal", "10.45.0.0/24")
	seedContractSegment(t, st, "eng-other", "seg-other", "other", "10.46.0.0/24")

	fe := newFakeEngine(t)
	m := newManualL3Manager(t, fe)

	_, err := m.EnsureL3Network(ctx, nil, engID, segID)
	require.Error(t, err)
	_, err = m.EnsureL3Network(ctx, st, "", segID)
	require.Error(t, err)
	_, err = m.EnsureL3Network(ctx, st, engID, "")
	require.Error(t, err)
	_, err = m.EnsureL3Network(ctx, st, "eng-missing", segID)
	require.Error(t, err)
	_, err = m.EnsureL3Network(ctx, st, engID, "seg-missing")
	require.Error(t, err)
	_, err = m.EnsureL3Network(ctx, st, engID, "seg-other")
	require.Error(t, err)
	require.Empty(t, fe.requestsFor("network-create"))

	// An overlapping segment row fails before Docker provisioning.
	seedContractSegment(t, st, engID, "seg-overlap", "overlap", "10.45.0.128/25")
	_, err = m.EnsureL3Network(ctx, st, engID, "seg-overlap")
	require.Error(t, err)
	require.Contains(t, err.Error(), "overlaps")

	require.NoError(t, st.DeleteSegment(ctx, "seg-overlap"))

	// An overlapping dind pool fails before network creation.
	addFakeNetwork(t, fe, "lab-net", "10.47.0.0/24", "10.47.0.1", nil, false)
	seedContractSegment(t, st, engID, "seg-pool", "pool", "10.47.0.0/24")
	_, err = m.EnsureL3Network(ctx, st, engID, "seg-pool")
	require.Error(t, err)
	require.Contains(t, err.Error(), "overlaps dind network")
	require.Empty(t, fe.requestsFor("network-create"))

	// A missing rtnet container fails closed before any Docker network call.
	stNoNet := newContractStore(t)
	seedContractEngagement(t, stNoNet, engID)
	seedContractSegment(t, stNoNet, engID, segID, "internal", "10.52.0.0/24")
	feNoNet := newFakeEngine(t)
	mNoNet := newNetGuardTestManager(t, feNoNet)
	_, err = mNoNet.EnsureL3Network(ctx, stNoNet, engID, segID)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrNoRTNetContainer)
	require.Empty(t, feNoNet.requestsFor("network-inspect"))
	require.Empty(t, feNoNet.requestsFor("network-create"))

	// A conflicting pre-existing network fails closed.
	feConflict := newFakeEngine(t)
	conflictName := l3SegmentNetworkName(engID, segID)
	addFakeNetwork(t, feConflict, conflictName, "10.45.0.0/24", "10.45.0.1", map[string]string{
		"rt.profile": "l3", "rt.engagement": "eng-other", "rt.segment": segID,
	}, true)
	mConflict := newManualL3Manager(t, feConflict)
	_, err = mConflict.EnsureL3Network(ctx, st, engID, segID)
	require.Error(t, err)
	require.Empty(t, feConflict.requestsFor("network-create"))
}

func TestEnsureL3NetworkConcurrentReuse(t *testing.T) {
	ctx := context.Background()
	st := newContractStore(t)
	const engID = "eng-l3-conc"
	const segID = "seg-l3-conc"
	seedContractEngagement(t, st, engID)
	seedContractSegment(t, st, engID, segID, "conc", "10.48.0.0/24")
	fe := newFakeEngine(t)
	m := newManualL3Manager(t, fe)

	const workers = 8
	infos := make([]L3NetworkInfo, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			infos[idx], errs[idx] = m.EnsureL3Network(ctx, st, engID, segID)
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		require.NoError(t, errs[i])
		require.Equal(t, infos[0], infos[i])
	}
	require.Len(t, fe.requestsFor("network-create"), 1)

	// A failed inspect is propagated and never creates a network.
	feFail := newFakeEngine(t)
	feFail.failNetworkInspect(l3SegmentNetworkName(engID, segID), http.StatusInternalServerError)
	mFail := newManualL3Manager(t, feFail)
	_, err := mFail.EnsureL3Network(ctx, st, engID, segID)
	require.Error(t, err)
	require.Empty(t, feFail.requestsFor("network-create"))
}

func TestL3SegmentNetworkNamePattern(t *testing.T) {
	got := l3SegmentNetworkName("Engagement-ABCDEFG", "Segment-XYZ")
	require.Regexp(t, `^rt-l3-[a-z0-9-]{1,8}-[a-z0-9-]{1,8}$`, got)
	require.LessOrEqual(t, len(got), 25)
	require.Equal(t, got, l3SegmentNetworkName("Engagement-ABCDEFG", "Segment-XYZ"))
	require.NotEqual(t, got, l3SegmentNetworkName("Engagement-ABCDEFH", "Segment-XYZ"))
	require.NotEqual(t, l3SegmentNetworkName("eng-1", "seg.a"), l3SegmentNetworkName("eng-1", "seg-a"))
	require.NotEqual(t, l3SegmentNetworkName("eng.1", "seg-1"), l3SegmentNetworkName("eng-1", "seg-1"))
	require.Equal(t, "rt-l3-"+l3NetworkNameFragment("___")+"-"+l3NetworkNameFragment("___"), l3SegmentNetworkName("___", "___"))
}
