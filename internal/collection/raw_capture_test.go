package collection_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

type fakeRawSink struct {
	req   domain.RawCaptureRequest
	err   error
	calls int
}

func (f *fakeRawSink) CaptureRaw(_ context.Context, req domain.RawCaptureRequest) (domain.RawFlagRef, error) {
	f.calls++
	req.Data = append([]byte(nil), req.Data...)
	f.req = req
	if f.err != nil {
		return domain.RawFlagRef{}, f.err
	}
	return domain.RawFlagRef{FlagID: "flag-1", ArtifactID: "evidence-1", SHA256: "abc"}, nil
}

func TestCollectRawCaptureHookBeforeRedaction(t *testing.T) {
	env := newCollectEnv(t, nil)
	raw := []byte("raw-secret content flag{RAW}")
	env.fake.data = raw
	sink := &fakeRawSink{}
	env.svc.RawCapture = sink
	req := env.request("/tmp/rt-collect/flag.txt")
	req = env.approveStepUp(req)
	res, err := env.svc.CollectFile(env.ctx, req)
	require.NoError(t, err)
	require.Equal(t, 1, sink.calls)
	require.Equal(t, raw, sink.req.Data)
	require.Equal(t, env.engID, sink.req.EngagementID)
	require.Equal(t, env.runID, sink.req.RunID)
	require.Equal(t, "sess-1", sink.req.SessionID)
	require.Equal(t, "/tmp/rt-collect/flag.txt", sink.req.RemotePath)
	require.Equal(t, "evidence", sink.req.Purpose)
	require.NotEmpty(t, res.ArtifactID)
	// The normal (redacted) collection artifact still exists separately.
	_, _, err = env.arts.Read(env.ctx, res.ArtifactID, 1024)
	require.NoError(t, err)

	// Sink failure fails collection closed with no new normal artifact/loot.
	before, err := env.st.ListLootItemsByEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	sink.err = errors.New("raw sink rejected")
	req2 := env.request("/tmp/rt-collect/flag2.txt")
	req2 = env.approveStepUp(req2)
	_, err = env.svc.CollectFile(env.ctx, req2)
	require.Error(t, err)
	after, err := env.st.ListLootItemsByEngagement(env.ctx, env.engID)
	require.NoError(t, err)
	require.Equal(t, len(before), len(after))
}
