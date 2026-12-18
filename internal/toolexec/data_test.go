package toolexec

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/toolcatalog"
)

var registerCollectFilesTestSeq atomic.Int64

type fakeDataStager struct {
	mu       sync.Mutex
	data     map[string][]byte
	err      error
	calls    []string
	perCall  map[string][]byte
	callHook func(id string)
}

func (f *fakeDataStager) StageDataset(_ context.Context, id string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, id)
	hook := f.callHook
	err := f.err
	data := f.data[id]
	if f.perCall != nil {
		if b, ok := f.perCall[id]; ok {
			data = b
		}
	}
	f.mu.Unlock()
	if hook != nil {
		hook(id)
	}
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), data...), nil
}

func (f *fakeDataStager) callsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func TestRegisterCollectFilesValidation(t *testing.T) {
	fn := func(toolcatalog.Manifest, map[string]any) ([]string, error) {
		return []string{"/work/out/report.json"}, nil
	}
	require.Error(t, RegisterCollectFiles("", fn))
	require.Error(t, RegisterCollectFiles(" leading", fn))
	require.Error(t, RegisterCollectFiles("trailing ", fn))
	toolName := fmt.Sprintf("pack_m6_collect_validation_probe_%d", registerCollectFilesTestSeq.Add(1))
	require.Error(t, RegisterCollectFiles(toolName, nil))

	require.NoError(t, RegisterCollectFiles(toolName, fn))
	require.Error(t, RegisterCollectFiles(toolName, fn), "duplicate registration must fail closed")
	got, ok := lookupCollectFiles(toolName)
	require.True(t, ok)
	require.NotNil(t, got)
}

func TestDataStageSuccessReadOnlyAndEventMetadata(t *testing.T) {
	withPackManifest(t, packDataManifest(t))
	h := newHarness(t)
	marker := "DATASET_FIXTURE_CONTENT_9f8e7d6c"
	data := []byte(marker + "\n")
	stager := &fakeDataStager{data: map[string][]byte{"dir-small": data}}
	h.ex.DataStager = stager

	req := packRequest(h, packDataTool, `{"wordlist_id":"dir-small"}`, "")
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)
	h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-data", ExitCode: 0, Stdout: []byte("ok\n")})
	res, err := h.ex.Execute(h.ctx, packRequest(h, packDataTool, `{"wordlist_id":"dir-small"}`, are.ApprovalID))
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)

	require.Equal(t, []string{"dir-small"}, stager.callsSnapshot())
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.Nil(t, specs[0].Files)
	require.Equal(t, map[string][]byte{"/work/data/dir-small": data}, specs[0].ReadOnlyFiles)

	events := allRunEvents(t, h)
	staged := eventsOfKind(events, "data_staged")
	require.Len(t, staged, 1)
	require.Contains(t, staged[0].PayloadJSON, `"dataset_ids":["dir-small"]`)
	require.Contains(t, staged[0].PayloadJSON, testRunID)
	require.NotContains(t, staged[0].PayloadJSON, marker)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, marker, "dataset content must never appear in events")
	}
	require.NotContains(t, res.Output, marker)
	requireNoSecretAnywhere(t, h, marker)
}

func TestDataStageMissingStagerFailsClosed(t *testing.T) {
	withPackManifest(t, packDataManifest(t))
	h := newHarness(t)
	h.ex.DataStager = nil
	are := h.requireApproval(packRequest(h, packDataTool, `{"wordlist_id":"dir-small"}`, ""))
	h.approve(are.ApprovalID)
	res, err := h.ex.Execute(h.ctx, packRequest(h, packDataTool, `{"wordlist_id":"dir-small"}`, are.ApprovalID))
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "data stager")
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
	require.Empty(t, h.sb.getRunSpecs())
	require.Empty(t, h.sb.getNetworkCalls())
	require.Empty(t, h.guard.getSnapshots())
}

func TestDataStageRejectsOversizeAndInvalidDataset(t *testing.T) {
	t.Run("dataset max bytes", func(t *testing.T) {
		withPackManifest(t, packDataManifest(t))
		h := newHarness(t)
		ds, ok := toolcatalog.GetDataSet("dir-small")
		require.True(t, ok)
		tooBig := make([]byte, ds.MaxBytes+1)
		stager := &fakeDataStager{data: map[string][]byte{"dir-small": tooBig}}
		h.ex.DataStager = stager
		are := h.requireApproval(packRequest(h, packDataTool, `{"wordlist_id":"dir-small"}`, ""))
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, packRequest(h, packDataTool, `{"wordlist_id":"dir-small"}`, are.ApprovalID))
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "exceed")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.Equal(t, []string{"dir-small"}, stager.callsSnapshot())
	})

	t.Run("unknown dataset id rejected before staging", func(t *testing.T) {
		withPackManifest(t, packDataManifest(t))
		h := newHarness(t)
		stager := &fakeDataStager{}
		h.ex.DataStager = stager
		_, err := h.ex.Execute(h.ctx, packRequest(h, packDataTool, `{"wordlist_id":"unknown-id"}`, ""))
		require.Error(t, err)
		require.Contains(t, err.Error(), "invalid args")
		require.Empty(t, stager.callsSnapshot())
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("stager error fails closed", func(t *testing.T) {
		withPackManifest(t, packDataManifest(t))
		h := newHarness(t)
		h.ex.DataStager = &fakeDataStager{err: fmt.Errorf("dataset read failed")}
		are := h.requireApproval(packRequest(h, packDataTool, `{"wordlist_id":"dir-small"}`, ""))
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, packRequest(h, packDataTool, `{"wordlist_id":"dir-small"}`, are.ApprovalID))
		require.Error(t, err)
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("max two datasets per invocation", func(t *testing.T) {
		withPackManifest(t, packDataThreeManifest(t))
		h := newHarness(t)
		marker := "THREE_DATASET_MARKER_abc"
		stager := &fakeDataStager{perCall: map[string][]byte{
			"dir-small":       []byte(marker + "1"),
			"users-small":     []byte(marker + "2"),
			"passwords-small": []byte(marker + "3"),
		}}
		h.ex.DataStager = stager
		args := `{"a":"dir-small","b":"users-small","c":"passwords-small"}`
		are := h.requireApproval(packRequest(h, packDataThree, args, ""))
		h.approve(are.ApprovalID)
		res, err := h.ex.Execute(h.ctx, packRequest(h, packDataThree, args, are.ApprovalID))
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "too many")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
		require.LessOrEqual(t, len(stager.callsSnapshot()), 2)
		for _, ev := range allRunEvents(t, h) {
			require.NotContains(t, ev.PayloadJSON, marker)
		}
	})
}
