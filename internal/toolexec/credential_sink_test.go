package toolexec

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
)

type fakeCredentialSink struct {
	mu     sync.Mutex
	sealed [][]byte
	meta   []SealCredentialInput
	id     string
	err    error
}

func (f *fakeCredentialSink) SealToolCredential(_ context.Context, in SealCredentialInput) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sealed = append(f.sealed, append([]byte(nil), in.Secret...))
	f.meta = append(f.meta, in)
	if f.err != nil {
		return "", f.err
	}
	if f.id != "" {
		return f.id, nil
	}
	return "cred-sealed-1", nil
}

type emptyPreparer struct{ res PrepareResult }

func (p *emptyPreparer) PrepareToolInput(_ context.Context, _ PrepareRequest) (PrepareResult, error) {
	return p.res, nil
}

var (
	m10CredOnce sync.Once
	m10CredPrep = &emptyPreparer{res: PrepareResult{CredentialOutFiles: []string{"/work/secret-out/token"}}}
)

func registerM10CredTool(t *testing.T) {
	t.Helper()
	m10CredOnce.Do(func() {
		if err := RegisterInputPreparer("m10_cred_out", m10CredPrep); err != nil {
			panic(err)
		}
		if err := toolcatalog.RegisterArgBuilder("m10_cred_out", func(m toolcatalog.Manifest, _ map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
			return []string{m.Binary}, nil
		}); err != nil {
			panic(err)
		}
	})
}

func TestCredentialSink(t *testing.T) {
	// mergeCredentialOutFiles fail-closed rules.
	merged, err := mergeCredentialOutFiles(nil, []string{"/work/secret-out/token"})
	require.NoError(t, err)
	require.Equal(t, []string{"/work/secret-out/token"}, merged)
	_, err = mergeCredentialOutFiles([]string{"/work/secret-out/token"}, []string{"/work/secret-out/token"})
	require.Error(t, err, "duplicate declaration fails closed")
	_, err = mergeCredentialOutFiles(nil, []string{"/work/out/x"})
	require.Error(t, err, "outside prefix fails closed")
	_, err = mergeCredentialOutFiles(nil, []string{"/work/secret-out/a", "/work/secret-out/b", "/work/secret-out/c", "/work/secret-out/d", "/work/secret-out/e"})
	require.Error(t, err, "limit fails closed")

	registerM10CredTool(t)
	sentinel := []byte("SENTINEL-TOOL-SECRET-BYTES")
	runOnce := func(sink CredentialSink) (ExecuteResult, *fakeSandbox, error) {
		h := newHarness(t)
		injectM10Manifest(h, m10SyntheticManifest("m10_cred_out", "offline", "low", false))
		h.ex.CredentialSink = sink
		h.sb.runResult = sandbox.ToolRunResult{
			ContainerID: "cid-cred", ExitCode: 0, Stdout: []byte("ok"),
			CredentialOutFiles: []sandbox.SecretOutFile{{Path: "/work/secret-out/token", Data: append([]byte(nil), sentinel...)}},
		}
		req := m10Request(h, "m10_cred_out")
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		return res, h.sb, err
	}

	sink := &fakeCredentialSink{}
	res, sb, err := runOnce(sink)
	require.NoError(t, err)
	require.Equal(t, []string{"cred-sealed-1"}, res.CredentialRefs)
	require.Len(t, sink.sealed, 1)
	require.Equal(t, sentinel, sink.sealed[0])
	require.Equal(t, "tool_secret_out", sink.meta[0].Kind)
	require.Equal(t, "m10_cred_out", sink.meta[0].ToolName)
	require.NotContains(t, res.Output, "SENTINEL-TOOL-SECRET")
	for _, art := range res.Artifacts {
		require.NotContains(t, art.Path, "SENTINEL-TOOL-SECRET")
	}
	// The result returned by the fake sandbox was zeroed by the executor.
	sb.mu.Lock()
	require.Equal(t, make([]byte, len(sentinel)), sb.runResult.CredentialOutFiles[0].Data)
	sb.mu.Unlock()
	// Spec carried the declared credential-out path.
	specs := sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.Equal(t, []string{"/work/secret-out/token"}, specs[0].CredentialOutFiles)

	// Missing sink fails closed.
	_, _, err = runOnce(nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "credential sink")

	// Sink error fails closed and returns no credential ref.
	failing := &fakeCredentialSink{err: errors.New("vault unavailable")}
	res, _, err = runOnce(failing)
	require.Error(t, err)
	require.Contains(t, err.Error(), "seal credential out")
	require.Empty(t, res.CredentialRefs)
	require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
}

func TestCredentialSinkUndeclaredPathFailsClosed(t *testing.T) {
	registerM10CredTool(t)
	h := newHarness(t)
	injectM10Manifest(h, m10SyntheticManifest("m10_cred_out", "offline", "low", false))
	h.ex.CredentialSink = &fakeCredentialSink{}
	h.sb.runResult = sandbox.ToolRunResult{
		ContainerID: "cid-cred", ExitCode: 0, Stdout: []byte("ok"),
		CredentialOutFiles: []sandbox.SecretOutFile{{Path: "/work/secret-out/undeclared", Data: []byte("x")}},
	}
	req := m10Request(h, "m10_cred_out")
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)
	req.ApprovalID = are.ApprovalID
	_, err := h.ex.Execute(h.ctx, req)
	require.Error(t, err)
	require.Contains(t, err.Error(), "undeclared credential out path")
}
