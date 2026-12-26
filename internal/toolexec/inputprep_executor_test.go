package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
)

type m10FakePreparer struct {
	mu     sync.Mutex
	result PrepareResult
	err    error
	calls  int
}

func (f *m10FakePreparer) PrepareToolInput(_ context.Context, _ PrepareRequest) (PrepareResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.result, f.err
}

func (f *m10FakePreparer) set(res PrepareResult, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.result, f.err = res, err
}

func (f *m10FakePreparer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

var (
	m10RegisterOnce sync.Once
	m10PrepGate     = &m10FakePreparer{}
	m10PrepHash     = &m10FakePreparer{}
	m10PrepMerge    = &m10FakePreparer{}
)

func registerM10TestTools(t *testing.T) {
	t.Helper()
	m10RegisterOnce.Do(func() {
		for name, prep := range map[string]*m10FakePreparer{
			"m10_prep_gate":  m10PrepGate,
			"m10_prep_hash":  m10PrepHash,
			"m10_prep_merge": m10PrepMerge,
		} {
			if err := RegisterInputPreparer(name, prep); err != nil {
				panic(err)
			}
			if err := toolcatalog.RegisterArgBuilder(name, func(m toolcatalog.Manifest, _ map[string]any, _ toolcatalog.ArgBuildContext) ([]string, error) {
				return []string{m.Binary}, nil
			}); err != nil {
				panic(err)
			}
		}
	})
}

func m10SyntheticManifest(name, networkMode, risk string, requiresApproval bool) toolcatalog.Manifest {
	return toolcatalog.Manifest{
		Name:             name,
		Description:      "M10 synthetic test manifest",
		Pack:             "web-mvp",
		Class:            "active",
		Image:            "pwnix-sandbox-web:local",
		Binary:           "/bin/true",
		ArgvPrefix:       []string{"/bin/true"},
		InputSchema:      json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
		Risk:             risk,
		NetworkMode:      networkMode,
		OutputParser:     "text",
		AllowedRoles:     []string{"analyst"},
		TimeoutMaxS:      30,
		MaxOutputBytes:   4096,
		RequiresApproval: requiresApproval,
		ApprovalClass:    "recon",
		Version:          "1",
	}
}

func injectM10Manifest(h *harness, m toolcatalog.Manifest) {
	h.ex.ManifestLookup = func(name string) (toolcatalog.Manifest, bool) {
		if name == m.Name {
			return m, true
		}
		return toolcatalog.Get(name)
	}
}

func m10Request(h *harness, tool string) ExecuteRequest {
	return ExecuteRequest{
		Engagement:   h.engagement,
		Policy:       h.policy,
		ScopeRules:   append([]domain.ScopeRule(nil), h.scopeRules...),
		RateRules:    append([]domain.RateLimitRule(nil), h.rateRules...),
		RateSettings: h.rateSettings,
		RunID:        testRunID,
		NodeID:       testNodeID,
		ToolName:     tool,
		Args:         json.RawMessage(`{}`),
	}
}

func TestM10PrepareBeforeApproval(t *testing.T) {
	registerM10TestTools(t)
	h := newHarness(t)
	injectM10Manifest(h, m10SyntheticManifest("m10_prep_gate", "proxy", "high", true))

	m10PrepGate.set(PrepareResult{}, errors.New("assigned target authorization missing"))
	_, err := h.ex.Execute(h.ctx, m10Request(h, "m10_prep_gate"))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.Contains(t, err.Error(), "assigned target authorization missing")
	require.Equal(t, 1, m10PrepGate.callCount())

	approvals, aerr := h.records.ListApprovalsByRun(h.ctx, testRunID)
	require.NoError(t, aerr)
	require.Empty(t, approvals, "preparer failure must not create an approval")
	invs, ierr := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, ierr)
	require.Empty(t, invs, "preparer failure must not create an invocation")

	m10PrepGate.set(PrepareResult{PreparedFields: map[string]string{"endpoint": "assigned.example"}}, nil)
	are := h.requireApproval(m10Request(h, "m10_prep_gate"))
	require.Equal(t, 2, m10PrepGate.callCount())
	approvals, aerr = h.records.ListApprovalsByRun(h.ctx, testRunID)
	require.NoError(t, aerr)
	require.Len(t, approvals, 1)
	require.Equal(t, are.ApprovalID, approvals[0].ID)
}

func TestPreparedApprovalHash(t *testing.T) {
	registerM10TestTools(t)
	h := newHarness(t)
	injectM10Manifest(h, m10SyntheticManifest("m10_prep_hash", "proxy", "high", true))

	hashFor := func() (*domain.Approval, string) {
		are := h.requireApproval(m10Request(h, "m10_prep_hash"))
		apr, err := h.records.GetApproval(h.ctx, are.ApprovalID)
		require.NoError(t, err)
		require.NotEmpty(t, apr.InvocationHash)
		return apr, apr.InvocationHash
	}

	m10PrepHash.set(PrepareResult{PreparedFields: map[string]string{"endpoint": "a.example"}, Env: map[string]string{"M10_TOK": "secret-value-never-previewed"}}, nil)
	_, hashA := hashFor()

	m10PrepHash.set(PrepareResult{PreparedFields: map[string]string{"endpoint": "b.example"}, Env: map[string]string{"M10_TOK": "secret-value-never-previewed"}}, nil)
	_, hashB := hashFor()
	require.NotEqual(t, hashA, hashB, "prepared fields must bind the approval hash")

	m10PrepHash.set(PrepareResult{PreparedFields: map[string]string{"endpoint": "b.example"}, Env: map[string]string{"M10_OTHER": "x"}}, nil)
	_, hashC := hashFor()
	require.NotEqual(t, hashB, hashC, "prepared env keys must bind the approval hash")

	m10PrepHash.set(PrepareResult{
		PreparedFields: map[string]string{"endpoint": "b.example"},
		Targets:        []PreparedTarget{{Host: "assigned.example", Port: 443, Protocol: "tcp"}},
		CollectFiles:   []string{"/work/out/result.json"},
		Env:            map[string]string{"M10_OTHER": "super-secret-value"},
	}, nil)
	aprD, hashD := hashFor()
	require.NotEqual(t, hashC, hashD)

	approvals, err := h.records.ListApprovalsByRun(h.ctx, testRunID)
	require.NoError(t, err)
	require.NotEmpty(t, approvals)
	for _, apr := range approvals {
		require.NotContains(t, apr.ProposedActionJSON, "super-secret-value")
		require.NotContains(t, apr.ProposedActionJSON, "secret-value-never-previewed")
	}
	require.Contains(t, aprD.ProposedActionJSON, `"prepared"`)
	require.Contains(t, aprD.ProposedActionJSON, `"env_keys":["M10_OTHER"]`)
	require.Contains(t, aprD.ProposedActionJSON, `"assigned.example"`)
	require.Contains(t, aprD.ProposedActionJSON, `/work/out/result.json`)
}

func TestPrepareEnvCollectMerge(t *testing.T) {
	// Unit merge rules: conflicts fail closed.
	prep := &runPreparation{collectFiles: []string{"/work/out/a"}, readOnlyFiles: map[string][]byte{"/work/input/x": []byte("x")}, credentialFiles: map[string][]byte{"/work/.rt/cred": []byte("c")}}
	require.Error(t, mergePreparedIntoRun(prep, PrepareResult{CollectFiles: []string{"/work/out/a"}}))
	require.Error(t, mergePreparedIntoRun(prep, PrepareResult{ReadOnlyFiles: map[string][]byte{"/work/input/x": []byte("other")}}))
	require.Error(t, mergePreparedIntoRun(prep, PrepareResult{CredentialFiles: map[string][]byte{"/work/.rt/cred": []byte("other")}}))
	require.NoError(t, mergePreparedIntoRun(prep, PrepareResult{
		CollectFiles:    []string{"/work/out/b"},
		ReadOnlyFiles:   map[string][]byte{"/work/input/y": []byte("y")},
		CredentialFiles: map[string][]byte{"/work/.rt/cred2": []byte("c2")},
	}))
	require.Equal(t, []string{"/work/out/a", "/work/out/b"}, prep.collectFiles)
	require.Equal(t, []byte("y"), prep.readOnlyFiles["/work/input/y"])
	require.Equal(t, []byte("c2"), prep.credentialFiles["/work/.rt/cred2"])

	env := map[string]string{"EXISTING": "1"}
	require.Error(t, mergePreparedEnv(env, map[string]string{"EXISTING": "2"}), "duplicate env key must fail closed")
	require.NoError(t, mergePreparedEnv(env, map[string]string{"M10_FLAG": "1"}))
	require.Equal(t, "1", env["M10_FLAG"])

	// End-to-end merge into the sandbox ToolRunSpec.
	registerM10TestTools(t)
	h := newHarness(t)
	injectM10Manifest(h, m10SyntheticManifest("m10_prep_merge", "offline", "low", false))
	h.sb.runResult = sandbox.ToolRunResult{ContainerID: "cid-m10", ExitCode: 0, Stdout: []byte("ok")}
	m10PrepMerge.set(PrepareResult{
		Env:            map[string]string{"M10_FLAG": "1"},
		CollectFiles:   []string{"/work/out/m10.txt"},
		ReadOnlyFiles:  map[string][]byte{"/work/input/m10.txt": []byte("prep")},
		PreparedFields: map[string]string{"endpoint": "assigned.example"},
	}, nil)
	req := m10Request(h, "m10_prep_merge")
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)
	req.ApprovalID = are.ApprovalID
	req.ApprovalHash = ""
	m10PrepMerge.set(PrepareResult{
		Env:            map[string]string{"M10_FLAG": "1"},
		CollectFiles:   []string{"/work/out/m10.txt"},
		ReadOnlyFiles:  map[string][]byte{"/work/input/m10.txt": []byte("prep")},
		PreparedFields: map[string]string{"endpoint": "assigned.example"},
	}, nil)
	res, err := h.ex.Execute(h.ctx, req)
	require.NoError(t, err)
	require.Equal(t, domain.InvocationDone, res.Invocation.Status)
	specs := h.sb.getRunSpecs()
	require.Len(t, specs, 1)
	require.Equal(t, "1", specs[0].Env["M10_FLAG"])
	require.Contains(t, specs[0].CollectFiles, "/work/out/m10.txt")
	require.Equal(t, []byte("prep"), specs[0].ReadOnlyFiles["/work/input/m10.txt"])
	require.True(t, strings.Contains(string(mustJSON(t, specs[0].Env)), "M10_FLAG"))
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}
