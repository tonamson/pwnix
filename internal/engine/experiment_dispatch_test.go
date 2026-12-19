package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

type fakeExperimentKind struct {
	name  string
	calls *[]string
	err   error
}

func (f *fakeExperimentKind) ExecuteExperiment(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
	if f.calls != nil {
		*f.calls = append(*f.calls, f.name)
	}
	return f.err
}

func TestExperimentDispatchRegistryAndFailClosed(t *testing.T) {
	d := NewExperimentNodeDispatcher()
	var calls []string
	require.NoError(t, d.Register("atomic", &fakeExperimentKind{name: "atomic", calls: &calls}))
	require.NoError(t, d.Register("generic", &fakeExperimentKind{name: "generic", calls: &calls}))
	require.Error(t, d.Register("atomic", &fakeExperimentKind{name: "dup"}), "duplicate kinds must fail closed")
	require.Error(t, d.Register("", &fakeExperimentKind{name: "empty"}), "empty kinds must fail closed")
	require.Error(t, d.Register("nil-handler", nil))

	run := &domain.Run{ID: "run-1", EngagementID: "eng-1"}
	node := &domain.Node{ID: "node-1", Type: domain.NodeExperiment}
	require.NoError(t, d.Dispatch(context.Background(), "atomic", run, node, `{"kind":"atomic"}`))
	require.NoError(t, d.Dispatch(context.Background(), "generic", run, node, `{"kind":"generic"}`))
	require.Equal(t, []string{"atomic", "generic"}, calls)

	err := d.Dispatch(context.Background(), "unknown", run, node, `{"kind":"unknown"}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown experiment kind")
	require.Error(t, d.Dispatch(context.Background(), "", run, node, `{}`))

	failing := NewExperimentNodeDispatcher()
	require.NoError(t, failing.Register("boom", &fakeExperimentKind{name: "boom", err: errors.New("side effect failed")}))
	require.Error(t, failing.Dispatch(context.Background(), "boom", run, node, `{"kind":"boom"}`))

	var nilDispatcher *ExperimentNodeDispatcher
	require.Error(t, nilDispatcher.Dispatch(context.Background(), "atomic", run, node, `{}`))
	require.Error(t, nilDispatcher.Register("x", &fakeExperimentKind{}))
}

func TestExperimentNodeHandlerDelegatesToDispatcher(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	d := NewExperimentNodeDispatcher()
	dispatched := false
	require.NoError(t, d.Register("differential", ExperimentNodeHandlerFunc(func(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
		dispatched = true
		return nil
	})))
	h.eng.ExperimentKinds = d
	run, err := h.eng.StartRun(h.ctx, testEngagementID, "experiment", domain.OriginAPI, "")
	require.NoError(t, err)
	node := domain.Node{
		ID: "exp-node", RunID: run.ID, Type: domain.NodeExperiment, Status: domain.NodeReady,
		InputJSON: `{"kind":"differential"}`, OutputJSON: "{}", CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, node))
	require.NoError(t, h.eng.executeHandlerNode(h.ctx, run, &node))
	require.True(t, dispatched)
}

func TestExperimentDispatchZeroValueRegistry(t *testing.T) {
	var d ExperimentNodeDispatcher
	called := false
	require.NoError(t, d.Register("zero", ExperimentNodeHandlerFunc(func(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
		called = true
		return nil
	})))
	require.NoError(t, d.Dispatch(context.Background(), "zero", &domain.Run{ID: "r"}, &domain.Node{ID: "n"}, `{"kind":"zero"}`))
	require.True(t, called)
	require.Error(t, d.Register("zero", ExperimentNodeHandlerFunc(func(context.Context, *domain.Run, *domain.Node, string) error { return nil })))
}

// ExperimentNodeHandlerFunc adapts a function to ExperimentKindHandler.
type ExperimentNodeHandlerFunc func(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error

func (f ExperimentNodeHandlerFunc) ExecuteExperiment(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
	return f(ctx, run, node, inputJSON)
}
