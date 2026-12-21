package engine

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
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

func TestExperimentKindRegistryCoexists(t *testing.T) {
	d := NewExperimentNodeDispatcher()
	var mu sync.Mutex
	var calls []string
	kinds := []string{"atomic", "differential", "oast", "replica", "generic"}
	for _, kind := range kinds {
		k := kind
		require.NoError(t, d.Register(k, ExperimentNodeHandlerFunc(func(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
			mu.Lock()
			calls = append(calls, k)
			mu.Unlock()
			return nil
		})))
	}
	// Duplicate registration fails closed.
	require.Error(t, d.Register("atomic", ExperimentNodeHandlerFunc(func(context.Context, *domain.Run, *domain.Node, string) error { return nil })))
	run := &domain.Run{ID: "run-1", EngagementID: "eng-1"}
	node := &domain.Node{ID: "node-1", Type: domain.NodeExperiment}
	var wg sync.WaitGroup
	errs := make(chan error, 4*len(kinds))
	for i := 0; i < 4; i++ {
		for _, kind := range kinds {
			wg.Add(1)
			go func(kind string) {
				defer wg.Done()
				errs <- d.Dispatch(context.Background(), kind, run, node, `{"kind":"`+kind+`"}`)
			}(kind)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Len(t, calls, 4*len(kinds))
	err := d.Dispatch(context.Background(), "unknown", run, node, `{"kind":"unknown"}`)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown experiment kind")
}

func TestEngineRegisterExperimentKind(t *testing.T) {
	h := newHarness(t)
	called := false
	err := h.eng.RegisterExperimentKind("atomic", ExperimentNodeHandlerFunc(func(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
		called = true
		return nil
	}))
	require.NoError(t, err)
	require.NotNil(t, h.eng.ExperimentKinds)
	require.NoError(t, h.eng.ExperimentKinds.Dispatch(context.Background(), "atomic", &domain.Run{ID: "r"}, &domain.Node{ID: "n"}, `{"kind":"atomic"}`))
	require.True(t, called)
	require.Error(t, h.eng.RegisterExperimentKind("atomic", ExperimentNodeHandlerFunc(func(context.Context, *domain.Run, *domain.Node, string) error { return nil })))
	var nilEng *Engine
	require.Error(t, nilEng.RegisterExperimentKind("atomic", ExperimentNodeHandlerFunc(func(context.Context, *domain.Run, *domain.Node, string) error { return nil })))
}

func TestEngineRegisterExperimentKindConcurrentInitialization(t *testing.T) {
	h := newHarness(t)
	h.eng.ExperimentKinds = nil
	kinds := []string{"atomic", "differential", "oast", "replica", "generic"}
	const perKind = 8
	var wg sync.WaitGroup
	type result struct {
		kind string
		err  error
	}
	results := make(chan result, perKind*len(kinds))
	for i := 0; i < perKind; i++ {
		for _, kind := range kinds {
			k := kind
			wg.Add(1)
			go func() {
				defer wg.Done()
				results <- result{kind: k, err: h.eng.RegisterExperimentKind(k, ExperimentNodeHandlerFunc(func(context.Context, *domain.Run, *domain.Node, string) error { return nil }))}
			}()
		}
	}
	wg.Wait()
	close(results)
	okCount := map[string]int{}
	for res := range results {
		if res.err == nil {
			okCount[res.kind]++
		} else {
			require.Contains(t, res.err.Error(), "duplicate")
		}
	}
	for _, kind := range kinds {
		require.Equal(t, 1, okCount[kind], "exactly one concurrent registration for %s must succeed", kind)
	}
	require.NotNil(t, h.eng.ExperimentKinds)
	for _, kind := range kinds {
		require.NoError(t, h.eng.ExperimentKinds.Dispatch(context.Background(), kind, &domain.Run{ID: "r"}, &domain.Node{ID: "n"}, `{"kind":"`+kind+`"}`))
	}
}
