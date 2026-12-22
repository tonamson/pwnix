package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"pwnix/internal/domain"
)

// ExperimentKindHandler executes one experiment kind (U3 atomic, U5
// differential/oast/replica/generic). Implementations own their side effects;
// the engine owns node status and events.
type ExperimentKindHandler interface {
	ExecuteExperiment(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error
}

// ExperimentNodeDispatcher is the shared, additive experiment-kind registry
// owned by U2 so U3 and U5 can coexist without editing each other's engine
// code. U2 registers no concrete kind.
type ExperimentNodeDispatcher struct {
	mu       sync.RWMutex
	handlers map[string]ExperimentKindHandler
}

// NewExperimentNodeDispatcher builds an empty dispatcher.
func NewExperimentNodeDispatcher() *ExperimentNodeDispatcher {
	return &ExperimentNodeDispatcher{handlers: map[string]ExperimentKindHandler{}}
}

// Register adds a handler. Empty kinds and duplicate registrations fail
// closed; use one registration per kind.
func (d *ExperimentNodeDispatcher) Register(kind string, h ExperimentKindHandler) error {
	if d == nil {
		return errors.New("engine: experiment dispatcher is nil")
	}
	kind = strings.TrimSpace(kind)
	if kind == "" {
		return errors.New("engine: experiment kind is required")
	}
	if len(kind) > 64 || strings.ContainsAny(kind, " \t\r\n") {
		return fmt.Errorf("engine: experiment kind %q is invalid", kind)
	}
	if h == nil {
		return fmt.Errorf("engine: experiment handler for kind %q is nil", kind)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handlers == nil {
		d.handlers = map[string]ExperimentKindHandler{}
	}
	if _, exists := d.handlers[kind]; exists {
		return fmt.Errorf("engine: duplicate experiment kind %q", kind)
	}
	d.handlers[kind] = h
	return nil
}

// RegisterExperimentKind is an alias for Register used by task wiring.
func (d *ExperimentNodeDispatcher) RegisterExperimentKind(kind string, h ExperimentKindHandler) error {
	return d.Register(kind, h)
}

// Has reports whether kind is already registered without mutating state.
func (d *ExperimentNodeDispatcher) Has(kind string) bool {
	if d == nil {
		return false
	}
	kind = strings.TrimSpace(kind)
	if kind == "" {
		return false
	}
	d.mu.RLock()
	_, ok := d.handlers[kind]
	d.mu.RUnlock()
	return ok
}

// ExperimentRegistry is an additive compatibility alias for
// ExperimentNodeDispatcher.
type ExperimentRegistry = ExperimentNodeDispatcher

// Dispatch runs the handler registered for kind. Unknown kinds fail closed.
func (d *ExperimentNodeDispatcher) Dispatch(ctx context.Context, kind string, run *domain.Run, node *domain.Node, inputJSON string) error {
	if d == nil {
		return errors.New("engine: experiment dispatcher is not configured")
	}
	kind = strings.TrimSpace(kind)
	if kind == "" {
		return errors.New("engine: experiment kind is required")
	}
	d.mu.RLock()
	h, ok := d.handlers[kind]
	d.mu.RUnlock()
	if !ok || h == nil {
		return fmt.Errorf("engine: unknown experiment kind %q", kind)
	}
	return h.ExecuteExperiment(ctx, run, node, inputJSON)
}

// RegisterExperimentKind registers one experiment kind on the shared engine
// dispatcher. It creates the dispatcher on first use and fails closed on
// duplicate/invalid registrations.
func (e *Engine) RegisterExperimentKind(kind string, h ExperimentKindHandler) error {
	if e == nil {
		return errors.New("engine: engine is nil")
	}
	e.experimentKindMu.Lock()
	defer e.experimentKindMu.Unlock()
	if e.ExperimentKinds == nil {
		e.ExperimentKinds = NewExperimentNodeDispatcher()
	}
	return e.ExperimentKinds.Register(kind, h)
}
