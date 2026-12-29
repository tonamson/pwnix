package cryptotools

import (
	"errors"
	"fmt"
	"sync"

	"pwnix/internal/engine"
)

var (
	registerMu  sync.Mutex
	runtimeMu   sync.RWMutex
	runtimeExec = &Executor{}
)

// Configure installs the runtime dependencies used by the registered crypto
// internal tool handlers. It is safe to call before or after EnsureRegistered.
func Configure(exec *Executor) {
	runtimeMu.Lock()
	defer runtimeMu.Unlock()
	if exec == nil {
		runtimeExec = &Executor{}
		return
	}
	runtimeExec = exec
}

// ConfiguredExecutor returns the currently configured runtime executor.
func ConfiguredExecutor() *Executor {
	runtimeMu.RLock()
	defer runtimeMu.RUnlock()
	if runtimeExec == nil {
		return &Executor{}
	}
	return runtimeExec
}

// Specs returns the six V5 crypto internal tool specs bound to exec.
func Specs(exec *Executor) []engine.InternalToolSpec {
	resolve := func() *Executor { return exec }
	specs := make([]engine.InternalToolSpec, 0, len(ToolNames()))
	for _, name := range ToolNames() {
		specs = append(specs, cryptoToolSpec(name, resolve))
	}
	return specs
}

// RegisterInternalTools configures the runtime executor and ensures the six
// crypto tools are registered. It is the convenient wiring entrypoint for
// cmd/Task 10 orchestration.
func RegisterInternalTools(exec *Executor) error {
	Configure(exec)
	return EnsureRegistered()
}

// EnsureRegistered installs the six V5 crypto internal tools in the shared
// engine registry. It is idempotent and fails closed on a conflicting existing
// tool with the same name.
func EnsureRegistered() error {
	registerMu.Lock()
	defer registerMu.Unlock()
	resolve := func() *Executor { return ConfiguredExecutor() }
	for _, name := range ToolNames() {
		spec := cryptoToolSpec(name, resolve)
		if existing, ok := engine.LookupInternalTool(name); ok {
			if err := sameCryptoToolSpec(existing, spec); err != nil {
				return fmt.Errorf("cryptotools: conflicting tool %q already registered: %w", name, err)
			}
			continue
		}
		if err := engine.RegisterInternalTool(spec); err != nil {
			if _, exists := engine.LookupInternalTool(name); exists {
				continue
			}
			return fmt.Errorf("cryptotools: register %s: %w", name, err)
		}
	}
	return nil
}

func sameCryptoToolSpec(existing, want engine.InternalToolSpec) error {
	if existing.Description != want.Description {
		return errors.New("description differs")
	}
	if len(existing.Roles) != len(want.Roles) {
		return errors.New("roles differ")
	}
	for i := range want.Roles {
		if existing.Roles[i] != want.Roles[i] {
			return errors.New("roles differ")
		}
	}
	return nil
}
