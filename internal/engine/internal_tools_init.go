package engine

import (
	"fmt"
	"sync"
)

var (
	ensureInternalToolsOnce sync.Once
	ensureInternalToolsErr  error
)

// EnsureInternalToolsRegistered registers the built-in shared internal tools
// exactly once (idempotent alongside package init()). It covers the builtin
// intel/kb/attack-corpus tools, U5 research tools, the supervisor run_playbook
// spec and the M8 osint_lookup tool. Engine construction (rtw) and the rtd API
// dependency assembly both call it so /api/v1/tools always lists the complete
// registry with no duplicate registrations.
func EnsureInternalToolsRegistered() error {
	ensureInternalToolsOnce.Do(func() {
		defer func() {
			if r := recover(); r != nil {
				ensureInternalToolsErr = fmt.Errorf("engine: register internal tools failed: %v", r)
			}
		}()
		registerBuiltinInternalTools()
		registerResearchInternalTools()
		registerSupervisorInternalTools()
		registerOsintInternalTool()
		registerM9InternalTools()
		registerM12InternalTools()
		registerPartnerInternalTools()
	})
	return ensureInternalToolsErr
}
