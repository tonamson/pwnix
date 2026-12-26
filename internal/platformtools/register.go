package platformtools

import (
	"sync"

	"pwnix/internal/coveragetools"
	"pwnix/internal/endpointtools"
	"pwnix/internal/identitytools"
	"pwnix/internal/k8stools"
	"pwnix/internal/mobiletoolreg"
)

var (
	registerOnce sync.Once
	registerErr  error
)

// RegisterAll registers every M10 internal tool package exactly once. Calling
// it more than once is a no-op; duplicate tool names fail closed.
func RegisterAll() error {
	registerOnce.Do(func() {
		for _, fn := range []func() error{
			mobiletoolreg.Register,
			identitytools.Register,
			k8stools.Register,
			endpointtools.Register,
			coveragetools.Register,
		} {
			if err := fn(); err != nil {
				registerErr = err
				return
			}
		}
	})
	return registerErr
}
