package runtime_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/runtime"
)

func TestRuntimeCapabilitiesResponderNetRawAndNetAdminFailClosed(t *testing.T) {
	ctx := context.Background()
	srv, fake := newRuntimeTestDindRecorder(t)
	defer srv.Close()
	rt := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv)}

	// Responder requests both NET_RAW and NET_ADMIN in lab; DindRuntime maps
	// the allowlisted pair to Docker CapAdd with CapDrop ALL and no privileged.
	spec := validRuntimeSessionSpec("eng-responder")
	spec.Environment = domain.EnvironmentLab
	spec.AllowedCapabilities = []string{"NET_RAW", "NET_ADMIN"}
	spec.Capabilities = []string{"NET_RAW", "NET_ADMIN"}
	_, err := rt.Create(ctx, spec)
	require.NoError(t, err)
	reqs := fake.recorded()
	require.Len(t, reqs, 1)
	body := decodeJSONBody(t, reqs[0].Body)
	hc := body["HostConfig"].(map[string]any)
	require.ElementsMatch(t, []any{"NET_RAW", "NET_ADMIN"}, hc["CapAdd"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	_, hasPriv := hc["Privileged"]
	require.False(t, hasPriv)
	_, hasHostNet := hc["HostNetwork"]
	require.False(t, hasHostNet)
	_, hasPorts := hc["PortBindings"]
	require.False(t, hasPorts)

	// Non-lab or non-allowlisted request fails before any Docker call.
	srv2, fake2 := newRuntimeTestDindRecorder(t)
	defer srv2.Close()
	rt2 := &runtime.DindRuntime{Engine: newRuntimeDindEngine(t, srv2)}
	bad := validRuntimeSessionSpec("eng-responder")
	bad.Environment = domain.EnvironmentProduction
	bad.AllowedCapabilities = []string{"NET_RAW", "NET_ADMIN"}
	bad.Capabilities = []string{"NET_RAW", "NET_ADMIN"}
	_, err = rt2.Create(ctx, bad)
	require.Error(t, err)
	require.Empty(t, fake2.recorded())
}
