package l3policy

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestL3PolicyDefaults(t *testing.T) {
	got := Defaults()
	want := RateCaps{
		PacketsPerSecond:     100,
		PacketBurst:          200,
		ConnectionsPerMinute: 60,
		ConnectionBurst:      10,
		MaxConcurrent:        2,
		DNSQueriesPerMinute:  60,
		DNSBurst:             10,
	}
	require.Equal(t, want, got)

	// Defaults returns a value, so mutating it does not affect later calls.
	got.PacketsPerSecond = 1
	require.Equal(t, want, Defaults())
}

func TestL3EffectiveInheritAndOverride(t *testing.T) {
	global := Defaults()

	// Zero override inherits every global cap.
	inherit, err := EffectiveL3Rate(global, RateCaps{})
	require.NoError(t, err)
	require.Equal(t, global, inherit)

	// Partial override changes only the specified fields.
	partial, err := EffectiveL3Rate(global, RateCaps{
		PacketsPerSecond:     40,
		ConnectionsPerMinute: 20,
		DNSQueriesPerMinute:  30,
	})
	require.NoError(t, err)
	require.Equal(t, RateCaps{
		PacketsPerSecond:     40,
		PacketBurst:          200,
		ConnectionsPerMinute: 20,
		ConnectionBurst:      10,
		MaxConcurrent:        2,
		DNSQueriesPerMinute:  30,
		DNSBurst:             10,
	}, partial)

	// Full override lower than global takes the override values.
	lower := RateCaps{50, 80, 30, 5, 1, 30, 5}
	got, err := EffectiveL3Rate(global, lower)
	require.NoError(t, err)
	require.Equal(t, lower, got)
}

func TestL3EffectiveClampsWhenGlobalLowered(t *testing.T) {
	initialGlobal := Defaults()
	// Overrides accepted earlier when they were under the global defaults.
	storedOverride := RateCaps{80, 150, 50, 8, 2, 45, 8}
	got, err := EffectiveL3Rate(initialGlobal, storedOverride)
	require.NoError(t, err)
	require.Equal(t, storedOverride, got)

	// Lowering global defaults later clamps effective values, never widens.
	loweredGlobal := RateCaps{30, 100, 20, 5, 1, 25, 5}
	clamped, err := EffectiveL3Rate(loweredGlobal, storedOverride)
	require.NoError(t, err)
	require.Equal(t, loweredGlobal, clamped)

	// Lowering again keeps clamping to the new global caps.
	lowestGlobal := RateCaps{10, 20, 5, 2, 1, 10, 2}
	clampedAgain, err := EffectiveL3Rate(lowestGlobal, storedOverride)
	require.NoError(t, err)
	require.Equal(t, lowestGlobal, clampedAgain)

	// Overrides above global are clamped rather than rejected by the math.
	widened, err := EffectiveL3Rate(initialGlobal, RateCaps{
		PacketsPerSecond:     500,
		PacketBurst:          1000,
		ConnectionsPerMinute: 500,
		ConnectionBurst:      50,
		MaxConcurrent:        10,
		DNSQueriesPerMinute:  500,
		DNSBurst:             50,
	})
	require.NoError(t, err)
	require.Equal(t, initialGlobal, widened)
}

func TestL3EffectiveDNSZeroDefaults(t *testing.T) {
	// A global zero DNS pair normalizes to the conservative 60 q/min burst 10.
	globalZeroDNS := RateCaps{100, 200, 60, 10, 2, 0, 0}
	got, err := EffectiveL3Rate(globalZeroDNS, RateCaps{})
	require.NoError(t, err)
	require.Equal(t, 60, got.DNSQueriesPerMinute)
	require.Equal(t, 10, got.DNSBurst)

	// A zero override DNS pair inherits the normalized global DNS caps.
	got, err = EffectiveL3Rate(globalZeroDNS, RateCaps{DNSQueriesPerMinute: 0, DNSBurst: 0})
	require.NoError(t, err)
	require.Equal(t, 60, got.DNSQueriesPerMinute)
	require.Equal(t, 10, got.DNSBurst)

	// Positive DNS override is clamped against the normalized global defaults.
	got, err = EffectiveL3Rate(globalZeroDNS, RateCaps{DNSQueriesPerMinute: 30, DNSBurst: 5})
	require.NoError(t, err)
	require.Equal(t, 30, got.DNSQueriesPerMinute)
	require.Equal(t, 5, got.DNSBurst)

	// A zero DNS override field individually inherits its global counterpart.
	customGlobal := RateCaps{100, 200, 60, 10, 2, 100, 20}
	got, err = EffectiveL3Rate(customGlobal, RateCaps{DNSQueriesPerMinute: 0, DNSBurst: 5})
	require.NoError(t, err)
	require.Equal(t, 100, got.DNSQueriesPerMinute)
	require.Equal(t, 5, got.DNSBurst)

	// Half a DNS global pair is invalid.
	_, err = EffectiveL3Rate(RateCaps{100, 200, 60, 10, 2, 60, 0}, RateCaps{})
	require.Error(t, err)
	_, err = EffectiveL3Rate(RateCaps{100, 200, 60, 10, 2, 0, 10}, RateCaps{})
	require.Error(t, err)
}

func TestL3EffectiveValidation(t *testing.T) {
	validGlobal := Defaults()

	invalidGlobals := []RecordedGlobal{
		{"pps zero", RateCaps{0, 200, 60, 10, 2, 60, 10}},
		{"pps negative", RateCaps{-1, 200, 60, 10, 2, 60, 10}},
		{"pps too high", RateCaps{100001, 200, 60, 10, 2, 60, 10}},
		{"packet burst zero", RateCaps{100, 0, 60, 10, 2, 60, 10}},
		{"packet burst too high", RateCaps{100, 100001, 60, 10, 2, 60, 10}},
		{"conns zero", RateCaps{100, 200, 0, 10, 2, 60, 10}},
		{"conns too high", RateCaps{100, 200, 10001, 10, 2, 60, 10}},
		{"conn burst zero", RateCaps{100, 200, 60, 0, 2, 60, 10}},
		{"conn burst too high", RateCaps{100, 200, 60, 10001, 2, 60, 10}},
		{"concurrent zero", RateCaps{100, 200, 60, 10, 0, 60, 10}},
		{"concurrent too high", RateCaps{100, 200, 60, 10, 257, 60, 10}},
		{"dns qpm too high", RateCaps{100, 200, 60, 10, 2, 10001, 10}},
		{"dns burst too high", RateCaps{100, 200, 60, 10, 2, 60, 10001}},
		{"dns partial", RateCaps{100, 200, 60, 10, 2, 60, 0}},
	}
	for _, tc := range invalidGlobals {
		t.Run("global "+tc.name, func(t *testing.T) {
			_, err := EffectiveL3Rate(tc.caps, RateCaps{})
			require.Error(t, err)
		})
	}

	invalidOverrides := []struct {
		name     string
		override RateCaps
	}{
		{"pps negative", RateCaps{PacketsPerSecond: -1}},
		{"pps too high", RateCaps{PacketsPerSecond: 100001}},
		{"packet burst negative", RateCaps{PacketBurst: -1}},
		{"packet burst too high", RateCaps{PacketBurst: 100001}},
		{"conns negative", RateCaps{ConnectionsPerMinute: -1}},
		{"conns too high", RateCaps{ConnectionsPerMinute: 10001}},
		{"conn burst negative", RateCaps{ConnectionBurst: -1}},
		{"conn burst too high", RateCaps{ConnectionBurst: 10001}},
		{"concurrent negative", RateCaps{MaxConcurrent: -1}},
		{"concurrent too high", RateCaps{MaxConcurrent: 257}},
		{"dns qpm negative", RateCaps{DNSQueriesPerMinute: -1}},
		{"dns qpm too high", RateCaps{DNSQueriesPerMinute: 10001}},
		{"dns burst negative", RateCaps{DNSBurst: -1}},
		{"dns burst too high", RateCaps{DNSBurst: 10001}},
	}
	for _, tc := range invalidOverrides {
		t.Run("override "+tc.name, func(t *testing.T) {
			_, err := EffectiveL3Rate(validGlobal, tc.override)
			require.Error(t, err)
		})
	}

	// Maximum bounds are valid for both global and override caps.
	maxCaps := RateCaps{
		PacketsPerSecond:     100000,
		PacketBurst:          100000,
		ConnectionsPerMinute: 10000,
		ConnectionBurst:      10000,
		MaxConcurrent:        256,
		DNSQueriesPerMinute:  10000,
		DNSBurst:             10000,
	}
	got, err := EffectiveL3Rate(maxCaps, maxCaps)
	require.NoError(t, err)
	require.Equal(t, maxCaps, got)
	got, err = EffectiveL3Rate(maxCaps, RateCaps{})
	require.NoError(t, err)
	require.Equal(t, maxCaps, got)

	// Minimum bounds are valid.
	minCaps := RateCaps{1, 1, 1, 1, 1, 1, 1}
	got, err = EffectiveL3Rate(minCaps, minCaps)
	require.NoError(t, err)
	require.Equal(t, minCaps, got)
}

type RecordedGlobal struct {
	name string
	caps RateCaps
}

func TestL3PolicyPackageImportsAreNeutral(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "l3policy.go", nil, parser.ImportsOnly)
	require.NoError(t, err)
	for _, imp := range file.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		require.NotContains(t, path, "internal/domain", "l3policy must not import domain")
		require.NotContains(t, path, "internal/rtnet", "l3policy must not import rtnet")
	}
}
