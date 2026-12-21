package labservice

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/labrunner"
	"pwnix/internal/phase3"
)

func TestPhase3DescriptorsStrictInventory(t *testing.T) {
	descs := Phase3Descriptors()
	require.Len(t, descs, 7)
	require.NoError(t, ValidateDescriptors(descs))
	byName := map[string]ServiceDescriptor{}
	for _, d := range descs {
		byName[d.Name] = d
	}
	expect := map[string]struct {
		image, license, approval, network string
		optional                          bool
		privileged                        bool
	}{
		"sliver":    {"pwnix-lab-sliver:local", "GPL-3.0", "c2_listener", "isolated", false, false},
		"caldera":   {"pwnix-lab-caldera:local", "Apache-2.0", "c2_listener", "isolated", false, false},
		"mythic":    {"pwnix-lab-mythic:local", "BSD-3-Clause", "c2_listener", "isolated", true, false},
		"empire":    {"pwnix-lab-empire:local", "BSD-3-Clause", "c2_listener", "isolated", true, false},
		"responder": {"pwnix-lab-tools:local", "GPL-3.0-only", "l2_poisoning", "isolated_l2", false, false},
		"chisel":    {"pwnix-lab-pivot:local", "MIT", "pivot_tunnel", "multi", false, false},
		"ligolo-ng": {"pwnix-lab-pivot:local", "GPL-3.0", "pivot_tunnel", "multi", false, true},
	}
	for name, want := range expect {
		d, ok := byName[name]
		require.True(t, ok, "missing descriptor %s", name)
		require.Equal(t, want.image, d.Image)
		require.Equal(t, want.license, d.License)
		require.Equal(t, want.approval, d.ApprovalClass)
		require.Equal(t, want.network, d.NetworkProfile)
		require.Equal(t, want.optional, d.Optional)
		require.Equal(t, want.privileged, d.RequiresPrivilegedNetwork)
		require.Equal(t, PackPhase3, d.Pack)
		require.True(t, d.LabOnly, "all Phase3 descriptors must be lab_only")
		require.False(t, d.ProductionAllowable)
		require.Equal(t, domain.LabProfileIsolated, d.LabProfile)
		require.NotEmpty(t, d.AllowedActions)
		require.NotEmpty(t, d.Title)
		require.NotEmpty(t, d.Version)
		require.Greater(t, d.MaxInstancesPerEngagement, 0)
	}
	resp := byName["responder"]
	require.ElementsMatch(t, []string{labrunner.CapabilityNetRaw, labrunner.CapabilityNetAdmin}, resp.Capabilities)
	// Skipped/unverified descriptors carry exact unavailable reasons and
	// versions aligned with skip metadata (no stale verified-looking values).
	require.Empty(t, resp.UnavailableReason, "Responder wrapper is implemented in pwnix-lab-tools")
	require.Equal(t, "3.2.2.0", resp.Version)
	require.Equal(t, phase3.CalderaUnavailableReason, byName["caldera"].UnavailableReason)
	require.Equal(t, phase3.MythicUnavailableReason, byName["mythic"].UnavailableReason)
	require.Equal(t, "3.4", byName["mythic"].Version)
	require.Equal(t, phase3.EmpireUnavailableReason, byName["empire"].UnavailableReason)
	require.Equal(t, "7.1.0", byName["empire"].Version)
	for name, d := range byName {
		switch name {
		case "sliver", "chisel", "ligolo-ng", "responder":
			require.Empty(t, d.UnavailableReason, "%s verified descriptor must be available", name)
		}
		for _, a := range d.AllowedActions {
			require.True(t, a.RequiresApproval, "%s/%s must require approval", name, a.Name)
			require.NotEmpty(t, a.Risk)
			require.NotEmpty(t, a.InputSchema)
			require.True(t, AllowedRisks[a.Risk])
		}
	}

	// Defensive copy: mutating returned descriptors does not alter registry.
	descs[0].Name = "mutated"
	descs[0].AllowedActions[0].Name = "mutated"
	orig, ok := LookupDescriptor("sliver")
	require.True(t, ok)
	require.Equal(t, "sliver", orig.Name)
	require.Equal(t, "start_listener", orig.AllowedActions[0].Name)

	refs := DescriptorImageRefs()
	require.Equal(t, []string{
		"pwnix-lab-caldera:local", "pwnix-lab-empire:local", "pwnix-lab-mythic:local",
		"pwnix-lab-pivot:local", "pwnix-lab-sliver:local", "pwnix-lab-tools:local",
	}, refs)
}

func TestDescriptorValidationRejectsInvalidContracts(t *testing.T) {
	base, ok := LookupDescriptor("responder")
	require.True(t, ok)
	valid := Phase3Descriptors()

	require.Error(t, ValidateDescriptors(nil))
	dup := append(Phase3Descriptors(), base)
	require.ErrorContains(t, ValidateDescriptors(dup), "duplicate descriptor")

	mutations := []struct {
		name   string
		mutate func(*ServiceDescriptor)
	}{
		{"bad name", func(d *ServiceDescriptor) { d.Name = "Bad Name" }},
		{"empty title", func(d *ServiceDescriptor) { d.Title = "" }},
		{"bad pack", func(d *ServiceDescriptor) { d.Pack = "phase2" }},
		{"remote image", func(d *ServiceDescriptor) { d.Image = "docker.io/pwnix-lab-tools:local" }},
		{"missing version", func(d *ServiceDescriptor) { d.Version = "" }},
		{"unverified license", func(d *ServiceDescriptor) { d.License = "Proprietary" }},
		{"bad lab profile", func(d *ServiceDescriptor) { d.LabProfile = "lab-home" }},
		{"not lab only", func(d *ServiceDescriptor) { d.LabOnly = false }},
		{"production allowable", func(d *ServiceDescriptor) { d.ProductionAllowable = true }},
		{"bad approval class", func(d *ServiceDescriptor) { d.ApprovalClass = "auto" }},
		{"bad network profile", func(d *ServiceDescriptor) { d.NetworkProfile = "host" }},
		{"bad capability", func(d *ServiceDescriptor) { d.Capabilities = []string{"SYS_ADMIN"} }},
		{"duplicate capability", func(d *ServiceDescriptor) { d.Capabilities = []string{"NET_RAW", "NET_RAW"} }},
		{"l2 missing caps", func(d *ServiceDescriptor) { d.Capabilities = nil }},
		{"memory too low", func(d *ServiceDescriptor) { d.ResourceLimits.MemoryBytes = 64*1024*1024 - 1 }},
		{"memory too high", func(d *ServiceDescriptor) { d.ResourceLimits.MemoryBytes = 4*1024*1024*1024 + 1 }},
		{"cpu low", func(d *ServiceDescriptor) { d.ResourceLimits.NanoCPUs = 0.01 }},
		{"cpu high", func(d *ServiceDescriptor) { d.ResourceLimits.NanoCPUs = 3 }},
		{"pids low", func(d *ServiceDescriptor) { d.ResourceLimits.PidsLimit = 31 }},
		{"pids high", func(d *ServiceDescriptor) { d.ResourceLimits.PidsLimit = 2049 }},
		{"ttl low", func(d *ServiceDescriptor) { d.ResourceLimits.TTL = 59 * time.Second }},
		{"ttl high", func(d *ServiceDescriptor) { d.ResourceLimits.TTL = 7201 * time.Second }},
		{"timeout low", func(d *ServiceDescriptor) { d.ResourceLimits.Timeout = 500 * time.Millisecond }},
		{"timeout high", func(d *ServiceDescriptor) { d.ResourceLimits.Timeout = 3601 * time.Second }},
		{"max instances low", func(d *ServiceDescriptor) { d.MaxInstancesPerEngagement = 0 }},
		{"max instances high", func(d *ServiceDescriptor) { d.MaxInstancesPerEngagement = 17 }},
		{"no actions", func(d *ServiceDescriptor) { d.AllowedActions = nil }},
		{"bad action name", func(d *ServiceDescriptor) { d.AllowedActions[0].Name = "Bad Action" }},
		{"duplicate action", func(d *ServiceDescriptor) { d.AllowedActions[1].Name = d.AllowedActions[0].Name }},
		{"bad risk", func(d *ServiceDescriptor) { d.AllowedActions[0].Risk = "urgent" }},
		{"no approval", func(d *ServiceDescriptor) { d.AllowedActions[0].RequiresApproval = false }},
		{"schema open", func(d *ServiceDescriptor) {
			d.AllowedActions[0].InputSchema = json.RawMessage(`{"type":"object","additionalProperties":true,"properties":{}}`)
		}},
		{"schema non-object", func(d *ServiceDescriptor) { d.AllowedActions[0].InputSchema = json.RawMessage(`{"type":"string"}`) }},
		{"schema invalid", func(d *ServiceDescriptor) {
			d.AllowedActions[0].InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"x":{"type":"bogus"}}}`)
		}},
		{"schema trailing", func(d *ServiceDescriptor) {
			d.AllowedActions[0].InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}} {}`)
		}},
		{"bad cleanup spec", func(d *ServiceDescriptor) { d.CleanupSpec = json.RawMessage(`{"unknown":true}`) }},
		{"empty cleanup spec", func(d *ServiceDescriptor) { d.CleanupSpec = nil }},
		{"unavailable reason too long", func(d *ServiceDescriptor) { d.UnavailableReason = strings.Repeat("x", 1025) }},
		{"unavailable reason control", func(d *ServiceDescriptor) { d.UnavailableReason = "bad\nreason" }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			d := base
			d.AllowedActions = append([]ActionSpec(nil), base.AllowedActions...)
			d.Capabilities = append([]string(nil), base.Capabilities...)
			tc.mutate(&d)
			require.Error(t, ValidateDescriptor(d))
		})
	}
	require.NoError(t, ValidateDescriptor(base))
	require.NoError(t, ValidateDescriptors(valid))
}

func TestActionSchemasStrictValidation(t *testing.T) {
	sliver, ok := LookupDescriptor("sliver")
	require.True(t, ok)
	action, ok := sliver.LookupAction("start_listener")
	require.True(t, ok)
	require.NoError(t, domain.ValidateActionInputJSON(action.InputSchema, []byte(`{"protocol":"tcp","port":4444}`)))
	require.Error(t, domain.ValidateActionInputJSON(action.InputSchema, []byte(`{"protocol":"tcp","port":80}`)))
	require.Error(t, domain.ValidateActionInputJSON(action.InputSchema, []byte(`{"protocol":"tcp","port":4444,"extra":true}`)))
	require.Error(t, domain.ValidateActionInputJSON(action.InputSchema, []byte(`{"protocol":"udp","port":4444}`)))
	require.Error(t, domain.ValidateActionInputJSON(action.InputSchema, []byte(`{"protocol":"tcp"}`)))

	_, ok = sliver.LookupAction("not_allowed")
	require.False(t, ok)

	chisel, ok := LookupDescriptor("chisel")
	require.True(t, ok)
	tunnel, ok := chisel.LookupAction("start_tunnel")
	require.True(t, ok)
	require.NoError(t, domain.ValidateActionInputJSON(tunnel.InputSchema, []byte(`{"remote":"10.0.0.5:445"}`)))
	require.Error(t, domain.ValidateActionInputJSON(tunnel.InputSchema, []byte(`{"remote":"../etc/passwd"}`)))
	require.Error(t, domain.ValidateActionInputJSON(tunnel.InputSchema, []byte(`{"remote":"10.0.0.5:445","listen_port":22}`)))
	require.Error(t, domain.ValidateActionInputJSON(tunnel.InputSchema, []byte(`{"remote":"10.0.0.5:445\n"}`)))

	for _, d := range Phase3Descriptors() {
		for _, a := range d.AllowedActions {
			require.NoError(t, ValidateActionSchema(a.InputSchema), "%s/%s", d.Name, a.Name)
		}
	}
}
