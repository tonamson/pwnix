package toolcatalog

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cloudtools"
)

func TestCloudManifestUnifiedActionClassesAndStrictSchemas(t *testing.T) {
	for _, name := range []string{"prowler_scan", "scoutsuite_scan", "pacu_action", "stratus_run", "cloud_enum_scan"} {
		m, ok := Get(name)
		require.True(t, ok, name)
		require.NoError(t, Validate(m), name)
		require.NotNil(t, m.ActionClasses, name)
		require.Equal(t, "cloud", m.Pack, name)
		require.NotEmpty(t, m.License, name)
		require.NotEmpty(t, m.LicenseNote, name)
		require.NotNil(t, m.SandboxLimits, name)
		top := m7CloudSchemaTop(t, m)
		require.Equal(t, false, top["additionalProperties"], name)
		// No legacy cloud reference field variants are accepted.
		props := m7CloudSchemaProperties(t, m)
		for _, forbidden := range []string{"cloud_ref", "cloud_credential_ref", "cloud_credentials_ref", "legacy_cloud_account_id"} {
			_, exists := props[forbidden]
			require.False(t, exists, "%s must not accept legacy cloud field %q", name, forbidden)
		}
	}

	// Prowler/ScoutSuite/cloud_enum resolve cloud_read; Stratus cloud_write.
	for _, name := range []string{"prowler_scan", "scoutsuite_scan", "cloud_enum_scan"} {
		m, _ := Get(name)
		args := map[string]any{"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123"}
		if name == "cloud_enum_scan" {
			args = map[string]any{"keyword": "acme-corp"}
		}
		pol, err := ActionPolicyForManifest(m, args)
		require.NoError(t, err)
		require.Equal(t, "cloud_read", pol.ApprovalClass, name)
	}
	stratus, _ := Get("stratus_run")
	pol, err := ActionPolicyForManifest(stratus, map[string]any{
		"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123",
		"technique_id": cloudtools.StratusTechniqueIDs()[0],
	})
	require.NoError(t, err)
	require.Equal(t, "cloud_write", pol.ApprovalClass)
	require.True(t, pol.LabOnly)
	require.Equal(t, "lab-cloud", pol.LabProfile)
	require.Equal(t, "high", pol.Risk)

	require.Equal(t, "cloud_lab", pol.NetworkMode)
	pacu, _ := Get("pacu_action")
	for _, action := range cloudtools.PacuReadActions() {
		pol, err := ActionPolicyForManifest(pacu, map[string]any{
			"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123", "action": action,
		})
		require.NoError(t, err)
		require.Equal(t, "cloud_read", pol.ApprovalClass, action)
		require.False(t, pol.LabOnly, "pacu read actions are not lab-only per spec: %s", action)
		require.Empty(t, pol.LabProfile, action)
		require.Equal(t, "cloud", pol.NetworkMode, action)
	}
	for _, action := range cloudtools.PacuMutatingActions() {
		pol, err := ActionPolicyForManifest(pacu, map[string]any{
			"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123", "action": action,
		})
		require.NoError(t, err)
		require.Equal(t, "cloud_write", pol.ApprovalClass, action)
		require.Equal(t, "high", pol.Risk, action)
		require.True(t, pol.RequiresApproval, action)
		require.True(t, pol.LabOnly, action)
		require.Equal(t, "lab-cloud", pol.LabProfile, action)
		require.Equal(t, "cloud_lab", pol.NetworkMode, action)
	}
}

func TestCloudManifestStratusCleanupFlagStrict(t *testing.T) {
	stratus, _ := Get("stratus_run")
	ctx := m7CloudBuildContext()
	base := map[string]any{
		"cloud_account_id": "acct_abc123", "credential_ref": "cred_abc123",
		"technique_id": cloudtools.StratusTechniqueIDs()[0],
	}
	raw, err := json.Marshal(base)
	require.NoError(t, err)
	argv, err := stratus.BuildArgs(raw, ctx)
	require.NoError(t, err)
	require.Contains(t, argv, "--cleanup")

	withTrue := map[string]any{}
	for k, v := range base {
		withTrue[k] = v
	}
	withTrue["cleanup"] = true
	raw, _ = json.Marshal(withTrue)
	_, err = stratus.BuildArgs(raw, ctx)
	require.NoError(t, err)
	withFalse := map[string]any{}
	for k, v := range base {
		withFalse[k] = v
	}
	withFalse["cleanup"] = false
	raw, _ = json.Marshal(withFalse)
	_, err = stratus.BuildArgs(raw, ctx)
	require.Error(t, err)
}
