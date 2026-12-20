package toolcatalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/policy"
)

func TestMITMCaptureManifestSchemaArgBuilderAndNewPackEnforcement(t *testing.T) {
	m, ok := Get("mitm_capture")
	require.True(t, ok)
	require.NoError(t, Validate(m))
	require.Equal(t, policy.PackV4Platform, m.Pack)
	require.Equal(t, "active", m.Class)
	require.Equal(t, "pwnix-mitm:local", m.Image)
	require.Equal(t, "/usr/local/bin/mitmdump", m.Binary)
	require.Equal(t, "mitm-json", m.OutputParser)
	require.Equal(t, "mitm_capture", m.ApprovalClass)
	require.True(t, m.RequiresApproval)
	require.Equal(t, []string{"mitm_proxy"}, m.RequiresCapabilities)
	require.Equal(t, []string{"exploit", "analyst"}, m.AllowedRoles)
	require.Equal(t, "lab_isolated", m.NetworkMode)
	require.Equal(t, "high", m.Risk)
	require.NotNil(t, m.SandboxLimits)
	require.NotEmpty(t, m.License)
	require.NotEmpty(t, m.LicenseNote)
	require.NotContains(t, strings.ToLower(m.Checksum), "latest")

	// New pack v4-platform enforces license/license_note/approval metadata.
	noLicense := cloneManifest(m)
	noLicense.License = ""
	require.ErrorContains(t, Validate(noLicense), "license")
	noNote := cloneManifest(m)
	noNote.LicenseNote = ""
	require.ErrorContains(t, Validate(noNote), "license_note")
	noApproval := cloneManifest(m)
	noApproval.ApprovalClass = ""
	noApproval.ActionClasses = nil
	// action classes may resolve approval_class through schema actions only if
	// manifest approval_class is empty -> resolution fails closed.
	_, err := ActionPolicyForManifest(noApproval, map[string]any{"action": "start", "engagement_id": "eng-1"})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "approval")

	argv, err := m.BuildArgs(json.RawMessage(`{"action":"start","engagement_id":"eng-1","session_id":"mitm-1","target_url":"https://app.example/api"}`))
	require.NoError(t, err)
	require.Equal(t, "/usr/local/bin/mitmdump", argv[0])
	require.Contains(t, argv, "--quiet")
	require.Contains(t, argv, "body_size_limit=32768")
	require.Contains(t, argv, "stream_large_bodies=32768")
	require.Contains(t, argv, "confdir=/work/pwnix-mitm/conf")
	require.Contains(t, argv, "cadir=/work/pwnix-mitm/ca")
	require.Contains(t, argv, "/opt/pwnix/mitm/addon.py")
	require.NotContains(t, strings.Join(argv, " "), "latest")

	validStart := map[string]any{"action": "start", "engagement_id": "eng-1", "target_url": "https://app.example/api"}
	ep, err := ActionPolicyForManifest(m, validStart)
	require.NoError(t, err)
	require.Equal(t, "mitm_capture", ep.ApprovalClass)
	require.Equal(t, "mitm_capture", ep.ActionClass)
	require.True(t, ep.RequiresApproval)
	require.Equal(t, "high", ep.Risk)

	// Invalid action/session/engagement/target URL/userinfo are rejected.
	badArgs := []string{
		`{"action":"shell","engagement_id":"eng-1"}`,
		`{"action":"start","engagement_id":"bad id"}`,
		`{"action":"start","engagement_id":"eng-1","session_id":"../evil"}`,
		`{"action":"start","engagement_id":"eng-1","target_url":"ftp://app.example/x"}`,
		`{"action":"start","engagement_id":"eng-1","target_url":"https://user:pass@app.example/x"}`,
		`{"action":"start","engagement_id":"eng-1","extra":"nope"}`,
	}
	for _, raw := range badArgs {
		_, err := m.BuildArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
}
