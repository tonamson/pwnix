package toolcatalog

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHostAntiForensicsManifestAndArgBuild(t *testing.T) {
	m, ok := Get("host_antiforensics")
	require.True(t, ok, "host_antiforensics manifest missing")

	// Every action class must match the schema enum.
	require.ElementsMatch(t, []string{"inventory", "scrub", "journal", "timestomp", "fixdir", "harden"}, actionEnum(t, m))
	require.Equal(t, "endpoint_access", m.ApprovalClass)
	require.True(t, m.RequiresApproval)
	require.True(t, m.UsesCredentials)

	cases := []struct {
		name string
		args string
		want []string
	}{
		{
			name: "inventory",
			args: `{"credential_ref":"cred_1","action":"inventory","marker":"10.0.0.5"}`,
			want: []string{"--action", "af_inventory", "--marker", "10.0.0.5"},
		},
		{
			name: "scrub with host filter",
			args: `{"credential_ref":"cred_1","action":"scrub","marker":"10.0.0.5","host":"10.0.0.5"}`,
			want: []string{"--action", "af_scrub", "--marker", "10.0.0.5", "--host", "10.0.0.5"},
		},
		{
			name: "journal",
			args: `{"credential_ref":"cred_1","action":"journal","marker":"implant"}`,
			want: []string{"--action", "af_journal", "--marker", "implant"},
		},
		{
			name: "timestomp",
			args: `{"credential_ref":"cred_1","action":"timestomp","path":"/root/.ssh/authorized_keys","ref_path":"/etc/hostname"}`,
			want: []string{"--action", "af_timestomp", "--path", "/root/.ssh/authorized_keys", "--ref", "/etc/hostname"},
		},
		{
			name: "fixdir",
			args: `{"credential_ref":"cred_1","action":"fixdir","path":"/var/www/html/uploads"}`,
			want: []string{"--action", "af_fixdir", "--path", "/var/www/html/uploads"},
		},
		{
			name: "harden",
			args: `{"credential_ref":"cred_1","action":"harden"}`,
			want: []string{"--action", "af_harden"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj, err := m.ValidateArgs([]byte(tc.args))
			require.NoError(t, err)
			argv, err := BuildArgs(m, obj)
			require.NoError(t, err)
			require.Equal(t, m.Binary, argv[0])
			require.Equal(t, []string{"--identity", "/work/creds/id_ed25519", "--known-hosts", "/work/input/known_hosts"},
				argv[3:7])
			got := append([]string{}, argv[1:3]...)
			got = append(got, argv[7:]...)
			require.Equal(t, tc.want, got)
		})
	}

	bad := []struct {
		name string
		args string
	}{
		{"missing marker", `{"credential_ref":"cred_1","action":"inventory"}`},
		{"marker on harden", `{"credential_ref":"cred_1","action":"harden","marker":"x"}`},
		{"timestomp without ref", `{"credential_ref":"cred_1","action":"timestomp","path":"/etc/hostname"}`},
		{"relative path", `{"credential_ref":"cred_1","action":"fixdir","path":"etc/hostname"}`},
		{"shell metachar in marker", `{"credential_ref":"cred_1","action":"inventory","marker":"x;id"}`},
		{"unknown action", `{"credential_ref":"cred_1","action":"delete_all"}`},
	}
	for _, tc := range bad {
		t.Run("reject "+tc.name, func(t *testing.T) {
			obj, err := m.ValidateArgs([]byte(tc.args))
			if err != nil {
				return // schema already rejected it
			}
			_, err = BuildArgs(m, obj)
			require.Error(t, err)
		})
	}
}

func actionEnum(t *testing.T, m Manifest) []string {
	t.Helper()
	info, err := inspectInputSchema(m.InputSchema)
	require.NoError(t, err)
	prop, ok := info.property("action")
	require.True(t, ok)
	raw, ok := prop["enum"].([]any)
	require.True(t, ok)
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		require.True(t, ok)
		out = append(out, s)
	}
	return out
}
