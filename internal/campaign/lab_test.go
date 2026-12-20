package campaign

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func validLabSpec(kind string) LabSpec {
	spec := LabSpec{
		Kind:         kind,
		ServiceName:  "xenforo-web",
		Port:         8080,
		SourcePath:   "src",
		SeedAccounts: []SeedAccount{{Role: "admin", Username: "admin", CredentialRef: "cred-admin"}},
		Notes:        "isolated replay lab",
	}
	if kind == LabKindSourceBuild {
		spec.SourceArtifactID = "art-source-1"
	}
	return spec
}

func TestValidateLabSpec(t *testing.T) {
	for _, kind := range []string{LabKindSourceBuild, LabKindReplicaService, LabKindOwnerManual} {
		require.NoError(t, ValidateLabSpec(validLabSpec(kind)), kind)
	}

	// A seed account may be a regular user and victim browser replay may be required.
	spec := validLabSpec(LabKindReplicaService)
	spec.SeedAccounts = append(spec.SeedAccounts, SeedAccount{Role: "user", Username: "victim", CredentialRef: "cred-user"})
	spec.VictimBrowserRequired = true
	spec.SourcePath = LabSourceRoot + "/app"
	require.NoError(t, ValidateLabSpec(spec))

	// Missing source artifact for source_build fails closed.
	missingSource := validLabSpec(LabKindSourceBuild)
	missingSource.SourceArtifactID = ""
	err := ValidateLabSpec(missingSource)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "source")

	// Unknown kind.
	badKind := validLabSpec(LabKindReplicaService)
	badKind.Kind = "pull_live_image"
	require.Error(t, ValidateLabSpec(badKind))

	// Port bounds.
	for _, port := range []int{0, -1, 65536} {
		badPort := validLabSpec(LabKindReplicaService)
		badPort.Port = port
		err := ValidateLabSpec(badPort)
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "port")
	}
	for _, port := range []int{1, 65535} {
		okPort := validLabSpec(LabKindReplicaService)
		okPort.Port = port
		require.NoError(t, ValidateLabSpec(okPort))
	}

	// Service name bounds/characters.
	for _, name := range []string{"", "bad name", "web/../../etc", strings.Repeat("a", 129)} {
		badService := validLabSpec(LabKindReplicaService)
		badService.ServiceName = name
		require.Error(t, ValidateLabSpec(badService), name)
	}

	// Seed account validation requires role enum, username and credential ref.
	cases := []struct {
		name string
		seed SeedAccount
		want string
	}{
		{"missing role", SeedAccount{Role: "", Username: "u", CredentialRef: "cred-1"}, "role"},
		{"bad role", SeedAccount{Role: "superadmin", Username: "u", CredentialRef: "cred-1"}, "role"},
		{"missing username", SeedAccount{Role: "admin", Username: "", CredentialRef: "cred-1"}, "username"},
		{"missing credential ref", SeedAccount{Role: "admin", Username: "u", CredentialRef: ""}, "credential"},
		{"bad credential ref chars", SeedAccount{Role: "admin", Username: "u", CredentialRef: "cred ref\n"}, "credential"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := validLabSpec(LabKindReplicaService)
			s.SeedAccounts = []SeedAccount{tc.seed}
			err := ValidateLabSpec(s)
			require.Error(t, err)
			require.Contains(t, strings.ToLower(err.Error()), tc.want)
		})
	}
	dup := validLabSpec(LabKindReplicaService)
	dup.SeedAccounts = []SeedAccount{
		{Role: "admin", Username: "same", CredentialRef: "cred-1"},
		{Role: "user", Username: "same", CredentialRef: "cred-2"},
	}
	require.Error(t, ValidateLabSpec(dup))

	// Source path must stay under the allowlisted lab source root.
	for _, badPath := range []string{"/etc/passwd", "../secret", "/work/src/../etc/passwd", "/work/other", "src/../../etc", "a\\b"} {
		s := validLabSpec(LabKindReplicaService)
		s.SourcePath = badPath
		err := ValidateLabSpec(s)
		require.Error(t, err, badPath)
		require.Contains(t, strings.ToLower(err.Error()), "path", badPath)
	}
	for _, okPath := range []string{"", "src", "src/app", LabSourceRoot, LabSourceRoot + "/app"} {
		s := validLabSpec(LabKindReplicaService)
		s.SourcePath = okPath
		require.NoError(t, ValidateLabSpec(s), okPath)
	}

	// Notes are bounded and control characters are rejected.
	longNotes := validLabSpec(LabKindOwnerManual)
	longNotes.Notes = strings.Repeat("a", 4097)
	require.Error(t, ValidateLabSpec(longNotes))
	ctrlNotes := validLabSpec(LabKindOwnerManual)
	ctrlNotes.Notes = "bad\x00notes"
	require.Error(t, ValidateLabSpec(ctrlNotes))
}

func TestParseLabSpecStrictJSON(t *testing.T) {
	spec := validLabSpec(LabKindSourceBuild)
	raw := `{"source_artifact_id":"art-source-1","kind":"source_build","service_name":"xenforo-web","port":8080,"source_path":"src","seed_accounts":[{"role":"admin","username":"admin","credential_ref":"cred-admin"}],"victim_browser_required":false,"notes":"isolated replay lab"}`
	parsed, err := ParseLabSpec(raw)
	require.NoError(t, err)
	require.Equal(t, spec, parsed)

	_, err = ParseLabSpec(`{"kind":"source_build","service_name":"x","port":8080,"source_artifact_id":"a","unknown":true}`)
	require.Error(t, err)
	_, err = ParseLabSpec(`{"kind":"bogus","service_name":"x","port":8080}`)
	require.Error(t, err)
	_, err = ParseLabSpec(`not-json`)
	require.Error(t, err)
}

func TestEffectiveLabSourceMaxBytesDefaultAndEnv(t *testing.T) {
	require.Equal(t, DefaultLabSourceMaxBytes, EffectiveLabSourceMaxBytes(0))
	require.Equal(t, int64(2048), EffectiveLabSourceMaxBytes(2048))

	t.Setenv(EnvLabSourceMaxBytes, "4096")
	require.Equal(t, int64(4096), EffectiveLabSourceMaxBytes(0))
	require.Equal(t, int64(2048), EffectiveLabSourceMaxBytes(2048))

	t.Setenv(EnvLabSourceMaxBytes, "not-a-number")
	require.Equal(t, DefaultLabSourceMaxBytes, EffectiveLabSourceMaxBytes(0))
	t.Setenv(EnvLabSourceMaxBytes, "-1")
	require.Equal(t, DefaultLabSourceMaxBytes, EffectiveLabSourceMaxBytes(0))

	// Limits are clamped to the documented safe maximum (1 GiB).
	require.Equal(t, MaxLabSourceMaxBytes, EffectiveLabSourceMaxBytes(MaxLabSourceMaxBytes+1))
	t.Setenv(EnvLabSourceMaxBytes, "9223372036854775807")
	require.Equal(t, MaxLabSourceMaxBytes, EffectiveLabSourceMaxBytes(0))
}
