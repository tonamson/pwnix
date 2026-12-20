package toolexec

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/vault"
)

func TestCredentialRequirementsHashOnlyAndPasswordOnly(t *testing.T) {
	err := checkCredentialRequirements(
		CredentialMaterial{User: "alice", Domain: "CORP", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"},
		[]string{"tool", "{{PWNIX_CRED_PASSWORD}}"},
	)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.Equal(t, "password_required_for_hash_only", credentialUnavailableReason(err))

	err = checkCredentialRequirements(
		CredentialMaterial{User: "alice", Domain: "CORP", Password: "Sup3rSecret!"},
		[]string{"tool", "{{PWNIX_CRED_NTHASH}}"},
	)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.Equal(t, "nthash_required_for_password_only", credentialUnavailableReason(err))

	require.NoError(t, checkCredentialRequirements(
		CredentialMaterial{User: "alice", Domain: "CORP", NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"},
		[]string{"tool", "{{PWNIX_CRED_NTHASH}}"},
	))
	require.NoError(t, checkCredentialRequirements(
		CredentialMaterial{User: "alice", Domain: "CORP", Password: "Sup3rSecret!"},
		[]string{"tool", "{{PWNIX_CRED_PASSWORD}}"},
	))
}

func TestCredentialStagingPathAllowlist(t *testing.T) {
	valid := map[string][]byte{
		"/work/.rt/cred.json": []byte(`{"kind":"password"}`),
		"/work/.rt/ccache":    []byte("ccache"),
		"/work/.rt/keytab":    []byte("keytab"),
		"/work/.rt/cert.pfx":  []byte("pfx"),
	}
	require.NoError(t, validateCredentialStagingFiles(valid))
	cases := map[string]string{
		"/work/creds/cred.json":   "must be under /work/.rt",
		"/work/.rt/passwd":        "not allowlisted",
		"/work/.rt/sub/cred.json": "not allowlisted",
		"/work/.rt/../cred.json":  "path traversal",
		"/work/.rt/ccache/other":  "not allowlisted",
		"/work/.rt/cred.json\x00": "basename is not allowlisted",
	}
	for path, want := range cases {
		err := validateCredentialStagingFiles(map[string][]byte{path: []byte("x")})
		require.Error(t, err, path)
		require.Contains(t, err.Error(), want, path)
		require.ErrorIs(t, err, ErrCredentialUnavailable)
	}
}

func TestCredentialInjectionLayeredRedactor(t *testing.T) {
	second := vault.NewRedactor()
	second.AddSecret("vault-secret")
	chained := chainRedactors(newRunRedactor("run-secret"), second)
	out := chained.RedactString("run-secret vault-secret")
	require.NotContains(t, out, "run-secret")
	require.NotContains(t, out, "vault-secret")
}
