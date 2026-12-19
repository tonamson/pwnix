package credinject

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
	"rtresearch/internal/vault"
)

const (
	credTestEngagement = "eng-cred-test"
	credTestOther      = "eng-cred-other"
	credTestPassword   = "Sup3rSecret!"
)

type injectorFixture struct {
	ctx    context.Context
	st     *store.Store
	dbPath string
	sealer *secrets.Sealer
	vault  *vault.Service
	inj    *Injector
	now    time.Time
}

func newInjectorFixture(t *testing.T) *injectorFixture {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	for _, id := range []string{credTestEngagement, credTestOther} {
		require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
			ID: id, Name: id, Status: domain.EngagementActive,
			ValidFrom: now.Add(-24 * time.Hour), ValidTo: now.Add(24 * time.Hour),
			CreatedAt: now, UpdatedAt: now,
		}))
	}
	svc := &vault.Service{Store: st, Sealer: sealer, Now: func() time.Time { return now }, Redactor: vault.NewRedactor()}
	return &injectorFixture{
		ctx: ctx, st: st, dbPath: dbPath, sealer: sealer, vault: svc, now: now,
		inj: &Injector{Store: st, Vault: svc, Now: func() time.Time { return now }},
	}
}

func (f *injectorFixture) addCredential(t *testing.T, id, engagement string, kind domain.CredentialKind, secret []byte, opts ...func(*vault.AddCredentialInput)) *domain.Credential {
	t.Helper()
	in := vault.AddCredentialInput{
		ID: id, EngagementID: engagement, Kind: kind, Principal: "alice", Domain: "CORP", Secret: secret,
	}
	for _, opt := range opts {
		opt(&in)
	}
	cred, err := f.vault.AddCredential(f.ctx, in)
	require.NoError(t, err)
	return cred
}

func TestCredMaterialMappingAndUnsupportedKinds(t *testing.T) {
	f := newInjectorFixture(t)
	f.addCredential(t, "cred-pw", credTestEngagement, domain.CredentialPassword, []byte(credTestPassword))
	f.addCredential(t, "cred-hash", credTestEngagement, domain.CredentialNTLMHash, []byte("aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"))
	f.addCredential(t, "cred-ccache", credTestEngagement, domain.CredentialCCache, []byte("CCACHE-BYTES"))
	f.addCredential(t, "cred-tgt", credTestEngagement, domain.CredentialKerberosTGT, []byte("TGT-BYTES"))
	f.addCredential(t, "cred-keytab", credTestEngagement, domain.CredentialKeytab, []byte("KEYTAB-BYTES"))
	f.addCredential(t, "cred-cert", credTestEngagement, domain.CredentialCertificate, []byte{0x30, 0x82, 0x00, 0xff})

	cases := []struct {
		ref       string
		password  string
		nthash    string
		file      string
		fileBytes string
	}{
		{ref: "cred-pw", password: credTestPassword},
		{ref: "cred-hash", nthash: "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"},
		{ref: "cred-ccache", file: "ccache", fileBytes: "CCACHE-BYTES"},
		{ref: "cred-tgt", file: "ccache", fileBytes: "TGT-BYTES"},
		{ref: "cred-keytab", file: "keytab", fileBytes: "KEYTAB-BYTES"},
		{ref: "cred-cert", file: "cert.pfx", fileBytes: string([]byte{0x30, 0x82, 0x00, 0xff})},
	}
	for _, tc := range cases {
		t.Run(tc.ref, func(t *testing.T) {
			material, err := f.inj.ResolveCredential(f.ctx, credTestEngagement, tc.ref)
			require.NoError(t, err)
			require.Equal(t, "alice", material.User)
			require.Equal(t, "CORP", material.Domain)
			require.Equal(t, tc.password, material.Password)
			require.Equal(t, tc.nthash, material.NTHash)
			if tc.file != "" {
				require.Equal(t, []byte(tc.fileBytes), material.Files[tc.file])
			}
		})
	}

	f.addCredential(t, "cred-aes", credTestEngagement, domain.CredentialAESKey, []byte("AES-SECRET"))
	f.addCredential(t, "cred-ssh", credTestEngagement, domain.CredentialSSHKey, []byte("SSH-SECRET"))
	f.addCredential(t, "cred-api", credTestEngagement, domain.CredentialAPIToken, []byte("API-SECRET"))
	for _, ref := range []string{"cred-aes", "cred-ssh", "cred-api"} {
		_, err := f.inj.ResolveCredential(f.ctx, credTestEngagement, ref)
		require.Error(t, err)
		require.ErrorIs(t, err, toolexec.ErrCredentialKindUnsupported)
		require.ErrorIs(t, err, toolexec.ErrCredentialUnavailable)
		require.NotContains(t, err.Error(), "SECRET")
	}

	_, err := f.inj.ResolveCredential(f.ctx, credTestOther, "cred-pw")
	require.ErrorIs(t, err, toolexec.ErrCredentialUnavailable)
	require.NotContains(t, err.Error(), credTestPassword)
	_, err = f.inj.ResolveCredential(f.ctx, credTestEngagement, "missing")
	require.ErrorIs(t, err, toolexec.ErrCredentialUnavailable)
}

func TestPrepareCredentialFilesEnvRedactorAndCertPair(t *testing.T) {
	f := newInjectorFixture(t)
	ccacheSecret := []byte("CCACHE-SECRET-\x00-\xff")
	f.addCredential(t, "cred-ccache", credTestEngagement, domain.CredentialCCache, ccacheSecret)
	base := vault.NewRedactor()
	base.AddSecret("base-secret")

	prepared, err := f.inj.Prepare(f.ctx, PrepareInput{
		EngagementID: credTestEngagement, RunID: "run-1", NodeID: "node-1",
		SessionID: "sess-1", InvocationID: "inv-1", Purpose: "kerberos_probe",
		CredentialRef: "cred-ccache", BaseRedactor: base,
	})
	require.NoError(t, err)
	require.Contains(t, prepared.Files, "/work/.rt/cred.json")
	require.Equal(t, ccacheSecret, prepared.Files["/work/.rt/ccache"])
	require.Equal(t, "/work/.rt/ccache", prepared.Env["KRB5CCNAME"])
	require.Equal(t, "ccache", prepared.Env["RT_CRED_KIND"])
	require.Equal(t, "alice", prepared.Env["RT_CRED_USER"])
	require.Equal(t, "CORP", prepared.Env["RT_CRED_DOMAIN"])
	for key, value := range prepared.Env {
		require.NotContains(t, value, credTestPassword)
		require.NotContains(t, value, string(ccacheSecret))
		require.NotEqual(t, "password", key)
	}

	redacted := prepared.Redactor.RedactString("base-secret " + string(ccacheSecret))
	require.NotContains(t, redacted, "base-secret")
	require.NotContains(t, redacted, string(ccacheSecret))
	prepared.Redactor.AddSecret("clone-only")
	require.Equal(t, "clone-only", base.RedactString("clone-only"), "prepared redactor must be a clone")

	// Certificate plus a secondary password credential.
	f.addCredential(t, "cred-cert", credTestEngagement, domain.CredentialCertificate, []byte("PFX-BYTES"))
	f.addCredential(t, "cred-cert-pw", credTestEngagement, domain.CredentialPassword, []byte("CertPass!"))
	certPrepared, err := f.inj.Prepare(f.ctx, PrepareInput{
		EngagementID: credTestEngagement, RunID: "run-2", NodeID: "node-2",
		InvocationID: "inv-2", Purpose: "certipy_probe",
		CredentialRef: "cred-cert", CertPasswordCredentialRef: "cred-cert-pw",
	})
	require.NoError(t, err)
	require.Equal(t, []byte("PFX-BYTES"), certPrepared.Files["/work/.rt/cert.pfx"])
	var credFile map[string]string
	require.NoError(t, json.Unmarshal(certPrepared.Files["/work/.rt/cred.json"], &credFile))
	require.Equal(t, "certificate", credFile["kind"])
	require.Equal(t, "CertPass!", credFile["cert_password"])
	require.NotContains(t, string(certPrepared.Files["/work/.rt/cred.json"]), "PFX-BYTES")
	require.NotContains(t, certPrepared.Redactor.RedactString("x=CertPass!"), "CertPass!")

	f.addCredential(t, "cred-keytab", credTestEngagement, domain.CredentialKeytab, []byte("KEYTAB-BYTES"))
	keyPrepared, err := f.inj.Prepare(f.ctx, PrepareInput{
		EngagementID: credTestEngagement, RunID: "run-3", NodeID: "node-3",
		InvocationID: "inv-3", Purpose: "kerberos_probe", CredentialRef: "cred-keytab",
	})
	require.NoError(t, err)
	require.Equal(t, []byte("KEYTAB-BYTES"), keyPrepared.Files["/work/.rt/keytab"])
	require.Equal(t, "/work/.rt/keytab", keyPrepared.Env["KRB5_KTNAME"])
}

func TestPrepareCredentialFailsClosed(t *testing.T) {
	f := newInjectorFixture(t)
	f.addCredential(t, "cred-pw", credTestEngagement, domain.CredentialPassword, []byte(credTestPassword))
	f.addCredential(t, "cred-other", credTestOther, domain.CredentialPassword, []byte("OtherSecret!"))
	f.addCredential(t, "cred-revoked", credTestEngagement, domain.CredentialPassword, []byte("RevokedSecret!"))
	require.NoError(t, f.vault.Revoke(f.ctx, "cred-revoked"))
	f.addCredential(t, "cred-expired", credTestEngagement, domain.CredentialPassword, []byte("ExpiredSecret!"),
		func(in *vault.AddCredentialInput) { in.ValidUntil = f.now.Add(-time.Minute) })
	f.addCredential(t, "cred-aes", credTestEngagement, domain.CredentialAESKey, []byte("AES-SECRET"))
	f.addCredential(t, "cred-ccache", credTestEngagement, domain.CredentialCCache, []byte("CCACHE-BYTES"))

	cases := []struct {
		name string
		in   PrepareInput
	}{
		{name: "missing", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "missing"}},
		{name: "revoked", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred-revoked"}},
		{name: "expired", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred-expired"}},
		{name: "other engagement", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred-other"}},
		{name: "nul ref", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred\x00pw"}},
		{name: "whitespace ref", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred pw"}},
		{name: "control ref", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred\npw"}},
		{name: "unsupported kind", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred-aes"}},
		{name: "missing key ref", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred-pw", KeyCredentialRef: "missing"}},
		{name: "cross engagement key ref", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred-pw", KeyCredentialRef: "cred-other"}},
		{name: "cert password wrong kind", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred-ccache", CertPasswordCredentialRef: "cred-pw"}},
		{name: "cert password missing", in: PrepareInput{EngagementID: credTestEngagement, CredentialRef: "cred-ccache", CertPasswordCredentialRef: "missing"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.inj.Prepare(f.ctx, tc.in)
			require.Error(t, err)
			require.ErrorIs(t, err, toolexec.ErrCredentialUnavailable)
			for _, secret := range []string{credTestPassword, "OtherSecret!", "RevokedSecret!", "ExpiredSecret!", "AES-SECRET", "CCACHE-BYTES"} {
				require.NotContains(t, err.Error(), secret)
			}
		})
	}

	// A certificate password reference must be a password-kind credential in
	// the same engagement.
	f.addCredential(t, "cred-cert", credTestEngagement, domain.CredentialCertificate, []byte("PFX"))
	f.addCredential(t, "cred-other-pw", credTestOther, domain.CredentialPassword, []byte("OtherCertPass!"))
	_, err := f.inj.Prepare(f.ctx, PrepareInput{
		EngagementID: credTestEngagement, CredentialRef: "cred-cert",
		CertPasswordCredentialRef: "cred-other-pw",
	})
	require.ErrorIs(t, err, toolexec.ErrCredentialUnavailable)
	f.addCredential(t, "cred-cert-ccache", credTestEngagement, domain.CredentialCCache, []byte("not-a-password"))
	_, err = f.inj.Prepare(f.ctx, PrepareInput{
		EngagementID: credTestEngagement, CredentialRef: "cred-cert",
		CertPasswordCredentialRef: "cred-cert-ccache",
	})
	require.ErrorIs(t, err, toolexec.ErrCredentialUnavailable)
}

func TestPrepareCredentialSecretUseU1Columns(t *testing.T) {
	f := newInjectorFixture(t)
	f.addCredential(t, "cred-cert", credTestEngagement, domain.CredentialCertificate, []byte("PFX-BYTES"))
	f.addCredential(t, "cred-pw", credTestEngagement, domain.CredentialPassword, []byte("CertPass!"))

	_, err := f.inj.Prepare(f.ctx, PrepareInput{
		EngagementID: credTestEngagement, RunID: "run-audit", NodeID: "node-audit",
		SessionID: "sess-audit", InvocationID: "inv-audit", Purpose: "certipy_probe",
		CredentialRef: "cred-cert", CertPasswordCredentialRef: "cred-pw",
	})
	require.NoError(t, err)

	for _, credentialID := range []string{"cred-cert", "cred-pw"} {
		uses, err := f.st.ListSecretUses(f.ctx, credentialID)
		require.NoError(t, err)
		require.Len(t, uses, 1)
		use := uses[0]
		require.NotEmpty(t, use.ID)
		require.Equal(t, credTestEngagement, use.EngagementID)
		require.Equal(t, "run-audit", use.RunID)
		require.Equal(t, "node-audit", use.NodeID)
		require.Equal(t, "sess-audit", use.SessionID)
		require.Equal(t, "inv-audit", use.InvocationID)
		require.Equal(t, "tool:certipy_probe", use.Purpose)
		require.Equal(t, f.now, use.UsedAt)
	}

	var columns []string
	rows, err := f.st.DB().QueryContext(f.ctx, `PRAGMA table_info(secret_uses)`)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt any
		require.NoError(t, rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk))
		columns = append(columns, name)
	}
	require.NoError(t, rows.Err())
	require.NotContains(t, columns, "action_id")
}

func TestPrepareCredentialNoSecretUseOnFailure(t *testing.T) {
	f := newInjectorFixture(t)
	f.addCredential(t, "cred-pw", credTestEngagement, domain.CredentialPassword, []byte(credTestPassword))
	_, err := f.inj.Prepare(f.ctx, PrepareInput{
		EngagementID: credTestEngagement, CredentialRef: "cred-pw", KeyCredentialRef: "missing",
	})
	require.ErrorIs(t, err, toolexec.ErrCredentialUnavailable)
	uses, err := f.st.ListSecretUses(f.ctx, "cred-pw")
	require.NoError(t, err)
	require.Empty(t, uses, "failed preparation must not record a partial secret use")
}
