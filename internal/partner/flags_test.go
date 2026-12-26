package partner

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/anon"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
)

func TestFlagCaptureExemptionAndManifest(t *testing.T) {
	env := newPartnerEnv(t)
	_, err := env.svc.Configure(env.ctx, validConfigure(env))
	require.NoError(t, err)
	op := domain.PartnerOperation{
		ID: "op-flag", EngagementID: env.engID, RunID: "run-1", NodeID: "node-1",
		Kind: "collection", Plane: "tor", Status: "running", CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, op))

	vaultDir := t.TempDir()
	arts := &artifacts.Store{Records: env.st, Dir: t.TempDir(), Now: func() time.Time { return env.now }}
	exempt := anon.NewExemptionRegistry()
	flags := &FlagService{
		Store: env.st, Evidence: &EvidenceVault{Sealer: env.sealer, Dir: vaultDir, Now: func() time.Time { return env.now }},
		Artifacts: arts, Exempt: exempt, Now: func() time.Time { return env.now },
	}
	raw := []byte("secret config flag{ABC123} token=xyz")
	ref, err := flags.CaptureRaw(env.ctx, domain.RawCaptureRequest{
		EngagementID: env.engID, RunID: "run-1", NodeID: "node-1", SessionID: "sess-1",
		RemotePath: "/home/user/flag.txt", MaxBytes: 1024, Purpose: "evidence", Data: raw,
	})
	require.NoError(t, err)
	require.NotEmpty(t, ref.FlagID)
	require.NotEmpty(t, ref.ArtifactID)
	require.Equal(t, int64(len(raw)), ref.Size)

	rows, err := env.st.ListPartnerFlagsByOperation(env.ctx, op.ID)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "ctf_flag", rows[0].Format)
	require.Equal(t, "flag{ABC123}", rows[0].RawValue)
	require.NotEmpty(t, rows[0].CollectionID)
	collections, err := env.st.ListPartnerCollectionsByOperation(env.ctx, op.ID)
	require.NoError(t, err)
	require.Len(t, collections, 1)
	require.Equal(t, rows[0].CollectionID, collections[0].ID)

	// Exemption protects the raw flag from base redaction.
	out := exempt.RedactExcept("flag{ABC123} bridge=secret", func(s string) string { return s })
	require.Contains(t, out, "flag{ABC123}")

	// Fresh registry can reload exemptions from store.
	fresh := anon.NewExemptionRegistry()
	flags.Exempt = fresh
	require.NoError(t, flags.LoadExemptions(env.ctx))
	require.Contains(t, fresh.RedactExcept("flag{ABC123}", nil), "flag{ABC123}")

	manifest, artID, err := flags.BuildManifest(env.ctx, op.ID)
	require.NoError(t, err)
	require.Equal(t, 1, manifest.EntryCount)
	require.NotEmpty(t, manifest.ManifestSHA256)
	require.NotEmpty(t, artID)
	require.Equal(t, "flag{ABC123}", manifest.Entries[0].RawValue)

	// Ops with no active operation or empty exemption registry fail closed.
	_, err = flags.CaptureRaw(env.ctx, domain.RawCaptureRequest{
		EngagementID: env.engID, RunID: "other-run", NodeID: "node-9", RemotePath: "/x", Data: []byte("flag{x}"),
	})
	require.ErrorIs(t, err, ErrPartnerOperationRequired)
	noExempt := *flags
	noExempt.Exempt = nil
	_, err = noExempt.CaptureRaw(env.ctx, domain.RawCaptureRequest{EngagementID: env.engID, OperationID: op.ID, RemotePath: "/x", Data: []byte("flag{x}")})
	require.ErrorIs(t, err, ErrExemptionRegistryRequired)

	// Custody append/verify.
	coll := &CollectionService{Store: env.st, Now: func() time.Time { return env.now }}
	first, err := coll.UpdateCustody(env.ctx, collections[0].ID, domain.PartnerCustodyOperator, domain.CustodyEntry{State: domain.PartnerCustodyOperator, Actor: "operator", At: env.now})
	require.NoError(t, err)
	require.Equal(t, domain.PartnerCustodyOperator, first.CustodyStatus)
	_, err = coll.UpdateCustody(env.ctx, collections[0].ID, domain.PartnerCustodyTransferred, domain.CustodyEntry{State: domain.PartnerCustodyTransferred, Actor: "operator", At: env.now.Add(-time.Minute)})
	require.Error(t, err)
	_ = context.Background
}
