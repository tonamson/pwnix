package ops_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/ops"
)

func (f *opsDrillFixture) integrityOptions() ops.IntegrityOptions {
	return ops.IntegrityOptions{
		Store:        f.st,
		ArtifactsDir: filepath.Join(f.DataDir, "artifacts"),
		DataDir:      f.DataDir,
		Sealer:       f.sealer,
		Now:          f.now,
	}
}

func TestIntegrityVerifiesHealthyFixture(t *testing.T) {
	fx := newOpsFixture(t)
	rep, err := ops.VerifyIntegrity(context.Background(), fx.integrityOptions())
	require.NoError(t, err)
	require.True(t, rep.OK, "healthy fixture must pass: %+v", rep)
	require.True(t, rep.ChainOK)
	require.True(t, rep.ArtifactHashesOK)
	require.True(t, rep.EvidenceDecryptOK)
	require.True(t, rep.SchemaOK)
	require.Equal(t, rep.ExpectedSchema, rep.SchemaVersion)
}

func TestIntegrityDetectsTamperedArtifactAndChain(t *testing.T) {
	ctx := context.Background()
	fx := newOpsFixture(t)

	// Tamper an artifact file: overwrite its content so the sha256 no longer
	// matches the content-addressed name.
	var sha string
	require.NoError(t, fx.st.DB().QueryRowContext(ctx,
		`SELECT sha256 FROM artifacts WHERE sha256 != '' LIMIT 1`).Scan(&sha))
	require.NotEmpty(t, sha)
	artPath := filepath.Join(fx.DataDir, "artifacts", sha)
	require.NoError(t, os.WriteFile(artPath, []byte("tampered-content-sentinel"), 0o600))

	rep, err := ops.VerifyIntegrity(ctx, fx.integrityOptions())
	require.NoError(t, err)
	require.False(t, rep.OK, "tampered artifact must fail")
	require.False(t, rep.ArtifactHashesOK)

	// Tamper an event payload: breaks the hash chain.
	_, err = fx.st.DB().ExecContext(ctx,
		`UPDATE events SET payload_json='{"seq":999}' WHERE rowid=(SELECT MIN(rowid) FROM events)`)
	require.NoError(t, err)

	rep, err = ops.VerifyIntegrity(ctx, fx.integrityOptions())
	require.NoError(t, err)
	require.False(t, rep.ChainOK, "tampered event payload must break the chain")
	require.False(t, rep.OK)
}
