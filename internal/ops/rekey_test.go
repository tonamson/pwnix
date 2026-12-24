package ops_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/evidence"
	"pwnix/internal/ops"
	"pwnix/internal/secrets"
)

func rekeyOpts(fx *opsDrillFixture, t *testing.T) ops.RekeyOptions {
	return ops.RekeyOptions{
		DataDir:    fx.DataDir,
		OldKeyPath: filepath.Join(fx.DataDir, "master.key"),
		NewKeyPath: filepath.Join(t.TempDir(), "new.key"),
		Confirm:    true,
		Now:        func() time.Time { return fx.now },
	}
}

func providerSealed(t *testing.T, fx *opsDrillFixture) []byte {
	t.Helper()
	var sealed []byte
	require.NoError(t, fx.st.DB().QueryRow(
		`SELECT api_key_encrypted FROM provider_profiles WHERE id='prov-1'`).Scan(&sealed))
	require.NotEmpty(t, sealed)
	return sealed
}

func TestRekeyReencryptsSealedSecretsAndEvidence(t *testing.T) {
	fx := newOpsFixture(t)
	opts := rekeyOpts(fx, t)

	rep, err := ops.Rekey(context.Background(), opts)
	require.NoError(t, err)
	require.True(t, rep.OK)
	require.True(t, rep.OldKeyRetired)
	require.GreaterOrEqual(t, rep.SealedColumns, 1)
	require.GreaterOrEqual(t, rep.Blobs, 1)
	require.GreaterOrEqual(t, rep.Evidence, 1)

	sealedProv := providerSealed(t, fx)

	// Old key must no longer decrypt the re-encrypted provider secret.
	oldSealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	_, err = oldSealer.Open(sealedProv)
	require.Error(t, err, "old key still decrypts after rotation")

	// New (now live) key decrypts the provider secret.
	liveKey, err := os.ReadFile(opts.OldKeyPath)
	require.NoError(t, err)
	require.False(t, bytes.Equal(liveKey, bytes.Repeat([]byte{0x5a}, 32)))
	newSealer, err := secrets.New(liveKey)
	require.NoError(t, err)
	plain, err := newSealer.Open(sealedProv)
	require.NoError(t, err)
	require.Equal(t, "provider-api-key-sentinel-abc123", string(plain))

	// ATEC evidence still opens under the new key via the rebound artifact.
	art := &artifacts.Store{Records: fx.st, Dir: filepath.Join(fx.DataDir, "artifacts"), Now: func() time.Time { return fx.now }}
	svc := &evidence.Service{Store: fx.st, Artifacts: art, Sealer: newSealer, Now: func() time.Time { return fx.now }}
	raw, err := svc.OpenRaw(context.Background(), fx.captureID,
		evidence.Actor{Kind: "report", ID: "rekey-test"}, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, "0x"+strings.Repeat("ab", 32), string(raw))
}

func TestRekeyRollsBackOnUnregisteredSealedColumn(t *testing.T) {
	fx := newOpsFixture(t)
	opts := rekeyOpts(fx, t)

	_, err := fx.st.DB().ExecContext(context.Background(),
		`CREATE TABLE rogue_secrets (id TEXT PRIMARY KEY, token_encrypted BLOB)`)
	require.NoError(t, err)

	_, err = ops.Rekey(context.Background(), opts)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unregistered")

	// Master key untouched; old key still valid, no new key file written.
	liveKey, rerr := os.ReadFile(opts.OldKeyPath)
	require.NoError(t, rerr)
	require.Equal(t, bytes.Repeat([]byte{0x5a}, 32), liveKey)
	_, statErr := os.Stat(opts.NewKeyPath)
	require.True(t, os.IsNotExist(statErr))

	// Provider secret still decrypts with the original key.
	oldSealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	plain, err := oldSealer.Open(providerSealed(t, fx))
	require.NoError(t, err)
	require.Equal(t, "provider-api-key-sentinel-abc123", string(plain))
}

func TestRekeyDryRunCountsWithoutWriting(t *testing.T) {
	fx := newOpsFixture(t)
	rep, err := ops.Rekey(context.Background(), ops.RekeyOptions{
		DataDir:    fx.DataDir,
		OldKeyPath: filepath.Join(fx.DataDir, "master.key"),
		DryRun:     true,
		Now:        func() time.Time { return fx.now },
	})
	require.NoError(t, err)
	require.True(t, rep.OK)
	require.True(t, rep.DryRun)
	require.False(t, rep.OldKeyRetired)
	require.GreaterOrEqual(t, rep.SealedColumns, 1)
	require.GreaterOrEqual(t, rep.Evidence, 1)

	// Still decrypts with the original key: nothing was rotated.
	oldSealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	_, err = oldSealer.Open(providerSealed(t, fx))
	require.NoError(t, err)
}

// TestNoUnregisteredSealedColumns is the contract test: every *_encrypted BLOB
// column in the live schema must be in the rekey registry, so a new sealed
// column cannot be added without a corresponding SealedColumns entry.
func TestNoUnregisteredSealedColumns(t *testing.T) {
	fx := newOpsFixture(t)
	missing, err := ops.ScanUnregisteredSealedColumns(context.Background(), fx.st.DB())
	require.NoError(t, err)
	if len(missing) > 0 {
		names := make([]string, 0, len(missing))
		for _, c := range missing {
			names = append(names, c.Table+"."+c.Column)
		}
		t.Fatalf("unregistered sealed columns (add to sealedColumns): %s", strings.Join(names, ", "))
	}
}
