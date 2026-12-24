package ops_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/ops"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

type opsDrillFixture struct {
	DataDir    string
	Passphrase string
	now        time.Time
	st         *store.Store
	captureID  string
	sealer     *secrets.Sealer
}

const opsDrillPassphrase = "drill-passphrase-sentinel-123456"

// newOpsFixture builds a self-contained data directory with a store, master
// key, a sealed provider key, an event-chained row, a content-addressed
// artifact, a U7 encrypted dataset blob and one ATEC target-evidence capture,
// so the drill exercises every verification path.
func newOpsFixture(t *testing.T) *opsDrillFixture {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 10, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	dataDir := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.MkdirAll(dataDir, 0o700))

	masterKey := bytes.Repeat([]byte{0x5a}, 32)
	sealer, err := secrets.New(masterKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "master.key"), masterKey, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "auth.token"), []byte("auth-token-sentinel-0123456789"), 0o600))

	st, err := store.Open(ctx, filepath.Join(dataDir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "Drill Engagement", AuthorizedBy: "tester",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))

	apiKeySealed, err := sealer.Seal([]byte("provider-api-key-sentinel-abc123"))
	require.NoError(t, err)
	require.NoError(t, st.CreateProviderProfile(ctx, domain.ProviderProfile{
		ID: "prov-1", Name: "Drill Provider", Protocol: domain.ProtocolAnthropicMessages,
		BaseURL: "https://api.example.invalid/v1", APIKeyEncrypted: apiKeySealed,
		AuthStyle: domain.AuthXAPIKey, DefaultModel: "m", Models: []string{"m"}, Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}))
	_, err = st.AppendEvent(ctx, domain.Event{
		Ts: now, Kind: "drill_fixture_event", ActorType: "fixture", ActorID: "fixture", PayloadJSON: `{"seq":1}`,
	})
	require.NoError(t, err)

	// U7 encrypted dataset blob.
	blobPlain := []byte("U7 dataset blob plaintext sentinel: do-not-leak")
	blobDir := filepath.Join(dataDir, "blobs", "objects")
	require.NoError(t, os.MkdirAll(blobDir, 0o700))
	sealedBlob, err := sealer.Seal(blobPlain)
	require.NoError(t, err)
	blobSum := sha256.Sum256(blobPlain)
	require.NoError(t, os.WriteFile(filepath.Join(blobDir, hex.EncodeToString(blobSum[:])),
		append([]byte("RTENC1"), sealedBlob...), 0o600))

	// One ATEC target-evidence capture via the real evidence service so the
	// sealed artifact, row hashes and custody are production-shaped.
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dataDir, "artifacts"), Now: nowFn}
	redactor := vault.NewRedactor()
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = artStore
	registry.Sealer = sealer
	registry.Now = nowFn
	svc := &evidence.Service{
		Store: st, Artifacts: artStore, Sealer: sealer, Verify: &verify.Service{Store: st, Now: nowFn},
		Redactor: redactor, Registry: registry, Now: nowFn, NewID: newSeqID(),
	}
	cap, err := svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: "eng-1", Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "app/config.json", Data: []byte("0x" + strings.Repeat("ab", 32)),
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	require.NotEmpty(t, cap.ArtifactID)

	return &opsDrillFixture{DataDir: dataDir, Passphrase: opsDrillPassphrase, now: now, st: st, captureID: cap.ID, sealer: sealer}
}

func newSeqID() func() string {
	n := 0
	return func() string {
		n++
		return "cap_drill_" + string(rune('a'+n%26)) + hex.EncodeToString([]byte{byte(n)})
	}
}

func TestBackupDrillRestoresEvidenceCiphertext(t *testing.T) {
	fx := newOpsFixture(t)
	rep, err := ops.BackupDrill(context.Background(), ops.DrillOptions{
		DataDir: fx.DataDir, WorkDir: t.TempDir(),
		Passphrase: strings.NewReader(fx.Passphrase), IncludeEvidence: true,
	})
	require.NoError(t, err)
	require.True(t, rep.RestoredDB, "report=%+v", rep)
	require.True(t, rep.ChainOK, "report=%+v", rep)
	require.True(t, rep.EvidenceOK, "report=%+v", rep)
	require.True(t, rep.VaultOK, "report=%+v", rep)
	require.True(t, rep.BlobsOK, "report=%+v", rep)
	require.True(t, rep.ArtifactsOK, "report=%+v", rep)
	require.True(t, rep.RetentionSafe, "report=%+v", rep)
	require.True(t, rep.OK, "report=%+v", rep)
	require.NotEmpty(t, rep.ArchiveSHA256)
	require.Len(t, rep.ArchiveSHA256, 64)
	require.Equal(t, int64(1), rep.Counts["target_evidence"])
	require.Greater(t, rep.RPONanos, int64(0))
	require.Greater(t, rep.RTONanos, int64(0))
}

func TestBackupDrillRejectsWeakPassphrase(t *testing.T) {
	fx := newOpsFixture(t)
	// A too-short passphrase must be rejected at archive creation with a hard
	// error and no partial OK report (the self-contained drill creates and
	// restores with one passphrase, so the meaningful negative is a weak one).
	rep, err := ops.BackupDrill(context.Background(), ops.DrillOptions{
		DataDir: fx.DataDir, WorkDir: t.TempDir(),
		Passphrase: strings.NewReader("short"), IncludeEvidence: true,
	})
	require.Error(t, err)
	require.False(t, rep.OK)
	require.False(t, rep.RestoredDB)
}

func TestBackupDrillRequiresPassphrase(t *testing.T) {
	fx := newOpsFixture(t)
	_, err := ops.BackupDrill(context.Background(), ops.DrillOptions{
		DataDir: fx.DataDir, Passphrase: nil,
	})
	require.Error(t, err)
}

func TestDRDrillRecordsLiveSwapLimitation(t *testing.T) {
	fx := newOpsFixture(t)
	rep, err := ops.DRDrill(context.Background(), ops.DrillOptions{
		DataDir: fx.DataDir, WorkDir: t.TempDir(),
		Passphrase: strings.NewReader(fx.Passphrase), IncludeEvidence: true,
	})
	require.NoError(t, err)
	require.Equal(t, "dr", rep.Kind)
	require.True(t, rep.OK, "report=%+v", rep)
	var found bool
	for _, l := range rep.Limitations {
		if strings.Contains(l, "ops-dr.sh") {
			found = true
		}
	}
	require.True(t, found, "DR drill must disclose the live volume-swap limitation: %+v", rep.Limitations)
}
