package partner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/research"
	"pwnix/internal/sandbox"
)

type fakeSandboxRunner struct {
	spec sandbox.ToolRunSpec
	out  sandbox.ToolRunResult
	err  error
}

func (f *fakeSandboxRunner) RunTool(_ context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error) {
	f.spec = spec
	return f.out, f.err
}

func TestPinnedCLISignerOfflineFailClosed(t *testing.T) {
	sb := &fakeSandboxRunner{out: sandbox.ToolRunResult{ExitCode: 0, Stdout: []byte("signed-tx\n")}}
	pins := map[string]string{"signer:local": "sha256:" + strings.Repeat("a", 64)}
	images := map[string]SignerImage{"evm": {ImageRef: "signer:local", Digest: pins["signer:local"], ArgvPrefix: []string{"sign"}, Verified: true}}
	signer := NewPinnedCLISigner(sb, images, pins, func() time.Time { return time.Unix(0, 0) })
	out, err := signer.SignTransfer(context.Background(), "evm", []byte("PRIVATE-KEY"), []string{"--to", "0xabc"})
	require.NoError(t, err)
	require.Equal(t, []byte("signed-tx"), out)
	require.True(t, sb.spec.Offline)
	require.False(t, sb.spec.Gateway)
	require.Empty(t, sb.spec.ProxyURL)
	require.Equal(t, []byte("PRIVATE-KEY"), sb.spec.CredentialFiles["/work/creds/key"])
	for _, a := range sb.spec.Cmd {
		require.NotContains(t, a, "PRIVATE-KEY")
	}
	require.Empty(t, sb.spec.Env)

	// Unverified image and mismatched pin fail closed.
	bad := map[string]SignerImage{"evm": {ImageRef: "signer:local", Digest: pins["signer:local"], Verified: false}}
	_, err = NewPinnedCLISigner(sb, bad, pins, nil).SignTransfer(context.Background(), "evm", []byte("k"), nil)
	require.ErrorIs(t, err, ErrSignerUnavailable)
	_, err = NewPinnedCLISigner(sb, images, map[string]string{"signer:local": "sha256:" + strings.Repeat("b", 64)}, nil).SignTransfer(context.Background(), "evm", []byte("k"), nil)
	require.ErrorIs(t, err, ErrSignerUnavailable)
}

func TestSandboxScannerOfflineAndTorModes(t *testing.T) {
	env := newPartnerEnv(t)
	_, err := env.svc.Configure(env.ctx, validConfigure(env))
	require.NoError(t, err)
	sb := &fakeSandboxRunner{out: sandbox.ToolRunResult{ExitCode: 0, Stdout: []byte("[]")}}
	network := &fakeNetworkEnsurer{info: sandbox.NetworkInfo{Name: "rt-eng-anon", ProxyURL: "http://rtguard:8080"}}
	arts := &artifacts.Store{Records: env.st, Dir: t.TempDir(), Now: func() time.Time { return env.now }}
	digest := "sha256:" + strings.Repeat("a", 64)
	pins := map[string]string{"scanner:local": digest}
	scanner := NewSandboxScanner(sb, network, func(string) string { return "proxy-secret" }, env.torSvc, arts, pins, func() time.Time { return env.now })
	res, err := scanner.Run(env.ctx, ScannerRequest{
		Name: "gitleaks", EngagementID: env.engID, OperationID: "op-1",
		Image: ScannerImage{Name: "gitleaks", ImageRef: "scanner:local", Digest: digest, SupportsOffline: true, EmbeddedDBDigest: digest, Argv: []string{"detect"}},
		Files: []SourceFile{{Path: "a/secret.txt", Data: []byte("flag{x}")}},
		Mode:  ScannerModeOffline,
	})
	require.NoError(t, err)
	require.Equal(t, "available", res.Status.Status)
	require.True(t, sb.spec.Offline)
	require.False(t, sb.spec.Gateway)
	require.Empty(t, sb.spec.ProxyURL)
	require.Zero(t, network.calls)

	// Tor mode ensures engagement network first and forces loopback DNS + proxy.
	res, err = scanner.Run(env.ctx, ScannerRequest{
		Name: "semgrep", EngagementID: env.engID, OperationID: "op-1",
		Image: ScannerImage{Name: "semgrep", ImageRef: "scanner:local", Digest: digest, Argv: []string{"scan"}},
		Mode:  ScannerModeTor,
	})
	require.NoError(t, err)
	require.Equal(t, "available", res.Status.Status)
	require.Equal(t, 1, network.calls)
	require.False(t, sb.spec.Offline)
	require.False(t, sb.spec.Gateway)
	require.Equal(t, "rt-eng-anon", sb.spec.NetworkName)
	require.Equal(t, "http://rtguard:8080", sb.spec.ProxyURL)
	require.Equal(t, []string{"127.0.0.1"}, sb.spec.DNS)
	require.Equal(t, "http://rtguard:8080", sb.spec.Env["HTTP_PROXY"])

	// Unverified/pinned-mismatch image is skipped without running.
	res, err = scanner.Run(env.ctx, ScannerRequest{
		Name: "trivy", EngagementID: env.engID, Image: ScannerImage{ImageRef: "scanner:local", Digest: "sha256:" + strings.Repeat("c", 64)},
		Mode: ScannerModeTor,
	})
	require.NoError(t, err)
	require.Equal(t, "skipped", res.Status.Status)

	// Nil dependency fails closed.
	_, err = (&SandboxScanner{}).Run(env.ctx, ScannerRequest{})
	require.Error(t, err)
}

type fakeIngestStore struct {
	req   research.IngestArchiveRequest
	calls int
	data  []byte
}

func (f *fakeIngestStore) IngestArchive(_ context.Context, req research.IngestArchiveRequest) (*domain.SourceAsset, error) {
	f.calls++
	f.req = req
	f.data, _ = os.ReadFile(req.ArchivePath)
	return &domain.SourceAsset{ID: "asset-1", EngagementID: req.EngagementID}, nil
}

type fakeIndexSvc struct {
	calls int
	stats research.IndexStats
	err   error
}

func (f *fakeIndexSvc) IndexSource(context.Context, string) (research.IndexStats, error) {
	f.calls++
	return f.stats, f.err
}

func TestWhiteboxHandoff(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "source.zip")
	require.NoError(t, os.WriteFile(zipPath, []byte("PK\x03\x04fakezip"), 0o600))
	upload := filepath.Join(dir, "upload")
	store := &fakeIngestStore{}
	ingest := &U5Ingestor{Service: store, UploadDir: upload, MaxArchiveBytes: 1024, Now: func() time.Time { return time.Unix(0, 0) }}
	res, err := ingest.IngestSanitizedSource(ctx, WhiteboxRequest{
		EngagementID: "eng-1", OperationID: "op-1", SourceAssetName: "src", License: "MIT",
		AuthorizationNote: "approved", Provenance: "partner", ArchivePath: zipPath,
	})
	require.NoError(t, err)
	require.Equal(t, "uploaded", res.Status)
	require.Equal(t, "asset-1", res.SourceAssetID)
	require.Equal(t, 1, store.calls)
	require.Equal(t, "eng-1", store.req.EngagementID)
	require.Equal(t, "src.zip", store.req.ArchiveName)
	require.Equal(t, "MIT", store.req.License)
	require.Contains(t, store.req.AuthorizationNote, "operation_id=op-1")
	require.Equal(t, []byte("PK\x03\x04fakezip"), store.data)
	// Temp upload removed after handoff.
	entries, _ := os.ReadDir(upload)
	require.Empty(t, entries)

	// Index wired -> indexed status and counts.
	idx := &fakeIndexSvc{stats: research.IndexStats{AssetID: "asset-1", Files: 3}}
	ingest.Index = idx
	res, err = ingest.IngestSanitizedSource(ctx, WhiteboxRequest{
		EngagementID: "eng-1", OperationID: "op-1", SourceAssetName: "src", License: "MIT", ArchivePath: zipPath,
	})
	require.NoError(t, err)
	require.Equal(t, "indexed", res.Status)
	require.Equal(t, 3, res.IndexedFiles)
	require.Equal(t, 1, idx.calls)

	// Metadata too long and archive too large fail closed before ingest.
	_, err = ingest.IngestSanitizedSource(ctx, WhiteboxRequest{
		EngagementID: "eng-1", License: "MIT", AuthorizationNote: strings.Repeat("a", 2100), ArchivePath: zipPath,
	})
	require.ErrorIs(t, err, ErrIngestMetadataTooLong)
	ingest.MaxArchiveBytes = 4
	_, err = ingest.IngestSanitizedSource(ctx, WhiteboxRequest{EngagementID: "eng-1", License: "MIT", ArchivePath: zipPath})
	require.ErrorIs(t, err, ErrIngestArchiveTooLarge)
}
