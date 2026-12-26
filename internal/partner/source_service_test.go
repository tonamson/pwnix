package partner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

type fakeSourceSession struct {
	files map[string][]byte
	list  []SourceEntry
	err   error
}

func (f *fakeSourceSession) List(context.Context, string, string) ([]SourceEntry, error) {
	if f.err != nil {
		return nil, f.err
	}
	return append([]SourceEntry(nil), f.list...), nil
}
func (f *fakeSourceSession) ReadChunk(_ context.Context, _ string, p string, offset, length int64) (SourceRead, error) {
	data := f.files[p]
	if offset < 0 || offset >= int64(len(data)) {
		return SourceRead{}, ErrSourceChunkMismatch
	}
	end := offset + length
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	chunk := append([]byte(nil), data[offset:end]...)
	sum := sha256.Sum256(chunk)
	return SourceRead{Data: chunk, ChunkSHA256: hex.EncodeToString(sum[:])}, nil
}

type fakeStoreSessions struct{ st *store.Store }

func (f fakeStoreSessions) GetSession(ctx context.Context, id string) (*domain.Session, error) {
	return f.st.GetSession(ctx, id)
}

type fakeWhitebox struct {
	req   WhiteboxRequest
	calls int
}

func (f *fakeWhitebox) IngestSanitizedSource(_ context.Context, req WhiteboxRequest) (HandoffResult, error) {
	f.calls++
	f.req = req
	return HandoffResult{SourceAssetID: "asset-1", Status: "uploaded"}, nil
}

func TestSourceCaptureTransferResumeFinalizeHandoff(t *testing.T) {
	env := newPartnerEnv(t)
	req := validConfigure(env)
	req.SourceChunkBytes = 4 << 20
	req.SourceMaxTotalBytes = 8 << 20
	_, err := env.svc.Configure(env.ctx, req)
	require.NoError(t, err)
	op := domain.PartnerOperation{ID: "op-src", EngagementID: env.engID, RunID: "run-1", NodeID: "node-1", Kind: "source_capture", Plane: "tor", Status: "running", CreatedAt: env.now, UpdatedAt: env.now}
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, op))
	require.NoError(t, env.st.CreateSession(env.ctx, domain.Session{
		ID: "sess-src", EngagementID: env.engID, RunID: "run-1", NodeID: "node-1",
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindPivot, Status: domain.SessionStatusRunning,
		ImageRef: "alpine:3.22", MetadataJSON: "{}", CleanupSpecJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	data1 := []byte("hello-world")
	data2 := []byte("second-file")
	sum1 := sha256.Sum256(data1)
	sum2 := sha256.Sum256(data2)
	sess := &fakeSourceSession{
		files: map[string][]byte{"/src/a.txt": data1, "/src/b.txt": data2},
		list: []SourceEntry{
			{Path: "/src/a.txt", Size: int64(len(data1)), Mode: 0o600, SHA256: hex.EncodeToString(sum1[:])},
			{Path: "/src/b.txt", Size: int64(len(data2)), Mode: 0o600, SHA256: hex.EncodeToString(sum2[:])},
		},
	}
	// Paths returned by lister are relative per manifest rules; use relative paths.
	sess.files = map[string][]byte{"a.txt": data1, "b.txt": data2}
	sess.list = []SourceEntry{
		{Path: "a.txt", Size: int64(len(data1)), Mode: 0o600, SHA256: hex.EncodeToString(sum1[:])},
		{Path: "b.txt", Size: int64(len(data2)), Mode: 0o600, SHA256: hex.EncodeToString(sum2[:])},
	}
	arts := &artifacts.Store{Records: env.st, Dir: t.TempDir(), Now: func() time.Time { return env.now }}
	evVault := &EvidenceVault{Sealer: env.sealer, Dir: t.TempDir(), Now: func() time.Time { return env.now }}
	whitebox := &fakeWhitebox{}
	src := &SourceService{
		Store: env.st, Session: sess, Sessions: fakeStoreSessions{env.st}, Evidence: evVault,
		Artifacts: arts, Whitebox: whitebox, Now: func() time.Time { return env.now },
	}

	// Cross-engagement/stopped session rejected before row creation.
	_, err = src.Capture(env.ctx, SourceCaptureRequest{EngagementID: env.engID, OperationID: op.ID, RunID: "other-run", NodeID: "node-1", SessionID: "sess-src", RootPath: "/src", Format: "zip"})
	require.ErrorIs(t, err, ErrSourceSessionInvalid)

	tr, err := src.Capture(env.ctx, SourceCaptureRequest{
		EngagementID: env.engID, OperationID: op.ID, RunID: "run-1", NodeID: "node-1", SessionID: "sess-src", RootPath: "/src", Format: "zip",
	})
	require.NoError(t, err)
	require.Equal(t, "sess-src", tr.SessionID)
	require.Equal(t, "pending", tr.Status)
	require.Equal(t, SourceGenesisHash(tr.ManifestSHA256), tr.ChunkChainHash)

	var plan []domain.SourceChunk
	require.NoError(t, json.Unmarshal([]byte(tr.ChunkPlanJSON), &plan))
	require.Len(t, plan, 2)

	// Wrong session rejected on TransferChunk with no advance.
	_, err = src.TransferChunk(env.ctx, TransferRequest{TransferID: tr.ID, SessionID: "other", ExpectedPrevChainHash: tr.ChunkChainHash, Offset: 0, Length: plan[0].Length})
	require.ErrorIs(t, err, ErrSourceSessionInvalid)

	// Caller chunk hash mismatch resets to genesis with attempts increment.
	bad, err := src.TransferChunk(env.ctx, TransferRequest{TransferID: tr.ID, SessionID: tr.SessionID, ExpectedPrevChainHash: tr.ChunkChainHash, Offset: 0, Length: plan[0].Length, ChunkSHA256: strings.Repeat("0", 64)})
	require.ErrorIs(t, err, ErrSourceChunkMismatch)
	require.Equal(t, int64(0), bad.NextOffset)
	require.Equal(t, 1, bad.Attempts)
	require.Equal(t, SourceGenesisHash(tr.ManifestSHA256), bad.ChunkChainHash)

	// Transfer first chunk correctly, then Resume drives remaining chunks via persisted session.
	first, err := src.TransferChunk(env.ctx, TransferRequest{TransferID: tr.ID, SessionID: tr.SessionID, ExpectedPrevChainHash: tr.ChunkChainHash, Offset: 0, Length: plan[0].Length, ChunkSHA256: plan0SHA(t, data1, plan[0])})
	require.NoError(t, err)
	require.Equal(t, plan[0].Length, first.NextOffset)
	resumed, err := src.Resume(env.ctx, tr.ID)
	require.NoError(t, err)
	require.Equal(t, first.TotalBytes, resumed.NextOffset)
	require.Equal(t, "verified", resumed.Status)

	archive, err := src.Finalize(env.ctx, tr.ID)
	require.NoError(t, err)
	require.NoError(t, archive.Validate())
	require.Equal(t, "zip", archive.Format)
	require.Equal(t, 2, archive.EntryCount)
	require.NotEmpty(t, archive.ArtifactID)

	summary, err := src.Summary(env.ctx, tr.ID)
	require.NoError(t, err)
	require.Equal(t, 2, summary.Files)
	require.Equal(t, tr.ManifestSHA256, summary.ManifestSHA256)

	manSummary, findings, artifactIDs, err := src.ManifestForOperation(env.ctx, op.ID)
	require.NoError(t, err)
	require.Equal(t, 2, manSummary.Files)
	require.Empty(t, findings)
	require.NotEmpty(t, artifactIDs)

	res, err := src.Handoff(env.ctx, tr.ID, HandoffRequest{License: "MIT", AuthorizationNote: "approved", SourceAssetName: "src"})
	require.NoError(t, err)
	require.Equal(t, "uploaded", res.Status)
	require.Equal(t, 1, whitebox.calls)
	require.Equal(t, "MIT", whitebox.req.License)
	persisted, err := env.st.GetPartnerSourceTransfer(env.ctx, tr.ID)
	require.NoError(t, err)
	require.Equal(t, "asset-1", persisted.SourceAssetID)
	require.Equal(t, "MIT", persisted.License)
	require.Contains(t, persisted.HandoffMetadataJSON, "operation_id")
}

func plan0SHA(t *testing.T, data []byte, c domain.SourceChunk) string {
	t.Helper()
	chunk := data[c.FileOffset : c.FileOffset+c.Length]
	sum := sha256.Sum256(chunk)
	return hex.EncodeToString(sum[:])
}
