package exfil_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/exfil"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

type staticSource struct {
	entries []exfil.FileEntry
	files   map[string][]byte
}

func (s *staticSource) List(context.Context, string) ([]exfil.FileEntry, error) {
	return s.entries, nil
}
func (s *staticSource) ReadFile(_ context.Context, path string, maxBytes int64) ([]byte, error) {
	data, ok := s.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, exfil.ErrExfilSize
	}
	return data, nil
}

func TestRealCollectionTempFixture(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "sub"), 0o755))
	fileA := filepath.Join(root, "a.txt")
	fileB := filepath.Join(root, "sub", "b.json")
	fileC := filepath.Join(root, "ignore.log")
	require.NoError(t, os.WriteFile(fileA, []byte("PWNIX-REAL-COLLECT-A"), 0o640))
	require.NoError(t, os.WriteFile(fileB, []byte(`{"b":"PWNIX-REAL-COLLECT-B"}`), 0o644))
	require.NoError(t, os.WriteFile(fileC, []byte("ignored log"), 0o644))
	time.Sleep(10 * time.Millisecond)

	policy := exfil.RealCollectionPolicy{
		ProfileAuthorized: true, AllowedRoots: []string{root},
		AllowedExtensions: []string{".txt", ".json"},
		MaxFiles:          10, MaxTotalBytes: 1 << 20, MaxFileBytes: 1 << 20,
	}
	require.NoError(t, policy.Validate())
	files, err := exfil.CollectReal(context.Background(), exfil.NewLocalFileSource(), policy)
	require.NoError(t, err)
	require.Len(t, files, 2)
	require.Equal(t, filepath.ToSlash(fileA), files[0].Path)
	require.Equal(t, filepath.ToSlash(fileB), files[1].Path)
	require.Equal(t, []byte("PWNIX-REAL-COLLECT-A"), files[0].Data)
	require.Equal(t, int64(len(files[0].Data)), files[0].Size)
	require.NotZero(t, files[0].Mode)
	require.False(t, files[0].ModTime.IsZero())
	sum := sha256.Sum256(files[0].Data)
	require.Equal(t, hex.EncodeToString(sum[:]), files[0].SHA256)
	require.Equal(t, hex.EncodeToString(sum[:]), files[0].Meta().SHA256)

	// Profile authorization and policy validation fail closed.
	bad := policy
	bad.ProfileAuthorized = false
	require.Error(t, bad.Validate())
	_, err = exfil.CollectReal(context.Background(), exfil.NewLocalFileSource(), bad)
	require.Error(t, err)
	bad = policy
	bad.AllowedRoots = []string{"relative/root"}
	require.Error(t, bad.Validate())
	bad = policy
	bad.AllowedRoots = []string{root, root}
	require.Error(t, bad.Validate())
	bad = policy
	bad.AllowedExtensions = []string{"txt"}
	require.Error(t, bad.Validate())
	bad = policy
	bad.AllowedExtensions = []string{".txt", ".TXT"}
	require.Error(t, bad.Validate())
	bad = policy
	bad.MaxFiles = 1
	_, err = exfil.CollectReal(context.Background(), exfil.NewLocalFileSource(), bad)
	require.ErrorIs(t, err, exfil.ErrExfilSize)
	bad = policy
	bad.MaxTotalBytes = exfil.MaxRealTotalBytes + 1
	bad.MaxFileBytes = 10
	require.Error(t, bad.Validate())
	bad = policy
	bad.MaxFileBytes = 5
	_, err = exfil.CollectReal(context.Background(), exfil.NewLocalFileSource(), bad)
	require.ErrorIs(t, err, exfil.ErrExfilSize)

	// Symlink inside allowed root is rejected fail-closed.
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(fileA, link); err == nil {
		_, err = exfil.CollectReal(context.Background(), exfil.NewLocalFileSource(), policy)
		require.Error(t, err)
		_ = os.Remove(link)
	}
	// Path outside allowed roots from a hostile source is rejected.
	outsideDir := t.TempDir()
	outsideFile := filepath.ToSlash(filepath.Join(outsideDir, "outside.txt"))
	outside := &staticSource{
		entries: []exfil.FileEntry{{Path: outsideFile, Size: int64(len("PWNIX-REAL-COLLECT-A"))}},
		files:   map[string][]byte{outsideFile: []byte("PWNIX-REAL-COLLECT-A")},
	}
	_, err = exfil.CollectReal(context.Background(), outside, policy)
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	// Directory entries are skipped, empty filter allows regular files.
	allPolicy := policy
	allPolicy.AllowedExtensions = nil
	all, err := exfil.CollectReal(context.Background(), exfil.NewLocalFileSource(), allPolicy)
	require.NoError(t, err)
	require.Len(t, all, 3)
	_, err = exfil.CollectReal(context.Background(), nil, policy)
	require.Error(t, err)
}

func TestEncryptDecryptKeysAndTamper(t *testing.T) {
	sealer, err := secrets.New(bytes.Repeat([]byte{0x71}, 32))
	require.NoError(t, err)
	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	key, env, err := exfil.GenerateJobKey(sealer, "eng-real", "job-real", now, time.Hour)
	require.NoError(t, err)
	require.Len(t, key, 32)
	envRaw, err := exfil.MarshalJobKeyEnvelope(env)
	require.NoError(t, err)
	require.NotContains(t, string(envRaw), hex.EncodeToString(key))
	require.NotContains(t, string(envRaw), base64.StdEncoding.EncodeToString(key))
	opened, err := exfil.OpenJobKey(sealer, env, now.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, key, opened)
	_, err = exfil.OpenJobKey(sealer, env, now.Add(2*time.Hour))
	require.ErrorIs(t, err, exfil.ErrExfilKeyExpired)
	parsed, err := exfil.UnmarshalJobKeyEnvelope(envRaw)
	require.NoError(t, err)
	require.Equal(t, env, parsed)
	_, err = exfil.UnmarshalJobKeyEnvelope([]byte(`{"unknown":1}`))
	require.Error(t, err)

	plain := []byte("PWNIX-PLAINTEXT-SENTINEL-ENCRYPT-" + strings.Repeat("abcdef", 500))
	blob, err := exfil.EncryptBlob(key, env.KeyID, plain)
	require.NoError(t, err)
	require.NotContains(t, blob.Ciphertext, []byte("PWNIX-PLAINTEXT-SENTINEL"))
	require.NotContains(t, string(blob.Ciphertext), "PWNIX-PLAINTEXT-SENTINEL")
	require.Less(t, blob.CompressedBytes, blob.PlaintextBytes)
	require.Equal(t, blob.KeyID, env.KeyID)
	dec, err := exfil.DecryptBlob(key, env.KeyID, blob.Ciphertext, blob.PlaintextSHA256, exfil.MaxRealFileBytes)
	require.NoError(t, err)
	require.Equal(t, plain, dec)
	// Wrong key/keyID/hash/tamper/oversize rejected.
	_, err = exfil.DecryptBlob(bytes.Repeat([]byte{0x22}, 32), env.KeyID, blob.Ciphertext, blob.PlaintextSHA256, exfil.MaxRealFileBytes)
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	_, err = exfil.DecryptBlob(key, "other-key", blob.Ciphertext, blob.PlaintextSHA256, exfil.MaxRealFileBytes)
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	_, err = exfil.DecryptBlob(key, env.KeyID, blob.Ciphertext, strings.Repeat("0", 64), exfil.MaxRealFileBytes)
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	tampered := append([]byte(nil), blob.Ciphertext...)
	tampered[len(tampered)-1] ^= 0x01
	_, err = exfil.DecryptBlob(key, env.KeyID, tampered, blob.PlaintextSHA256, exfil.MaxRealFileBytes)
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	_, err = exfil.DecryptBlob(key, env.KeyID, blob.Ciphertext, blob.PlaintextSHA256, 16)
	require.ErrorIs(t, err, exfil.ErrExfilSize)
	_, err = exfil.EncryptBlob([]byte("short"), env.KeyID, plain)
	require.ErrorIs(t, err, exfil.ErrExfilCrypto)
	_, err = exfil.EncryptBlob(key, "", plain)
	require.ErrorIs(t, err, exfil.ErrExfilCrypto)
}

func TestChunksResumeAndStagedManifest(t *testing.T) {
	key := bytes.Repeat([]byte{0x5c}, 32)
	keyID := "exkey_chunk_test"
	plain := []byte("PWNIX-CHUNK-PLAINTEXT-SENTINEL-" + strings.Repeat("0123456789abcdef", 500))
	chunks, err := exfil.EncryptFileChunks(key, keyID, "/var/log/app/real.txt", plain, 1024, 64)
	require.NoError(t, err)
	require.Greater(t, len(chunks), 2)
	var offset int64
	for i, c := range chunks {
		require.Equal(t, i, c.Index)
		require.Equal(t, offset, c.Offset)
		require.Equal(t, int64(len(c.Encrypted)) > 0, true)
		require.LessOrEqual(t, c.Length, int64(1024))
		require.NotContains(t, string(c.Encrypted), "PWNIX-CHUNK-PLAINTEXT-SENTINEL")
		sum := sha256.Sum256(c.Encrypted)
		require.Equal(t, hex.EncodeToString(sum[:]), c.EncryptedSHA256)
		offset += c.Length
	}
	require.Equal(t, int64(len(plain)), offset)
	fileSum := sha256.Sum256(plain)
	dec, err := exfil.DecryptFileChunks(key, chunks, hex.EncodeToString(fileSum[:]), int64(len(plain)), exfil.MaxRealTotalBytes)
	require.NoError(t, err)
	require.Equal(t, plain, dec)

	// Tamper / gap / wrong key / wrong final hash reject.
	tampered := append([]exfil.StagedChunk(nil), chunks...)
	tampered[1].Encrypted = append([]byte(nil), chunks[1].Encrypted...)
	tampered[1].Encrypted[len(tampered[1].Encrypted)-1] ^= 0x01
	_, err = exfil.DecryptFileChunks(key, tampered, hex.EncodeToString(fileSum[:]), int64(len(plain)), exfil.MaxRealTotalBytes)
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	gapped := append([]exfil.StagedChunk(nil), chunks...)
	gapped[2].Offset += 1
	_, err = exfil.DecryptFileChunks(key, gapped, hex.EncodeToString(fileSum[:]), int64(len(plain)), exfil.MaxRealTotalBytes)
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	_, err = exfil.DecryptFileChunks(key, chunks, strings.Repeat("a", 64), int64(len(plain)), exfil.MaxRealTotalBytes)
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	_, err = exfil.DecryptFileChunks(bytes.Repeat([]byte{0x11}, 32), chunks, hex.EncodeToString(fileSum[:]), int64(len(plain)), exfil.MaxRealTotalBytes)
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	_, err = exfil.DecryptFileChunks(key, chunks, hex.EncodeToString(fileSum[:]), int64(len(plain)), 64)
	require.ErrorIs(t, err, exfil.ErrExfilSize)

	// Resumable chunking: existing prefix validates, missing chunks returned.
	missing, err := exfil.ResumeChunking(chunks[:2], chunks)
	require.NoError(t, err)
	require.Len(t, missing, len(chunks)-2)
	require.Equal(t, 2, missing[0].Index)
	badExisting := append([]exfil.StagedChunk(nil), chunks[:2]...)
	badExisting[0].SHA256 = strings.Repeat("0", 64)
	_, err = exfil.ResumeChunking(badExisting, chunks)
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	_, err = exfil.ResumeChunking(chunks, chunks[:2])
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	_, err = exfil.EncryptFileChunks(key, keyID, "/var/log/app/x", plain, 1024, 2)
	require.ErrorIs(t, err, exfil.ErrExfilSize)
	_, err = exfil.EncryptFileChunks(key, keyID, "../evil", plain, 1024, 64)
	require.Error(t, err)
	_, err = exfil.EncryptFileChunks(key, keyID, "/var/log/app/x", nil, 1024, 64)
	require.Error(t, err)

	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	req := exfil.StageJobRequest{
		EngagementID: "eng-1", RunID: "run-1", TargetID: "target-1", DestinationID: exfil.DestinationTargetC2,
		Policy: exfil.RealCollectionPolicy{ProfileAuthorized: true, AllowedRoots: []string{"/tmp"}, MaxFiles: 10, MaxTotalBytes: 1 << 20, MaxFileBytes: 1 << 20},
	}
	meta := []exfil.CollectedFileMeta{{Path: "/var/log/app/real.txt", Size: int64(len(plain)), Mode: 0644, ModTime: now, SHA256: hex.EncodeToString(fileSum[:])}}
	manifest, err := exfil.BuildStagedManifest(req, "job-1", keyID, meta, chunks, 1024, now, now.Add(time.Hour))
	require.NoError(t, err)
	require.NoError(t, manifest.Validate())
	raw, err := json.Marshal(manifest)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "PWNIX-CHUNK-PLAINTEXT-SENTINEL")
	require.NotContains(t, string(raw), hex.EncodeToString(key))
	decoded, err := exfil.DecodeStagedManifest(raw)
	require.NoError(t, err)
	require.Equal(t, manifest.ChunkCount, decoded.ChunkCount)
	sha, err := manifest.SHA256()
	require.NoError(t, err)
	require.NotEmpty(t, sha)
	_, err = exfil.DecodeStagedManifest(append(raw, []byte(`{"x":1}`)...))
	require.Error(t, err)
	badManifest := manifest
	badManifest.Chunks = append([]exfil.ChunkManifest(nil), manifest.Chunks...)
	badManifest.Chunks[0].KeyID = "other"
	require.Error(t, badManifest.Validate())
	badManifest = manifest
	badManifest.Chunks[1].Offset += 1
	require.Error(t, badManifest.Validate())
	badManifest = manifest
	badManifest.ChunkCount = 0
	require.Error(t, badManifest.Validate())
}

func newExfilStore(t *testing.T) (*store.Store, *artifacts.Store, *secrets.Sealer, context.Context, time.Time) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "exfil.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-real", Name: "Real Exfil", Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-real", EngagementID: "eng-real", Goal: "exfil", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	sealer, err := secrets.New(bytes.Repeat([]byte{0x49}, 32))
	require.NoError(t, err)
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	return st, arts, sealer, ctx, now
}

func TestJobStageResumeDecryptOperatorAuditAndPurge(t *testing.T) {
	st, arts, sealer, ctx, now := newExfilStore(t)
	root := t.TempDir()
	sentinel := "PWNIX-REAL-PLAINTEXT-SENTINEL-42"
	fileA := filepath.Join(root, "a.txt")
	fileB := filepath.Join(root, "b.json")
	aData := []byte(sentinel + "-" + strings.Repeat("A", 1800))
	bData := []byte(`{"secret":"` + sentinel + `"}`)
	require.NoError(t, os.WriteFile(fileA, aData, 0o640))
	require.NoError(t, os.WriteFile(fileB, bData, 0o600))
	clockNow := now
	svc, err := exfil.NewJobService(st, arts, sealer, func() time.Time { return clockNow })
	require.NoError(t, err)
	policy := exfil.RealCollectionPolicy{
		ProfileAuthorized: true, AllowedRoots: []string{root},
		AllowedExtensions: []string{".txt", ".json"}, MaxFiles: 10,
		MaxTotalBytes: 1 << 20, MaxFileBytes: 1 << 20,
	}
	req := exfil.StageJobRequest{
		JobID: "job-real-1", EngagementID: "eng-real", RunID: "run-real", TargetID: "target-real",
		DestinationID: exfil.DestinationTargetC2, Source: exfil.NewLocalFileSource(),
		Policy: policy, ChunkSize: 1024, TTL: time.Hour, PauseAfterChunks: 1,
	}
	paused, err := svc.Stage(ctx, req)
	require.NoError(t, err)
	require.Equal(t, "paused", paused.Status)
	require.Equal(t, 1, paused.ChunkCount)
	require.Empty(t, paused.ManifestSHA256)
	row, err := st.GetAPTExfilJob(ctx, "job-real-1")
	require.NoError(t, err)
	require.Equal(t, "paused", row.Status)
	require.NotEmpty(t, row.EncryptionKeyRef)
	chunks, err := st.ListAPTExfilChunks(ctx, "job-real-1")
	require.NoError(t, err)
	require.Len(t, chunks, 1)

	// Resumed staging completes all chunks and persists the manifest.
	resumed, err := svc.ResumeStage(ctx, "job-real-1", exfil.StageJobRequest{
		Source: exfil.NewLocalFileSource(), Policy: policy,
	}, exfil.ResumeOptions{ChunkSize: 1024})
	require.NoError(t, err)
	require.Equal(t, "completed", resumed.Status)
	require.True(t, resumed.Resumed)
	require.NotEmpty(t, resumed.ManifestArtifactID)
	require.NotEmpty(t, resumed.ManifestSHA256)
	require.Equal(t, int64(len(aData)+len(bData)), resumed.TotalBytes)
	require.Greater(t, resumed.ChunkCount, 2)
	row, err = st.GetAPTExfilJob(ctx, "job-real-1")
	require.NoError(t, err)
	require.Equal(t, "completed", row.Status)
	require.Equal(t, resumed.ManifestSHA256, row.ManifestSHA256)

	// No plaintext sentinel in any artifact (chunks/key/manifest); event
	// payloads are metadata-only.
	allArts, err := st.ListArtifactsByProvenancePrefix(ctx, "m12_exfil_")
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(allArts), resumed.ChunkCount+2)
	for _, a := range allArts {
		data, _, rerr := arts.Read(ctx, a.ID, exfil.MaxRealTotalBytes)
		require.NoError(t, rerr, a.Provenance)
		require.NotContains(t, string(data), sentinel, a.Provenance)
	}
	events, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-real", Limit: 100})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	evKinds := map[string]bool{}
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, sentinel)
		require.NotContains(t, ev.PayloadJSON, root)
		evKinds[ev.Kind] = true
	}
	require.True(t, evKinds["m12_exfil_job_paused"])
	require.True(t, evKinds["m12_exfil_job_resumed"])
	require.NoError(t, st.VerifyEventChain(ctx))

	// Resume completed returns existing manifest and verifies hash.
	again, err := svc.ResumeStage(ctx, "job-real-1", exfil.StageJobRequest{Source: exfil.NewLocalFileSource(), Policy: policy}, exfil.ResumeOptions{ChunkSize: 1024})
	require.NoError(t, err)
	require.Equal(t, "completed", again.Status)
	require.True(t, again.Resumed)
	require.Equal(t, resumed.ManifestSHA256, again.ManifestSHA256)

	// Operator-only decrypt path.
	_, err = svc.DecryptOperator(ctx, "job-real-1", "tool")
	require.ErrorIs(t, err, exfil.ErrNotOperator)
	dec, err := svc.DecryptOperator(ctx, "job-real-1", "operator")
	require.NoError(t, err)
	require.Equal(t, "job-real-1", dec.JobID)
	byPath := map[string][]byte{}
	for _, f := range dec.Files {
		byPath[f.Path] = f.Data
	}
	require.Equal(t, aData, byPath[filepath.ToSlash(fileA)])
	require.Equal(t, bData, byPath[filepath.ToSlash(fileB)])
	decEvents, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-real", Kind: "m12_exfil_job_decrypted", Limit: 10})
	require.NoError(t, err)
	require.Len(t, decEvents, 1)
	require.NotContains(t, decEvents[0].PayloadJSON, sentinel)
	require.Contains(t, decEvents[0].PayloadJSON, "key_id")

	// Tampered chunk row/artifact fails closed.
	chunks, err = st.ListAPTExfilChunks(ctx, "job-real-1")
	require.NoError(t, err)
	origSHA := chunks[0].SHA256
	_, err = st.DB().ExecContext(ctx, `UPDATE apt_exfil_chunks SET sha256=? WHERE id=?`, strings.Repeat("0", 64), chunks[0].ID)
	require.NoError(t, err)
	_, err = svc.DecryptOperator(ctx, "job-real-1", "operator")
	require.ErrorIs(t, err, exfil.ErrExfilTamper)
	_, err = st.DB().ExecContext(ctx, `UPDATE apt_exfil_chunks SET sha256=? WHERE id=?`, origSHA, chunks[0].ID)
	require.NoError(t, err)

	// Expiration/retention purge deletes artifacts, aborts job, metadata-only event.
	clockNow = now.Add(2 * time.Hour)
	purged, err := svc.PurgeExpired(ctx, "eng-real", clockNow)
	require.NoError(t, err)
	require.Equal(t, 1, purged)
	row, err = st.GetAPTExfilJob(ctx, "job-real-1")
	require.NoError(t, err)
	require.Equal(t, "aborted", row.Status)
	for _, a := range allArts {
		_, _, rerr := arts.Read(ctx, a.ID, 1024)
		require.Error(t, rerr, "artifact %s should be purged", a.Provenance)
	}
	_, err = svc.DecryptOperator(ctx, "job-real-1", "operator")
	require.ErrorIs(t, err, exfil.ErrJobState)
	expEvents, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-real", Kind: "m12_exfil_job_expired", Limit: 10})
	require.NoError(t, err)
	require.Len(t, expEvents, 1)
	require.NotContains(t, expEvents[0].PayloadJSON, sentinel)
	require.NoError(t, st.VerifyEventChain(ctx))

	// Fresh duplicate job ID rejected; invalid requests rejected.
	_, err = svc.Stage(ctx, req)
	require.Error(t, err)
	_, err = exfil.NewJobService(nil, nil, nil, nil)
	require.Error(t, err)
	badReq := exfil.StageJobRequest{EngagementID: "eng-real", RunID: "run-real", TargetID: "target-real", DestinationID: "evil.example.com", Source: exfil.NewLocalFileSource(), Policy: policy}
	_, err = svc.Stage(ctx, badReq)
	require.ErrorIs(t, err, exfil.ErrUnknownDestination)
	badReq = req
	badReq.DestinationID = exfil.DestinationTargetC2
	badReq.Policy.ProfileAuthorized = false
	_, err = svc.Stage(ctx, badReq)
	require.Error(t, err)
	var _ = errors.New
}
