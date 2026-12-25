package collection_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/collection"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type stageEnv struct {
	t    *testing.T
	ctx  context.Context
	st   *store.Store
	arts *artifacts.Store
	svc  *collection.Service
	eng  string
	run  string
	now  time.Time
}

func newStageEnv(t *testing.T) *stageEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "stage.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	engID, runID := "eng-stage", "run-stage"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "M9 staging", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "stage", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	redactor := vault.NewRedactor()
	svc := &collection.Service{Store: st, Artifacts: arts, Redactor: redactor, Now: func() time.Time { return now }}
	return &stageEnv{t: t, ctx: ctx, st: st, arts: arts, svc: svc, eng: engID, run: runID, now: now}
}

func (e *stageEnv) put(prov string, data []byte) string {
	e.t.Helper()
	art, err := e.arts.Put(e.ctx, e.run, prov, domain.ArtifactUntrusted, "application/octet-stream", data)
	require.NoError(e.t, err)
	return art.ID
}

func TestStageDataArchiveDeterministicRedactionAndManifest(t *testing.T) {
	env := newStageEnv(t)
	const sentinel = "stage-sentinel-secret-9d2f"
	env.svc.Redactor.AddSecret(sentinel)
	textID := env.put("tool:session_collect:notes", []byte("text prefix "+sentinel+" suffix\n"))
	binaryID := env.put("tool:session_collect:blob", append([]byte{0x89, 'P', 'N', 'G', 0x00, 0x01}, []byte(sentinel)...))

	res, err := env.svc.StageData(env.ctx, collection.StageRequest{
		EngagementID: env.eng, RunID: env.run,
		ArtifactIDs: []string{textID, binaryID}, Format: "tar.gz",
	})
	require.NoError(t, err)
	require.Equal(t, 2, res.Entries)
	require.NotEmpty(t, res.ArtifactID)
	require.NotEmpty(t, res.ManifestArtifactID)

	// Inspect archive: sorted names, 0644, zero mtime, secret redacted in
	// both text and binary entries.
	raw, rec, err := env.arts.Read(env.ctx, res.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactGenerated, rec.Trust)
	require.Contains(t, rec.Provenance, "stage_data:tar.gz")
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	require.NoError(t, err)
	tr := tar.NewReader(zr)
	var names []string
	contents := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		require.Equal(t, int64(0o644), hdr.Mode)
		require.Equal(t, int64(0), hdr.ModTime.Unix(), "tar entry mtime must be zero")
		names = append(names, hdr.Name)
		data, rerr := io.ReadAll(tr)
		require.NoError(t, rerr)
		contents[hdr.Name] = data
	}
	require.Len(t, names, 2)
	require.True(t, names[0] < names[1], "entries must be sorted: %v", names)
	for name, body := range contents {
		require.NotContains(t, string(body), sentinel, "entry %s leaked the secret", name)
	}
	require.True(t, bytes.Contains(contents[names[0]], []byte("PNG")) || bytes.Contains(contents[names[1]], []byte("PNG")))

	// Manifest records per-entry SHA-256/bytes/redacted and artifact IDs.
	mraw, mrec, err := env.arts.Read(env.ctx, res.ManifestArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactGenerated, mrec.Trust)
	require.Contains(t, mrec.Provenance, "stage_data_manifest:tar.gz")
	var manifest struct {
		SchemaVersion int                `json:"schema_version"`
		Format        string             `json:"format"`
		TotalBytes    int64              `json:"total_bytes"`
		Entries       []collectionStaged `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(mraw, &manifest))
	require.Equal(t, 1, manifest.SchemaVersion)
	require.Equal(t, "tar.gz", manifest.Format)
	require.Len(t, manifest.Entries, 2)
	seenArtifacts := map[string]bool{}
	for _, entry := range manifest.Entries {
		body, ok := contents[entry.Name]
		require.True(t, ok, "manifest entry %s missing from archive", entry.Name)
		sum := sha256.Sum256(body)
		require.Equal(t, hex.EncodeToString(sum[:]), entry.SHA256)
		require.Equal(t, int64(len(body)), entry.Bytes)
		require.True(t, entry.Redacted)
		seenArtifacts[entry.ArtifactID] = true
	}
	require.True(t, seenArtifacts[textID])
	require.True(t, seenArtifacts[binaryID])

	// Deterministic archive bytes regardless of input order.
	res2, err := env.svc.StageData(env.ctx, collection.StageRequest{
		EngagementID: env.eng, RunID: env.run,
		ArtifactIDs: []string{binaryID, textID}, Format: "tar.gz",
	})
	require.NoError(t, err)
	raw2, _, err := env.arts.Read(env.ctx, res2.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, raw, raw2, "archive bytes must be deterministic")

	// Event data_staged carries counts/bytes only.
	events, err := env.st.ListEvents(env.ctx, &env.run, 0, 100)
	require.NoError(t, err)
	var staged bool
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, sentinel)
		if ev.Kind == "data_staged" {
			staged = true
			require.Contains(t, ev.PayloadJSON, `"entries":2`)
			require.Contains(t, ev.PayloadJSON, `"format":"tar.gz"`)
			require.Contains(t, ev.PayloadJSON, `"status":"staged"`)
		}
	}
	require.True(t, staged)

	// Zip format works and redacts.
	zres, err := env.svc.StageData(env.ctx, collection.StageRequest{
		EngagementID: env.eng, RunID: env.run,
		ArtifactIDs: []string{textID}, Format: "zip",
	})
	require.NoError(t, err)
	zraw, _, err := env.arts.Read(env.ctx, zres.ArtifactID, 1<<20)
	require.NoError(t, err)
	zr2, err := zip.NewReader(bytes.NewReader(zraw), int64(len(zraw)))
	require.NoError(t, err)
	require.Len(t, zr2.File, 1)
	zf, err := zr2.File[0].Open()
	require.NoError(t, err)
	zbody, err := io.ReadAll(zf)
	require.NoError(t, err)
	require.NoError(t, zf.Close())
	require.NotContains(t, string(zbody), sentinel)
}

type collectionStaged struct {
	Name       string `json:"name"`
	ArtifactID string `json:"artifact_id"`
	SHA256     string `json:"sha256"`
	Bytes      int64  `json:"bytes"`
	Redacted   bool   `json:"redacted"`
}

func TestStageDataCapsAndFailClosed(t *testing.T) {
	env := newStageEnv(t)
	id := env.put("tool:session_collect:a", []byte("tiny"))
	bad := env.put("tool:session_collect:bad", []byte("tampered"))

	// Input validation failures.
	_, err := env.svc.StageData(env.ctx, collection.StageRequest{EngagementID: env.eng, RunID: env.run})
	require.Error(t, err)
	_, err = env.svc.StageData(env.ctx, collection.StageRequest{EngagementID: env.eng, RunID: env.run, ArtifactIDs: []string{id}, Format: "rar"})
	require.Error(t, err)
	_, err = env.svc.StageData(env.ctx, collection.StageRequest{EngagementID: env.eng, RunID: env.run, ArtifactIDs: []string{id}, MaxTotalBytes: 10})
	require.Error(t, err)
	_, err = env.svc.StageData(env.ctx, collection.StageRequest{EngagementID: env.eng, RunID: env.run, ArtifactIDs: []string{id}, MaxTotalBytes: collection.StageMaxMaxTotalBytes + 1})
	require.Error(t, err)
	_, err = env.svc.StageData(env.ctx, collection.StageRequest{EngagementID: env.eng, RunID: env.run, ArtifactIDs: []string{id, id}})
	require.Error(t, err)
	many := make([]string, collection.StageMaxArtifacts+1)
	for i := range many {
		many[i] = id
	}
	_, err = env.svc.StageData(env.ctx, collection.StageRequest{EngagementID: env.eng, RunID: env.run, ArtifactIDs: many})
	require.Error(t, err)
	_, err = env.svc.StageData(env.ctx, collection.StageRequest{EngagementID: env.eng, RunID: env.run, ArtifactIDs: []string{"missing-artifact"}})
	require.Error(t, err)

	// Oversized artifact exceeds max_total_bytes.
	big := bytes.Repeat([]byte("A"), int(collection.StageMinMaxTotalBytes)+16)
	bigID := env.put("tool:session_collect:big", big)
	_, err = env.svc.StageData(env.ctx, collection.StageRequest{
		EngagementID: env.eng, RunID: env.run, ArtifactIDs: []string{bigID}, MaxTotalBytes: collection.StageMinMaxTotalBytes,
	})
	require.Error(t, err)

	// Tampered artifact content hash mismatch fails closed.
	rec, err := env.st.GetArtifact(env.ctx, bad)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(rec.Path, []byte("different bytes"), 0o600))
	_, err = env.svc.StageData(env.ctx, collection.StageRequest{EngagementID: env.eng, RunID: env.run, ArtifactIDs: []string{bad}})
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "hash"), err.Error())
}
