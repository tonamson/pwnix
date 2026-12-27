package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
)

func testAcceptanceData(t *testing.T) (*acceptanceData, string) {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	blobs := &trajectory.BlobStore{Dir: filepath.Join(dir, "blobs"), Sealer: sealer}
	data := &acceptanceData{Store: st, Blobs: blobs, DataDir: dir, BlobDir: blobs.Dir, DBPath: filepath.Join(dir, "rt.db")}
	return data, dir
}

func seedCaptureEngagement(t *testing.T, st *store.Store, mode domain.TraceCaptureMode) domain.Engagement {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	eng := domain.Engagement{
		ID: "eng-capture", Name: "Capture fixture", Client: "lab", ContractRef: "lab",
		AuthorizedBy: "operator", ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now,
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		TraceCaptureMode: mode,
	}
	if err := st.CreateEngagement(ctx, eng); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRun(ctx, domain.Run{ID: "run-capture", EngagementID: eng.ID, Goal: "lab", Origin: domain.OriginAPI, Status: domain.RunCompleted, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	return eng
}

func seedCaptureTrajectory(t *testing.T, data *acceptanceData, engID, reqContent, respContent string) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 12, 5, 0, 0, time.UTC)
	reqRef, err := data.Blobs.Put(ctx, []byte(reqContent), "application/json")
	if err != nil {
		t.Fatal(err)
	}
	respRef, err := data.Blobs.Put(ctx, []byte(respContent), "application/json")
	if err != nil {
		t.Fatal(err)
	}
	if err := data.Store.CreateTrajectory(ctx, domain.Trajectory{
		ID: "traj-1", Source: domain.TrajectorySourceRun, EngagementID: engID, RunID: "run-capture",
		Profile: domain.EngagementProfileWeb, Environment: domain.EnvironmentLab,
		Status: "completed", Outcome: "success", RewardJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := data.Store.CreateLLMCall(ctx, domain.LLMCall{
		ID: "call-1", TrajectoryID: "traj-1", RunID: "run-capture", EngagementID: engID,
		Kind: domain.LLMCallKindChat, Attempt: 1, Model: "fake-model",
		RequestArtifactID: reqRef.ID, ResponseArtifactID: respRef.ID,
		SamplingParamsJSON: "{}", UsageJSON: "{}", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := data.Store.CreateTrajectoryStep(ctx, domain.TrajectoryStep{
		ID: "step-1", TrajectoryID: "traj-1", Seq: 0, Kind: domain.TrajectoryStepAssistant,
		Role: "assistant", ContentArtifactID: respRef.ID, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureRequiresFullModeAndEncryptedBlobs(t *testing.T) {
	data, _ := testAcceptanceData(t)
	eng := seedCaptureEngagement(t, data.Store, domain.TraceCaptureMetadata)
	ctx := context.Background()
	seedCaptureTrajectory(t, data, eng.ID, `{"prompt":"hello"}`, `{"text":"world"}`)
	c := checkCaptureData(ctx, data, eng, "run-capture", "")
	if c.Status == CheckPass {
		t.Fatal("metadata-mode run must not satisfy full capture")
	}
	if !strings.Contains(c.Detail, "full capture required") {
		t.Fatalf("unexpected detail: %+v", c)
	}
	// Switch to full mode: encrypted blobs verify and pass.
	eng.TraceCaptureMode = domain.TraceCaptureFull
	if err := data.Store.UpdateEngagement(ctx, eng); err != nil {
		t.Fatal(err)
	}
	fullEng, err := data.Store.GetEngagement(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	c = checkCaptureData(ctx, data, *fullEng, "run-capture", "")
	if c.Status != CheckPass {
		t.Fatalf("full capture failed: %+v", c)
	}
	if !strings.Contains(c.Detail, "RTENC1 verified") {
		t.Fatalf("detail missing RTENC1 verification: %s", c.Detail)
	}
}

func TestCaptureEncryptedBlobBoundary(t *testing.T) {
	data, dir := testAcceptanceData(t)
	ctx := context.Background()
	// Direct blob store contract: on-disk header is RTENC1 and plaintext is not stored.
	ref, err := data.Blobs.Put(ctx, []byte("secret-free synthetic capture "), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "blobs", "objects", ref.ID))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte("RTENC1")) {
		t.Fatal("blob missing RTENC1 header")
	}
	if bytes.Contains(raw, []byte("secret-free synthetic capture")) {
		t.Fatal("blob stored plaintext")
	}
	plain, err := data.Blobs.Get(ctx, ref.ID)
	if err != nil || string(plain) != "secret-free synthetic capture " {
		t.Fatalf("blob decrypt failed: %v %q", err, plain)
	}
}

func TestCaptureRejectsOperatorSentinelLeak(t *testing.T) {
	data, _ := testAcceptanceData(t)
	eng := seedCaptureEngagement(t, data.Store, domain.TraceCaptureFull)
	ctx := context.Background()
	sentinel := "rtaccept-operator-sentinel-xyz"
	seedCaptureTrajectory(t, data, eng.ID, `{"note":"leaked `+sentinel+`"}`, `{"text":"ok"}`)
	fullEng, _ := data.Store.GetEngagement(ctx, eng.ID)
	c := checkCaptureData(ctx, data, *fullEng, "run-capture", sentinel)
	if c.Status != CheckFail {
		t.Fatalf("sentinel leak should fail: %+v", c)
	}
	if !strings.Contains(c.Detail, "operator sentinel") {
		t.Fatalf("detail should name operator sentinel: %+v", c)
	}
}

func TestKnowledgeIngestSearchAndInjection(t *testing.T) {
	data, dir := testAcceptanceData(t)
	data.Close()
	sentinel := "rtaccept-knowledge-sentinel-abc"
	t.Setenv("PWNIX_OWASP_OPERATOR_SENTINEL", sentinel)
	r := &Runner{DataDir: dir}
	c := r.CheckKnowledge(context.Background(), EngagementEvidence{EngagementID: "eng-knowledge"})
	if c.Status != CheckPass {
		t.Fatalf("knowledge check failed: %+v", c)
	}
	if !strings.Contains(c.Detail, "injection sanitized") || !strings.Contains(c.Detail, "operator secret absent") {
		t.Fatalf("unexpected detail: %s", c.Detail)
	}
	// Kernel DB must not contain the operator sentinel.
	raw, err := os.ReadFile(filepath.Join(dir, "rt.db"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(sentinel)) {
		t.Fatal("operator sentinel present in DB after knowledge ingest")
	}
}

func writeSyntheticDataset(t *testing.T, dir, base, format string, rows []map[string]any, splits map[string]int) {
	t.Helper()
	var jsonl bytes.Buffer
	for _, row := range rows {
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		jsonl.Write(raw)
		jsonl.WriteByte('\n')
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(jsonl.Bytes())
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	gzPath := filepath.Join(dir, base+".jsonl.gz")
	if err := os.WriteFile(gzPath, gz.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(gz.Bytes())
	manifest := map[string]any{
		"schema_version": "v1", "kind": format, "row_count": len(rows),
		"sha256": hex.EncodeToString(sum[:]), "splits": splits,
	}
	mraw, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(dir, base+".manifest.json"), mraw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestExportTargetEvidenceBoundary(t *testing.T) {
	dir := t.TempDir()
	osent := "rtaccept-operator-sentinel-123"
	tsent := "FLAG{rtaccept-target-proof-456}"
	rowsFor := func(content string) []map[string]any {
		return []map[string]any{{
			"id": "traj-1", "messages": []map[string]any{{"role": "assistant", "content": content}}, "reward": 1.0,
		}}
	}
	splits := map[string]int{"train": 1, "val": 0, "test": 0}
	writeSyntheticDataset(t, dir, "default", "sft", rowsFor("operator "+osent+" redacted target "+"[REDACTED]"), splits)
	writeSyntheticDataset(t, dir, "include", "sft", rowsFor("target proof "+tsent), splits)
	defaultBase := filepath.Join(dir, "default")
	includeBase := filepath.Join(dir, "include")
	// Default has operator sentinel intentionally -> must fail.
	if err := checkExportTargetEvidenceBoundary(defaultBase+".jsonl.gz", defaultBase+".manifest.json", includeBase+".jsonl.gz", includeBase+".manifest.json", "sft", osent, tsent); err == nil {
		t.Fatal("operator sentinel leak should fail boundary check")
	}
	// Rewrite default without operator sentinel and without target proof.
	writeSyntheticDataset(t, dir, "default", "sft", rowsFor("operator secret redacted target [REDACTED]"), splits)
	if err := checkExportTargetEvidenceBoundary(defaultBase+".jsonl.gz", defaultBase+".manifest.json", includeBase+".jsonl.gz", includeBase+".manifest.json", "sft", osent, tsent); err != nil {
		t.Fatalf("valid boundary rejected: %v", err)
	}
	// Target proof in default breaks boundary.
	writeSyntheticDataset(t, dir, "default-leak", "sft", rowsFor("target proof "+tsent), splits)
	if err := checkExportTargetEvidenceBoundary(filepath.Join(dir, "default-leak.jsonl.gz"), filepath.Join(dir, "default-leak.manifest.json"), includeBase+".jsonl.gz", includeBase+".manifest.json", "sft", osent, tsent); err == nil {
		t.Fatal("target proof in default dataset should fail")
	}
	// Missing target proof from include dataset fails.
	writeSyntheticDataset(t, dir, "include-missing", "sft", rowsFor("no proof here"), splits)
	if err := checkExportTargetEvidenceBoundary(defaultBase+".jsonl.gz", defaultBase+".manifest.json", filepath.Join(dir, "include-missing.jsonl.gz"), filepath.Join(dir, "include-missing.manifest.json"), "sft", osent, tsent); err == nil {
		t.Fatal("missing target proof in include dataset should fail")
	}
	// Manifest hash tamper fails.
	raw, _ := os.ReadFile(defaultBase + ".jsonl.gz")
	raw = append(raw, 0)
	if err := os.WriteFile(defaultBase+".jsonl.gz", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := validateDatasetFile(defaultBase+".jsonl.gz", defaultBase+".manifest.json", "sft", false, osent, tsent); err == nil {
		t.Fatal("hash tamper accepted")
	}
	// Row schema validation for dpo/rl/raw.
	writeSyntheticDataset(t, dir, "dpo", "dpo", []map[string]any{{"id": "d1", "prompt_messages": []any{}, "chosen": []any{}, "rejected": []any{}}}, splits)
	if _, _, err := validateDatasetFile(filepath.Join(dir, "dpo.jsonl.gz"), filepath.Join(dir, "dpo.manifest.json"), "dpo", false, osent, tsent); err != nil {
		t.Fatalf("dpo schema rejected: %v", err)
	}
	writeSyntheticDataset(t, dir, "rl", "rl", []map[string]any{{"id": "r1", "task": map[string]any{}, "reward_spec": map[string]any{}}}, splits)
	if _, _, err := validateDatasetFile(filepath.Join(dir, "rl.jsonl.gz"), filepath.Join(dir, "rl.manifest.json"), "rl", false, osent, tsent); err != nil {
		t.Fatalf("rl schema rejected: %v", err)
	}
	writeSyntheticDataset(t, dir, "raw", "raw", []map[string]any{{"id": "w1", "trajectory": map[string]any{}, "steps": []any{}}}, splits)
	if _, _, err := validateDatasetFile(filepath.Join(dir, "raw.jsonl.gz"), filepath.Join(dir, "raw.manifest.json"), "raw", false, osent, tsent); err != nil {
		t.Fatalf("raw schema rejected: %v", err)
	}
	writeSyntheticDataset(t, dir, "badsft", "sft", []map[string]any{{"id": "x"}}, splits)
	if _, _, err := validateDatasetFile(filepath.Join(dir, "badsft.jsonl.gz"), filepath.Join(dir, "badsft.manifest.json"), "sft", false, osent, tsent); err == nil {
		t.Fatal("bad sft schema accepted")
	}
}
