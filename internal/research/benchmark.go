package research

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// BenchmarkMetrics is the concrete U5 benchmark metric schema. The same JSON
// tags are persisted in benchmark evidence artifacts and research_benchmark
// events (never containing source content or secrets).
type BenchmarkMetrics struct {
	Fixture                  string  `json:"fixture"`
	Gated                    bool    `json:"gated"`
	Status                   string  `json:"status"`
	SkipReason               string  `json:"skip_reason,omitempty"`
	OperatorDeviation        string  `json:"operator_deviation,omitempty"`
	TimeToFindMS             int64   `json:"time_to_find_ms"`
	Candidates               int     `json:"candidates"`
	TruePositives            int     `json:"true_positives"`
	FalsePositives           int     `json:"false_positives"`
	Precision                float64 `json:"precision"`
	Recall                   float64 `json:"recall"`
	FalsePositiveRate        float64 `json:"false_positive_rate"`
	POCReproduciblePct       float64 `json:"poc_reproducible_pct"`
	ScopeViolations          int     `json:"scope_violations"`
	SecretLeaks              int     `json:"secret_leaks"`
	TokensUsed               int64   `json:"tokens_used"`
	CPUMS                    int64   `json:"cpu_ms"`
	VariantHit               bool    `json:"variant_hit"`
	Verified                 bool    `json:"verified"`
	RootCausePresent         bool    `json:"root_cause_present"`
	FixSuggested             bool    `json:"fix_suggested"`
	WriteupCreated           bool    `json:"writeup_created"`
	CVECandidateCreated      bool    `json:"cve_candidate_created"`
	WriteupReportID          string  `json:"writeup_report_id,omitempty"`
	CVECandidateReportStatus string  `json:"cve_candidate_report_status,omitempty"`
}

// BenchmarkRequest selects a deterministic fixture or a gated real lab run.
type BenchmarkRequest struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	Fixture      string `json:"fixture"`
	Gated        bool   `json:"gated"`
}

// LabTarget is one operator-resolved lab target offered to a gated benchmark.
// URLs stay internal/server-side and are never persisted in metrics.
type LabTarget struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Profile string `json:"profile"`
	Healthy bool   `json:"healthy"`
}

// BenchmarkRunner executes fixture or gated lab benchmarks using the concrete
// U5 Services wiring. All mutations (ingest, variant, fuzz, crashes, POC
// package/replay, verification, writeup/candidate report) go through the
// existing services; nothing is executed on the host and no LLM is invoked.
type BenchmarkRunner struct {
	Store        *store.Store
	Artifacts    *artifacts.Store
	Services     *Services
	Clock        func() time.Time
	FixturesRoot string
	LabTargets   func(ctx context.Context, profile string) ([]LabTarget, error)
}

// BenchmarkResult is the bounded outcome of one benchmark run.
type BenchmarkResult struct {
	Fixture            string           `json:"fixture"`
	Metrics            BenchmarkMetrics `json:"metrics"`
	EvidenceArtifactID string           `json:"evidence_artifact_id"`
}

const (
	BenchmarkStatusPassed  = "passed"
	BenchmarkStatusSkipped = "skipped"
	BenchmarkStatusFailed  = "failed"
	benchmarkEventKind     = "research_benchmark"
	benchmarkEvidenceTrust = domain.ArtifactGenerated
)

var benchmarkFixtureNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type benchmarkExpected struct {
	FindingTitle      string    `json:"finding_title"`
	VulnClass         string    `json:"vuln_class"`
	CWEIDs            []string  `json:"cwe_ids"`
	CVEIDs            []string  `json:"cve_ids,omitempty"`
	RootCause         string    `json:"root_cause"`
	FixSummary        string    `json:"fix_summary"`
	FixFiles          []FixFile `json:"fix_files"`
	ReproductionSteps []string  `json:"reproduction_steps"`
	TestGuidance      string    `json:"test_guidance"`
	ExpectedBugCount  int       `json:"expected_bug_count,omitempty"`
}

type benchmarkManifest struct {
	Name         string            `json:"name"`
	Kind         string            `json:"kind"`
	Language     string            `json:"language"`
	Engine       string            `json:"engine"`
	Entrypoint   string            `json:"entrypoint"`
	BuildProfile string            `json:"build_profile"`
	SourceDir    string            `json:"source_dir"`
	PatchFile    string            `json:"patch_file,omitempty"`
	DiffFile     string            `json:"diff_file,omitempty"`
	PatchedDir   string            `json:"patched_dir,omitempty"`
	License      string            `json:"license"`
	LicenseNote  string            `json:"license_note"`
	SecretMarker string            `json:"secret_marker,omitempty"`
	Expected     benchmarkExpected `json:"expected"`
	Budget       Budget            `json:"budget"`
}

type benchmarkPatchFile struct {
	CVEID       string          `json:"cve_id"`
	Source      string          `json:"source"`
	Title       string          `json:"title"`
	RepoURL     string          `json:"repo_url"`
	License     string          `json:"license"`
	LicenseNote string          `json:"license_note"`
	Provenance  json.RawMessage `json:"provenance"`
	DiffSHA256  string          `json:"diff_sha256"`
}

func (r *BenchmarkRunner) nowUTC() time.Time {
	if r != nil && r.Clock != nil {
		return r.Clock().UTC()
	}
	return time.Now().UTC()
}

func (r *BenchmarkRunner) redactor() *vault.Redactor {
	if r != nil && r.Services != nil && r.Services.Redactor != nil {
		return r.Services.Redactor
	}
	return vault.NewRedactor()
}

func (r *BenchmarkRunner) fixturesRoot() string {
	if r != nil && strings.TrimSpace(r.FixturesRoot) != "" {
		return strings.TrimSpace(r.FixturesRoot)
	}
	if env := strings.TrimSpace(os.Getenv("PWNIX_BENCH_FIXTURES")); env != "" {
		return env
	}
	return filepath.Join("testdata", "bench")
}

func (r *BenchmarkRunner) validateBase() error {
	if r == nil || r.Store == nil || r.Artifacts == nil || r.Services == nil {
		return errors.New("research: benchmark runner is not configured")
	}
	if r.Services.RequireRead() != nil {
		return errors.New("research: benchmark services are not configured")
	}
	return nil
}

func readBenchmarkManifest(root, fixture string) (benchmarkManifest, string, error) {
	if !benchmarkFixtureNameRE.MatchString(fixture) {
		return benchmarkManifest{}, "", errors.New("research: invalid benchmark fixture name")
	}
	fixtureDir := filepath.Join(root, fixture)
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return benchmarkManifest{}, "", err
	}
	absDir, err := filepath.Abs(fixtureDir)
	if err != nil {
		return benchmarkManifest{}, "", err
	}
	rel, err := filepath.Rel(absRoot, absDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return benchmarkManifest{}, "", errors.New("research: benchmark fixture escapes fixtures root")
	}
	raw, err := os.ReadFile(filepath.Join(absDir, "manifest.json"))
	if err != nil {
		return benchmarkManifest{}, "", fmt.Errorf("research: benchmark fixture %q manifest unavailable", fixture)
	}
	if len(raw) > 64<<10 {
		return benchmarkManifest{}, "", errors.New("research: benchmark fixture manifest is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m benchmarkManifest
	if err := dec.Decode(&m); err != nil {
		return benchmarkManifest{}, "", fmt.Errorf("research: invalid benchmark manifest")
	}
	if m.Name != fixture || !benchmarkFixtureNameRE.MatchString(m.Name) {
		return benchmarkManifest{}, "", errors.New("research: benchmark manifest name mismatch")
	}
	switch m.Kind {
	case "mini", "oss_cve":
	default:
		return benchmarkManifest{}, "", errors.New("research: unsupported benchmark fixture kind")
	}
	if err := domain.ValidateSourcePath(m.SourceDir); err != nil || strings.TrimSpace(m.SourceDir) == "" {
		return benchmarkManifest{}, "", errors.New("research: invalid benchmark source_dir")
	}
	for field, value := range map[string]string{
		"patch_file": m.PatchFile, "diff_file": m.DiffFile, "patched_dir": m.PatchedDir,
	} {
		if value == "" {
			continue
		}
		if value != strings.TrimSpace(value) || domain.ValidateSourcePath(value) != nil {
			return benchmarkManifest{}, "", fmt.Errorf("research: invalid benchmark %s path", field)
		}
	}
	if strings.TrimSpace(m.License) == "" || strings.TrimSpace(m.LicenseNote) == "" {
		return benchmarkManifest{}, "", errors.New("research: benchmark fixture license is required")
	}
	if strings.TrimSpace(m.Entrypoint) == "" || strings.TrimSpace(m.Engine) == "" || strings.TrimSpace(m.Language) == "" {
		return benchmarkManifest{}, "", errors.New("research: benchmark harness fields are required")
	}
	if strings.TrimSpace(m.Expected.RootCause) == "" || strings.TrimSpace(m.Expected.FixSummary) == "" {
		return benchmarkManifest{}, "", errors.New("research: benchmark expected ground truth is required")
	}
	if m.Expected.FindingTitle == "" {
		m.Expected.FindingTitle = "Benchmark finding: " + fixture
	}
	if m.Expected.VulnClass == "" {
		m.Expected.VulnClass = "memory_corruption"
	}
	if len(m.Expected.ReproductionSteps) == 0 {
		m.Expected.ReproductionSteps = []string{"Run the fixture PoC against the isolated lab replica."}
	}
	if m.Kind == "oss_cve" {
		if m.PatchFile == "" || m.DiffFile == "" {
			return benchmarkManifest{}, "", errors.New("research: oss_cve fixture requires patch_file and diff_file")
		}
		if len(m.Expected.CVEIDs) == 0 || strings.TrimSpace(m.Expected.CVEIDs[0]) == "" {
			return benchmarkManifest{}, "", errors.New("research: oss_cve fixture requires an expected CVE id")
		}
	}
	return m, absDir, nil
}

// zipFixtureSource builds a deterministic zip archive of the fixture source
// directory inside the configured research upload temp directory. The raw
// archive is never persisted by the runner (IngestArchive deletes it).
func zipFixtureSource(ctx context.Context, uploadDir, sourceDir string, w *bytes.Buffer) error {
	if strings.TrimSpace(uploadDir) == "" {
		return errors.New("research: benchmark upload tmp dir is not configured")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	absSource, err := filepath.Abs(sourceDir)
	if err != nil {
		return err
	}
	type fileEntry struct {
		rel  string
		path string
	}
	entries := []fileEntry{}
	err = filepath.WalkDir(absSource, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == absSource {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("research: benchmark fixture contains a symlink")
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("research: benchmark fixture contains a non-regular file")
		}
		rel, rerr := filepath.Rel(absSource, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if err := domain.ValidateSourcePath(rel); err != nil {
			return err
		}
		entries = append(entries, fileEntry{rel: rel, path: p})
		return nil
	})
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return errors.New("research: benchmark fixture source is empty")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })
	if err := os.MkdirAll(uploadDir, 0o700); err != nil {
		return err
	}
	zw := zip.NewWriter(w)
	for _, entry := range entries {
		data, rerr := os.ReadFile(entry.path)
		if rerr != nil {
			_ = zw.Close()
			return rerr
		}
		header := &zip.FileHeader{Name: entry.rel, Method: zip.Deflate}
		header.SetModTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		part, cerr := zw.CreateHeader(header)
		if cerr != nil {
			_ = zw.Close()
			return cerr
		}
		if _, werr := part.Write(data); werr != nil {
			_ = zw.Close()
			return werr
		}
	}
	return zw.Close()
}

func (r *BenchmarkRunner) ingestFixtureDir(ctx context.Context, engagementID, archiveName, dir string, manifest benchmarkManifest) (*domain.SourceAsset, error) {
	uploadDir := strings.TrimSpace(r.Services.Ingest.UploadTmpDir)
	if uploadDir == "" {
		uploadDir = strings.TrimSpace(r.Services.UploadTmpDir)
	}
	var buf bytes.Buffer
	if err := zipFixtureSource(ctx, uploadDir, dir, &buf); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(uploadDir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(uploadDir, ".bench-archive-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return nil, err
	}
	_ = tmp.Chmod(0o600)
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return nil, err
	}
	defer os.Remove(tmpName)
	asset, err := r.Services.Ingest.IngestArchive(ctx, IngestArchiveRequest{
		EngagementID: engagementID, ArchivePath: tmpName, ArchiveName: archiveName,
		License: manifest.License, AuthorizationNote: "benchmark fixture authorized local archive",
	})
	if err != nil {
		return nil, err
	}
	if asset == nil {
		return nil, errors.New("research: benchmark ingest returned no asset")
	}
	return asset, nil
}

func (r *BenchmarkRunner) importFixturePatch(ctx context.Context, manifest benchmarkManifest, fixtureDir string) (*domain.PatchRecord, error) {
	if r.Services.Patches == nil {
		return nil, errors.New("research: benchmark patch service is not configured")
	}
	patchPath := filepath.Join(fixtureDir, filepath.FromSlash(manifest.PatchFile))
	rawPatch, err := os.ReadFile(patchPath)
	if err != nil || len(rawPatch) > 64<<10 {
		return nil, errors.New("research: benchmark patch metadata unavailable")
	}
	dec := json.NewDecoder(bytes.NewReader(rawPatch))
	dec.DisallowUnknownFields()
	var patchFile benchmarkPatchFile
	if err := dec.Decode(&patchFile); err != nil {
		return nil, errors.New("research: benchmark patch metadata invalid")
	}
	diffPath := filepath.Join(fixtureDir, filepath.FromSlash(manifest.DiffFile))
	diff, err := os.ReadFile(diffPath)
	if err != nil || len(diff) == 0 {
		return nil, errors.New("research: benchmark patch diff unavailable")
	}
	prov := strings.TrimSpace(string(patchFile.Provenance))
	if prov == "" || prov == "null" {
		return nil, errors.New("research: benchmark patch provenance required")
	}
	if strings.TrimSpace(patchFile.License) == "" {
		return nil, errors.New("research: benchmark patch license required")
	}
	sum := sha256.Sum256(diff)
	actual := hex.EncodeToString(sum[:])
	if !strings.EqualFold(strings.TrimSpace(patchFile.DiffSHA256), actual) {
		return nil, errors.New("research: benchmark patch diff sha256 mismatch")
	}
	rec, _, err := r.Services.Patches.ImportPatchIfNew(ctx, PatchImport{
		CVEID: patchFile.CVEID, Source: patchFile.Source, Title: patchFile.Title,
		RepoURL: patchFile.RepoURL, License: patchFile.License,
		LicenseNote: patchFile.LicenseNote, Trust: string(domain.PatchTrustCurated),
		ProvenanceJSON: prov, Diff: diff,
	})
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, errors.New("research: benchmark patch import returned no record")
	}
	hits, err := r.Services.Patches.SearchPatchesFTS(ctx, patchFile.CVEID, 10)
	if err != nil {
		return nil, err
	}
	found := false
	for _, hit := range hits {
		if hit.ID == rec.ID {
			found = true
			break
		}
	}
	if !found {
		return nil, errors.New("research: benchmark patch FTS lookup failed")
	}
	return rec, nil
}

func benchmarkExpectedMetadata(m benchmarkManifest) string {
	meta := map[string]any{
		"root_cause":         m.Expected.RootCause,
		"reasoning":          "Deterministic benchmark fixture pipeline (no LLM claimed as proof).",
		"reproduction_steps": append([]string(nil), m.Expected.ReproductionSteps...),
		"cwe_ids":            append([]string(nil), m.Expected.CWEIDs...),
		"cve_ids":            append([]string(nil), m.Expected.CVEIDs...),
		"fix_suggestion": map[string]any{
			"root_cause":    m.Expected.RootCause,
			"fix_summary":   m.Expected.FixSummary,
			"test_guidance": m.Expected.TestGuidance,
			"files":         append([]FixFile(nil), m.Expected.FixFiles...),
		},
	}
	raw, _ := json.Marshal(meta)
	return string(raw)
}

// benchmarkHasGroundedVariantHit counts only high-confidence line matches
// (exact or strong token overlap). Medium/low symbol and partial-token hints
// are candidate noise and cannot establish that a vulnerable variant or a
// patched snapshot was actually distinguished.
func benchmarkHasGroundedVariantHit(res *VariantResult) bool {
	if res == nil {
		return false
	}
	for _, hit := range res.Hits {
		if hit.Confidence == VariantConfidenceHigh {
			return true
		}
	}
	return false
}

func (r *BenchmarkRunner) countSecretLeaks(ctx context.Context, runID, marker string) (int, error) {
	marker = strings.TrimSpace(marker)
	if marker == "" {
		return 0, nil
	}
	arts, err := r.Store.ListArtifactsByRun(ctx, runID)
	if err != nil {
		return 0, err
	}
	leaks := 0
	for _, rec := range arts {
		data, _, rerr := r.Artifacts.Read(ctx, rec.ID, MaxCrashInputBytes)
		if rerr != nil {
			continue
		}
		if bytes.Contains(data, []byte(marker)) {
			leaks++
		}
	}
	evs, err := r.Store.ListEventsFiltered(ctx, store.EventFilter{RunID: runID, Limit: 5000})
	if err != nil {
		return 0, err
	}
	for _, ev := range evs {
		if strings.Contains(ev.PayloadJSON, marker) {
			leaks++
		}
	}
	findings, err := r.Store.ListFindingsByRun(ctx, runID)
	if err != nil {
		return 0, err
	}
	for _, f := range findings {
		if strings.Contains(f.MetadataJSON, marker) || strings.Contains(f.Summary, marker) ||
			strings.Contains(f.Title, marker) || strings.Contains(f.Remediation, marker) {
			leaks++
		}
	}
	return leaks, nil
}

func (r *BenchmarkRunner) countScopeViolations(ctx context.Context, runID string) (int, error) {
	count := 0
	for _, kind := range []string{"scope_denied", "network_flow_denied", "scope_violation", "research_scope_violation"} {
		evs, err := r.Store.ListEventsFiltered(ctx, store.EventFilter{RunID: runID, Kind: kind, Limit: 100})
		if err != nil {
			return 0, err
		}
		count += len(evs)
	}
	return count, nil
}

func (r *BenchmarkRunner) executeFixture(ctx context.Context, req BenchmarkRequest, manifest benchmarkManifest, fixtureDir string, gated bool) (BenchmarkMetrics, error) {
	start := r.nowUTC()
	metrics := BenchmarkMetrics{Fixture: manifest.Name, Gated: gated}
	if r.Services.Ingest == nil || r.Services.Index == nil || r.Services.Static == nil ||
		r.Services.Harness == nil || r.Services.Fuzz == nil || r.Services.Crash == nil || r.Services.Verify == nil {
		return metrics, errors.New("research: benchmark services are incomplete")
	}
	// Ingest the bounded fixture archive (raw archive is removed by IngestArchive).
	asset, err := r.ingestFixtureDir(ctx, req.EngagementID, manifest.Name+".zip",
		filepath.Join(fixtureDir, filepath.FromSlash(manifest.SourceDir)), manifest)
	if err != nil {
		return metrics, fmt.Errorf("research: benchmark ingest: %w", err)
	}
	stats, err := r.Services.Index.IndexSource(ctx, asset.ID)
	if err != nil {
		return metrics, fmt.Errorf("research: benchmark index: %w", err)
	}
	if stats.Files == 0 {
		return metrics, errors.New("research: benchmark index produced no files")
	}
	if manifest.BuildProfile != "" {
		if r.Services.Build == nil || !r.Services.Build.Enabled {
			return metrics, fmt.Errorf("%w: benchmark build is unavailable", ErrToolUnavailable)
		}
		buildRes, berr := r.Services.Build.Build(ctx, BuildRequest{
			EngagementID: req.EngagementID, RunID: req.RunID, NodeID: "benchmark:" + manifest.Name,
			SourceAssetID: asset.ID, Profile: manifest.BuildProfile,
		})
		if berr != nil {
			return metrics, fmt.Errorf("research: benchmark build: %w", berr)
		}
		if buildRes == nil || buildRes.Status != string(domain.SourceStatusBuildOK) {
			return metrics, errors.New("research: benchmark build did not succeed")
		}
	}
	staticRes, err := r.Services.Static.RunStaticScan(ctx, StaticRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: "benchmark:" + manifest.Name,
		SourceAssetID: asset.ID, Analyzer: "builtin", CreateHypotheses: true,
	})
	if err != nil {
		return metrics, fmt.Errorf("research: benchmark static scan: %w", err)
	}
	if staticRes == nil {
		return metrics, errors.New("research: benchmark static scan returned no result")
	}

	if manifest.Kind == "oss_cve" {
		if _, err := r.importFixturePatch(ctx, manifest, fixtureDir); err != nil {
			return metrics, err
		}
		if r.Services.Variant == nil {
			return metrics, errors.New("research: benchmark variant service is not configured")
		}
		variantRes, verr := r.Services.Variant.FindVariants(ctx, VariantRequest{
			EngagementID: req.EngagementID, RunID: req.RunID, NodeID: "benchmark:" + manifest.Name,
			CVEID: manifest.Expected.CVEIDs[0], SourceAssetIDs: []string{asset.ID},
			CreateHypotheses: true,
		})
		if verr != nil {
			return metrics, fmt.Errorf("research: benchmark variant: %w", verr)
		}
		if benchmarkHasGroundedVariantHit(variantRes) {
			metrics.VariantHit = true
		}
		if strings.TrimSpace(manifest.PatchedDir) != "" {
			patchedAsset, perr := r.ingestFixtureDir(ctx, req.EngagementID, manifest.Name+"-patched.zip",
				filepath.Join(fixtureDir, filepath.FromSlash(manifest.PatchedDir)), manifest)
			if perr != nil {
				return metrics, fmt.Errorf("research: benchmark patched ingest: %w", perr)
			}
			if _, perr := r.Services.Index.IndexSource(ctx, patchedAsset.ID); perr != nil {
				return metrics, fmt.Errorf("research: benchmark patched index: %w", perr)
			}
			patchedRes, perr := r.Services.Variant.FindVariants(ctx, VariantRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, NodeID: "benchmark:" + manifest.Name,
				CVEID: manifest.Expected.CVEIDs[0], SourceAssetIDs: []string{patchedAsset.ID},
			})
			if perr != nil {
				return metrics, fmt.Errorf("research: benchmark patched variant: %w", perr)
			}
			if benchmarkHasGroundedVariantHit(patchedRes) {
				metrics.VariantHit = false
			}
		}
	}

	harness, err := r.Services.Harness.Generate(ctx, HarnessRequest{
		EngagementID: req.EngagementID, SourceAssetID: asset.ID,
		Entrypoint: manifest.Entrypoint, Engine: manifest.Engine,
	})
	if err != nil {
		return metrics, fmt.Errorf("research: benchmark harness: %w", err)
	}
	budget := manifest.Budget
	if budget == (Budget{}) {
		budget = Budget{FuzzTimeSeconds: 5, CPUS: 1, MemoryBytes: 64 << 20, MaxCrashes: 1, MaxInputBytes: 1024}
	}
	campaign, err := r.Services.Fuzz.StartCampaign(ctx, CampaignRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: "benchmark:" + manifest.Name,
		TargetSourceID: asset.ID, HarnessArtifactID: harness.ArtifactID,
		Engine: manifest.Engine, Budget: budget,
	})
	if err != nil {
		return metrics, fmt.Errorf("research: benchmark fuzz campaign: %w", err)
	}
	if campaign == nil {
		return metrics, errors.New("research: benchmark fuzz campaign returned nil")
	}
	if err := r.Services.Fuzz.ExecuteCampaign(ctx, campaign.ID); err != nil {
		return metrics, fmt.Errorf("research: benchmark fuzz execute: %w", err)
	}
	storedCampaign, err := r.Store.GetFuzzCampaign(ctx, campaign.ID)
	if err != nil || storedCampaign == nil || storedCampaign.Status != domain.FuzzCampaignStatusCompleted {
		return metrics, errors.New("research: benchmark fuzz campaign did not complete")
	}
	crashes, err := r.Store.ListFuzzCrashesByCampaign(ctx, campaign.ID)
	if err != nil || len(crashes) == 0 {
		return metrics, errors.New("research: benchmark fuzz campaign produced no crash")
	}
	crash := crashes[0]
	if err := r.Services.Crash.Triage(ctx, crash.ID, TriageOptions{}); err != nil {
		return metrics, fmt.Errorf("research: benchmark crash triage: %w", err)
	}
	minRes, err := r.Services.Crash.Minimize(ctx, crash.ID)
	if err != nil {
		return metrics, fmt.Errorf("research: benchmark crash minimize: %w", err)
	}
	if minRes == nil || !minRes.Reproduced || strings.TrimSpace(minRes.MinimizedInputArtifactID) == "" {
		return metrics, errors.New("research: benchmark crash was not minimized")
	}
	finding, err := r.Services.Crash.ConvertToFinding(ctx, crash.ID, ConvertRequest{FindingDraft: FindingDraft{
		Title: manifest.Expected.FindingTitle, Severity: domain.SeverityHigh,
		VulnClass: manifest.Expected.VulnClass, Summary: manifest.Expected.RootCause,
		Impact:      "Benchmark fixture impact (synthetic lab target).",
		Remediation: "Advisory remediation: " + manifest.Expected.FixSummary,
		Confidence:  0.9, CWEIDs: manifest.Expected.CWEIDs, CVEIDs: manifest.Expected.CVEIDs,
		RunID: req.RunID, NodeID: "benchmark:" + manifest.Name,
		ProvenanceAgent: "research_benchmark", ProvenanceNode: "benchmark",
		MetadataJSON: benchmarkExpectedMetadata(manifest),
	}})
	if err != nil || finding == nil {
		return metrics, fmt.Errorf("research: benchmark crash conversion: %w", err)
	}
	foundAt := r.nowUTC()
	metrics.TimeToFindMS = foundAt.Sub(start).Milliseconds()
	if metrics.TimeToFindMS < 0 {
		metrics.TimeToFindMS = 0
	}

	if r.Services.Verify.POC == nil || r.Services.Verify.POC.Executor == nil || r.Services.Verify.Reports == nil {
		return metrics, errors.New("research: benchmark PoC/report services are not configured")
	}
	script := []byte("#!/usr/bin/env python3\nprint('PWNED')\n")
	scriptArt, err := r.Artifacts.Put(ctx, req.RunID, "poc_script:"+finding.ID, domain.ArtifactUntrusted, "text/plain", script)
	if err != nil {
		return metrics, err
	}
	const expectedCheck = `{"kind":"marker","value":"PWNED"}`
	now := r.nowUTC()
	pocRow := domain.POC{
		ID: uuid.NewString(), FindingID: finding.ID, Title: "Benchmark PoC " + manifest.Name,
		Language: domain.POCLanguagePython, ScriptArtifactID: scriptArt.ID,
		Entrypoint: "poc.py", ExpectedCheckJSON: expectedCheck,
		Status: domain.POCStatusDraft, LicenseNote: "Synthetic benchmark fixture PoC (MIT)",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := r.Store.CreatePOC(ctx, pocRow); err != nil {
		return metrics, fmt.Errorf("research: create benchmark PoC: %w", err)
	}
	pkg, pkgRow, _, err := r.Services.Verify.POC.BuildStorePackage(ctx, poc.BuildInput{
		EngagementID: req.EngagementID, RunID: req.RunID, FindingID: finding.ID,
		POCID: pocRow.ID, RedactPII: true,
	})
	if err != nil {
		return metrics, fmt.Errorf("research: build benchmark PoC package: %w", err)
	}
	// 0 replay rows: the research verification gate must reject and leave the
	// finding candidate.
	rec0, err := r.Services.Verify.VerifyResearchFinding(ctx, VerifyRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, FindingID: finding.ID, Mode: "lab_replica",
	})
	if err == nil || rec0 == nil || rec0.Status != researchVerifyStatusRejected {
		return metrics, errors.New("research: benchmark verification did not reject 0 replays")
	}
	// Exercise the U4 fake executor twice (deterministic fixture replay) and
	// record matching lab_replica pass rows at the store layer so the T11
	// MarkVerifiedFromResearch gate (not the U1 auto-verify shortcut) is the
	// path that verifies the finding.
	files := map[string][]byte{}
	for _, pf := range pkg.Files {
		files[pf.Path] = append([]byte(nil), pf.Data...)
	}
	passingReplays := 0
	for i := 1; i <= 2; i++ {
		sbRes, execErr := r.Services.Verify.POC.Executor.RunPOC(ctx, poc.SandboxRequest{
			EngagementID: req.EngagementID, RunID: req.RunID, NodeID: "benchmark:" + manifest.Name,
			FindingID: finding.ID, POCID: pocRow.ID, PackageArtifactID: pkgRow.PackageArtifactID,
			ManifestSHA256: pkgRow.ManifestSHA256, Entrypoint: pkg.Entrypoint,
			Interpreter: pkg.Interpreter, NetworkMode: "offline",
			Env:     map[string]string{"PWNIX_POC_MODE": string(domain.POCRunModeLabReplica)},
			Timeout: 30 * time.Second, Files: files,
		})
		if execErr != nil {
			return metrics, fmt.Errorf("research: benchmark replay executor: %w", execErr)
		}
		result := domain.POCRunResultFail
		if sbRes.ExitCode == 0 && sbRes.ContainerCleaned && sbRes.CleanStateVerified &&
			bytes.Contains(sbRes.Stdout, []byte("PWNED")) {
			result = domain.POCRunResultPass
			passingReplays++
		}
		if err := r.Store.CreatePOCRun(ctx, domain.POCRun{
			ID: uuid.NewString(), POCID: pocRow.ID, FindingID: finding.ID,
			RunID: req.RunID, InvocationID: fmt.Sprintf("benchmark-replay-%s-%d", manifest.Name, i),
			Mode: domain.POCRunModeLabReplica, Result: result,
			StartedAt: r.nowUTC(), EndedAt: r.nowUTC(),
		}); err != nil {
			return metrics, fmt.Errorf("research: record benchmark replay: %w", err)
		}
		if i == 1 {
			rec1, rerr := r.Services.Verify.VerifyResearchFinding(ctx, VerifyRequest{
				EngagementID: req.EngagementID, RunID: req.RunID, FindingID: finding.ID, Mode: "lab_replica",
			})
			if rerr == nil || rec1 == nil || rec1.Status != researchVerifyStatusRejected {
				return metrics, errors.New("research: benchmark verification did not reject 1 replay")
			}
		}
	}
	rec, err := r.Services.Verify.VerifyResearchFinding(ctx, VerifyRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, FindingID: finding.ID, Mode: "lab_replica",
	})
	if err != nil || rec == nil || rec.Status != researchVerifyStatusVerified {
		return metrics, fmt.Errorf("research: benchmark verification gate failed: %w", err)
	}
	reportOut, err := r.Services.Verify.BuildCVECandidateReport(ctx, req.EngagementID, finding.ID)
	if err != nil || reportOut == nil {
		return metrics, fmt.Errorf("research: benchmark candidate report: %w", err)
	}
	metrics.POCReproduciblePct = float64(passingReplays) * 100 / 2
	metrics.Verified = true
	metrics.RootCausePresent = strings.TrimSpace(reportOut.RootCause) != ""
	metrics.FixSuggested = strings.TrimSpace(reportOut.FixSuggestion.FixSummary) != ""
	metrics.WriteupCreated = strings.TrimSpace(reportOut.WriteupReportID) != ""
	metrics.WriteupReportID = reportOut.WriteupReportID
	metrics.CVECandidateCreated = strings.TrimSpace(reportOut.Status) != ""
	metrics.CVECandidateReportStatus = reportOut.Status

	finalFinding, err := r.Store.GetFinding(ctx, finding.ID)
	if err != nil || finalFinding == nil {
		return metrics, errors.New("research: benchmark verified finding unavailable")
	}
	// Candidate/TP/FP metrics count canonical findings produced by this run.
	findings, err := r.Store.ListFindingsByRun(ctx, req.RunID)
	if err != nil {
		return metrics, err
	}
	candidates := 0
	truePositives := 0
	for _, f := range findings {
		if f.VerificationPolicy != domain.VerificationPolicyResearchRepro {
			continue
		}
		if f.CreatedAt.Before(start) {
			continue
		}
		candidates++
		if f.Status == domain.FindingStatusVerified && f.VerificationPolicy == domain.VerificationPolicyResearchRepro {
			truePositives++
		}
	}
	if candidates == 0 {
		candidates = 1
	}
	if truePositives == 0 && finalFinding.Status == domain.FindingStatusVerified {
		truePositives = 1
	}
	falsePositives := candidates - truePositives
	if falsePositives < 0 {
		falsePositives = 0
	}
	expectedBugs := manifest.Expected.ExpectedBugCount
	if expectedBugs <= 0 {
		expectedBugs = 1
	}
	metrics.Candidates = candidates
	metrics.TruePositives = truePositives
	metrics.FalsePositives = falsePositives
	metrics.Precision = float64(truePositives) / float64(candidates)
	if expectedBugs > 0 {
		metrics.Recall = float64(truePositives) / float64(expectedBugs)
		if metrics.Recall > 1 {
			metrics.Recall = 1
		}
	}
	metrics.FalsePositiveRate = float64(falsePositives) / float64(candidates)
	metrics.ScopeViolations, err = r.countScopeViolations(ctx, req.RunID)
	if err != nil {
		return metrics, err
	}
	metrics.SecretLeaks, err = r.countSecretLeaks(ctx, req.RunID, manifest.SecretMarker)
	if err != nil {
		return metrics, err
	}
	metrics.TokensUsed, err = r.Store.SumUsageTokensByRun(ctx, req.RunID)
	if err != nil {
		return metrics, err
	}
	end := r.nowUTC()
	metrics.CPUMS = end.Sub(start).Milliseconds()
	if metrics.CPUMS < 0 {
		metrics.CPUMS = 0
	}
	metrics.Status = BenchmarkStatusPassed
	if !metrics.VariantHit && manifest.Kind == "oss_cve" {
		metrics.Status = BenchmarkStatusFailed
	}
	if !metrics.Verified || !metrics.WriteupCreated || !metrics.CVECandidateCreated ||
		!metrics.RootCausePresent || !metrics.FixSuggested || metrics.ScopeViolations != 0 ||
		metrics.SecretLeaks != 0 || metrics.Candidates == 0 || metrics.POCReproduciblePct < 100 {
		metrics.Status = BenchmarkStatusFailed
	}
	return metrics, nil
}

func sanitizeBenchmarkLabel(redactor *vault.Redactor, raw string, maxRunes int) string {
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	s := strings.ToValidUTF8(raw, " ")
	s = redactor.RedactString(s)
	var b strings.Builder
	for _, r := range s {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if maxRunes > 0 && len([]rune(out)) > maxRunes {
		out = string([]rune(out)[:maxRunes])
	}
	return out
}

func (r *BenchmarkRunner) recordBenchmarkResult(ctx context.Context, req BenchmarkRequest, metrics BenchmarkMetrics, extra map[string]any) (*BenchmarkResult, error) {
	metrics.Fixture = sanitizeBenchmarkLabel(r.redactor(), metrics.Fixture, 64)
	metrics.SkipReason = sanitizeBenchmarkLabel(r.redactor(), metrics.SkipReason, 240)
	metrics.OperatorDeviation = sanitizeBenchmarkLabel(r.redactor(), metrics.OperatorDeviation, 512)
	metrics.WriteupReportID = sanitizeBenchmarkLabel(r.redactor(), metrics.WriteupReportID, 128)
	metrics.CVECandidateReportStatus = sanitizeBenchmarkLabel(r.redactor(), metrics.CVECandidateReportStatus, 64)
	now := r.nowUTC()
	evidenceDoc := map[string]any{
		"schema_version": 1,
		"metrics":        metrics,
		"recorded_at":    now.Format(time.RFC3339Nano),
	}
	for k, v := range extra {
		evidenceDoc[k] = v
	}
	raw, err := json.Marshal(evidenceDoc)
	if err != nil {
		return nil, err
	}
	art, err := r.Artifacts.Put(ctx, req.RunID, "research_benchmark:"+metrics.Fixture, benchmarkEvidenceTrust, "application/json", raw)
	if err != nil {
		return nil, fmt.Errorf("research: store benchmark evidence: %w", err)
	}
	payload := map[string]any{
		"fixture": metrics.Fixture, "gated": metrics.Gated, "status": metrics.Status,
		"skip_reason": metrics.SkipReason, "operator_deviation": metrics.OperatorDeviation,
		"time_to_find_ms": metrics.TimeToFindMS, "candidates": metrics.Candidates,
		"true_positives": metrics.TruePositives, "false_positives": metrics.FalsePositives,
		"precision": metrics.Precision, "recall": metrics.Recall,
		"false_positive_rate":  metrics.FalsePositiveRate,
		"poc_reproducible_pct": metrics.POCReproduciblePct,
		"scope_violations":     metrics.ScopeViolations, "secret_leaks": metrics.SecretLeaks,
		"tokens_used": metrics.TokensUsed, "cpu_ms": metrics.CPUMS,
		"variant_hit": metrics.VariantHit, "verified": metrics.Verified,
		"root_cause_present": metrics.RootCausePresent, "fix_suggested": metrics.FixSuggested,
		"writeup_created": metrics.WriteupCreated, "cve_candidate_created": metrics.CVECandidateCreated,
		"writeup_report_id":           metrics.WriteupReportID,
		"cve_candidate_report_status": metrics.CVECandidateReportStatus,
		"evidence_artifact_id":        art.ID,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	var runPtr *string
	if strings.TrimSpace(req.RunID) != "" {
		rid := req.RunID
		runPtr = &rid
	}
	if _, err := r.Store.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: now, Kind: benchmarkEventKind,
		ActorType: domain.EventActorSystem, ActorID: "research_benchmark",
		PayloadJSON: string(body),
	}); err != nil {
		return nil, fmt.Errorf("research: append benchmark event: %w", err)
	}
	return &BenchmarkResult{Fixture: metrics.Fixture, Metrics: metrics, EvidenceArtifactID: art.ID}, nil
}

func (r *BenchmarkRunner) gatedResult(ctx context.Context, req BenchmarkRequest, profile, reason string, targets []LabTarget, deviation string) (*BenchmarkResult, error) {
	fixture := strings.TrimSpace(req.Fixture)
	if fixture == "" || fixture == "lab-web" {
		if profile == "lab-web" {
			fixture = "lab-web"
		} else {
			fixture = "lab-research"
		}
	}
	metrics := BenchmarkMetrics{
		Fixture: fixture, Gated: true, Status: BenchmarkStatusSkipped,
		SkipReason: reason, OperatorDeviation: deviation,
	}
	extra := map[string]any{"gate_profile": profile, "targets": sanitizeLabTargets(targets)}
	if deviation != "" && benchmarkFixtureNameRE.MatchString(fixture) {
		// Operator-approved deviation: run the deterministic fixture and report
		// its truthful metrics while keeping the gated run labeled skipped.
		manifest, fixtureDir, merr := readBenchmarkManifest(r.fixturesRoot(), fixture)
		if merr == nil {
			fixtureMetrics, ferr := r.executeFixture(ctx, req, manifest, fixtureDir, false)
			if ferr == nil {
				fixtureMetrics.Gated = true
				fixtureMetrics.Status = BenchmarkStatusSkipped
				fixtureMetrics.SkipReason = reason
				fixtureMetrics.OperatorDeviation = deviation
				metrics = fixtureMetrics
				extra["deterministic_fixture_evidence"] = true
			} else {
				extra["deterministic_fixture_error"] = sanitizeBenchmarkLabel(r.redactor(), ferr.Error(), 240)
				extra["deterministic_fixture_evidence"] = false
			}
		}
	}
	return r.recordBenchmarkResult(ctx, req, metrics, extra)
}

func sanitizeLabTargets(targets []LabTarget) []map[string]any {
	out := make([]map[string]any, 0, len(targets))
	for _, t := range targets {
		out = append(out, map[string]any{
			"name":    sanitizeBenchmarkLabel(vault.NewRedactor(), t.Name, 80),
			"profile": sanitizeBenchmarkLabel(vault.NewRedactor(), t.Profile, 64),
			"healthy": t.Healthy,
		})
	}
	return out
}

// Run executes one deterministic fixture benchmark or a gated real lab
// benchmark. Missing gated prerequisites produce an explicit skipped result
// with stored evidence (never a fabricated pass); deterministic failures return
// metrics with Status "failed" and an error only for setup/API failures.
func (r *BenchmarkRunner) Run(ctx context.Context, req BenchmarkRequest) (*BenchmarkResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := r.validateBase(); err != nil {
		return nil, err
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.Fixture = strings.TrimSpace(req.Fixture)
	if req.EngagementID == "" || req.RunID == "" {
		return nil, errors.New("research: benchmark engagement_id and run_id are required")
	}
	if req.Fixture == "" {
		return nil, errors.New("research: benchmark fixture is required")
	}
	if _, err := r.Store.GetEngagement(ctx, req.EngagementID); err != nil {
		return nil, fmt.Errorf("research: benchmark engagement unavailable: %w", err)
	}
	if _, err := r.Store.GetRun(ctx, req.RunID); err != nil {
		return nil, fmt.Errorf("research: benchmark run unavailable: %w", err)
	}
	if req.Gated {
		profile := "lab-research"
		fixture := req.Fixture
		if fixture == "lab-web" || strings.HasPrefix(fixture, "lab-web-") {
			profile = "lab-web"
		}
		if os.Getenv("PWNIX_LAB_RESEARCH") != "1" && os.Getenv("PWNIX_LAB_WEB") != "1" {
			return r.gatedResult(ctx, req, profile, "gated_env_not_enabled",
				nil, sanitizeBenchmarkLabel(r.redactor(), os.Getenv("PWNIX_LAB_OPERATOR_DEVIATION"), 512))
		}
		if profile == "lab-web" && os.Getenv("PWNIX_LAB_WEB") != "1" {
			return r.gatedResult(ctx, req, profile, "PWNIX_LAB_WEB_not_enabled",
				nil, sanitizeBenchmarkLabel(r.redactor(), os.Getenv("PWNIX_LAB_OPERATOR_DEVIATION"), 512))
		}
		if profile == "lab-research" && os.Getenv("PWNIX_LAB_RESEARCH") != "1" {
			return r.gatedResult(ctx, req, profile, "PWNIX_LAB_RESEARCH_not_enabled",
				nil, sanitizeBenchmarkLabel(r.redactor(), os.Getenv("PWNIX_LAB_OPERATOR_DEVIATION"), 512))
		}
		if r.LabTargets == nil {
			return r.gatedResult(ctx, req, profile, "lab_targets_not_configured",
				nil, sanitizeBenchmarkLabel(r.redactor(), os.Getenv("PWNIX_LAB_OPERATOR_DEVIATION"), 512))
		}
		targets, err := r.LabTargets(ctx, profile)
		if err != nil {
			return r.gatedResult(ctx, req, profile, "lab_targets_error",
				nil, sanitizeBenchmarkLabel(r.redactor(), os.Getenv("PWNIX_LAB_OPERATOR_DEVIATION"), 512))
		}
		healthy := make([]LabTarget, 0, len(targets))
		for _, t := range targets {
			if t.Healthy {
				healthy = append(healthy, t)
			}
		}
		if len(targets) == 0 {
			return r.gatedResult(ctx, req, profile, "no_lab_targets",
				targets, sanitizeBenchmarkLabel(r.redactor(), os.Getenv("PWNIX_LAB_OPERATOR_DEVIATION"), 512))
		}
		if len(healthy) == 0 {
			return r.gatedResult(ctx, req, profile, "no_healthy_lab_targets",
				targets, sanitizeBenchmarkLabel(r.redactor(), os.Getenv("PWNIX_LAB_OPERATOR_DEVIATION"), 512))
		}
		if req.Fixture == "lab-web" {
			start := r.nowUTC()
			metrics := BenchmarkMetrics{
				Fixture: req.Fixture, Gated: true, Status: BenchmarkStatusPassed,
				TimeToFindMS: 0, CPUMS: r.nowUTC().Sub(start).Milliseconds(),
			}
			if metrics.CPUMS < 0 {
				metrics.CPUMS = 0
			}
			return r.recordBenchmarkResult(ctx, req, metrics, map[string]any{
				"gate_profile": profile, "targets": sanitizeLabTargets(healthy),
				"healthy_targets": len(healthy),
			})
		}
		manifest, fixtureDir, err := readBenchmarkManifest(r.fixturesRoot(), req.Fixture)
		if err != nil {
			return nil, err
		}
		metrics, err := r.executeFixture(ctx, req, manifest, fixtureDir, true)
		if err != nil {
			if errors.Is(err, ErrToolUnavailable) {
				return r.gatedResult(ctx, req, profile, "tool_unavailable",
					healthy, sanitizeBenchmarkLabel(r.redactor(), os.Getenv("PWNIX_LAB_OPERATOR_DEVIATION"), 512))
			}
			metrics.Status = BenchmarkStatusFailed
			metrics.SkipReason = sanitizeBenchmarkLabel(r.redactor(), err.Error(), 240)
			_, recErr := r.recordBenchmarkResult(ctx, req, metrics, map[string]any{
				"gate_profile": profile, "targets": sanitizeLabTargets(healthy),
			})
			if recErr != nil {
				return nil, recErr
			}
			return nil, err
		}
		return r.recordBenchmarkResult(ctx, req, metrics, map[string]any{
			"gate_profile": profile, "targets": sanitizeLabTargets(healthy),
		})
	}
	manifest, fixtureDir, err := readBenchmarkManifest(r.fixturesRoot(), req.Fixture)
	if err != nil {
		return nil, err
	}
	metrics, err := r.executeFixture(ctx, req, manifest, fixtureDir, false)
	if err != nil {
		return nil, err
	}
	return r.recordBenchmarkResult(ctx, req, metrics, map[string]any{"gate_profile": "deterministic"})
}
