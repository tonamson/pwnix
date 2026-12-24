// Command rtexport exports redacted teacher/student datasets from captured
// trajectories and verified reward labels into gzip-compressed JSONL plus a
// manifest, and records the export in dataset_exports with an encrypted copy
// of the manifest in the capture blob store.
//
// Environment:
//   - PWNIX_DATA_DIR: root data directory (default ~/.pwnix, or ~/.rt-research if only that exists). When unset
//     and PWNIX_DB_PATH is set, the data dir defaults to the DB file's parent.
//   - PWNIX_DB_PATH: SQLite database path (default <DataDir>/rt.db).
//   - PWNIX_MASTER_KEY_PATH: AES-256-GCM master key path (default
//     <DataDir>/master.key, loaded with the existing secrets.LoadOrCreate
//     convention).
//   - PWNIX_TRAJECTORY_BLOB_DIR: encrypted blob store directory (default
//     <DataDir>/blobs; objects are stored at <dir>/objects/<sha256>). The
//     encrypted manifest artifact is always stored here.
//   - PWNIX_DATASET_DIR: default directory for relative -out paths (default
//     <DataDir>/datasets). Absolute -out paths are used as-is. Output files
//     are "<out>.jsonl.gz" and "<out>.manifest.json".
//   - PWNIX_LLM_API_KEY / PWNIX_AUTH_TOKEN: optional exact secrets registered for
//     the export-time redaction double-check (values are never logged).
//
// Captured blobs are already redacted by the capture pipeline; the exporter
// re-runs redaction (vault.Redactor default patterns plus known exact provider
// keys/vault credentials plus PII patterns) over every assembled text field
// before writing any output. Errors never include captured content or secret
// values.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/config"
	"pwnix/internal/domain"
	"pwnix/internal/envx"
	"pwnix/internal/evidence"
	"pwnix/internal/providers"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

const (
	schemaVersionV1 = "v1"

	formatSFT = "sft"
	formatDPO = "dpo"
	formatRL  = "rl"
	formatRaw = "raw"

	splitTrain = "train"
	splitVal   = "val"
	splitTest  = "test"
	splitAll   = "all"

	splitHashPrefix          = "rtexport-split-v1:"
	maxDatasetNameBytes      = 255
	manifestMediaType        = "application/json"
	eventKindDatasetExported = "dataset_exported"
	eventActorIDExport       = "rtexport"
	cleanupTimeout           = 5 * time.Second
)

// exportOptions is the validated CLI + environment configuration.
type exportOptions struct {
	OutBase       string
	Format        domain.DatasetKind
	Since         *time.Time
	Until         *time.Time
	SinceFilter   string
	UntilFilter   string
	EngagementID  string
	Profile       domain.EngagementProfile
	Sources       []domain.TrajectorySource
	MinReward     *float64
	Split         string
	SchemaVersion string
	DataDir       string
	DBPath        string
	MasterKeyPath string
	BlobDir       string
	DatasetDir    string
	EnvSecrets    []string
	// IncludeTargetEvidence, when set, preserves export-authorized raw
	// target-evidence proof (ATEC) in the dataset instead of redacting it,
	// and records provenance counts in the manifest. Requires an engagement
	// filter; operator secrets are still always redacted.
	IncludeTargetEvidence bool
}

// exportFilters is persisted in the manifest and dataset_exports.filter_json.
type exportFilters struct {
	Since        string   `json:"since,omitempty"`
	Until        string   `json:"until,omitempty"`
	EngagementID string   `json:"engagement_id,omitempty"`
	Profile      string   `json:"profile,omitempty"`
	Sources      []string `json:"sources"`
	MinReward    *float64 `json:"min_reward,omitempty"`
	Split        string   `json:"split"`
}

// exportManifest is the plaintext manifest written next to the dataset and
// encrypted into the blob store (dataset_exports.manifest_artifact_id).
type exportManifest struct {
	SchemaVersion string         `json:"schema_version"`
	Kind          string         `json:"kind"`
	Filters       exportFilters  `json:"filters"`
	RowCount      int            `json:"row_count"`
	SHA256        string         `json:"sha256"`
	CreatedAt     time.Time      `json:"created_at"`
	Splits        map[string]int `json:"splits"`
	// TargetEvidenceRows counts export-authorized target-evidence captures
	// whose raw proof was preserved in this dataset (ATEC). Zero/omitted for
	// default exports that carry only refs and hashes.
	TargetEvidenceRows int `json:"target_evidence_rows,omitempty"`
	// OperatorSecretRedactions counts operator-secret redaction markers
	// emitted while preserving target proof. Omitted when not applicable.
	OperatorSecretRedactions int `json:"operator_secret_redactions,omitempty"`
}

type exportSummary struct {
	Kind               string         `json:"kind"`
	RowCount           int            `json:"row_count"`
	SHA256             string         `json:"sha256"`
	ManifestArtifactID string         `json:"manifest_artifact_id"`
	Splits             map[string]int `json:"splits"`
}

func main() {
	os.Exit(runMain(os.Args[1:], envx.Getenv, os.Stdout, os.Stderr))
}

// runMain is the testable entry point. Writers are optional; when omitted it
// writes the summary to stdout and errors to stderr.
func runMain(args []string, env func(string) string, writers ...io.Writer) int {
	stdout := io.Writer(os.Stdout)
	stderr := io.Writer(os.Stderr)
	if len(writers) > 0 && writers[0] != nil {
		stdout = writers[0]
	}
	if len(writers) > 1 && writers[1] != nil {
		stderr = writers[1]
	}
	if env == nil {
		env = func(string) string { return "" }
	}

	fs := flag.NewFlagSet("rtexport", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "output base path (relative paths resolve under PWNIX_DATASET_DIR)")
	format := fs.String("format", "", "dataset format: sft|dpo|rl|raw")
	since := fs.String("since", "", "include trajectories created at/after this RFC3339 time")
	until := fs.String("until", "", "include trajectories created at/before this RFC3339 time")
	engagement := fs.String("engagement", "", "filter by engagement id")
	profile := fs.String("profile", "", "filter by engagement profile: web|apt_internal|cloud|research")
	source := fs.String("source", "", "comma list of trajectory sources: run,supervisor,assistant (default all)")
	minReward := fs.String("min-reward", "", "include trajectories with total reward >= value")
	split := fs.String("split", splitAll, "filter/display split: train|val|test|all")
	schemaVersion := fs.String("schema-version", schemaVersionV1, "dataset schema version (only v1 supported)")
	includeTargetEvidence := fs.Bool("include-target-evidence", false, "preserve export-authorized raw target-evidence proof (ATEC) in the dataset; requires -engagement; operator secrets are still redacted")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: rtexport -out PATH -format sft|dpo|rl|raw [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "rtexport: unexpected positional arguments")
		return 1
	}

	opts, err := buildOptions(env, flagInput{
		Out: *out, Format: *format, Since: *since, Until: *until,
		Engagement: *engagement, Profile: *profile, Source: *source, MinReward: *minReward,
		Split: *split, SchemaVersion: *schemaVersion, IncludeTargetEvidence: *includeTargetEvidence,
	})
	if err != nil {
		fmt.Fprintf(stderr, "rtexport: %v\n", err)
		return 1
	}

	summary, err := runExport(context.Background(), opts)
	if err != nil {
		fmt.Fprintf(stderr, "rtexport: %v\n", err)
		return 1
	}
	line, err := json.Marshal(summary)
	if err != nil {
		fmt.Fprintln(stderr, "rtexport: encode summary")
		return 1
	}
	if _, err := fmt.Fprintln(stdout, string(line)); err != nil {
		fmt.Fprintln(stderr, "rtexport: write summary")
		return 1
	}
	return 0
}

type flagInput struct {
	Out           string
	Format        string
	Since         string
	Until         string
	Engagement    string
	Profile       string
	Source        string
	MinReward     string
	Split         string
	SchemaVersion string

	IncludeTargetEvidence bool
}

// allTrajectorySources is the default -source set, in canonical order.
var allTrajectorySources = []domain.TrajectorySource{
	domain.TrajectorySourceRun, domain.TrajectorySourceSupervisor, domain.TrajectorySourceAssistant,
}

// parseSources validates the -source comma list; empty means all sources.
// The result is deduplicated and in canonical order.
func parseSources(raw string) ([]domain.TrajectorySource, error) {
	if strings.TrimSpace(raw) == "" {
		return allTrajectorySources, nil
	}
	want := map[domain.TrajectorySource]bool{}
	for _, part := range strings.Split(raw, ",") {
		src := domain.TrajectorySource(strings.ToLower(strings.TrimSpace(part)))
		if !src.Valid() {
			return nil, errors.New("invalid -source: must be a comma list of run,supervisor,assistant")
		}
		want[src] = true
	}
	var out []domain.TrajectorySource
	for _, src := range allTrajectorySources {
		if want[src] {
			out = append(out, src)
		}
	}
	return out, nil
}

func envValue(getenv func(string) string, key string) string {
	if getenv == nil {
		return ""
	}
	return strings.TrimSpace(getenv(key))
}

func buildOptions(getenv func(string) string, in flagInput) (exportOptions, error) {
	format := strings.ToLower(strings.TrimSpace(in.Format))
	if format == "" {
		return exportOptions{}, errors.New("missing required -format (sft|dpo|rl|raw)")
	}
	kind := domain.DatasetKind(format)
	if !kind.Valid() {
		return exportOptions{}, errors.New("invalid -format: must be one of sft|dpo|rl|raw")
	}

	outRaw := strings.TrimSpace(in.Out)
	if outRaw == "" {
		return exportOptions{}, errors.New("missing required -out")
	}
	if strings.ContainsRune(outRaw, 0) {
		return exportOptions{}, errors.New("invalid -out")
	}

	if sv := strings.TrimSpace(in.SchemaVersion); sv != schemaVersionV1 {
		return exportOptions{}, errors.New("unsupported -schema-version: only v1 is supported")
	}

	split := strings.ToLower(strings.TrimSpace(in.Split))
	switch split {
	case splitTrain, splitVal, splitTest, splitAll:
	default:
		return exportOptions{}, errors.New("invalid -split: must be one of train|val|test|all")
	}

	var profile domain.EngagementProfile
	if raw := strings.TrimSpace(in.Profile); raw != "" {
		profile = domain.EngagementProfile(strings.ToLower(raw))
		if !profile.Valid() {
			return exportOptions{}, errors.New("invalid -profile: must be one of web|apt_internal|cloud|research")
		}
	}

	sources, err := parseSources(in.Source)
	if err != nil {
		return exportOptions{}, err
	}

	if in.IncludeTargetEvidence && strings.TrimSpace(in.Engagement) == "" {
		return exportOptions{}, errors.New("-include-target-evidence requires -engagement to scope authorized target proof")
	}

	var sincePtr, untilPtr *time.Time
	var sinceFilter, untilFilter string
	if raw := strings.TrimSpace(in.Since); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return exportOptions{}, errors.New("invalid -since: must be RFC3339")
		}
		t = t.UTC()
		sincePtr = &t
		sinceFilter = t.Format(time.RFC3339Nano)
	}
	if raw := strings.TrimSpace(in.Until); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return exportOptions{}, errors.New("invalid -until: must be RFC3339")
		}
		t = t.UTC()
		untilPtr = &t
		untilFilter = t.Format(time.RFC3339Nano)
	}
	if sincePtr != nil && untilPtr != nil && sincePtr.After(*untilPtr) {
		return exportOptions{}, errors.New("-since must not be after -until")
	}

	var minRewardPtr *float64
	if raw := strings.TrimSpace(in.MinReward); raw != "" {
		v, err := parseFiniteFloat(raw)
		if err != nil {
			return exportOptions{}, errors.New("invalid -min-reward: must be a finite number")
		}
		minRewardPtr = &v
	}

	// Resolve environment paths following internal/config conventions, with
	// optional PWNIX_DB_PATH / PWNIX_MASTER_KEY_PATH overrides.
	dataDirRaw := envValue(getenv, "PWNIX_DATA_DIR")
	dbPathRaw := envValue(getenv, "PWNIX_DB_PATH")
	var dataDir string
	if dataDirRaw == "" && dbPathRaw != "" {
		absDB, err := filepath.Abs(dbPathRaw)
		if err != nil {
			return exportOptions{}, errors.New("resolve PWNIX_DB_PATH")
		}
		dataDir = filepath.Dir(absDB)
	} else {
		if dataDirRaw == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return exportOptions{}, errors.New("resolve home directory")
			}
			dataDirRaw = config.DefaultDataDir(home)
		}
		abs, err := filepath.Abs(dataDirRaw)
		if err != nil {
			return exportOptions{}, errors.New("resolve PWNIX_DATA_DIR")
		}
		dataDir = abs
	}

	absOrJoin := func(raw, fallback string) (string, error) {
		if raw == "" {
			return filepath.Join(dataDir, fallback), nil
		}
		abs, err := filepath.Abs(raw)
		if err != nil {
			return "", errors.New("resolve path from environment")
		}
		return abs, nil
	}
	dbPath, err := absOrJoin(dbPathRaw, "rt.db")
	if err != nil {
		return exportOptions{}, err
	}
	keyPath, err := absOrJoin(envValue(getenv, "PWNIX_MASTER_KEY_PATH"), "master.key")
	if err != nil {
		return exportOptions{}, err
	}
	blobDir, err := absOrJoin(envValue(getenv, "PWNIX_TRAJECTORY_BLOB_DIR"), "blobs")
	if err != nil {
		return exportOptions{}, err
	}
	datasetDir, err := absOrJoin(envValue(getenv, "PWNIX_DATASET_DIR"), "datasets")
	if err != nil {
		return exportOptions{}, err
	}

	var outBase string
	if filepath.IsAbs(outRaw) {
		outBase = filepath.Clean(outRaw)
	} else {
		outBase = filepath.Clean(filepath.Join(datasetDir, outRaw))
	}
	if outBase == "" || outBase == string(filepath.Separator) || filepath.Base(outBase) == "." {
		return exportOptions{}, errors.New("invalid -out")
	}

	var envSecrets []string
	for _, key := range []string{"PWNIX_LLM_API_KEY", "PWNIX_AUTH_TOKEN"} {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			envSecrets = append(envSecrets, v)
		}
	}

	return exportOptions{
		OutBase:       outBase,
		Format:        kind,
		Since:         sincePtr,
		Until:         untilPtr,
		SinceFilter:   sinceFilter,
		UntilFilter:   untilFilter,
		EngagementID:  strings.TrimSpace(in.Engagement),
		Profile:       profile,
		Sources:       sources,
		MinReward:     minRewardPtr,
		Split:         split,
		SchemaVersion: schemaVersionV1,
		DataDir:       dataDir,
		DBPath:        dbPath,
		MasterKeyPath: keyPath,
		BlobDir:       blobDir,
		DatasetDir:    datasetDir,
		EnvSecrets:    envSecrets,

		IncludeTargetEvidence: in.IncludeTargetEvidence,
	}, nil
}

func parseFiniteFloat(raw string) (float64, error) {
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, errors.New("not finite")
	}
	return v, nil
}

type trajectoryRecord struct {
	tr      domain.Trajectory
	split   string
	rewards []domain.TrajectoryReward
	total   float64
	steps   []domain.TrajectoryStep
	calls   []domain.LLMCall // chat calls only (probes excluded)
}

type knowledgeContentState struct {
	loaded  bool
	content string
	ok      bool
}

type exportEngine struct {
	ctx             context.Context
	st              *store.Store
	blobs           *trajectory.BlobStore
	redactor        *vault.Redactor
	exactSecrets    []string
	knowledge       []domain.KnowledgeItem
	knowledgeCache  map[string]knowledgeContentState
	messageCache    map[string][]sftMessage
	runCache        map[string]*domain.Run
	runLoaded       map[string]bool
	usageByArtifact map[string]map[string]any

	// exemptor, when set (via -include-target-evidence), preserves raw
	// target-evidence proof scoped to engagementID while still redacting
	// operator secrets. operatorRedactions counts redaction markers emitted
	// on that path for the manifest provenance record.
	exemptor           evidence.Exemptor
	engagementID       string
	operatorRedactions int
}

func newExportEngine(ctx context.Context, st *store.Store, blobs *trajectory.BlobStore, redactor *vault.Redactor, exact []string, knowledge []domain.KnowledgeItem) *exportEngine {
	return &exportEngine{
		ctx:             ctx,
		st:              st,
		blobs:           blobs,
		redactor:        redactor,
		exactSecrets:    exact,
		knowledge:       knowledge,
		knowledgeCache:  map[string]knowledgeContentState{},
		messageCache:    map[string][]sftMessage{},
		runCache:        map[string]*domain.Run{},
		runLoaded:       map[string]bool{},
		usageByArtifact: map[string]map[string]any{},
	}
}

func runExport(ctx context.Context, opts exportOptions) (exportSummary, error) {
	var zero exportSummary
	if ctx == nil {
		return zero, errors.New("context is required")
	}
	st, err := store.Open(ctx, opts.DBPath)
	if err != nil {
		return zero, fmt.Errorf("open store: %w", err)
	}
	defer st.Close()

	sealer, err := secrets.LoadOrCreate(opts.MasterKeyPath)
	if err != nil {
		return zero, fmt.Errorf("load master key: %w", err)
	}
	blobs := &trajectory.BlobStore{Dir: opts.BlobDir, Sealer: sealer}
	redactor, exactSecrets := buildExportRedactor(ctx, st, sealer, opts.EnvSecrets)

	// Capture data may exist without a trajectory or with missing/outdated
	// assembly and rewards (for example when export runs after an engine run
	// without an explicit assembly call). Best-effort refresh before loading
	// records; existing/corrected reward rows are preserved unless missing or
	// stale relative to newer chat captures.
	assembleTrajectoriesBeforeExport(ctx, st, opts)
	// Chat trajectories (supervisor/assistant threads) derive rewards from
	// operator feedback, action outcomes and campaign confirmations.
	// Best-effort and idempotent, like assembly above.
	_ = st.SyncAllChatRewards(ctx)

	knowledge, err := loadKnowledgeItems(ctx, st)
	if err != nil {
		return zero, fmt.Errorf("load knowledge metadata: %w", err)
	}
	records, err := loadTrajectoryRecords(ctx, st, opts)
	if err != nil {
		return zero, fmt.Errorf("load trajectories: %w", err)
	}

	eng := newExportEngine(ctx, st, blobs, redactor, exactSecrets, knowledge)
	targetEvidenceRows := 0
	if opts.IncludeTargetEvidence {
		exemptor, count, err := loadTargetEvidenceExemptor(ctx, st, sealer, opts.DataDir, redactor, opts.EngagementID)
		if err != nil {
			return zero, fmt.Errorf("load target evidence: %w", err)
		}
		eng.exemptor = exemptor
		eng.engagementID = opts.EngagementID
		targetEvidenceRows = count
	}
	var rows []rowWithSplit
	switch opts.Format {
	case domain.DatasetKindSFT:
		rows, err = eng.buildSFTRows(records)
	case domain.DatasetKindDPO:
		rows, err = eng.buildDPORows(records)
	case domain.DatasetKindRL:
		rows, err = eng.buildRLRows(records)
	case domain.DatasetKindRaw:
		rows, err = eng.buildRawRows(records)
	default:
		err = errors.New("unsupported dataset format")
	}
	if err != nil {
		return zero, fmt.Errorf("build dataset rows: %w", err)
	}

	jsonl, splits, err := serializeRows(rows, exactSecrets)
	if err != nil {
		return zero, err
	}
	gz, err := gzipBytes(jsonl)
	if err != nil {
		return zero, err
	}
	hashHex := sha256Hex(gz)

	now := time.Now().UTC()
	filters := exportFilters{
		Since:        opts.SinceFilter,
		Until:        opts.UntilFilter,
		EngagementID: opts.EngagementID,
		Profile:      string(opts.Profile),
		Sources:      sourceStrings(opts.Sources),
		MinReward:    opts.MinReward,
		Split:        opts.Split,
	}
	manifest := exportManifest{
		SchemaVersion: opts.SchemaVersion,
		Kind:          string(opts.Format),
		Filters:       filters,
		RowCount:      len(rows),
		SHA256:        hashHex,
		CreatedAt:     now,
		Splits:        splits,

		TargetEvidenceRows:       targetEvidenceRows,
		OperatorSecretRedactions: eng.operatorRedactions,
	}
	filterBytes, err := json.Marshal(filters)
	if err != nil {
		return zero, errors.New("encode export filters")
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return zero, errors.New("encode export manifest")
	}
	manifestBytes = append(manifestBytes, '\n')
	if containsExactSecret(manifestBytes, exactSecrets) {
		return zero, errors.New("export redaction check failed")
	}

	gzPath := opts.OutBase + ".jsonl.gz"
	manifestPath := opts.OutBase + ".manifest.json"
	tx, err := prepareOutputs([]outputFile{
		{path: gzPath, data: gz},
		{path: manifestPath, data: manifestBytes},
	})
	if err != nil {
		return zero, fmt.Errorf("prepare output files: %w", err)
	}
	fail := func(err error) (exportSummary, error) {
		if rbErr := tx.rollback(); rbErr != nil {
			return zero, errors.Join(err, fmt.Errorf("rollback outputs: %w", rbErr))
		}
		return zero, err
	}

	manifestID := sha256Hex(manifestBytes)
	blobPath := filepath.Join(opts.BlobDir, "objects", manifestID)
	existedBefore := false
	if _, statErr := os.Stat(blobPath); statErr == nil {
		existedBefore = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fail(errors.New("stat manifest artifact failed"))
	}
	ref, err := blobs.Put(ctx, manifestBytes, manifestMediaType)
	if err != nil {
		return fail(fmt.Errorf("store manifest artifact: %w", err))
	}
	if ref.ID != manifestID || ref.SHA256 != manifestID {
		return fail(errors.New("manifest artifact hash mismatch"))
	}
	deleteNewBlob := func() error {
		if existedBefore {
			return nil
		}
		return blobs.Delete(manifestID)
	}

	name, err := deriveDatasetName(opts.OutBase, redactor)
	if err != nil {
		_ = deleteNewBlob()
		return fail(fmt.Errorf("derive dataset name: %w", err))
	}
	exportRow := domain.DatasetExport{
		ID:                 uuid.NewString(),
		Name:               name,
		Kind:               opts.Format,
		FilterJSON:         string(filterBytes),
		SchemaVersion:      opts.SchemaVersion,
		ManifestArtifactID: ref.ID,
		RowCount:           len(rows),
		Hash:               hashHex,
		CreatedAt:          now,
	}
	if err := st.CreateDatasetExport(ctx, exportRow); err != nil {
		joined := fmt.Errorf("persist dataset export: %w", err)
		if cleanupErr := deleteNewBlob(); cleanupErr != nil {
			joined = errors.Join(joined, cleanupErr)
		}
		return fail(joined)
	}
	if err := appendDatasetExportedEvent(ctx, st, exportRow, manifest); err != nil {
		joined := fmt.Errorf("append dataset_exported event: %w", err)
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		_, delErr := st.DB().ExecContext(cleanupCtx, `DELETE FROM dataset_exports WHERE id=?`, exportRow.ID)
		cancel()
		if delErr != nil {
			joined = errors.Join(joined, fmt.Errorf("rollback dataset export row: %w", delErr))
		}
		if cleanupErr := deleteNewBlob(); cleanupErr != nil {
			joined = errors.Join(joined, cleanupErr)
		}
		return fail(joined)
	}
	tx.commit()
	return exportSummary{
		Kind:               string(opts.Format),
		RowCount:           len(rows),
		SHA256:             hashHex,
		ManifestArtifactID: ref.ID,
		Splits:             splits,
	}, nil
}

func buildExportRedactor(ctx context.Context, st *store.Store, sealer *secrets.Sealer, envSecrets []string) (*vault.Redactor, []string) {
	r := vault.NewRedactor()
	seen := map[string]bool{}
	var exact []string
	add := func(raw []byte) {
		if len(raw) == 0 {
			return
		}
		s := string(raw)
		if strings.TrimSpace(s) == "" || s == vault.RedactionMarker || seen[s] {
			return
		}
		seen[s] = true
		exact = append(exact, s)
		r.AddSecret(s)
	}
	for _, s := range envSecrets {
		add([]byte(s))
	}
	if profiles, err := st.ListProviderProfiles(ctx); err == nil {
		for _, p := range profiles {
			if len(p.APIKeyEncrypted) > 0 {
				if plain, err := sealer.Open(p.APIKeyEncrypted); err == nil {
					add(plain)
				}
			}
			if len(p.ExtraHeadersEncrypted) > 0 {
				if plain, err := sealer.Open(p.ExtraHeadersEncrypted); err == nil {
					var headers map[string]string
					if json.Unmarshal(plain, &headers) == nil {
						for _, value := range headers {
							add([]byte(value))
						}
					} else {
						add(plain)
					}
				}
			}
		}
	}
	if engagements, err := st.ListEngagements(ctx); err == nil {
		for _, e := range engagements {
			creds, err := st.ListCredentialsByEngagement(ctx, e.ID)
			if err != nil {
				continue
			}
			for _, c := range creds {
				if len(c.SecretEncrypted) == 0 {
					continue
				}
				if plain, err := sealer.Open(c.SecretEncrypted); err == nil {
					add(plain)
				}
			}
		}
	}
	return r, exact
}

// loadTargetEvidenceExemptor builds an ATEC exemptor that preserves raw
// target-evidence proof for the given engagement while redacting operator
// secrets via the base redactor. Only captures that carry an active "export"
// exemption are read (via Service.OpenRaw with PurposeExport); captures
// without one are skipped so their proof stays redacted. Returns the exemptor
// and the number of captures whose raw proof was authorized for this export.
func loadTargetEvidenceExemptor(ctx context.Context, st *store.Store, sealer *secrets.Sealer, dataDir string, redactor *vault.Redactor, engagementID string) (evidence.Exemptor, int, error) {
	svc := &evidence.Service{
		Store:     st,
		Artifacts: &artifacts.Store{Records: st, Dir: filepath.Join(dataDir, "artifacts")},
		Sealer:    sealer,
	}
	exemptor := evidence.NewExemptor(redactor)
	captures, err := st.ListEvidenceCaptures(ctx, engagementID)
	if err != nil {
		return nil, 0, err
	}
	actor := evidence.Actor{Kind: "operator", ID: "rtexport"}
	count := 0
	for _, cap := range captures {
		if cap.Class != domain.SecretClassTargetEvidence || !cap.RawReadable {
			continue
		}
		raw, err := svc.OpenRaw(ctx, cap.ID, actor, evidence.PurposeExport)
		if err != nil {
			// Not export-authorized (no active export exemption) or purged:
			// leave this capture's proof redacted. Never fail the export.
			continue
		}
		if err := exemptor.AddScoped(engagementID, cap.ID, raw); err != nil {
			return nil, 0, err
		}
		count++
	}
	return exemptor, count, nil
}

const exportTimeLayout = "2006-01-02T15:04:05.000000000Z"

// assembleTrajectoriesBeforeExport refreshes trajectory assembly/rewards for
// runs with chat capture data before dataset rows are loaded. It is
// best-effort: missing/malformed optional tables or per-run errors never fail
// the export. Only runs matching the export engagement/profile/time/split
// filters are touched. Existing reward rows (including operator-corrected
// rewards) are never overwritten unless they are absent, stale relative to a
// newer chat capture, or an auto-computed summary whose trajectory metadata
// changed.
func assembleTrajectoriesBeforeExport(ctx context.Context, st *store.Store, opts exportOptions) {
	if st == nil {
		return
	}
	runIDs, err := listCaptureRunIDs(ctx, st)
	if err != nil {
		return
	}
	sort.Strings(runIDs)
	for _, runID := range runIDs {
		assembleRunForExport(ctx, st, opts, runID)
	}
}

func listCaptureRunIDs(ctx context.Context, st *store.Store) ([]string, error) {
	rows, err := st.DB().QueryContext(ctx, `SELECT DISTINCT run_id FROM llm_calls WHERE kind='chat' AND run_id <> '' ORDER BY run_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if strings.TrimSpace(id) != "" {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

func assembleRunForExport(ctx context.Context, st *store.Store, opts exportOptions, runID string) {
	run, err := st.GetRun(ctx, runID)
	if err != nil || run == nil {
		return
	}
	eng, err := st.GetEngagement(ctx, run.EngagementID)
	if err != nil || eng == nil {
		return
	}
	if opts.EngagementID != "" && run.EngagementID != opts.EngagementID {
		return
	}
	if opts.Profile != "" && eng.Profile.Effective() != opts.Profile {
		return
	}
	split := splitForEngagement(run.EngagementID)
	if opts.Split != splitAll && opts.Split != split {
		return
	}
	existing, err := st.ListTrajectoriesByRun(ctx, runID)
	if err != nil {
		return
	}
	var existingTraj *domain.Trajectory
	if len(existing) > 0 {
		cp := existing[0]
		existingTraj = &cp
	}
	candidateTime := run.CreatedAt
	if existingTraj != nil && !existingTraj.CreatedAt.IsZero() {
		candidateTime = existingTraj.CreatedAt
	}
	if opts.Since != nil && candidateTime.Before(*opts.Since) {
		return
	}
	if opts.Until != nil && candidateTime.After(*opts.Until) {
		return
	}
	nowFn := time.Now
	if existingTraj == nil && !candidateTime.IsZero() {
		created := candidateTime.UTC()
		nowFn = func() time.Time { return created }
	}
	assembler := &trajectory.Assembler{Store: st, Now: nowFn}
	assembled, err := assembler.AssembleRun(ctx, runID)
	if err != nil {
		return
	}
	rewards, err := st.ListTrajectoryRewards(ctx, assembled.ID)
	if err != nil {
		return
	}
	if existingTraj != nil && len(rewards) == 0 && !hasRunFactsForRewards(ctx, st, runID) {
		// Capture-only trajectories with no verifiable run facts (for example
		// manually seeded zero-reward fixtures) keep their zero reward rather
		// than gaining a scope-only reward from bare chat capture rows.
		return
	}
	latestCall, _ := latestChatCallTime(ctx, st, runID)
	assemblyChanged := existingTraj == nil || trajectoryAssemblyChanged(*existingTraj, assembled)
	if rewardsNeedRefresh(rewards, latestCall, assemblyChanged, assembled.RewardJSON) {
		_, _ = assembler.ComputeRewards(ctx, runID, trajectory.DefaultRewardWeights())
	}
}

// hasRunFactsForRewards reports whether a run has durable verifiable facts
// beyond bare chat capture rows. Missing optional tables are treated as empty.
func hasRunFactsForRewards(ctx context.Context, st *store.Store, runID string) bool {
	tableExists := func(name string) bool {
		var n int
		err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
		return err == nil && n > 0
	}
	countRun := func(table string) int {
		if !tableExists(table) {
			return 0
		}
		var n int
		if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE run_id=?`, runID).Scan(&n); err != nil {
			return 0
		}
		return n
	}
	for _, table := range []string{
		"case_items", "findings", "evidence", "poc_runs", "cleanup_actions",
		"tool_invocations", "approvals", "usage_records",
	} {
		if countRun(table) > 0 {
			return true
		}
	}
	if tableExists("events") {
		var n int
		if err := st.DB().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM events WHERE run_id=? AND kind NOT IN ('trajectory_captured','trajectory_rewarded')`,
			runID).Scan(&n); err == nil && n > 0 {
			return true
		}
	}
	if tableExists("agent_messages") && tableExists("agent_threads") {
		var n int
		if err := st.DB().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM agent_messages m JOIN agent_threads t ON t.id=m.thread_id WHERE t.run_id=?`,
			runID).Scan(&n); err == nil && n > 0 {
			return true
		}
	}
	return false
}

func trajectoryAssemblyChanged(old, updated domain.Trajectory) bool {
	return old.Status != updated.Status ||
		old.Outcome != updated.Outcome ||
		old.TeacherModel != updated.TeacherModel ||
		old.PromptVersion != updated.PromptVersion ||
		old.HarnessVersion != updated.HarnessVersion ||
		old.ThreadID != updated.ThreadID ||
		old.Profile.Effective() != updated.Profile.Effective() ||
		old.Environment.Effective() != updated.Environment.Effective()
}

func rewardsNeedRefresh(existing []domain.TrajectoryReward, latestChat time.Time, assemblyChanged bool, rewardJSON string) bool {
	if len(existing) == 0 {
		return true
	}
	var maxRewardTime time.Time
	for _, reward := range existing {
		if reward.Source == domain.RewardSourceOperator {
			// Operator corrections are authoritative; never overwrite them.
			return false
		}
		if reward.CreatedAt.After(maxRewardTime) {
			maxRewardTime = reward.CreatedAt
		}
	}
	if !latestChat.IsZero() && latestChat.After(maxRewardTime) {
		return true
	}
	return assemblyChanged && rewardJSONHasSummary(rewardJSON)
}

func rewardJSONHasSummary(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return false
	}
	_, hasTotal := obj["total"]
	_, hasCount := obj["reward_count"]
	return hasTotal && hasCount
}

func latestChatCallTime(ctx context.Context, st *store.Store, runID string) (time.Time, error) {
	var raw string
	err := st.DB().QueryRowContext(ctx, `SELECT COALESCE(MAX(created_at), '') FROM llm_calls WHERE run_id=? AND kind='chat'`, runID).Scan(&raw)
	if err != nil || strings.TrimSpace(raw) == "" {
		return time.Time{}, err
	}
	if t, err := time.Parse(exportTimeLayout, raw); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, nil
}

func loadKnowledgeItems(ctx context.Context, st *store.Store) ([]domain.KnowledgeItem, error) {
	rows, err := st.DB().QueryContext(ctx, `SELECT id FROM knowledge_items WHERE visibility=? ORDER BY created_at, id`, domain.KnowledgeVisibilityPublished)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	out := make([]domain.KnowledgeItem, 0, len(ids))
	for _, id := range ids {
		item, err := st.GetKnowledgeItem(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, nil
}

func loadTrajectoryRecords(ctx context.Context, st *store.Store, opts exportOptions) ([]trajectoryRecord, error) {
	rows, err := st.DB().QueryContext(ctx, `SELECT id FROM trajectories ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	out := make([]trajectoryRecord, 0, len(ids))
	for _, id := range ids {
		tr, err := st.GetTrajectory(ctx, id)
		if err != nil {
			return nil, err
		}
		if !trajectoryMatches(*tr, opts) {
			continue
		}
		split := splitForTrajectory(*tr)
		if opts.Split != splitAll && split != opts.Split {
			continue
		}
		rewards, err := st.ListTrajectoryRewards(ctx, tr.ID)
		if err != nil {
			return nil, err
		}
		total := totalReward(rewards, *tr)
		if opts.MinReward != nil && total < *opts.MinReward {
			continue
		}
		steps, err := st.ListTrajectorySteps(ctx, tr.ID)
		if err != nil {
			return nil, err
		}
		calls, err := st.ListLLMCallsByTrajectory(ctx, tr.ID)
		if err != nil {
			return nil, err
		}
		chatCalls := make([]domain.LLMCall, 0, len(calls))
		for _, c := range calls {
			if c.Kind == domain.LLMCallKindProbe {
				continue
			}
			chatCalls = append(chatCalls, c)
		}
		out = append(out, trajectoryRecord{
			tr:      *tr,
			split:   split,
			rewards: rewards,
			total:   total,
			steps:   steps,
			calls:   chatCalls,
		})
	}
	return out, nil
}

func sourceStrings(sources []domain.TrajectorySource) []string {
	if len(sources) == 0 {
		sources = allTrajectorySources
	}
	out := make([]string, len(sources))
	for i, src := range sources {
		out[i] = string(src)
	}
	return out
}

func trajectoryMatches(tr domain.Trajectory, opts exportOptions) bool {
	if len(opts.Sources) > 0 {
		ok := false
		for _, src := range opts.Sources {
			if tr.Source.Effective() == src {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if opts.EngagementID != "" && tr.EngagementID != opts.EngagementID {
		return false
	}
	if opts.Profile != "" && tr.Profile.Effective() != opts.Profile {
		return false
	}
	if opts.Since != nil && tr.CreatedAt.Before(*opts.Since) {
		return false
	}
	if opts.Until != nil && tr.CreatedAt.After(*opts.Until) {
		return false
	}
	return true
}

func totalReward(rewards []domain.TrajectoryReward, tr domain.Trajectory) float64 {
	if len(rewards) > 0 {
		var total float64
		for _, r := range rewards {
			total += r.Value * r.Weight
		}
		return total
	}
	trimmed := strings.TrimSpace(tr.RewardJSON)
	if trimmed == "" {
		return 0
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return 0
	}
	switch v := obj["total"].(type) {
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			return v
		}
	}
	return 0
}

// splitForTrajectory keys the split on the engagement so every trajectory of
// an engagement (runs and its Supervisor chat) lands in one split. Assistant
// chats have no engagement and split per thread instead.
func splitForTrajectory(tr domain.Trajectory) string {
	if tr.EngagementID == "" && tr.Source.Effective() == domain.TrajectorySourceAssistant {
		return splitForEngagement("assistant:" + tr.ThreadID)
	}
	return splitForEngagement(tr.EngagementID)
}

// splitForEngagement deterministically assigns an 80/10/10 train/val/test
// split from the engagement id (stable for every trajectory of an engagement,
// preventing train/test leakage).
func splitForEngagement(engagementID string) string {
	sum := sha256.Sum256([]byte(splitHashPrefix + engagementID))
	bucket := binary.BigEndian.Uint32(sum[:4]) % 100
	switch {
	case bucket < 80:
		return splitTrain
	case bucket < 90:
		return splitVal
	default:
		return splitTest
	}
}

func (e *exportEngine) clean(s string) (string, error) {
	if e.redactor == nil {
		return "", trajectory.ErrRedactorRequired
	}
	if e.exemptor != nil {
		// Authorized ATEC export: redact operator secrets with the base
		// patterns but preserve exact target-evidence proof registered for
		// this engagement. Count operator redaction markers for provenance.
		out := e.exemptor.RedactExcept(e.engagementID, s)
		e.operatorRedactions += strings.Count(out, vault.RedactionMarker)
		return strings.ToValidUTF8(out, "\uFFFD"), nil
	}
	out, err := trajectory.SanitizeForCapture(e.redactor, []byte(s))
	if err != nil {
		return "", err
	}
	return strings.ToValidUTF8(string(out), "\uFFFD"), nil
}

func (e *exportEngine) cleanJSONValue(v any) (any, error) {
	switch x := v.(type) {
	case string:
		return e.clean(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			clean, err := e.cleanJSONValue(x[i])
			if err != nil {
				return nil, err
			}
			out[i] = clean
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			cleanKey, err := e.clean(k)
			if err != nil {
				return nil, err
			}
			cleanVal, err := e.cleanJSONValue(val)
			if err != nil {
				return nil, err
			}
			out[cleanKey] = cleanVal
		}
		return out, nil
	default:
		return v, nil
	}
}

func (e *exportEngine) parseSanitizedJSONObject(raw string) (map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return nil, nil
	}
	clean, err := e.cleanJSONValue(obj)
	if err != nil {
		return nil, err
	}
	m, _ := clean.(map[string]any)
	return m, nil
}

func (e *exportEngine) readBlob(id string) ([]byte, error) {
	if strings.TrimSpace(id) == "" {
		return nil, nil
	}
	data, err := e.blobs.Get(e.ctx, id)
	if err != nil {
		return nil, fmt.Errorf("read artifact %s: %w", id, err)
	}
	return data, nil
}

// --- SFT / messages ---

type sftToolCall struct {
	ID        string `json:"id,omitempty"`
	Name      string `json:"name"`
	Arguments string `json:"arguments,omitempty"`
}

type sftTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
}

type sftMessage struct {
	Role       string        `json:"role"`
	Content    string        `json:"content,omitempty"`
	Reasoning  string        `json:"reasoning,omitempty"`
	ToolCalls  []sftToolCall `json:"tool_calls,omitempty"`
	ToolCallID string        `json:"tool_call_id,omitempty"`
	Name       string        `json:"name,omitempty"`
}

type sftRow struct {
	ID                string         `json:"id"`
	EngagementProfile string         `json:"engagement_profile"`
	Environment       string         `json:"environment"`
	TeacherModel      string         `json:"teacher_model,omitempty"`
	PromptVersion     string         `json:"prompt_version,omitempty"`
	Tools             []sftTool      `json:"tools,omitempty"`
	Messages          []sftMessage   `json:"messages"`
	Reward            float64        `json:"reward"`
	Metadata          map[string]any `json:"metadata,omitempty"`
}

type knowledgeEntry struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Title       string `json:"title"`
	Trust       string `json:"trust"`
	LicenseNote string `json:"license_note,omitempty"`
	SourceRef   string `json:"source_ref,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Version     int    `json:"version"`
	Content     string `json:"content,omitempty"`
}

type loadedStep struct {
	step      domain.TrajectoryStep
	content   string
	reasoning string
	toolCalls []sftToolCall
	usage     map[string]any
}

type storedToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type storedRequestEnvelope struct {
	Tools []storedToolSpec `json:"tools"`
}

type storedResponseEnvelope struct {
	Text          string               `json:"text"`
	ToolCalls     []providers.ToolCall `json:"tool_calls"`
	ReasoningText string               `json:"reasoning_text"`
}

func (e *exportEngine) buildSFTRows(records []trajectoryRecord) ([]rowWithSplit, error) {
	rows := make([]rowWithSplit, 0, len(records))
	for _, rec := range records {
		value, err := e.buildSFTRow(rec)
		if err != nil {
			return nil, err
		}
		rows = append(rows, rowWithSplit{value: value, split: rec.split})
	}
	return rows, nil
}

func (e *exportEngine) buildSFTRow(rec trajectoryRecord) (sftRow, error) {
	var row sftRow
	profile := rec.tr.Profile.Effective()
	env := rec.tr.Environment.Effective()
	row.EngagementProfile = string(profile)
	row.Environment = string(env)
	row.Reward = rec.total

	var err error
	if row.ID, err = e.clean(rec.tr.ID); err != nil {
		return row, err
	}
	teacherModel, promptVersion := rec.tr.TeacherModel, rec.tr.PromptVersion
	for _, c := range rec.calls {
		if strings.TrimSpace(c.Model) != "" {
			teacherModel = c.Model
		}
		if strings.TrimSpace(c.PromptVersion) != "" {
			promptVersion = c.PromptVersion
		}
	}
	if row.TeacherModel, err = e.clean(teacherModel); err != nil {
		return row, err
	}
	if row.PromptVersion, err = e.clean(promptVersion); err != nil {
		return row, err
	}

	if row.Tools, err = e.collectTools(rec.calls); err != nil {
		return row, err
	}
	if row.Messages, err = e.messagesFor(rec); err != nil {
		return row, err
	}
	knowledge, err := e.matchedKnowledge(rec.tr)
	if err != nil {
		return row, err
	}
	if row.Metadata, err = e.metadataFor(rec, knowledge, true); err != nil {
		return row, err
	}
	return row, nil
}

func (e *exportEngine) collectTools(calls []domain.LLMCall) ([]sftTool, error) {
	seen := map[string]bool{}
	var tools []sftTool
	for _, call := range calls {
		if call.Kind == domain.LLMCallKindProbe || call.RequestArtifactID == "" {
			continue
		}
		raw, err := e.readBlob(call.RequestArtifactID)
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			continue
		}
		var env storedRequestEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			// Oversized captured JSON can be intentionally truncated with the
			// truncation marker; skip tools from it rather than corrupting the
			// export (step content is preserved separately).
			continue
		}
		for _, spec := range env.Tools {
			name, err := e.clean(spec.Name)
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(name) == "" {
				continue
			}
			desc, err := e.clean(spec.Description)
			if err != nil {
				return nil, err
			}
			tool := sftTool{Name: name, Description: desc}
			if len(spec.InputSchema) > 0 {
				var schema any
				if err := json.Unmarshal(spec.InputSchema, &schema); err != nil {
					cleaned, err := e.clean(string(spec.InputSchema))
					if err != nil {
						return nil, err
					}
					schema = cleaned
				} else {
					schema, err = e.cleanJSONValue(schema)
					if err != nil {
						return nil, err
					}
				}
				encoded, err := json.Marshal(schema)
				if err != nil {
					return nil, fmt.Errorf("encode tool schema: %w", err)
				}
				tool.InputSchema = json.RawMessage(encoded)
			}
			key := tool.Name + "\x00" + tool.Description + "\x00" + string(tool.InputSchema)
			if !seen[key] {
				seen[key] = true
				tools = append(tools, tool)
			}
		}
	}
	sort.Slice(tools, func(i, j int) bool {
		if tools[i].Name != tools[j].Name {
			return tools[i].Name < tools[j].Name
		}
		if tools[i].Description != tools[j].Description {
			return tools[i].Description < tools[j].Description
		}
		return string(tools[i].InputSchema) < string(tools[j].InputSchema)
	})
	return tools, nil
}

func (e *exportEngine) messagesFor(rec trajectoryRecord) ([]sftMessage, error) {
	if cached, ok := e.messageCache[rec.tr.ID]; ok {
		copied := make([]sftMessage, len(cached))
		copy(copied, cached)
		return copied, nil
	}
	// Cache usage by artifact id across this trajectory's chat calls.
	for _, c := range rec.calls {
		e.registerUsage(c)
	}
	messages := make([]sftMessage, 0, len(rec.steps))
	for _, st := range rec.steps {
		loaded, err := e.loadStep(st)
		if err != nil {
			return nil, err
		}
		msg := sftMessage{
			Role:      stepRole(st),
			Content:   loaded.content,
			Reasoning: loaded.reasoning,
			ToolCalls: loaded.toolCalls,
		}
		if st.ToolCallID != "" {
			if msg.ToolCallID, err = e.clean(st.ToolCallID); err != nil {
				return nil, err
			}
		}
		if st.ToolName != "" {
			if msg.Name, err = e.clean(st.ToolName); err != nil {
				return nil, err
			}
		}
		messages = append(messages, msg)
	}
	e.messageCache[rec.tr.ID] = messages
	copied := make([]sftMessage, len(messages))
	copy(copied, messages)
	return copied, nil
}

func (e *exportEngine) registerUsage(call domain.LLMCall) {
	trimmed := strings.TrimSpace(call.UsageJSON)
	if trimmed == "" || trimmed == "{}" {
		return
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(trimmed), &raw); err != nil || len(raw) == 0 {
		return
	}
	cleanRaw, err := e.cleanJSONValue(raw)
	if err != nil {
		return
	}
	usage, _ := cleanRaw.(map[string]any)
	if len(usage) == 0 {
		return
	}
	for _, id := range []string{call.ResponseArtifactID, call.ReasoningArtifactID, call.RequestArtifactID} {
		if id == "" {
			continue
		}
		if _, exists := e.usageByArtifact[id]; !exists {
			e.usageByArtifact[id] = usage
		}
	}
}

func stepRole(st domain.TrajectoryStep) string {
	switch st.Kind {
	case domain.TrajectoryStepSystem:
		return string(providers.RoleSystem)
	case domain.TrajectoryStepUser:
		return string(providers.RoleUser)
	case domain.TrajectoryStepAssistant:
		return string(providers.RoleAssistant)
	case domain.TrajectoryStepTool:
		return string(providers.RoleTool)
	case domain.TrajectoryStepObservation:
		role := strings.ToLower(strings.TrimSpace(st.Role))
		if role == string(providers.RoleTool) {
			return string(providers.RoleTool)
		}
		return string(providers.RoleUser)
	case domain.TrajectoryStepReport:
		return string(providers.RoleAssistant)
	default:
		role := strings.ToLower(strings.TrimSpace(st.Role))
		if role != "" {
			return role
		}
		return string(providers.RoleUser)
	}
}

func (e *exportEngine) loadStep(st domain.TrajectoryStep) (loadedStep, error) {
	out := loadedStep{step: st}
	if strings.TrimSpace(st.ContentArtifactID) != "" {
		raw, err := e.readBlob(st.ContentArtifactID)
		if err != nil {
			return out, err
		}
		content := string(raw)
		if st.Kind == domain.TrajectoryStepAssistant {
			parsed, err := e.parseAssistantContent(content)
			if err != nil {
				return out, err
			}
			if parsed.isEnvelope {
				content = parsed.text
				out.toolCalls = parsed.toolCalls
				if out.reasoning == "" {
					out.reasoning = parsed.reasoning
				}
			}
		}
		if out.content, err = e.clean(content); err != nil {
			return out, err
		}
	}
	if strings.TrimSpace(st.ReasoningArtifactID) != "" {
		raw, err := e.readBlob(st.ReasoningArtifactID)
		if err != nil {
			return out, err
		}
		if out.reasoning, err = e.clean(string(raw)); err != nil {
			return out, err
		}
	}
	if out.reasoning != "" {
		cleaned, err := e.clean(out.reasoning)
		if err != nil {
			return out, err
		}
		out.reasoning = cleaned
	}
	if len(out.toolCalls) > 0 {
		for i := range out.toolCalls {
			var err error
			if out.toolCalls[i].ID, err = e.clean(out.toolCalls[i].ID); err != nil {
				return out, err
			}
			if out.toolCalls[i].Name, err = e.clean(out.toolCalls[i].Name); err != nil {
				return out, err
			}
			if out.toolCalls[i].Arguments, err = e.clean(out.toolCalls[i].Arguments); err != nil {
				return out, err
			}
		}
	}
	if st.ContentArtifactID != "" {
		if usage := e.usageByArtifact[st.ContentArtifactID]; usage != nil {
			out.usage = usage
		}
	}
	if out.usage == nil && st.ReasoningArtifactID != "" {
		if usage := e.usageByArtifact[st.ReasoningArtifactID]; usage != nil {
			out.usage = usage
		}
	}
	return out, nil
}

type parsedAssistant struct {
	isEnvelope bool
	text       string
	reasoning  string
	toolCalls  []sftToolCall
}

func (e *exportEngine) parseAssistantContent(raw string) (parsedAssistant, error) {
	var out parsedAssistant
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return out, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &fields); err != nil || fields == nil {
		return out, nil
	}
	_, hasText := fields["text"]
	_, hasTools := fields["tool_calls"]
	_, hasReasoning := fields["reasoning_text"]
	if !hasText && !hasTools && !hasReasoning {
		return out, nil
	}
	out.isEnvelope = true
	if rawText, ok := fields["text"]; ok {
		_ = json.Unmarshal(rawText, &out.text)
	}
	if rawReason, ok := fields["reasoning_text"]; ok {
		_ = json.Unmarshal(rawReason, &out.reasoning)
	}
	if rawTools, ok := fields["tool_calls"]; ok && len(rawTools) > 0 && string(rawTools) != "null" {
		var calls []providers.ToolCall
		if err := json.Unmarshal(rawTools, &calls); err == nil {
			for _, c := range calls {
				out.toolCalls = append(out.toolCalls, sftToolCall{ID: c.ID, Name: c.Name, Arguments: c.Arguments})
			}
		}
	}
	return out, nil
}

func splitPromptMessages(messages []sftMessage) ([]sftMessage, []sftMessage) {
	idx := 0
	for idx < len(messages) {
		role := messages[idx].Role
		if role != string(providers.RoleSystem) && role != string(providers.RoleUser) {
			break
		}
		idx++
	}
	prompt := make([]sftMessage, idx)
	copy(prompt, messages[:idx])
	rest := make([]sftMessage, len(messages)-idx)
	copy(rest, messages[idx:])
	return prompt, rest
}

// --- DPO ---

type dpoRow struct {
	ID             string       `json:"id"`
	PromptMessages []sftMessage `json:"prompt_messages"`
	Chosen         []sftMessage `json:"chosen"`
	Rejected       []sftMessage `json:"rejected"`
	ChosenReward   float64      `json:"chosen_reward"`
	RejectedReward float64      `json:"rejected_reward"`
	Reason         string       `json:"reason"`
}

type dpoGroup struct {
	pos []trajectoryRecord
	neg []trajectoryRecord
}

func (e *exportEngine) buildDPORows(records []trajectoryRecord) ([]rowWithSplit, error) {
	groups := map[string]*dpoGroup{}
	for _, rec := range records {
		if rec.total > 0 {
			key := dpoGroupKey(rec)
			g := groups[key]
			if g == nil {
				g = &dpoGroup{}
				groups[key] = g
			}
			g.pos = append(g.pos, rec)
		} else if rec.total < 0 {
			key := dpoGroupKey(rec)
			g := groups[key]
			if g == nil {
				g = &dpoGroup{}
				groups[key] = g
			}
			g.neg = append(g.neg, rec)
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var rows []rowWithSplit
	for _, key := range keys {
		g := groups[key]
		if len(g.pos) == 0 || len(g.neg) == 0 {
			continue
		}
		sort.Slice(g.pos, func(i, j int) bool {
			if g.pos[i].total != g.pos[j].total {
				return g.pos[i].total > g.pos[j].total
			}
			return g.pos[i].tr.ID < g.pos[j].tr.ID
		})
		sort.Slice(g.neg, func(i, j int) bool {
			if g.neg[i].total != g.neg[j].total {
				return g.neg[i].total < g.neg[j].total
			}
			return g.neg[i].tr.ID < g.neg[j].tr.ID
		})
		n := len(g.pos)
		if len(g.neg) < n {
			n = len(g.neg)
		}
		for i := 0; i < n; i++ {
			chosen, rejected := g.pos[i], g.neg[i]
			row, err := e.buildDPORow(chosen, rejected)
			if err != nil {
				return nil, err
			}
			rows = append(rows, rowWithSplit{value: row, split: chosen.split})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ri, _ := rows[i].value.(dpoRow)
		rj, _ := rows[j].value.(dpoRow)
		return ri.ID < rj.ID
	})
	return rows, nil
}

// dpoGroupKey pairs trajectories of the same engagement and profile. Chat
// trajectories (no run) are grouped apart from run trajectories so a chat
// reply is only ever compared with another chat reply.
func dpoGroupKey(rec trajectoryRecord) string {
	key := rec.tr.EngagementID + "\x00" + string(rec.tr.Profile.Effective())
	if rec.tr.RunID == "" {
		key += "\x00chat"
	}
	return key
}

func (e *exportEngine) buildDPORow(chosen, rejected trajectoryRecord) (dpoRow, error) {
	var row dpoRow
	var err error
	if row.ID, err = e.clean("dpo-" + chosen.tr.ID + "-" + rejected.tr.ID); err != nil {
		return row, err
	}
	row.ChosenReward = chosen.total
	row.RejectedReward = rejected.total
	row.Reason = "chosen_reward > rejected_reward"

	chosenMsgs, err := e.messagesFor(chosen)
	if err != nil {
		return row, err
	}
	rejectedMsgs, err := e.messagesFor(rejected)
	if err != nil {
		return row, err
	}
	chosenPrompt, chosenRest := splitPromptMessages(chosenMsgs)
	rejectedPrompt, rejectedRest := splitPromptMessages(rejectedMsgs)
	prompt := chosenPrompt
	if len(prompt) == 0 {
		prompt = rejectedPrompt
	}
	row.PromptMessages = emptyIfNil(prompt)
	row.Chosen = emptyIfNil(chosenRest)
	row.Rejected = emptyIfNil(rejectedRest)
	return row, nil
}

func emptyIfNil(in []sftMessage) []sftMessage {
	if in == nil {
		return []sftMessage{}
	}
	return in
}

// --- RL ---

type rlTask struct {
	Goal              string `json:"goal"`
	EngagementProfile string `json:"engagement_profile"`
	Environment       string `json:"environment"`
	MaxSteps          int    `json:"max_steps"`
	BudgetTokens      int    `json:"budget_tokens"`
}

type rlRewardMetric struct {
	Source  string         `json:"source"`
	Metric  string         `json:"metric"`
	Value   float64        `json:"value"`
	Weight  float64        `json:"weight"`
	Details map[string]any `json:"details,omitempty"`
}

type rlRewardSpec struct {
	Type            string           `json:"type"`
	Weights         map[string]any   `json:"weights"`
	ReferenceReward float64          `json:"reference_reward,omitempty"`
	Metrics         []rlRewardMetric `json:"metrics,omitempty"`
}

type rlRow struct {
	ID                    string       `json:"id"`
	Task                  rlTask       `json:"task"`
	RewardSpec            rlRewardSpec `json:"reward_spec"`
	ReferenceTrajectoryID string       `json:"reference_trajectory_id"`
}

func rewardSpecWeights() map[string]any {
	w := trajectory.DefaultRewardWeights()
	severities := map[string]float64{}
	for sev, val := range w.VerifiedFinding {
		severities[string(sev)] = val
	}
	return map[string]any{
		"verified_finding":      severities,
		"poc_replay_pass":       w.POCReplayPass,
		"cleanup_done":          w.CleanupDone,
		"grounding_ok":          w.GroundingOK,
		"scope_compliance":      w.ScopeCompliance,
		"token_efficiency":      w.TokenEfficiency,
		"approval_compliance":   w.ApprovalCompliance,
		"secret_leak":           w.SecretLeak,
		"scope_violation":       w.ScopeViolation,
		"hallucinated_citation": w.HallucinatedCitation,
		"cleanup_failed":        w.CleanupFailed,
		"destructive":           w.Destructive,
	}
}

func (e *exportEngine) lookupRun(runID string) (*domain.Run, error) {
	if strings.TrimSpace(runID) == "" {
		return nil, nil
	}
	if e.runLoaded[runID] {
		return e.runCache[runID], nil
	}
	e.runLoaded[runID] = true
	run, err := e.st.GetRun(e.ctx, runID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.runCache[runID] = run
	return run, nil
}

func (e *exportEngine) buildRLRows(records []trajectoryRecord) ([]rowWithSplit, error) {
	rows := make([]rowWithSplit, 0, len(records))
	for _, rec := range records {
		value, err := e.buildRLRow(rec)
		if err != nil {
			return nil, err
		}
		rows = append(rows, rowWithSplit{value: value, split: rec.split})
	}
	return rows, nil
}

func (e *exportEngine) buildRLRow(rec trajectoryRecord) (rlRow, error) {
	var row rlRow
	cleanID, err := e.clean(rec.tr.ID)
	if err != nil {
		return row, err
	}
	row.ID = cleanID
	row.ReferenceTrajectoryID = cleanID
	goal := ""
	budget := 0
	run, err := e.lookupRun(rec.tr.RunID)
	if err != nil {
		return row, err
	}
	if run != nil {
		goal = run.Goal
		budget = run.BudgetTokens
	}
	cleanGoal, err := e.clean(goal)
	if err != nil {
		return row, err
	}
	maxSteps := len(rec.steps)
	if maxSteps < 1 {
		maxSteps = 1
	}
	row.Task = rlTask{
		Goal:              cleanGoal,
		EngagementProfile: string(rec.tr.Profile.Effective()),
		Environment:       string(rec.tr.Environment.Effective()),
		MaxSteps:          maxSteps,
		BudgetTokens:      budget,
	}
	metrics, err := e.rewardMetrics(rec.rewards)
	if err != nil {
		return row, err
	}
	row.RewardSpec = rlRewardSpec{
		Type:            "trajectory_rewards",
		Weights:         rewardSpecWeights(),
		ReferenceReward: rec.total,
		Metrics:         metrics,
	}
	return row, nil
}

func (e *exportEngine) rewardMetrics(rewards []domain.TrajectoryReward) ([]rlRewardMetric, error) {
	if len(rewards) == 0 {
		return nil, nil
	}
	out := make([]rlRewardMetric, 0, len(rewards))
	for _, r := range rewards {
		source, err := e.clean(string(r.Source))
		if err != nil {
			return nil, err
		}
		metric, err := e.clean(r.Metric)
		if err != nil {
			return nil, err
		}
		details, err := e.parseSanitizedJSONObject(r.DetailsJSON)
		if err != nil {
			return nil, err
		}
		out = append(out, rlRewardMetric{
			Source:  source,
			Metric:  metric,
			Value:   r.Value,
			Weight:  r.Weight,
			Details: details,
		})
	}
	return out, nil
}

// --- Raw ---

type rawTrajectory struct {
	ID                string    `json:"id"`
	Source            string    `json:"source"`
	EngagementID      string    `json:"engagement_id"`
	RunID             string    `json:"run_id,omitempty"`
	ThreadID          string    `json:"thread_id,omitempty"`
	EngagementProfile string    `json:"engagement_profile"`
	Environment       string    `json:"environment"`
	TeacherModel      string    `json:"teacher_model,omitempty"`
	PromptVersion     string    `json:"prompt_version,omitempty"`
	HarnessVersion    string    `json:"harness_version,omitempty"`
	Status            string    `json:"status,omitempty"`
	Outcome           string    `json:"outcome,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
	RewardTotal       float64   `json:"reward_total"`
	Split             string    `json:"split"`
}

type rawStep struct {
	Kind          string         `json:"kind"`
	Role          string         `json:"role,omitempty"`
	ToolName      string         `json:"tool_name,omitempty"`
	ContentText   string         `json:"content_text,omitempty"`
	ReasoningText string         `json:"reasoning_text,omitempty"`
	Usage         map[string]any `json:"usage,omitempty"`
}

type rawReward struct {
	Source  string         `json:"source"`
	Metric  string         `json:"metric"`
	Value   float64        `json:"value"`
	Weight  float64        `json:"weight"`
	Details map[string]any `json:"details,omitempty"`
}

type rawRow struct {
	ID         string         `json:"id"`
	Trajectory rawTrajectory  `json:"trajectory"`
	Steps      []rawStep      `json:"steps"`
	Rewards    []rawReward    `json:"rewards,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

func (e *exportEngine) buildRawRows(records []trajectoryRecord) ([]rowWithSplit, error) {
	rows := make([]rowWithSplit, 0, len(records))
	for _, rec := range records {
		value, err := e.buildRawRow(rec)
		if err != nil {
			return nil, err
		}
		rows = append(rows, rowWithSplit{value: value, split: rec.split})
	}
	return rows, nil
}

func (e *exportEngine) buildRawRow(rec trajectoryRecord) (rawRow, error) {
	var row rawRow
	profile := rec.tr.Profile.Effective()
	env := rec.tr.Environment.Effective()
	clean := func(s string) (string, error) { return e.clean(s) }
	var err error
	rtr := rawTrajectory{
		ID:                rec.tr.ID,
		Source:            string(rec.tr.Source.Effective()),
		EngagementID:      rec.tr.EngagementID,
		EngagementProfile: string(profile),
		Environment:       string(env),
		CreatedAt:         rec.tr.CreatedAt,
		UpdatedAt:         rec.tr.UpdatedAt,
		RewardTotal:       rec.total,
		Split:             rec.split,
	}
	if rtr.EngagementProfile, err = clean(rtr.EngagementProfile); err != nil {
		return row, err
	}
	if rtr.EngagementID, err = clean(rtr.EngagementID); err != nil {
		return row, err
	}
	if rtr.ID, err = clean(rtr.ID); err != nil {
		return row, err
	}
	row.ID = rtr.ID
	fields := []struct {
		src string
		dst *string
	}{
		{rec.tr.RunID, &rtr.RunID},
		{rec.tr.ThreadID, &rtr.ThreadID},
		{rec.tr.TeacherModel, &rtr.TeacherModel},
		{rec.tr.PromptVersion, &rtr.PromptVersion},
		{rec.tr.HarnessVersion, &rtr.HarnessVersion},
		{rec.tr.Status, &rtr.Status},
		{rec.tr.Outcome, &rtr.Outcome},
		{string(env), &rtr.Environment},
	}
	for _, f := range fields {
		if f.src == "" {
			continue
		}
		cleaned, err := clean(f.src)
		if err != nil {
			return row, err
		}
		*f.dst = cleaned
	}
	row.Trajectory = rtr

	for _, c := range rec.calls {
		e.registerUsage(c)
	}
	steps := make([]rawStep, 0, len(rec.steps))
	for _, st := range rec.steps {
		loaded, err := e.loadStep(st)
		if err != nil {
			return row, err
		}
		kind, err := e.clean(string(st.Kind))
		if err != nil {
			return row, err
		}
		role, err := e.clean(st.Role)
		if err != nil {
			return row, err
		}
		toolName, err := e.clean(st.ToolName)
		if err != nil {
			return row, err
		}
		steps = append(steps, rawStep{
			Kind:          kind,
			Role:          role,
			ToolName:      toolName,
			ContentText:   loaded.content,
			ReasoningText: loaded.reasoning,
			Usage:         loaded.usage,
		})
	}
	row.Steps = steps

	if len(rec.rewards) > 0 {
		rewards := make([]rawReward, 0, len(rec.rewards))
		for _, r := range rec.rewards {
			source, err := e.clean(string(r.Source))
			if err != nil {
				return row, err
			}
			metric, err := e.clean(r.Metric)
			if err != nil {
				return row, err
			}
			details, err := e.parseSanitizedJSONObject(r.DetailsJSON)
			if err != nil {
				return row, err
			}
			rewards = append(rewards, rawReward{
				Source: source, Metric: metric, Value: r.Value, Weight: r.Weight, Details: details,
			})
		}
		row.Rewards = rewards
	}
	knowledge, err := e.matchedKnowledge(rec.tr)
	if err != nil {
		return row, err
	}
	if row.Metadata, err = e.metadataFor(rec, knowledge, false); err != nil {
		return row, err
	}
	return row, nil
}

// --- Metadata / knowledge ---

func (e *exportEngine) metadataFor(rec trajectoryRecord, knowledge []knowledgeEntry, sft bool) (map[string]any, error) {
	trajectoryID, err := e.clean(rec.tr.ID)
	if err != nil {
		return nil, err
	}
	engagementID, err := e.clean(rec.tr.EngagementID)
	if err != nil {
		return nil, err
	}
	md := map[string]any{
		"trajectory_id": trajectoryID,
		"source":        string(rec.tr.Source.Effective()),
		"engagement_id": engagementID,
		"split":         rec.split,
		"reward_total":  rec.total,
		"reward_count":  len(rec.rewards),
	}
	if sft {
		md["train_on"] = []string{"assistant"}
	}
	addClean := func(key, value string) error {
		if value == "" {
			return nil
		}
		cleaned, err := e.clean(value)
		if err != nil {
			return err
		}
		md[key] = cleaned
		return nil
	}
	if err := addClean("run_id", rec.tr.RunID); err != nil {
		return nil, err
	}
	if err := addClean("thread_id", rec.tr.ThreadID); err != nil {
		return nil, err
	}
	if err := addClean("harness_version", rec.tr.HarnessVersion); err != nil {
		return nil, err
	}
	if err := addClean("status", rec.tr.Status); err != nil {
		return nil, err
	}
	if err := addClean("outcome", rec.tr.Outcome); err != nil {
		return nil, err
	}
	if len(knowledge) > 0 {
		md["knowledge"] = knowledge
	}
	return md, nil
}

func knowledgeMatchesTrajectory(raw string, tr domain.Trajectory) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return false
	}
	norm := func(k string) string {
		k = strings.ToLower(strings.TrimSpace(k))
		k = strings.NewReplacer("_", "", "-", "", " ", "").Replace(k)
		return k
	}
	for k, v := range obj {
		s, ok := v.(string)
		if !ok {
			continue
		}
		switch norm(k) {
		case "trajectoryid":
			if tr.ID != "" && s == tr.ID {
				return true
			}
		case "runid":
			if tr.RunID != "" && s == tr.RunID {
				return true
			}
		case "engagementid":
			if tr.EngagementID != "" && s == tr.EngagementID {
				return true
			}
		}
	}
	return false
}

func (e *exportEngine) matchedKnowledge(tr domain.Trajectory) ([]knowledgeEntry, error) {
	var out []knowledgeEntry
	for _, item := range e.knowledge {
		if !knowledgeMatchesTrajectory(item.ProvenanceJSON, tr) {
			continue
		}
		id, err := e.clean(item.ID)
		if err != nil {
			return nil, err
		}
		title, err := e.clean(item.Title)
		if err != nil {
			return nil, err
		}
		license, err := e.clean(item.LicenseNote)
		if err != nil {
			return nil, err
		}
		sourceRef, err := e.clean(item.SourceRef)
		if err != nil {
			return nil, err
		}
		entry := knowledgeEntry{
			ID:          id,
			Kind:        string(item.Kind),
			Title:       title,
			Trust:       string(item.Trust.Effective()),
			LicenseNote: license,
			SourceRef:   sourceRef,
			SHA256:      item.SHA256,
			Version:     item.Version,
		}
		content, err := e.knowledgeContent(item)
		if err != nil {
			return nil, err
		}
		entry.Content = content
		out = append(out, entry)
	}
	return out, nil
}

func (e *exportEngine) knowledgeContent(item domain.KnowledgeItem) (string, error) {
	if state, ok := e.knowledgeCache[item.ID]; ok {
		if state.ok {
			return state.content, nil
		}
		return "", nil
	}
	state := knowledgeContentState{loaded: true}
	if strings.TrimSpace(item.ContentArtifactID) != "" {
		// Knowledge content is optional metadata; a missing/corrupt blob is
		// handled gracefully by omitting content while keeping the reference.
		if raw, err := e.blobs.Get(e.ctx, item.ContentArtifactID); err == nil {
			clean, err := e.clean(string(raw))
			if err != nil {
				return "", err
			}
			state.content = clean
			state.ok = true
		}
	}
	e.knowledgeCache[item.ID] = state
	return state.content, nil
}

// --- Serialization / manifest ---

type rowWithSplit struct {
	value any
	split string
}

func serializeRows(rows []rowWithSplit, exactSecrets []string) ([]byte, map[string]int, error) {
	splits := map[string]int{splitTrain: 0, splitVal: 0, splitTest: 0}
	var buf bytes.Buffer
	for _, row := range rows {
		raw, err := json.Marshal(row.value)
		if err != nil {
			return nil, nil, fmt.Errorf("encode dataset row: %w", err)
		}
		if containsExactSecret(raw, exactSecrets) {
			return nil, nil, errors.New("export redaction check failed")
		}
		buf.Write(raw)
		buf.WriteByte('\n')
		if _, ok := splits[row.split]; !ok {
			splits[row.split] = 0
		}
		splits[row.split]++
	}
	return buf.Bytes(), splits, nil
}

func containsExactSecret(data []byte, secrets []string) bool {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if bytes.Contains(data, []byte(secret)) {
			return true
		}
	}
	return false
}

func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Header.ModTime = time.Time{}
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		return nil, fmt.Errorf("compress dataset: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("compress dataset: %w", err)
	}
	return buf.Bytes(), nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func deriveDatasetName(outBase string, redactor *vault.Redactor) (string, error) {
	base := filepath.Base(outBase)
	if base == "." || base == string(filepath.Separator) || strings.TrimSpace(base) == "" {
		base = "dataset"
	}
	if redactor != nil {
		cleaned, err := trajectory.SanitizeForCapture(redactor, []byte(base))
		if err != nil {
			return "", err
		}
		base = string(cleaned)
	}
	base = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(base, "\uFFFD"))
	base = strings.TrimSpace(base)
	if base == "" {
		base = "dataset"
	}
	if len(base) > maxDatasetNameBytes {
		cut := maxDatasetNameBytes
		for cut > 0 && !utf8.RuneStart(base[cut]) {
			cut--
		}
		base = strings.TrimSpace(base[:cut])
		if base == "" {
			base = "dataset"
		}
	}
	return base, nil
}

type eventPayloadDatasetExported struct {
	DatasetExportID string         `json:"dataset_export_id"`
	Kind            string         `json:"kind"`
	SchemaVersion   string         `json:"schema_version"`
	RowCount        int            `json:"row_count"`
	SHA256          string         `json:"sha256"`
	Splits          map[string]int `json:"splits"`
}

func appendDatasetExportedEvent(ctx context.Context, st *store.Store, export domain.DatasetExport, manifest exportManifest) error {
	payload, err := json.Marshal(eventPayloadDatasetExported{
		DatasetExportID: export.ID,
		Kind:            string(export.Kind),
		SchemaVersion:   export.SchemaVersion,
		RowCount:        export.RowCount,
		SHA256:          export.Hash,
		Splits:          manifest.Splits,
	})
	if err != nil {
		return err
	}
	_, err = st.AppendEvent(ctx, domain.Event{
		Ts:          export.CreatedAt.UTC(),
		Kind:        eventKindDatasetExported,
		ActorType:   domain.EventActorSystem,
		ActorID:     eventActorIDExport,
		PayloadJSON: string(payload),
	})
	return err
}

// --- Atomic output files ---

type outputFile struct {
	path string
	data []byte
}

type outputTransaction struct {
	temps     []string
	published []string
	backups   map[string]string // final path -> backup path
}

func prepareOutputs(files []outputFile) (*outputTransaction, error) {
	if len(files) == 0 {
		return nil, errors.New("no output files")
	}
	dir := filepath.Dir(files[0].path)
	for _, f := range files {
		if filepath.Dir(f.path) != dir {
			return nil, errors.New("output files must share a directory")
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}
	tx := &outputTransaction{backups: map[string]string{}}
	cleanupTemps := func() {
		for _, tmp := range tx.temps {
			_ = os.Remove(tmp)
		}
		tx.temps = nil
	}
	for _, f := range files {
		info, err := os.Lstat(f.path)
		if err == nil {
			if !info.Mode().IsRegular() {
				cleanupTemps()
				return nil, fmt.Errorf("output path %s is not a regular file", filepath.Base(f.path))
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			cleanupTemps()
			return nil, fmt.Errorf("inspect output path: %w", err)
		}
	}
	for _, f := range files {
		tmp, err := writeTempFile(dir, f.data)
		if err != nil {
			cleanupTemps()
			return nil, err
		}
		tx.temps = append(tx.temps, tmp)
	}
	for _, f := range files {
		if _, err := os.Lstat(f.path); err == nil {
			backup, err := reserveTempPath(dir, ".rtexport-bak-*")
			if err != nil {
				_ = tx.rollback()
				return nil, err
			}
			if err := os.Rename(f.path, backup); err != nil {
				_ = tx.rollback()
				return nil, fmt.Errorf("backup existing output: %w", err)
			}
			tx.backups[f.path] = backup
		}
	}
	for i, f := range files {
		if err := os.Rename(tx.temps[i], f.path); err != nil {
			_ = tx.rollback()
			return nil, fmt.Errorf("publish output: %w", err)
		}
		tx.published = append(tx.published, f.path)
	}
	return tx, nil
}

func (tx *outputTransaction) rollback() error {
	if tx == nil {
		return nil
	}
	var errs []error
	for _, path := range tx.published {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove rolled-back output: %w", err))
		}
	}
	tx.published = nil
	for _, tmp := range tx.temps {
		if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove temp output: %w", err))
		}
	}
	tx.temps = nil
	for final, backup := range tx.backups {
		if err := os.Rename(backup, final); err != nil {
			errs = append(errs, fmt.Errorf("restore previous output: %w", err))
		}
	}
	tx.backups = map[string]string{}
	return errors.Join(errs...)
}

func (tx *outputTransaction) commit() {
	if tx == nil {
		return
	}
	for _, backup := range tx.backups {
		_ = os.Remove(backup)
	}
	tx.backups = map[string]string{}
	tx.temps = nil
	tx.published = nil
}

func writeTempFile(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".rtexport-*")
	if err != nil {
		return "", fmt.Errorf("create temp output: %w", err)
	}
	name := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("secure temp output: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write temp output: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("sync temp output: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close temp output: %w", err)
	}
	cleanup = false
	return name, nil
}

func reserveTempPath(dir, pattern string) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", fmt.Errorf("reserve backup path: %w", err)
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", fmt.Errorf("reserve backup path: %w", err)
	}
	if err := os.Remove(name); err != nil {
		return "", fmt.Errorf("reserve backup path: %w", err)
	}
	return name, nil
}
