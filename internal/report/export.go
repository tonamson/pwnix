package report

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
	"sort"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// ExportManifestSchemaVersion is the schema version of the ZIP export
// manifest.
const ExportManifestSchemaVersion = 1

// Export size caps. Per-artifact bytes are capped independently from the
// cumulative artifact (PoC + evidence) byte cap and the final ZIP byte cap.
const (
	MaxExportArtifactBytes      int64 = 2 << 20  // 2 MiB per artifact
	MaxExportTotalEvidenceBytes int64 = 32 << 20 // 32 MiB total PoC + evidence
	MaxExportZIPBytes           int64 = 64 << 20 // 64 MiB total ZIP
	maxExportNameLength               = 96
)

// Export file kinds recorded in the manifest.
const (
	ExportKindReport      = "report"
	ExportKindModel       = "model"
	ExportKindGraphJSON   = "graph_json"
	ExportKindGraphMMD    = "graph_mmd"
	ExportKindPOC         = "poc"
	ExportKindEvidence    = "evidence"
	ExportKindManifest    = "manifest"
	ExportTrustGenerated  = "generated"
	ExportProvenanceBuild = "report_builder"
)

// Export skip reasons recorded in the manifest.
const (
	ExportSkipMissing            = "missing"
	ExportSkipUnreadable         = "unreadable"
	ExportSkipTooLarge           = "too_large"
	ExportSkipTotalCapReached    = "total_cap_reached"
	ExportSkipDuplicate          = "duplicate"
	ExportSkipIntegrityMismatch  = "integrity_mismatch"
	ExportSkipScopeRequired      = "scope_required"
	ExportSkipLabSeedMasked      = "lab_seed_masked"
	ExportSkipOperatorClass      = "operator_class"
	ExportSkipCaptureUnavailable = "capture_unavailable"
)

var (
	errExportUnsupportedLanguage = errors.New("report: unsupported language")
	errExportStoreRequired       = errors.New("report: store is required")
	errExportRunIDRequired       = errors.New("report: run id is required")
	errExportEngagementIDReq     = errors.New("report: engagement id is required")
	errExportBuildFailed         = errors.New("report: export build failed")
	errExportValidationFailed    = errors.New("report: export validation failed")
	errExportRenderFailed        = errors.New("report: export render failed")
	errExportZipFailed           = errors.New("report: export archive failed")
	errExportTooLarge            = errors.New("report: export exceeds size cap")
	errExportInterrupted         = errors.New("report: export interrupted")
	errInvalidReportJSONValue    = errors.New("report: unsupported report value")
)

// ExportFile describes one content file included in the ZIP export manifest.
// The manifest never lists itself (it cannot contain its own hash).
type ExportFile struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Kind       string `json:"kind"`
	Trust      string `json:"trust"`
	Provenance string `json:"provenance,omitempty"`
}

// ExportSkipped records a referenced artifact that could not be packaged.
// Reasons are fixed enumerated strings; raw error text, artifact content and
// secrets are never recorded.
type ExportSkipped struct {
	ArtifactID string `json:"artifact_id"`
	Reason     string `json:"reason"`
}

// ExportEvidenceRef records one authorized target-evidence capture packaged
// raw into the ZIP evidence/ folder. It carries IDs, hashes and masked preview
// metadata only (never raw evidence bytes).
type ExportEvidenceRef struct {
	CaptureID     string `json:"capture_id"`
	FindingID     string `json:"finding_id,omitempty"`
	ArtifactID    string `json:"artifact_id,omitempty"`
	Role          string `json:"role,omitempty"`
	Class         string `json:"class"`
	Kind          string `json:"kind"`
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	SizeBytes     int64  `json:"size_bytes"`
	MaskedPreview string `json:"masked_preview,omitempty"`
	Purpose       string `json:"purpose,omitempty"`
}

// ExportManifest is the machine-readable manifest embedded at manifest.json
// in every report ZIP export.
type ExportManifest struct {
	SchemaVersion int                 `json:"schema_version"`
	GeneratedAt   time.Time           `json:"generated_at"`
	Kind          string              `json:"kind"` // "run_report" | "engagement_report" | "profile_report"
	RunID         string              `json:"run_id,omitempty"`
	EngagementID  string              `json:"engagement_id,omitempty"`
	Profile       string              `json:"profile,omitempty"`
	InputHash     string              `json:"input_hash,omitempty"`
	Language      string              `json:"language"`
	Files         []ExportFile        `json:"files"`
	Skipped       []ExportSkipped     `json:"skipped"`
	Evidence      []ExportEvidenceRef `json:"evidence,omitempty"`
}

// ReportJSON renders a report model or engagement rollup as deterministic,
// indented JSON with a trailing newline.
func ReportJSON(v any) ([]byte, error) {
	switch t := v.(type) {
	case *Model:
		if t == nil {
			return nil, errInvalidReportJSONValue
		}
	case Model:
	case *EngagementRollup:
		if t == nil {
			return nil, errInvalidReportJSONValue
		}
	case EngagementRollup:
	default:
		return nil, errInvalidReportJSONValue
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, errInvalidReportJSONValue
	}
	return append(b, '\n'), nil
}

type exportLimits struct {
	maxArtifactBytes int64
	maxTotalBytes    int64
	maxZipBytes      int64
}

func defaultExportLimits() exportLimits {
	return exportLimits{
		maxArtifactBytes: MaxExportArtifactBytes,
		maxTotalBytes:    MaxExportTotalEvidenceBytes,
		maxZipBytes:      MaxExportZIPBytes,
	}
}

func normalizeExportLang(lang string) (string, error) {
	lang = strings.TrimSpace(lang)
	if lang == "" {
		lang = "en"
	}
	if lang != "en" && lang != "vi" {
		return "", errExportUnsupportedLanguage
	}
	return lang, nil
}

// ExportRunZIP builds a fresh grounded run report, validates it, and packages
// report.md/report.json/graph.json/graph.mmd/manifest.json plus referenced PoC
// and evidence artifacts into a deterministic ZIP. Artifact bytes are read
// through the artifact store with bounds and are never executed or
// interpreted. Errors are fixed sentinel errors with no report content or
// secrets.
func ExportRunZIP(ctx context.Context, deps Deps, runID, lang string) ([]byte, ExportManifest, error) {
	return exportRunZIP(ctx, deps, runID, lang, defaultExportLimits())
}

func exportRunZIP(ctx context.Context, deps Deps, runID, lang string, limits exportLimits) ([]byte, ExportManifest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lang, err := normalizeExportLang(lang)
	if err != nil {
		return nil, ExportManifest{}, err
	}
	if deps.Store == nil {
		return nil, ExportManifest{}, errExportStoreRequired
	}
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil, ExportManifest{}, errExportRunIDRequired
	}
	model, err := BuildRunReport(ctx, deps, runID)
	if err != nil {
		return nil, ExportManifest{}, errExportBuildFailed
	}
	ledger, err := BuildLedger(ctx, deps.Store, runID)
	if err != nil {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	if len(ValidateModel(model, *ledger)) > 0 {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	md, err := RenderMarkdown(model, lang)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	if len(ValidateMarkdown(md, model, lang)) > 0 {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	modelJSON, err := ReportJSON(model)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	graphJSON, err := RenderGraphJSON(model.Graph)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	return packageExport(ctx, deps, limits, exportInput{
		kind:         "run_report",
		runID:        model.RunID,
		engagementID: model.EngagementID,
		language:     lang,
		generatedAt:  model.GeneratedAt,
		markdown:     []byte(md),
		modelJSON:    modelJSON,
		graphJSON:    graphJSON,
		graphMMD:     []byte(RenderGraphMMD(model.Graph)),
		appendix:     model.Appendix,
	})
}

// ExportEngagementZIP builds a fresh validated engagement rollup and packages
// it into the same deterministic ZIP structure as a run report.
func ExportEngagementZIP(ctx context.Context, deps Deps, engagementID, lang string) ([]byte, ExportManifest, error) {
	return exportEngagementZIP(ctx, deps, engagementID, lang, defaultExportLimits())
}

func exportEngagementZIP(ctx context.Context, deps Deps, engagementID, lang string, limits exportLimits) ([]byte, ExportManifest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lang, err := normalizeExportLang(lang)
	if err != nil {
		return nil, ExportManifest{}, err
	}
	if deps.Store == nil {
		return nil, ExportManifest{}, errExportStoreRequired
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, ExportManifest{}, errExportEngagementIDReq
	}
	rollup, err := BuildEngagementRollup(ctx, deps, engagementID)
	if err != nil {
		return nil, ExportManifest{}, errExportBuildFailed
	}
	ledger, err := BuildEngagementLedger(ctx, deps.Store, engagementID)
	if err != nil {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	if len(ValidateRollup(rollup, *ledger)) > 0 {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	md, err := RenderRollupMarkdown(rollup, lang)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	if len(ValidateRollupMarkdown(md, rollup, lang, *ledger)) > 0 {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	modelJSON, err := ReportJSON(rollup)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	graphJSON, err := RenderGraphJSON(rollup.Graph)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	return packageExport(ctx, deps, limits, exportInput{
		kind:         "engagement_report",
		engagementID: rollup.EngagementID,
		language:     lang,
		generatedAt:  rollup.GeneratedAt,
		markdown:     []byte(md),
		modelJSON:    modelJSON,
		graphJSON:    graphJSON,
		graphMMD:     []byte(RenderGraphMMD(rollup.Graph)),
		appendix:     rollup.Appendix,
	})
}

type exportInput struct {
	kind         string
	runID        string
	engagementID string
	language     string
	generatedAt  time.Time
	markdown     []byte
	modelJSON    []byte
	graphJSON    []byte
	graphMMD     []byte
	appendix     AppendixSection
}

type exportEntry struct {
	name           string
	data           []byte
	dir            bool
	targetEvidence bool
}

type artifactCandidate struct {
	id   string
	kind string // ExportKindPOC | ExportKindEvidence
}

func packageExport(ctx context.Context, deps Deps, limits exportLimits, in exportInput) ([]byte, ExportManifest, error) {
	redactor := evidenceExportRedactor(deps)
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	manifest := ExportManifest{
		SchemaVersion: ExportManifestSchemaVersion,
		GeneratedAt:   in.generatedAt,
		Kind:          in.kind,
		RunID:         in.runID,
		EngagementID:  in.engagementID,
		Language:      in.language,
		Files:         []ExportFile{},
		Skipped:       []ExportSkipped{},
	}
	entries := map[string]exportEntry{}
	usedPaths := map[string]bool{}

	addContent := func(path, kind, trust, provenance string, data []byte, targetEvidence bool) {
		sum := sha256.Sum256(data)
		manifest.Files = append(manifest.Files, ExportFile{
			Path:       path,
			SHA256:     hex.EncodeToString(sum[:]),
			Size:       int64(len(data)),
			Kind:       kind,
			Trust:      trust,
			Provenance: provenance,
		})
		entries[path] = exportEntry{name: path, data: append([]byte(nil), data...), targetEvidence: targetEvidence}
		usedPaths[path] = true
	}
	addContent("report.md", ExportKindReport, ExportTrustGenerated, ExportProvenanceBuild, in.markdown, false)
	addContent("report.json", ExportKindModel, ExportTrustGenerated, ExportProvenanceBuild, in.modelJSON, false)
	addContent("graph.json", ExportKindGraphJSON, ExportTrustGenerated, ExportProvenanceBuild, in.graphJSON, false)
	addContent("graph.mmd", ExportKindGraphMMD, ExportTrustGenerated, ExportProvenanceBuild, in.graphMMD, false)

	for _, d := range []string{"poc/", "evidence/"} {
		entries[d] = exportEntry{name: d, dir: true}
	}

	// Referenced PoC artifacts are packaged first (poc/), then remaining
	// referenced evidence artifacts (evidence/). Candidates are deduped by
	// artifact ID, then sorted deterministically by kind and ID.
	candidates := []artifactCandidate{}
	seenIDs := map[string]bool{}
	for _, p := range in.appendix.PoCs {
		id := p.ArtifactID
		if strings.TrimSpace(id) == "" || seenIDs[id] {
			continue
		}
		seenIDs[id] = true
		candidates = append(candidates, artifactCandidate{id: id, kind: ExportKindPOC})
	}
	for _, a := range in.appendix.Artifacts {
		id := a.ID
		if strings.TrimSpace(id) == "" || seenIDs[id] {
			continue
		}
		seenIDs[id] = true
		candidates = append(candidates, artifactCandidate{id: id, kind: ExportKindEvidence})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].kind != candidates[j].kind {
			return candidates[i].kind == ExportKindPOC
		}
		return candidates[i].id < candidates[j].id
	})

	seenSHA := map[string]bool{}
	var totalEvidence int64
	skip := func(id, reason string) {
		manifest.Skipped = append(manifest.Skipped, ExportSkipped{ArtifactID: id, Reason: reason})
	}
	for _, c := range candidates {
		if ctxErr := exportContextError(ctx, nil); ctxErr != nil {
			return nil, ExportManifest{}, ctxErr
		}
		meta, err := deps.Store.GetArtifact(ctx, c.id)
		if err != nil {
			if ctxErr := exportContextError(ctx, err); ctxErr != nil {
				return nil, ExportManifest{}, ctxErr
			}
			if errors.Is(err, store.ErrNotFound) {
				skip(c.id, ExportSkipMissing)
			} else {
				skip(c.id, ExportSkipUnreadable)
			}
			continue
		}
		if deps.Artifacts == nil {
			skip(c.id, ExportSkipUnreadable)
			continue
		}
		// Always read bounded actual bytes: metadata size/SHA are never
		// trusted for caps or dedupe decisions. The cap+1 read distinguishes
		// an exact-cap artifact from an oversized one.
		data, rec, err := deps.Artifacts.Read(ctx, c.id, limits.maxArtifactBytes+1)
		if err != nil {
			if ctxErr := exportContextError(ctx, err); ctxErr != nil {
				return nil, ExportManifest{}, ctxErr
			}
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
				skip(c.id, ExportSkipMissing)
			} else {
				skip(c.id, ExportSkipUnreadable)
			}
			continue
		}
		if int64(len(data)) > limits.maxArtifactBytes {
			skip(c.id, ExportSkipTooLarge)
			continue
		}
		sum := sha256.Sum256(data)
		shaHex := hex.EncodeToString(sum[:])
		// Fail closed when stored metadata disagrees with actual content
		// (SHA256 when present, byte length), whether from the metadata read
		// above or the record returned by Read.
		if !artifactIntegrityMatches(meta, shaHex, int64(len(data))) ||
			!artifactIntegrityMatches(rec, shaHex, int64(len(data))) {
			skip(c.id, ExportSkipIntegrityMismatch)
			continue
		}
		if seenSHA[shaHex] {
			skip(c.id, ExportSkipDuplicate)
			continue
		}
		if totalEvidence+int64(len(data)) > limits.maxTotalBytes {
			skip(c.id, ExportSkipTotalCapReached)
			continue
		}
		dir := "evidence/"
		if c.kind == ExportKindPOC {
			dir = "poc/"
		}
		base := buildExportBaseName(c.kind, c.id, meta.Provenance)
		path := uniqueExportPath(dir, base, usedPaths)
		entries[path] = exportEntry{name: path, data: append([]byte(nil), data...)}
		usedPaths[path] = true
		manifest.Files = append(manifest.Files, ExportFile{
			Path:       path,
			SHA256:     shaHex,
			Size:       int64(len(data)),
			Kind:       c.kind,
			Trust:      sanitizeExportTrust(meta.Trust),
			Provenance: sanitizeInline(meta.Provenance, 300),
		})
		seenSHA[shaHex] = true
		totalEvidence += int64(len(data))
	}

	bundle, err := collectEvidenceBundle(ctx, deps, in.engagementID, in.runID, limits, limits.maxTotalBytes-totalEvidence)
	if err != nil {
		return nil, ExportManifest{}, err
	}
	bundle.appendToManifest(&manifest, entries, usedPaths, addContent, redactor)

	sort.SliceStable(manifest.Files, func(i, j int) bool {
		return manifest.Files[i].Path < manifest.Files[j].Path
	})
	sort.SliceStable(manifest.Skipped, func(i, j int) bool {
		if manifest.Skipped[i].ArtifactID != manifest.Skipped[j].ArtifactID {
			return manifest.Skipped[i].ArtifactID < manifest.Skipped[j].ArtifactID
		}
		return manifest.Skipped[i].Reason < manifest.Skipped[j].Reason
	})
	sort.SliceStable(manifest.Evidence, func(i, j int) bool {
		if manifest.Evidence[i].Path != manifest.Evidence[j].Path {
			return manifest.Evidence[i].Path < manifest.Evidence[j].Path
		}
		return manifest.Evidence[i].CaptureID < manifest.Evidence[j].CaptureID
	})
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	manifestJSON = append(manifestJSON, '\n')
	entries["manifest.json"] = exportEntry{name: "manifest.json", data: manifestJSON}

	zipBytes, err := buildDeterministicZIP(entries, in.generatedAt)
	if err != nil {
		return nil, ExportManifest{}, err
	}
	if int64(len(zipBytes)) > limits.maxZipBytes {
		return nil, ExportManifest{}, errExportTooLarge
	}
	if err := ValidateExportZip(zipBytes, manifest, redactor, true); err != nil {
		return nil, ExportManifest{}, err
	}
	return zipBytes, manifest, nil
}

func exportContextError(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return errExportInterrupted
	}
	if ctx != nil && ctx.Err() != nil {
		return errExportInterrupted
	}
	return nil
}

func artifactIntegrityMatches(rec *domain.Artifact, shaHex string, size int64) bool {
	if rec == nil {
		return true
	}
	if rec.Size != size {
		return false
	}
	if expected := strings.ToLower(strings.TrimSpace(rec.SHA256)); expected != "" && expected != shaHex {
		return false
	}
	return true
}

func sanitizeExportTrust(s string) string {
	v := sanitizeInline(s, 40)
	if v == "" {
		return "untrusted"
	}
	return v
}

// sanitizeExportNamePart confines a filename component to a conservative
// ASCII [A-Za-z0-9_-] alphabet. Dots, path separators, NUL, unicode controls
// and any other character are replaced with underscores, so traversal names
// such as "..", "../" or absolute paths cannot survive.
func sanitizeExportNamePart(s string) string {
	s = strings.ToValidUTF8(s, "_")
	var b strings.Builder
	lastUnderscore := false
	for _, r := range s {
		allowed := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_'
		if !allowed {
			r = '_'
		}
		if r == '_' {
			if lastUnderscore {
				continue
			}
			lastUnderscore = true
		} else {
			lastUnderscore = false
		}
		b.WriteRune(r)
		if b.Len() >= maxExportNameLength {
			break
		}
	}
	out := strings.Trim(b.String(), "_-")
	if out == "" || out == "." || out == ".." {
		return ""
	}
	return out
}

func buildExportBaseName(kind, id, provenance string) string {
	prefix := "evidence-"
	if kind == ExportKindPOC {
		prefix = "poc-"
	}
	idPart := sanitizeExportNamePart(id)
	if idPart == "" {
		idPart = "artifact"
	}
	provPart := sanitizeExportNamePart(provenance)
	if provPart == "" {
		provPart = "data"
	}
	if len(idPart) > 40 {
		idPart = strings.Trim(idPart[:40], "_-")
	}
	if len(provPart) > 36 {
		provPart = strings.Trim(provPart[:36], "_-")
	}
	name := prefix + idPart + "-" + provPart
	name = strings.Trim(name, "_-")
	if name == "" {
		name = "artifact"
	}
	if len(name) > maxExportNameLength {
		name = strings.Trim(name[:maxExportNameLength], "_-")
	}
	if name == "" {
		name = "artifact"
	}
	return name
}

func uniqueExportPath(dir, base string, used map[string]bool) string {
	if base == "" {
		base = "artifact"
	}
	name := base
	for i := 2; ; i++ {
		p := dir + name
		if !used[p] {
			return p
		}
		suffix := fmt.Sprintf("-%d", i)
		// Recompute from base each time so suffixes stay stable and bounded.
		cut := base
		if len(cut)+len(suffix) > maxExportNameLength {
			cut = strings.Trim(cut[:maxExportNameLength-len(suffix)], "_-")
		}
		name = cut + suffix
	}
}

func buildDeterministicZIP(entries map[string]exportEntry, generatedAt time.Time) ([]byte, error) {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	ts := generatedAt.UTC().Truncate(time.Second)
	if ts.IsZero() || ts.Before(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)) {
		ts = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		entry := entries[name]
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		hdr.Modified = ts
		if entry.dir {
			hdr.Method = zip.Store
			hdr.SetMode(os.ModeDir | 0o755)
		} else {
			hdr.SetMode(0o644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, errExportZipFailed
		}
		if !entry.dir {
			if _, err := w.Write(entry.data); err != nil {
				return nil, errExportZipFailed
			}
		}
	}
	if err := zw.Close(); err != nil {
		return nil, errExportZipFailed
	}
	return buf.Bytes(), nil
}
