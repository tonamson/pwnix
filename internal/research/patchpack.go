package research

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"pwnix/internal/domain"
)

// Offline patch pack bounds.
const (
	// PatchPackManifestFile is the manifest filename inside a pack directory.
	PatchPackManifestFile = "patch-pack.json"
	// MaxPatchPackManifestBytes caps patch-pack.json (1 MiB).
	MaxPatchPackManifestBytes int64 = 1 << 20
	// DefaultMaxPatchPackBytes caps one pack directory's total bytes (16 MiB).
	DefaultMaxPatchPackBytes int64 = 16 << 20
)

var (
	// ErrPatchPackInvalid reports a malformed manifest or unsafe pack path.
	ErrPatchPackInvalid = errors.New("research: invalid patch pack")
	// ErrPatchPackTooLarge reports a manifest/pack/diff exceeding size bounds.
	ErrPatchPackTooLarge = errors.New("research: patch pack exceeds limits")
)

// PatchPackEntry describes one patch diff entry in a pack manifest.
type PatchPackEntry struct {
	Path           string `json:"path"`
	CVEID          string `json:"cve_id,omitempty"`
	Source         string `json:"source,omitempty"`
	Title          string `json:"title,omitempty"`
	RepoURL        string `json:"repo_url,omitempty"`
	License        string `json:"license,omitempty"`
	LicenseNote    string `json:"license_note,omitempty"`
	PatchRef       string `json:"patch_ref,omitempty"`
	Trust          string `json:"trust,omitempty"`
	Provenance     string `json:"provenance,omitempty"`
	ProvenanceJSON string `json:"provenance_json,omitempty"`
}

// PatchPackManifest is the strict patch-pack.json document.
type PatchPackManifest struct {
	Name        string           `json:"name"`
	Version     string           `json:"version,omitempty"`
	License     string           `json:"license,omitempty"`
	LicenseNote string           `json:"license_note,omitempty"`
	Provenance  string           `json:"provenance,omitempty"`
	Trust       string           `json:"trust,omitempty"`
	Patches     []PatchPackEntry `json:"patches"`
}

// PatchPackFailure reports one sanitized per-entry import failure.
type PatchPackFailure struct {
	Path   string `json:"path,omitempty"`
	CVEID  string `json:"cve_id,omitempty"`
	Reason string `json:"reason"`
}

// PatchPackResult is the sanitized outcome of one pack ingest (counts/IDs
// only, never diff content or secrets).
type PatchPackResult struct {
	Name     string             `json:"name,omitempty"`
	Version  string             `json:"version,omitempty"`
	Imported int                `json:"imported"`
	Existing int                `json:"existing"`
	Failed   int                `json:"failed"`
	CVEIDs   []string           `json:"cve_ids"`
	PatchIDs []string           `json:"patch_ids,omitempty"`
	Failures []PatchPackFailure `json:"failures,omitempty"`
}

// PatchPackService ingests operator-supplied offline patch packs. It only reads
// files inside packDir (no symlinks/traversal) and never performs network I/O.
type PatchPackService struct {
	Patches       *PatchService
	MaxPackBytes  int64
	MaxPatchBytes int64
	Now           func() time.Time
}

func (s *PatchPackService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *PatchPackService) packLimit() int64 {
	if s != nil && s.MaxPackBytes > 0 {
		return s.MaxPackBytes
	}
	return DefaultMaxPatchPackBytes
}

func (s *PatchPackService) patchLimit() int64 {
	if s != nil && s.MaxPatchBytes > 0 {
		return s.MaxPatchBytes
	}
	return MaxPatchDiffBytes
}

func patchPackInvalid(reason string) error {
	return fmt.Errorf("%w: %s", ErrPatchPackInvalid, reason)
}

func patchPackTooLarge(reason string) error {
	return fmt.Errorf("%w: %w: %s", ErrPatchPackTooLarge, ErrPatchPackInvalid, reason)
}

func packPathHasTraversal(raw string) bool {
	if raw == "" {
		return true
	}
	for _, r := range raw {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return true
		}
	}
	if strings.Contains(raw, `\`) {
		return true
	}
	for _, seg := range strings.Split(filepath.ToSlash(raw), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func packPathInside(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func resolvePackEntryPath(realDir, rel string) (string, error) {
	if strings.TrimSpace(rel) != rel || rel == "" {
		return "", patchPackInvalid("invalid_entry_path")
	}
	if packPathHasTraversal(rel) {
		return "", patchPackInvalid("unsafe_entry_path")
	}
	if err := domain.ValidateSourcePath(rel); err != nil {
		return "", patchPackInvalid("unsafe_entry_path")
	}
	if rel == PatchPackManifestFile {
		return "", patchPackInvalid("manifest_as_patch")
	}
	cur := realDir
	segments := strings.Split(rel, "/")
	for i, seg := range segments {
		cur = filepath.Join(cur, seg)
		if !packPathInside(realDir, cur) {
			return "", patchPackInvalid("unsafe_entry_path")
		}
		info, err := os.Lstat(cur)
		if err != nil {
			return "", patchPackInvalid("entry_missing")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", patchPackInvalid("symlink_entry")
		}
		if i < len(segments)-1 {
			if !info.IsDir() {
				return "", patchPackInvalid("entry_parent_not_dir")
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return "", patchPackInvalid("entry_not_regular")
		}
	}
	return cur, nil
}

func readPackFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, patchPackInvalid("file_unreadable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, patchPackInvalid("file_unreadable")
	}
	if !info.Mode().IsRegular() {
		return nil, patchPackInvalid("not_regular_file")
	}
	if info.Size() > maxBytes {
		return nil, patchPackTooLarge("file_too_large")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, patchPackInvalid("file_unreadable")
	}
	if int64(len(data)) > maxBytes {
		return nil, patchPackTooLarge("file_too_large")
	}
	return data, nil
}

func decodePatchPackManifest(raw []byte) (PatchPackManifest, error) {
	if len(raw) == 0 {
		return PatchPackManifest{}, patchPackInvalid("empty_manifest")
	}
	if len(raw) > int(MaxPatchPackManifestBytes) {
		return PatchPackManifest{}, patchPackTooLarge("manifest_too_large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var manifest PatchPackManifest
	if err := dec.Decode(&manifest); err != nil {
		return PatchPackManifest{}, patchPackInvalid("manifest_decode")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return PatchPackManifest{}, patchPackInvalid("manifest_trailing")
	}
	if strings.TrimSpace(manifest.Name) == "" {
		return PatchPackManifest{}, patchPackInvalid("manifest_name_required")
	}
	if len(manifest.Patches) == 0 {
		return PatchPackManifest{}, patchPackInvalid("manifest_patches_required")
	}
	return manifest, nil
}

func patchImportFailureReason(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, ErrPatchTooLarge):
		return "diff_too_large"
	case errors.Is(err, ErrPatchDiffRejected):
		for _, code := range []string{
			"binary_patch", "nul_byte", "invalid_utf8", "missing_hunk",
			"hunk_without_file", "missing_file_headers", "malformed_hunk",
			"hunk_count_mismatch", "invalid_hunk_header", "truncated_hunk",
			"empty_diff", "too_many_lines", "diff_too_large",
		} {
			if strings.Contains(msg, code) {
				return code
			}
		}
		return "diff_rejected"
	case errors.Is(err, ErrPatchInvalid):
		for _, code := range []string{
			"license_required", "provenance_required", "provenance_too_large",
			"provenance_invalid", "trust_invalid", "url_invalid",
			"cve_id_invalid", "cve_id_too_long", "license_too_long",
			"title_too_long", "source_too_long", "patch_ref_too_long",
			"diff_artifact_unavailable",
		} {
			if strings.Contains(msg, code) {
				return code
			}
		}
		return "patch_invalid"
	default:
		return "import_failed"
	}
}

type patchPackImportedPayload struct {
	Pack     string   `json:"pack"`
	Version  string   `json:"version,omitempty"`
	Imported int      `json:"imported"`
	Existing int      `json:"existing"`
	Failed   int      `json:"failed"`
	CVEIDs   []string `json:"cve_ids"`
	PatchIDs []string `json:"patch_ids,omitempty"`
}

type patchPackFile struct {
	entry PatchPackEntry
	data  []byte
}

// IngestPack reads and imports one offline pack directory. Manifest, path,
// symlink and size-cap violations fail closed before any entry is imported;
// per-entry validation failures are reported in Failures without aborting the
// remaining entries.
func (s *PatchPackService) IngestPack(ctx context.Context, packDir string) (PatchPackResult, error) {
	result := PatchPackResult{CVEIDs: []string{}, PatchIDs: []string{}, Failures: []PatchPackFailure{}}
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Patches == nil || s.Patches.Store == nil || s.Patches.Artifacts == nil {
		return result, patchPackInvalid("not_configured")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	rawDir := strings.TrimSpace(packDir)
	if rawDir == "" || packPathHasTraversal(rawDir) {
		return result, patchPackInvalid("invalid_pack_dir")
	}
	absDir, err := filepath.Abs(filepath.Clean(rawDir))
	if err != nil {
		return result, patchPackInvalid("invalid_pack_dir")
	}
	dirInfo, err := os.Lstat(absDir)
	if err != nil {
		return result, patchPackInvalid("pack_dir_missing")
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return result, patchPackInvalid("pack_dir_symlink")
	}
	if !dirInfo.IsDir() {
		return result, patchPackInvalid("pack_dir_not_directory")
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return result, patchPackInvalid("pack_dir_unresolvable")
	}

	manifestPath := filepath.Join(realDir, PatchPackManifestFile)
	manifestInfo, err := os.Lstat(manifestPath)
	if err != nil {
		return result, patchPackInvalid("manifest_missing")
	}
	if manifestInfo.Mode()&os.ModeSymlink != 0 {
		return result, patchPackInvalid("manifest_symlink")
	}
	if !manifestInfo.Mode().IsRegular() {
		return result, patchPackInvalid("manifest_not_regular")
	}
	if manifestInfo.Size() > MaxPatchPackManifestBytes {
		return result, patchPackTooLarge("manifest_too_large")
	}
	manifestRaw, err := readPackFileBounded(manifestPath, MaxPatchPackManifestBytes)
	if err != nil {
		return result, err
	}
	manifest, err := decodePatchPackManifest(manifestRaw)
	if err != nil {
		return result, err
	}
	result.Name = manifest.Name
	result.Version = manifest.Version
	maxPack := s.packLimit()
	maxPatch := s.patchLimit()
	if maxPack <= 0 {
		maxPack = DefaultMaxPatchPackBytes
	}
	if maxPatch <= 0 {
		maxPatch = MaxPatchDiffBytes
	}
	totalBytes := int64(len(manifestRaw))
	if totalBytes > maxPack {
		return result, patchPackTooLarge("pack_too_large")
	}

	// Preflight every entry path/size before any import side effect.
	preflight := make([]patchPackFile, 0, len(manifest.Patches))
	for _, entry := range manifest.Patches {
		resolved, err := resolvePackEntryPath(realDir, entry.Path)
		if err != nil {
			return result, err
		}
		info, err := os.Lstat(resolved)
		if err != nil {
			return result, patchPackInvalid("entry_missing")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return result, patchPackInvalid("entry_not_regular")
		}
		if info.Size() > maxPatch {
			return result, patchPackTooLarge("entry_too_large")
		}
		totalBytes += info.Size()
		if totalBytes > maxPack {
			return result, patchPackTooLarge("pack_too_large")
		}
		data, err := readPackFileBounded(resolved, maxPatch)
		if err != nil {
			return result, err
		}
		preflight = append(preflight, patchPackFile{entry: entry, data: data})
	}

	cveSet := map[string]struct{}{}
	for _, item := range preflight {
		entry := item.entry
		license := strings.TrimSpace(entry.License)
		if license == "" {
			license = strings.TrimSpace(manifest.License)
		}
		licenseNote := strings.TrimSpace(entry.LicenseNote)
		if licenseNote == "" {
			licenseNote = strings.TrimSpace(manifest.LicenseNote)
		}
		provenance := strings.TrimSpace(entry.ProvenanceJSON)
		if provenance == "" {
			provenance = strings.TrimSpace(entry.Provenance)
		}
		if provenance == "" {
			provenance = strings.TrimSpace(manifest.Provenance)
		}
		trust := strings.TrimSpace(entry.Trust)
		if trust == "" {
			trust = strings.TrimSpace(manifest.Trust)
		}
		rec, created, impErr := s.Patches.ImportPatchIfNew(ctx, PatchImport{
			CVEID:          entry.CVEID,
			Source:         entry.Source,
			Title:          entry.Title,
			RepoURL:        entry.RepoURL,
			License:        license,
			LicenseNote:    licenseNote,
			PatchRef:       entry.PatchRef,
			Trust:          trust,
			ProvenanceJSON: provenance,
			Diff:           item.data,
		})
		if impErr != nil {
			result.Failed++
			cve := strings.ToUpper(strings.TrimSpace(entry.CVEID))
			result.Failures = append(result.Failures, PatchPackFailure{
				Path: entry.Path, CVEID: cve, Reason: patchImportFailureReason(impErr),
			})
			continue
		}
		if created {
			result.Imported++
			result.PatchIDs = append(result.PatchIDs, rec.ID)
		} else {
			result.Existing++
		}
		if cve := strings.ToUpper(strings.TrimSpace(rec.CVEID)); cve != "" {
			cveSet[cve] = struct{}{}
		}
	}
	for cve := range cveSet {
		result.CVEIDs = append(result.CVEIDs, cve)
	}
	sort.Strings(result.CVEIDs)

	payloadBytes, err := json.Marshal(patchPackImportedPayload{
		Pack: manifest.Name, Version: manifest.Version,
		Imported: result.Imported, Existing: result.Existing, Failed: result.Failed,
		CVEIDs: result.CVEIDs, PatchIDs: result.PatchIDs,
	})
	if err != nil {
		return result, err
	}
	if _, err := s.Patches.Store.AppendEvent(ctx, domain.Event{
		Ts:          s.nowUTC(),
		Kind:        "research_patch_imported",
		ActorType:   domain.EventActorSystem,
		ActorID:     "patch_pack",
		PayloadJSON: string(payloadBytes),
	}); err != nil {
		return result, fmt.Errorf("research: append patch import event: %w", err)
	}
	return result, nil
}
