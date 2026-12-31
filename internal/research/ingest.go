package research

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// IngestArchiveRequest describes an authorized local archive upload. The file
// at ArchivePath must live inside the service UploadTmpDir and is deleted after
// ingestion (both success and failure).
type IngestArchiveRequest struct {
	EngagementID      string
	ArchivePath       string
	ArchiveName       string
	License           string
	AuthorizationNote string
}

// RepoRequest describes an authorized allowlisted repository ingestion.
type RepoRequest struct {
	EngagementID      string
	URL               string
	Ref               string
	License           string
	AuthorizationNote string
	// AssetID optionally binds ingestion to a pre-created source_assets row
	// (API queue boundary). The authorization note remains stored only on that
	// row and is never carried in job payloads.
	AssetID string
}

// CloneRequest is passed to a GitCloner. Production implementations must clone
// inside a pinned dind sandbox image on an isolated allowlisted network and
// return only bounded regular files (no .git metadata and no symlinks).
type CloneRequest struct {
	EngagementID string
	RepoURL      string
	Ref          string
	MaxBytes     int64
}

type CloneFile struct {
	Path    string
	Content []byte
}

type CloneResult struct {
	RefCommit string
	Files     []CloneFile
}

// GitCloner clones allowlisted repositories. Tests use fakes; host git/shell
// execution is never used by the research package.
type GitCloner interface {
	Clone(ctx context.Context, req CloneRequest) (CloneResult, error)
}

// RepoAllowlist restricts repository ingestion fail-closed. Hosts entries may
// be an exact host or a "*.suffix" wildcard, optionally followed by a repo
// path prefix ("host/org/repo"). PathPrefixes applies global repo path
// prefixes. An empty Hosts list denies every repository URL.
type RepoAllowlist struct {
	Hosts        []string
	PathPrefixes []string
}

// IngestService performs bounded, sanitized, secret-scanned source ingestion.
type IngestService struct {
	Store        *store.Store
	Artifacts    *artifacts.Store
	Redactor     *vault.Redactor
	Cloner       GitCloner
	Allowlist    RepoAllowlist
	Limits       Limits
	UploadTmpDir string
	Now          func() time.Time

	newID       func() string
	manifestCap int64
}

func (s *IngestService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *IngestService) limits() Limits {
	if s == nil {
		return DefaultLimits()
	}
	return s.Limits.normalized()
}

func (s *IngestService) nextID() string {
	if s != nil && s.newID != nil {
		return s.newID()
	}
	return uuid.NewString()
}

func (s *IngestService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func (s *IngestService) requireDeps() error {
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return newReasonError(errSourceIngestFailed, "dependencies_missing")
	}
	return nil
}

type sourceIngestedPayload struct {
	AssetID       string `json:"asset_id"`
	Files         int    `json:"files"`
	SkippedBinary int    `json:"skipped_binary"`
	Truncated     int    `json:"truncated"`
	Findings      int    `json:"findings"`
	Bytes         int64  `json:"bytes"`
}

type reasonPayload struct {
	Reason string `json:"reason"`
}

func (s *IngestService) appendEvent(ctx context.Context, kind, engagementID string, payload any) error {
	if s == nil || s.Store == nil {
		return errors.New("research: store not configured")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	actorID := strings.TrimSpace(engagementID)
	if actorID == "" {
		actorID = "system"
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		Ts:          s.nowUTC(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		PayloadJSON: string(body),
	})
	return err
}

func (s *IngestService) emitFailureEvent(ctx context.Context, kind, engagementID string, err error) {
	if s == nil || s.Store == nil {
		return
	}
	_ = s.appendEvent(ctx, kind, engagementID, reasonPayload{Reason: reasonOf(err)})
}

func (s *IngestService) validateAttestation(license, note string) (string, string, error) {
	lic := strings.TrimSpace(license)
	if lic == "" || utf8.RuneCountInString(lic) > MaxLicenseRunes {
		return "", "", newReasonError(ErrLicenseRequired, "license_required")
	}
	auth := strings.TrimSpace(note)
	if auth == "" {
		return "", "", newReasonError(ErrEngagementNotAuthorized, "authorization_note_required")
	}
	if utf8.RuneCountInString(auth) > MaxAuthorizationNoteRunes {
		return "", "", newReasonError(ErrEngagementNotAuthorized, "authorization_note_too_long")
	}
	return lic, auth, nil
}

func (s *IngestService) requireAuthorizedEngagement(ctx context.Context, engagementID string) error {
	id := strings.TrimSpace(engagementID)
	if id == "" || s.Store == nil {
		return newReasonError(ErrEngagementNotAuthorized, "engagement_not_authorized")
	}
	eng, err := s.Store.GetEngagement(ctx, id)
	if err != nil || eng == nil || eng.Status != domain.EngagementActive || !eng.Authorized(s.nowUTC()) {
		return newReasonError(ErrEngagementNotAuthorized, "engagement_not_authorized")
	}
	return nil
}

// ensureUploadDir resolves UploadTmpDir to an absolute, symlink-free 0700
// directory, creating it when missing.
func (s *IngestService) ensureUploadDir() (string, error) {
	if s == nil || strings.TrimSpace(s.UploadTmpDir) == "" {
		return "", newReasonError(errSourceIngestFailed, "upload_tmp_dir_missing")
	}
	abs, err := filepath.Abs(filepath.Clean(s.UploadTmpDir))
	if err != nil {
		return "", newReasonError(errSourceIngestFailed, "upload_tmp_dir_invalid")
	}
	info, statErr := os.Lstat(abs)
	if os.IsNotExist(statErr) {
		if mkErr := os.MkdirAll(abs, 0o700); mkErr != nil {
			return "", newReasonError(errSourceIngestFailed, "upload_tmp_dir_unavailable")
		}
		if chErr := os.Chmod(abs, 0o700); chErr != nil {
			return "", newReasonError(errSourceIngestFailed, "upload_tmp_dir_unavailable")
		}
	} else if statErr != nil {
		return "", newReasonError(errSourceIngestFailed, "upload_tmp_dir_unavailable")
	} else {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", newReasonError(errSourceIngestFailed, "upload_tmp_dir_invalid")
		}
		if chErr := os.Chmod(abs, 0o700); chErr != nil {
			return "", newReasonError(errSourceIngestFailed, "upload_tmp_dir_unavailable")
		}
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", newReasonError(errSourceIngestFailed, "upload_tmp_dir_unavailable")
	}
	return real, nil
}

func pathInsideDir(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	if err != nil || rel == "." || rel == "" || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func cleanupUploadFile(tmpDir, rawPath string) {
	if strings.TrimSpace(tmpDir) == "" || strings.TrimSpace(rawPath) == "" {
		return
	}
	absDir, err := filepath.Abs(filepath.Clean(tmpDir))
	if err != nil {
		return
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return
	}
	target, err := resolveUploadFilePath(realDir, rawPath)
	if err != nil {
		return
	}
	_ = os.Remove(target)
}

func resolveUploadFilePath(uploadDir, rawPath string) (string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", newReasonError(ErrArchiveRejected, "archive_path_required")
	}
	p := rawPath
	if !filepath.IsAbs(p) {
		p = filepath.Join(uploadDir, p)
	}
	p = filepath.Clean(p)
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", newReasonError(ErrArchiveRejected, "archive_path_outside_upload_dir")
	}
	// Resolve symlinks in the parent directory before the containment pre-check.
	// uploadDir is already symlink-free (ensureUploadDir EvalSymlinks it), so a
	// symlinked ancestor of the upload dir (e.g. macOS /var -> /private/var) would
	// otherwise false-reject a path that genuinely lives inside it. The archive
	// file itself is NOT resolved here (a symlinked archive is still caught by the
	// Lstat check below) and the authoritative post-Lstat EvalSymlinks containment
	// check still runs.
	if realParent, perr := filepath.EvalSymlinks(filepath.Dir(abs)); perr == nil {
		abs = filepath.Join(realParent, filepath.Base(abs))
	}
	if !pathInsideDir(uploadDir, abs) {
		return "", newReasonError(ErrArchiveRejected, "archive_path_outside_upload_dir")
	}
	info, err := os.Lstat(abs)
	if err != nil {
		if os.IsNotExist(err) {
			return "", newReasonError(ErrArchiveRejected, "archive_not_found")
		}
		return "", newReasonError(ErrArchiveRejected, "archive_unavailable")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", newReasonError(ErrArchiveRejected, "archive_symlink")
	}
	if !info.Mode().IsRegular() {
		return "", newReasonError(ErrArchiveRejected, "archive_not_regular")
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil || !pathInsideDir(uploadDir, real) {
		return "", newReasonError(ErrArchiveRejected, "archive_path_outside_upload_dir")
	}
	return real, nil
}

func sanitizeArchiveName(name, fallback string) string {
	candidate := strings.TrimSpace(name)
	if candidate == "" {
		candidate = fallback
	}
	candidate = strings.ReplaceAll(candidate, `\`, "/")
	candidate = strings.Map(func(r rune) rune {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return -1
		}
		return r
	}, candidate)
	base := path.Base(candidate)
	if base == "" || base == "." || base == "/" {
		base = "archive"
	}
	runes := []rune(base)
	if len(runes) > 200 {
		runes = runes[:200]
	}
	return string(runes)
}

type sanitizedSourceFile struct {
	Path    string
	Content string
}

type processedSource struct {
	Files         []sanitizedSourceFile
	SkippedBinary []string
	Truncated     []string
	Findings      []SecretFinding
}

func readBoundedFile(filePath string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, newReasonError(errSourceIngestFailed, "workspace_read_failed")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, newReasonError(errSourceIngestFailed, "workspace_read_failed")
	}
	if int64(len(data)) > maxBytes {
		return nil, newReasonError(ErrArchiveTooLarge, "file_too_large")
	}
	return data, nil
}

func (s *IngestService) processExtractedFiles(files []extractedArchiveFile, limits Limits) (processedSource, error) {
	out := processedSource{
		Files:         []sanitizedSourceFile{},
		SkippedBinary: []string{},
		Truncated:     []string{},
		Findings:      []SecretFinding{},
	}
	sorted := append([]extractedArchiveFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	redactor := s.redactor()
	for _, f := range sorted {
		data, err := readBoundedFile(f.TempPath, limits.MaxFileBytes)
		if err != nil {
			return processedSource{}, err
		}
		if isBinarySource(data) {
			out.SkippedBinary = append(out.SkippedBinary, f.Path)
			continue
		}
		redacted, findings := scanAndRedact(string(data), f.Path, redactor)
		sanitized, truncated := sanitizeSourceText(redacted, limits)
		out.Findings = append(out.Findings, findings...)
		if truncated {
			out.Truncated = append(out.Truncated, f.Path)
		}
		out.Files = append(out.Files, sanitizedSourceFile{Path: f.Path, Content: sanitized})
	}
	sort.Strings(out.SkippedBinary)
	sort.Strings(out.Truncated)
	sort.SliceStable(out.Findings, func(i, j int) bool {
		if out.Findings[i].Path != out.Findings[j].Path {
			return out.Findings[i].Path < out.Findings[j].Path
		}
		if out.Findings[i].Line != out.Findings[j].Line {
			return out.Findings[i].Line < out.Findings[j].Line
		}
		if out.Findings[i].Type != out.Findings[j].Type {
			return out.Findings[i].Type < out.Findings[j].Type
		}
		return out.Findings[i].SnippetHash < out.Findings[j].SnippetHash
	})
	return out, nil
}

func (s *IngestService) cleanupArtifacts(ctx context.Context, ids []string) {
	if s == nil || s.Artifacts == nil || len(ids) == 0 {
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for i := len(ids) - 1; i >= 0; i-- {
		_, _ = s.Artifacts.DeleteIfUnreferenced(cleanupCtx, ids[i])
	}
}

type manifestFile struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	ArtifactID string `json:"artifact_id"`
}

type manifestCounts struct {
	Files         int   `json:"files"`
	SkippedBinary int   `json:"skipped_binary"`
	Truncated     int   `json:"truncated"`
	Findings      int   `json:"findings"`
	Bytes         int64 `json:"bytes"`
}

type sourceManifest struct {
	Files         []manifestFile `json:"files"`
	SkippedBinary []string       `json:"skipped_binary"`
	Truncated     []string       `json:"truncated"`
	Counts        manifestCounts `json:"counts"`
}

const (
	minSourceManifestBytes int64 = 64 << 10
	maxSourceManifestBytes int64 = 64 << 20
)

// manifestSizeLimit derives a bound for the manifest JSON artifact from the
// configured file/path limits: three path lists (files, skipped_binary,
// truncated), worst-case JSON escaping (6x for '<', '>', '&'), and per-file
// metadata, with a 1 MiB base and a hard 64 MiB safety ceiling.
func manifestSizeLimit(limits Limits) int64 {
	l := limits.normalized()
	if l.MaxFiles > 1<<20 || l.MaxPathLen > 1<<20 {
		return maxSourceManifestBytes
	}
	perPath := int64(l.MaxPathLen)*6 + 256
	derived := int64(1<<20) + int64(l.MaxFiles)*3*perPath
	if derived < minSourceManifestBytes {
		derived = minSourceManifestBytes
	}
	if derived > maxSourceManifestBytes {
		return maxSourceManifestBytes
	}
	return derived
}

func (s *IngestService) manifestLimit(limits Limits) int64 {
	if s != nil && s.manifestCap > 0 {
		return s.manifestCap
	}
	return manifestSizeLimit(limits)
}

type persistSourceInput struct {
	assetID           string
	engagementID      string
	kind              domain.SourceAssetKind
	uri               string
	refCommit         string
	license           string
	authorizationNote string
	limits            Limits
	processed         processedSource
}

func buildSourceFinding(assetID string, finding SecretFinding, id string, now time.Time) domain.SourceFinding {
	severity := "info"
	if finding.Confidence == "high" {
		severity = "medium"
	}
	provenance, _ := json.Marshal(struct {
		Type          string `json:"type"`
		Line          int    `json:"line"`
		SnippetHash   string `json:"snippet_hash"`
		MaskedPreview string `json:"masked_preview"`
	}{
		Type:          finding.Type,
		Line:          finding.Line,
		SnippetHash:   finding.SnippetHash,
		MaskedPreview: finding.MaskedPreview,
	})
	description := "Potential " + finding.Type + " secret detected in " + finding.Path +
		" at line " + strconv.Itoa(finding.Line) + " (masked preview: " + finding.MaskedPreview + ")"
	return domain.SourceFinding{
		ID:             id,
		SourceAssetID:  assetID,
		Path:           finding.Path,
		Kind:           "secret",
		Severity:       severity,
		Title:          "Potential secret detected: " + finding.Type,
		Description:    description,
		Confidence:     finding.Confidence,
		Status:         domain.SourceFindingStatusNew,
		ProvenanceJSON: string(provenance),
		Line:           finding.Line,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
}

func (s *IngestService) persistIngestedSource(ctx context.Context, in persistSourceInput) (*domain.SourceAsset, error) {
	assetID := strings.TrimSpace(in.assetID)
	if assetID == "" {
		assetID = s.nextID()
	}
	now := s.nowUTC()
	writtenArtifactIDs := []string{}
	cleanupArtifacts := func() {
		s.cleanupArtifacts(ctx, writtenArtifactIDs)
		writtenArtifactIDs = nil
	}

	manifest := sourceManifest{
		Files:         []manifestFile{},
		SkippedBinary: append([]string{}, in.processed.SkippedBinary...),
		Truncated:     append([]string{}, in.processed.Truncated...),
	}
	if manifest.SkippedBinary == nil {
		manifest.SkippedBinary = []string{}
	}
	if manifest.Truncated == nil {
		manifest.Truncated = []string{}
	}
	var totalBytes int64
	for _, f := range in.processed.Files {
		contentBytes := []byte(f.Content)
		if len(contentBytes) > domain.MaxSourceContentBytes {
			cleanupArtifacts()
			return nil, newReasonError(errSourceIngestFailed, "content_cap_exceeded")
		}
		art, err := s.Artifacts.PutReader(ctx, "", "source:"+assetID+":"+f.Path,
			domain.ArtifactUntrusted, "text/plain; charset=utf-8",
			bytes.NewReader(contentBytes), domain.MaxSourceContentBytes)
		if err != nil {
			cleanupArtifacts()
			return nil, newReasonError(errSourceIngestFailed, "artifact_write_failed")
		}
		writtenArtifactIDs = append(writtenArtifactIDs, art.ID)
		manifest.Files = append(manifest.Files, manifestFile{
			Path:       f.Path,
			SHA256:     art.SHA256,
			Size:       art.Size,
			ArtifactID: art.ID,
		})
		totalBytes += art.Size
	}
	manifest.Counts = manifestCounts{
		Files:         len(manifest.Files),
		SkippedBinary: len(manifest.SkippedBinary),
		Truncated:     len(manifest.Truncated),
		Findings:      len(in.processed.Findings),
		Bytes:         totalBytes,
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		cleanupArtifacts()
		return nil, newReasonError(errSourceIngestFailed, "manifest_encode_failed")
	}
	manifestLimit := s.manifestLimit(in.limits)
	if int64(len(manifestJSON)) > manifestLimit {
		cleanupArtifacts()
		return nil, newReasonError(ErrArchiveTooLarge, "manifest_too_large")
	}
	manifestArt, err := s.Artifacts.PutReader(ctx, "", "source:"+assetID+":manifest",
		domain.ArtifactUntrusted, "application/json", bytes.NewReader(manifestJSON), manifestLimit)
	if err != nil {
		cleanupArtifacts()
		if errors.Is(err, artifacts.ErrTooLarge) {
			return nil, newReasonError(ErrArchiveTooLarge, "manifest_too_large")
		}
		return nil, newReasonError(errSourceIngestFailed, "manifest_write_failed")
	}
	writtenArtifactIDs = append(writtenArtifactIDs, manifestArt.ID)

	asset := domain.SourceAsset{
		ID:                assetID,
		EngagementID:      strings.TrimSpace(in.engagementID),
		Kind:              in.kind,
		URI:               in.uri,
		ArtifactID:        manifestArt.ID,
		RefCommit:         in.refCommit,
		License:           in.license,
		AuthorizationNote: in.authorizationNote,
		Status:            domain.SourceStatusUploaded,
		MetadataJSON:      "{}",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if strings.TrimSpace(in.assetID) != "" {
		if err := s.Store.UpdateSourceAssetIngested(ctx, assetID, manifestArt.ID, in.refCommit, in.license, in.authorizationNote, now); err != nil {
			cleanupArtifacts()
			return nil, newReasonError(errSourceIngestFailed, "asset_persist_failed")
		}
	} else if err := s.Store.CreateSourceAsset(ctx, asset); err != nil {
		cleanupArtifacts()
		return nil, newReasonError(errSourceIngestFailed, "asset_persist_failed")
	}
	cleanupPersisted := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_, _ = s.Store.DB().ExecContext(cleanupCtx, `DELETE FROM source_assets WHERE id=?`, assetID)
		cancel()
		cleanupArtifacts()
	}
	for _, finding := range in.processed.Findings {
		sf := buildSourceFinding(assetID, finding, s.nextID(), now)
		if err := s.Store.CreateSourceFinding(ctx, sf); err != nil {
			cleanupPersisted()
			return nil, newReasonError(errSourceIngestFailed, "finding_persist_failed")
		}
	}
	payload := sourceIngestedPayload{
		AssetID:       assetID,
		Files:         manifest.Counts.Files,
		SkippedBinary: manifest.Counts.SkippedBinary,
		Truncated:     manifest.Counts.Truncated,
		Findings:      manifest.Counts.Findings,
		Bytes:         manifest.Counts.Bytes,
	}
	if err := s.appendEvent(ctx, "research_source_ingested", in.engagementID, payload); err != nil {
		cleanupPersisted()
		return nil, newReasonError(errSourceIngestFailed, "event_persist_failed")
	}
	return &asset, nil
}

// IngestArchive validates authorization/license, extracts a zip or tar.gz
// archive inside a bounded 0700 workspace, sanitizes text, scans/masks
// secrets, persists sanitized artifacts + manifest, and deletes the raw upload.
func (s *IngestService) IngestArchive(ctx context.Context, req IngestArchiveRequest) (*domain.SourceAsset, error) {
	asset, err := s.ingestArchive(ctx, req)
	if err != nil {
		s.emitFailureEvent(ctx, "research_source_rejected", req.EngagementID, err)
		return nil, err
	}
	return asset, nil
}

func (s *IngestService) ingestArchive(ctx context.Context, req IngestArchiveRequest) (asset *domain.SourceAsset, err error) {
	defer func() {
		if err != nil && s != nil {
			cleanupUploadFile(s.UploadTmpDir, req.ArchivePath)
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, newReasonError(ErrArchiveRejected, "context_canceled")
	}
	if err := s.requireDeps(); err != nil {
		return nil, err
	}
	limits := s.limits()
	license, authNote, err := s.validateAttestation(req.License, req.AuthorizationNote)
	if err != nil {
		return nil, err
	}
	if err := s.requireAuthorizedEngagement(ctx, req.EngagementID); err != nil {
		return nil, err
	}
	uploadDir, err := s.ensureUploadDir()
	if err != nil {
		return nil, err
	}
	target, err := resolveUploadFilePath(uploadDir, req.ArchivePath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(target) }()

	f, err := os.Open(target)
	if err != nil {
		return nil, newReasonError(ErrArchiveRejected, "archive_unavailable")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, newReasonError(ErrArchiveRejected, "archive_unavailable")
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, newReasonError(ErrArchiveRejected, "archive_not_regular")
	}
	size := fi.Size()
	if size > limits.MaxArchiveBytes {
		return nil, newReasonError(ErrArchiveTooLarge, "archive_too_large")
	}
	if size <= 0 {
		return nil, newReasonError(ErrArchiveRejected, "empty_archive")
	}

	workspace, err := os.MkdirTemp(uploadDir, ".research-extract-*")
	if err != nil {
		return nil, newReasonError(errSourceIngestFailed, "workspace_create_failed")
	}
	defer os.RemoveAll(workspace)
	_ = os.Chmod(workspace, 0o700)
	files, err := extractArchive(f, size, workspace, limits)
	if err != nil {
		return nil, err
	}
	processed, err := s.processExtractedFiles(files, limits)
	if err != nil {
		return nil, err
	}
	return s.persistIngestedSource(ctx, persistSourceInput{
		engagementID:      req.EngagementID,
		kind:              domain.SourceKindArchive,
		uri:               "archive:" + sanitizeArchiveName(req.ArchiveName, target),
		license:           license,
		authorizationNote: authNote,
		limits:            limits,
		processed:         processed,
	})
}

// ParseRepoAllowlist normalizes comma-style host[/path-prefix] entries into a
// RepoAllowlist. Empty input returns an empty allowlist (deny all).
func ParseRepoAllowlist(entries []string) (RepoAllowlist, error) {
	out := RepoAllowlist{}
	seen := map[string]struct{}{}
	for _, raw := range entries {
		entry, err := normalizeRepoAllowlistEntry(raw)
		if err != nil {
			return RepoAllowlist{}, err
		}
		if _, ok := seen[entry]; ok {
			continue
		}
		seen[entry] = struct{}{}
		out.Hosts = append(out.Hosts, entry)
	}
	return out, nil
}

func normalizeRepoAllowlistEntry(raw string) (string, error) {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return "", fmt.Errorf("empty repo allowlist entry")
	}
	for _, r := range entry {
		if r == 0 || r == 0x7f || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("repo allowlist entry contains whitespace or control characters")
		}
	}
	if strings.ContainsAny(entry, `\?#@`) {
		return "", fmt.Errorf("repo allowlist entry contains invalid characters")
	}
	hostPart := entry
	prefix := ""
	if i := strings.Index(entry, "/"); i >= 0 {
		hostPart = entry[:i]
		prefixRaw := strings.TrimSuffix(entry[i+1:], "/")
		if prefixRaw == "" {
			return "", fmt.Errorf("repo allowlist path prefix is empty")
		}
		if strings.HasPrefix(prefixRaw, "/") {
			return "", fmt.Errorf("repo allowlist path prefix contains an empty segment")
		}
		segments := strings.Split(prefixRaw, "/")
		for _, seg := range segments {
			if seg == "" || seg == "." || seg == ".." {
				return "", fmt.Errorf("repo allowlist path prefix contains an unsafe segment")
			}
		}
		prefix = strings.Join(segments, "/")
	}
	host := strings.ToLower(hostPart)
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("invalid repo allowlist host")
	}
	if strings.HasPrefix(host, "*.") {
		suffix := host[2:]
		if suffix == "" || strings.Contains(suffix, "*") || !validRepoAllowlistHostname(suffix) {
			return "", fmt.Errorf("invalid wildcard repo allowlist host")
		}
	} else if strings.Contains(host, "*") || !validRepoAllowlistHostname(host) {
		return "", fmt.Errorf("invalid repo allowlist host")
	}
	if prefix != "" {
		return host + "/" + prefix, nil
	}
	return host, nil
}

func validRepoAllowlistHostname(host string) bool {
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func hostMatchesRepoPattern(host, pattern string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[2:]
		return suffix != "" && strings.HasSuffix(host, "."+suffix) && len(host) > len(suffix)+1
	}
	return host == pattern
}

func normalizeRepoPrefix(prefix string) string {
	return strings.Trim(strings.TrimSpace(prefix), "/")
}

func repoPathMatchesPrefix(repoPath, prefix string) bool {
	prefix = normalizeRepoPrefix(prefix)
	if prefix == "" {
		return true
	}
	return repoPath == prefix || strings.HasPrefix(repoPath, prefix+"/")
}

func repoAllowlistAllows(u *url.URL, allowlist RepoAllowlist) bool {
	if u == nil || len(allowlist.Hosts) == 0 {
		return false
	}
	host := strings.ToLower(u.Hostname())
	repoPath := strings.TrimPrefix(u.Path, "/")
	repoPath = strings.TrimRight(repoPath, "/")
	if host == "" || repoPath == "" {
		return false
	}
	globalPrefixes := make([]string, 0, len(allowlist.PathPrefixes))
	for _, p := range allowlist.PathPrefixes {
		if np := normalizeRepoPrefix(p); np != "" {
			globalPrefixes = append(globalPrefixes, np)
		}
	}
	for _, rawEntry := range allowlist.Hosts {
		entry, err := normalizeRepoAllowlistEntry(rawEntry)
		if err != nil {
			continue
		}
		hostPattern := entry
		entryPrefix := ""
		if i := strings.Index(entry, "/"); i >= 0 {
			hostPattern = entry[:i]
			entryPrefix = entry[i+1:]
		}
		if !hostMatchesRepoPattern(host, hostPattern) {
			continue
		}
		if entryPrefix != "" && !repoPathMatchesPrefix(repoPath, entryPrefix) {
			continue
		}
		if len(globalPrefixes) > 0 {
			matched := false
			for _, gp := range globalPrefixes {
				if repoPathMatchesPrefix(repoPath, gp) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		return true
	}
	return false
}

func isBlockedRepoHost(host string) bool {
	h := strings.ToLower(host)
	switch h {
	case "localhost", "localhost.localdomain", "metadata", "metadata.google.internal",
		"metadata.goog", "metadata.azure.internal", "instance-data", "instance-data.ec2.internal":
		return true
	}
	if strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".localdomain") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return blockedRepoIP(ip)
	}
	return false
}

func blockedRepoIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.Equal(net.ParseIP("169.254.169.254")) ||
		ip.Equal(net.ParseIP("100.100.100.200")) || ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
		if v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255 {
			return true
		}
	}
	return false
}

func validateRepoURL(raw string, allowlist RepoAllowlist) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !utf8.ValidString(raw) || strings.ContainsAny(raw, " \t\r\n\\\x00?#") {
		return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != "https" || u.Opaque != "" || u.Host == "" || u.User != nil {
		return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.Contains(host, "%") || strings.HasSuffix(host, ".") {
		return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
	}
	if port := u.Port(); port != "" && port != "443" {
		return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
	}
	if isBlockedRepoHost(host) {
		return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
	}
	repoPath := u.Path
	if repoPath == "" || repoPath == "/" || !utf8.ValidString(repoPath) || strings.ContainsAny(repoPath, "\\\x00\r\n\t ") {
		return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
	}
	trimmedPath := strings.TrimRight(repoPath, "/")
	if trimmedPath == "" || !strings.HasPrefix(trimmedPath, "/") {
		return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
	}
	for _, seg := range strings.Split(strings.TrimPrefix(trimmedPath, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
		}
		for _, r := range seg {
			if r == 0 || r == 0x7f || unicode.IsControl(r) {
				return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
			}
		}
	}
	if !repoAllowlistAllows(u, allowlist) {
		return nil, newReasonError(ErrRepoNotAllowed, "repo_not_allowed")
	}
	return u, nil
}

func validateRepoRef(raw string) (string, error) {
	ref := strings.TrimSpace(raw)
	if ref == "" {
		return "", nil
	}
	if utf8.RuneCountInString(ref) > 256 || strings.HasPrefix(ref, "-") || strings.Contains(ref, "..") {
		return "", newReasonError(ErrRepoNotAllowed, "invalid_ref")
	}
	for _, r := range ref {
		if r == 0 || r == 0x7f || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", newReasonError(ErrRepoNotAllowed, "invalid_ref")
		}
	}
	return ref, nil
}

func sanitizeRefCommit(raw string) (string, error) {
	commit := strings.TrimSpace(raw)
	if commit == "" {
		return "", nil
	}
	if utf8.RuneCountInString(commit) > 256 {
		return "", newReasonError(errSourceIngestFailed, "invalid_ref_commit")
	}
	for _, r := range commit {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return "", newReasonError(errSourceIngestFailed, "invalid_ref_commit")
		}
	}
	return commit, nil
}

// IngestRepo validates the allowlisted https URL and authorization, clones via
// the configured GitCloner, then runs the same sanitize/secret-scan/discard
// pipeline as archive ingestion.
func (s *IngestService) IngestRepo(ctx context.Context, req RepoRequest) (*domain.SourceAsset, error) {
	asset, err := s.ingestRepo(ctx, req)
	if err != nil {
		s.emitFailureEvent(ctx, "research_source_failed", req.EngagementID, err)
		return nil, err
	}
	return asset, nil
}

func (s *IngestService) ingestRepo(ctx context.Context, req RepoRequest) (*domain.SourceAsset, error) {
	if err := ctx.Err(); err != nil {
		return nil, newReasonError(errSourceIngestFailed, "context_canceled")
	}
	if err := s.requireDeps(); err != nil {
		return nil, err
	}
	limits := s.limits()
	if _, err := validateRepoURL(req.URL, s.Allowlist); err != nil {
		return nil, err
	}
	ref, err := validateRepoRef(req.Ref)
	if err != nil {
		return nil, err
	}
	license, authNote, err := s.validateAttestation(req.License, req.AuthorizationNote)
	if err != nil {
		return nil, err
	}
	if err := s.requireAuthorizedEngagement(ctx, req.EngagementID); err != nil {
		return nil, err
	}
	if req.AssetID != "" {
		asset, aerr := s.Store.GetSourceAsset(ctx, strings.TrimSpace(req.AssetID))
		if aerr != nil {
			if errors.Is(aerr, store.ErrNotFound) {
				return nil, newReasonError(errSourceIngestFailed, "asset_persist_failed")
			}
			return nil, aerr
		}
		if asset == nil || asset.EngagementID != strings.TrimSpace(req.EngagementID) || asset.Kind != domain.SourceKindRepo {
			return nil, newReasonError(ErrScopeDenied, "asset_scope_mismatch")
		}
	}
	if s.Cloner == nil {
		return nil, newReasonError(ErrClonerUnavailable, "cloner_unavailable")
	}
	cloneRes, err := s.Cloner.Clone(ctx, CloneRequest{
		EngagementID: strings.TrimSpace(req.EngagementID),
		RepoURL:      strings.TrimSpace(req.URL),
		Ref:          ref,
		MaxBytes:     limits.MaxExtractedBytes,
	})
	if err != nil {
		return nil, newReasonError(ErrClonerUnavailable, "clone_failed")
	}
	refCommit, err := sanitizeRefCommit(cloneRes.RefCommit)
	if err != nil {
		return nil, err
	}
	uploadDir, err := s.ensureUploadDir()
	if err != nil {
		return nil, err
	}
	workspace, err := os.MkdirTemp(uploadDir, ".research-repo-*")
	if err != nil {
		return nil, newReasonError(errSourceIngestFailed, "workspace_create_failed")
	}
	defer os.RemoveAll(workspace)
	_ = os.Chmod(workspace, 0o700)

	files := make([]CloneFile, len(cloneRes.Files))
	copy(files, cloneRes.Files)
	sort.SliceStable(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	seen := map[string]string{}
	extracted := []extractedArchiveFile{}
	var totalBytes int64
	for _, cf := range files {
		rel, reason := normalizeArchivePath(cf.Path, false, limits.MaxPathLen)
		if reason != "" {
			return nil, newReasonError(errSourceIngestFailed, reason)
		}
		skipGit := false
		for _, seg := range strings.Split(rel, "/") {
			if strings.EqualFold(seg, ".git") {
				skipGit = true
				break
			}
		}
		if skipGit {
			continue
		}
		lower := strings.ToLower(rel)
		if existing, ok := seen[lower]; ok {
			if existing == rel {
				return nil, newReasonError(errSourceIngestFailed, "duplicate_path")
			}
			return nil, newReasonError(errSourceIngestFailed, "case_collision")
		}
		parts := strings.Split(lower, "/")
		for i := 1; i < len(parts); i++ {
			if _, ok := seen[strings.Join(parts[:i], "/")]; ok {
				return nil, newReasonError(errSourceIngestFailed, "path_conflict")
			}
		}
		prefix := lower + "/"
		for existingKey := range seen {
			if strings.HasPrefix(existingKey, prefix) {
				return nil, newReasonError(errSourceIngestFailed, "path_conflict")
			}
		}
		seen[lower] = rel
		if len(extracted)+1 > limits.MaxFiles {
			return nil, newReasonError(errSourceIngestFailed, "file_count_exceeded")
		}
		size := int64(len(cf.Content))
		if size > limits.MaxFileBytes {
			return nil, newReasonError(ErrArchiveTooLarge, "file_too_large")
		}
		if size > limits.MaxExtractedBytes-totalBytes {
			return nil, newReasonError(ErrArchiveTooLarge, "extracted_too_large")
		}
		tempPath := filepath.Join(workspace, fmt.Sprintf("entry-%06d", len(extracted)))
		if err := os.WriteFile(tempPath, cf.Content, 0o600); err != nil {
			return nil, newReasonError(errSourceIngestFailed, "workspace_write_failed")
		}
		totalBytes += size
		extracted = append(extracted, extractedArchiveFile{Path: rel, TempPath: tempPath, Size: size})
	}
	processed, err := s.processExtractedFiles(extracted, limits)
	if err != nil {
		return nil, err
	}
	return s.persistIngestedSource(ctx, persistSourceInput{
		assetID:           strings.TrimSpace(req.AssetID),
		engagementID:      req.EngagementID,
		kind:              domain.SourceKindRepo,
		uri:               strings.TrimSpace(req.URL),
		refCommit:         refCommit,
		license:           license,
		authorizationNote: authNote,
		limits:            limits,
		processed:         processed,
	})
}
