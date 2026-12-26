// Package artifacts stores tool output and generated files in a
// content-addressed directory (Dir/<sha256>) with metadata recorded in
// SQLite via store.Store. Artifact files are written atomically with 0600
// permissions inside a 0700 directory, and reads are confined to Dir.
package artifacts

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	dirPerm          = 0o700
	filePerm         = 0o600
	defaultReadLimit = 4 << 20
	truncationSuffix = "…"
)

var (
	// ErrInvalidTrust is returned when Put is given a trust value outside
	// trusted, untrusted, or generated.
	ErrInvalidTrust = errors.New("artifacts: invalid trust value")
	// ErrPathOutsideDir is returned when an artifact record points outside
	// the configured artifact directory (including via symlinks or "..").
	ErrPathOutsideDir = errors.New("artifacts: path is outside artifact directory")
	// ErrTooLarge is returned when PutReader's stream exceeds maxBytes.
	ErrTooLarge = errors.New("artifacts: content exceeds size limit")

	errStreamTooLarge = errors.New("artifacts: stream exceeds size limit")
)

// Store manages artifact files on disk and their metadata records.
type Store struct {
	Records *store.Store
	Dir     string
	// Now is the clock used for CreatedAt; nil defaults to time.Now.
	Now func() time.Time
	// Sanitizer is an optional neutral text redaction hook applied on Put.
	Sanitizer func(string) string
}

func (s *Store) sanitizeData(data []byte) []byte {
	if s == nil || s.Sanitizer == nil {
		return data
	}
	return []byte(s.Sanitizer(string(data)))
}

func (s *Store) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// Put writes data atomically to Dir/<sha256> (0600) and records metadata.
// trust must be trusted, untrusted, or generated; runID may be empty.
func (s *Store) Put(ctx context.Context, runID, provenance, trust, mediaType string, data []byte) (*domain.Artifact, error) {
	if s == nil || s.Records == nil {
		return nil, errors.New("artifacts: records store is not configured")
	}
	if strings.TrimSpace(s.Dir) == "" {
		return nil, errors.New("artifacts: directory is required")
	}
	if !domain.ArtifactTrust(trust).Valid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidTrust, trust)
	}
	data = s.sanitizeData(data)
	dir, err := filepath.Abs(s.Dir)
	if err != nil {
		return nil, fmt.Errorf("artifacts: resolve directory: %w", err)
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("artifacts: create directory: %w", err)
	}

	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	finalPath := filepath.Join(dir, sha)

	tmp, err := os.CreateTemp(dir, ".artifact-*")
	if err != nil {
		return nil, fmt.Errorf("artifacts: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		cleanup()
		return nil, fmt.Errorf("artifacts: set temp file permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return nil, fmt.Errorf("artifacts: write file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return nil, fmt.Errorf("artifacts: close file: %w", err)
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		cleanup()
		return nil, fmt.Errorf("artifacts: move artifact into place: %w", err)
	}

	rec := domain.Artifact{
		ID:         uuid.NewString(),
		RunID:      runID,
		Path:       finalPath,
		MediaType:  mediaType,
		Size:       int64(len(data)),
		SHA256:     sha,
		Provenance: provenance,
		Trust:      trust,
		CreatedAt:  s.now(),
	}
	if err := s.Records.CreateArtifact(ctx, rec); err != nil {
		return nil, fmt.Errorf("artifacts: record artifact: %w", err)
	}
	return &rec, nil
}

// PutReader streams r into a content-addressed file under Dir while hashing
// and enforcing maxBytes > 0, then atomically renames it into place and
// records metadata. Memory use is bounded by the copy buffer, so callers can
// ingest large files without reading them fully into memory.
func (s *Store) PutReader(ctx context.Context, runID, provenance, trust, mediaType string, r io.Reader, maxBytes int64) (*domain.Artifact, error) {
	if s == nil || s.Records == nil {
		return nil, errors.New("artifacts: records store is not configured")
	}
	if strings.TrimSpace(s.Dir) == "" {
		return nil, errors.New("artifacts: directory is required")
	}
	if r == nil {
		return nil, errors.New("artifacts: reader is required")
	}
	if maxBytes <= 0 {
		return nil, errors.New("artifacts: maxBytes must be positive")
	}
	if !domain.ArtifactTrust(trust).Valid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidTrust, trust)
	}
	dir, err := filepath.Abs(s.Dir)
	if err != nil {
		return nil, fmt.Errorf("artifacts: resolve directory: %w", err)
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("artifacts: create directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".artifact-*")
	if err != nil {
		return nil, fmt.Errorf("artifacts: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		cleanup()
		return nil, fmt.Errorf("artifacts: set temp file permissions: %w", err)
	}

	hasher := sha256.New()
	writer := &streamHashWriter{dst: tmp, hash: hasher, max: maxBytes}
	if _, err := io.CopyBuffer(writer, r, make([]byte, 32*1024)); err != nil {
		_ = tmp.Close()
		cleanup()
		if errors.Is(err, errStreamTooLarge) {
			return nil, fmt.Errorf("%w: limit %d bytes", ErrTooLarge, maxBytes)
		}
		return nil, fmt.Errorf("artifacts: stream content: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return nil, fmt.Errorf("artifacts: close temp file: %w", err)
	}
	sha := hex.EncodeToString(hasher.Sum(nil))
	finalPath := filepath.Join(dir, sha)
	if err := os.Rename(tmpName, finalPath); err != nil {
		cleanup()
		return nil, fmt.Errorf("artifacts: move artifact into place: %w", err)
	}

	rec := domain.Artifact{
		ID:         uuid.NewString(),
		RunID:      runID,
		Path:       finalPath,
		MediaType:  mediaType,
		Size:       writer.total,
		SHA256:     sha,
		Provenance: provenance,
		Trust:      trust,
		CreatedAt:  s.now(),
	}
	if err := s.Records.CreateArtifact(ctx, rec); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if count, cerr := s.Records.CountArtifactsBySHA(cleanupCtx, sha); cerr == nil && count == 0 {
			_ = os.Remove(finalPath)
		}
		return nil, fmt.Errorf("artifacts: record artifact: %w", err)
	}
	return &rec, nil
}

type streamHashWriter struct {
	dst   io.Writer
	hash  hash.Hash
	total int64
	max   int64
}

func (w *streamHashWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.max-w.total {
		return 0, errStreamTooLarge
	}
	if _, err := w.dst.Write(p); err != nil {
		return 0, err
	}
	if _, err := w.hash.Write(p); err != nil {
		return 0, err
	}
	w.total += int64(len(p))
	return len(p), nil
}

// PutOrReuse stores data like Put, but first reuses an existing artifact
// metadata row with the same content hash, provenance, trust, and media type
// when its file is still readable. Re-runs of unchanged fetches therefore do
// not multiply artifact metadata rows; callers remain responsible for
// unreferenced cleanup through DeleteIfUnreferenced.
func (s *Store) PutOrReuse(ctx context.Context, runID, provenance, trust, mediaType string, data []byte) (*domain.Artifact, error) {
	if s == nil || s.Records == nil {
		return nil, errors.New("artifacts: records store is not configured")
	}
	data = s.sanitizeData(data)
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	if existing, err := s.Records.FindArtifactByContent(ctx, sha, provenance, trust, mediaType); err == nil && existing != nil {
		if path, perr := s.resolvePath(existing.Path); perr == nil {
			if fi, serr := os.Stat(path); serr == nil && !fi.IsDir() && fi.Size() == int64(len(data)) {
				return existing, nil
			}
		}
	}
	return s.Put(ctx, runID, provenance, trust, mediaType, data)
}

// DeleteIfUnreferenced removes artifact metadata through the store's
// ownership-aware helper and, when no other artifact metadata row shares the
// content hash, removes the physical file confined to the artifact directory.
func (s *Store) DeleteIfUnreferenced(ctx context.Context, id string) (bool, error) {
	if s == nil || s.Records == nil {
		return false, errors.New("artifacts: records store is not configured")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return false, nil
	}
	rec, err := s.Records.GetArtifact(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	deleted, err := s.Records.DeleteArtifactIfUnreferenced(ctx, id)
	if err != nil || !deleted {
		return deleted, err
	}
	remaining, err := s.Records.CountArtifactsBySHA(ctx, rec.SHA256)
	if err != nil {
		return true, nil
	}
	if remaining > 0 {
		return true, nil
	}
	if strings.TrimSpace(s.Dir) != "" {
		if path, perr := s.resolvePath(rec.Path); perr == nil {
			if rerr := os.Remove(path); rerr != nil && !os.IsNotExist(rerr) {
				return true, nil
			}
		}
	}
	return true, nil
}

// DeleteIfUnreferencedForEvidencePurge is the dedicated V5 evidence purge
// path. It detaches the capture's artifact metadata row while ignoring only
// purge-owned metadata rows for captureID (and already-purged wallet
// findings); active wallet findings, shared artifact rows, and all other
// registry owners still preserve the metadata row/file. Physical files are
// removed only when no metadata row shares the SHA256 and no other (non-purge-
// owned) registry reference holds the content hash.
func (s *Store) DeleteIfUnreferencedForEvidencePurge(ctx context.Context, id, captureID string) (bool, error) {
	if s == nil || s.Records == nil {
		return false, errors.New("artifacts: records store is not configured")
	}
	id = strings.TrimSpace(id)
	captureID = strings.TrimSpace(captureID)
	if id == "" {
		return false, nil
	}
	rec, err := s.Records.GetArtifact(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	deleted, err := s.Records.DeleteArtifactIfUnreferencedForEvidencePurge(ctx, id, captureID)
	if err != nil || !deleted {
		return deleted, err
	}
	remaining, err := s.Records.CountArtifactsBySHA(ctx, rec.SHA256)
	if err != nil {
		return true, nil
	}
	if remaining > 0 {
		return true, nil
	}
	if strings.TrimSpace(rec.SHA256) != "" {
		var referenced bool
		var rerr error
		if captureID != "" {
			referenced, rerr = s.Records.ArtifactReferencedForEvidencePurge(ctx, rec.SHA256, captureID)
		} else {
			referenced, rerr = s.Records.ArtifactReferenced(ctx, rec.SHA256)
		}
		if rerr != nil || referenced {
			return true, nil
		}
	}
	if strings.TrimSpace(s.Dir) != "" {
		if path, perr := s.resolvePath(rec.Path); perr == nil {
			if rerr := os.Remove(path); rerr != nil && !os.IsNotExist(rerr) {
				return true, nil
			}
		}
	}
	return true, nil
}

// RemoveArtifactFile removes the physical file described by rec when it
// exists. The path is verified to resolve strictly inside Dir (symlink-safe)
// before removal; missing files are ignored and metadata rows are never
// touched. Callers must ensure no other artifact metadata shares the file
// (for example by checking CountArtifactsBySHA).
func (s *Store) RemoveArtifactFile(rec domain.Artifact) error {
	if s == nil || strings.TrimSpace(s.Dir) == "" {
		return errors.New("artifacts: directory is required")
	}
	path, err := s.resolvePath(rec.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("artifacts: remove artifact file: %w", err)
	}
	return nil
}

// Read returns the artifact metadata and at most maxBytes bytes of its
// content. maxBytes <= 0 uses a default limit of 4 MiB. The record's Path is
// verified to resolve inside Dir before the file is opened; truncation is
// reported by comparing len(data) with the returned record's Size.
func (s *Store) Read(ctx context.Context, id string, maxBytes int64) ([]byte, *domain.Artifact, error) {
	if s == nil || s.Records == nil {
		return nil, nil, errors.New("artifacts: records store is not configured")
	}
	if strings.TrimSpace(s.Dir) == "" {
		return nil, nil, errors.New("artifacts: directory is required")
	}
	rec, err := s.Records.GetArtifact(ctx, id)
	if err != nil {
		return nil, nil, fmt.Errorf("artifacts: get artifact %q: %w", id, err)
	}
	path, err := s.resolvePath(rec.Path)
	if err != nil {
		return nil, rec, err
	}
	limit := maxBytes
	if limit <= 0 {
		limit = defaultReadLimit
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, rec, fmt.Errorf("artifacts: open artifact %q: %w", id, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, rec, fmt.Errorf("artifacts: read artifact %q: %w", id, err)
	}
	return data, rec, nil
}

// resolvePath resolves recordPath relative to Dir (when relative) and
// guarantees the clean, symlink-resolved file lives strictly inside Dir.
func (s *Store) resolvePath(recordPath string) (string, error) {
	dirAbs, err := filepath.Abs(s.Dir)
	if err != nil {
		return "", fmt.Errorf("artifacts: resolve directory: %w", err)
	}
	dirAbs = filepath.Clean(dirAbs)
	if strings.TrimSpace(recordPath) == "" {
		return "", fmt.Errorf("%w: empty path", ErrPathOutsideDir)
	}
	p := recordPath
	if !filepath.IsAbs(p) {
		p = filepath.Join(dirAbs, p)
	} else {
		p = filepath.Clean(p)
	}
	pAbs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("artifacts: resolve artifact path: %w", err)
	}
	if err := insideDir(dirAbs, pAbs); err != nil {
		return "", fmt.Errorf("%w: %q", ErrPathOutsideDir, recordPath)
	}
	realDir, err := filepath.EvalSymlinks(dirAbs)
	if err != nil {
		return "", fmt.Errorf("artifacts: resolve directory symlinks: %w", err)
	}
	realPath, err := filepath.EvalSymlinks(pAbs)
	if err != nil {
		return "", fmt.Errorf("artifacts: resolve artifact path symlinks: %w", err)
	}
	if err := insideDir(realDir, realPath); err != nil {
		return "", fmt.Errorf("%w: %q", ErrPathOutsideDir, recordPath)
	}
	return realPath, nil
}

func insideDir(dirAbs, pAbs string) error {
	rel, err := filepath.Rel(dirAbs, pAbs)
	if err != nil {
		return err
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return ErrPathOutsideDir
	}
	return nil
}

// SanitizeSnippet converts data to valid UTF-8, normalizes CRLF/CR to LF,
// removes control characters other than newline and tab, and caps the result
// at maxChars runes (appending an ellipsis when truncated). maxChars <= 0
// returns an empty string.
func SanitizeSnippet(data []byte, maxChars int) string {
	if maxChars <= 0 {
		return ""
	}
	s := strings.ToValidUTF8(string(data), "\uFFFD")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	runes := make([]rune, 0, len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			runes = append(runes, r)
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		runes = append(runes, r)
	}
	if len(runes) <= maxChars {
		return string(runes)
	}
	if maxChars == 1 {
		return truncationSuffix
	}
	return string(runes[:maxChars-1]) + truncationSuffix
}
