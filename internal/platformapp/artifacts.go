// Package platformapp owns V4 app artifact ingestion, authorized platform
// targets and the static lazy lab profile registry.
package platformapp

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

const (
	// defaultMaxAppArtifactBytes is the 2 GiB upload cap from spec section
	// 13.1. ArtifactService.MaxBytes overrides it for tests and operators.
	defaultMaxAppArtifactBytes int64 = 2 << 30
	maxMagicProbeBytes               = 512
	artifactReadBufferBytes          = 32 << 10
	maxFilenameBytes                 = 255
	maxAuthorizationNoteBytes        = 2048
	artifactCleanupTimeout           = 5 * time.Second
)

var errAppArtifactTooLarge = errors.New("app artifact exceeds size limit")

// ArtifactService ingests authorized owner-provided app artifacts into the
// shared artifact store. Uploaded bytes are never executed; they are hashed,
// type-checked against the requested target kind and stored untrusted.
type ArtifactService struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	MaxBytes  int64
}

func (s *ArtifactService) maxBytes() int64 {
	if s == nil || s.MaxBytes <= 0 {
		return defaultMaxAppArtifactBytes
	}
	return s.MaxBytes
}

func (s *ArtifactService) ready() error {
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Artifacts.Records == nil {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact service is not configured")
	}
	return nil
}

// Ingest streams data through SHA-256 and the bounded size cap, detects the
// artifact kind from magic bytes and extension, sanitizes the filename, stores
// the bytes as an untrusted artifact, and records a validated app_artifacts row.
func (s *ArtifactService) Ingest(ctx context.Context, engagementID, filename, targetKind string, data io.Reader, authorizationNote string) (domain.AppArtifact, error) {
	var zero domain.AppArtifact
	if err := s.ready(); err != nil {
		return zero, err
	}
	if data == nil {
		return zero, platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact data is required")
	}
	if err := validateIdentifier("engagement_id", engagementID); err != nil {
		return zero, err
	}
	kind := domain.AppTargetKind(targetKind)
	if !kind.Valid() {
		return zero, platform.Errorf(platform.CodeUnsupportedTargetKind, "target kind %q is not supported", targetKind)
	}
	note, err := validateAuthorizationNote(authorizationNote)
	if err != nil {
		return zero, err
	}
	if _, err := s.Store.GetEngagement(ctx, engagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, platform.Errorf(platform.CodeAppArtifactInvalid, "engagement %q does not exist", engagementID)
		}
		return zero, wrapAppArtifactError(err, "load engagement")
	}

	safeName := sanitizeFilename(filename)
	maxBytes := s.maxBytes()

	tmp, err := os.CreateTemp("", "pwnix-app-artifact-*")
	if err != nil {
		return zero, wrapAppArtifactError(err, "create artifact spool")
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return zero, wrapAppArtifactError(err, "secure artifact spool")
	}

	hasher := sha256.New()
	writer := &boundedHashWriter{
		dst:  tmp,
		hash: hasher,
		max:  maxBytes,
	}
	if _, err := io.CopyBuffer(writer, data, make([]byte, artifactReadBufferBytes)); err != nil {
		if errors.Is(err, errAppArtifactTooLarge) {
			return zero, platform.Errorf(platform.CodeAppArtifactTooLarge,
				"app artifact exceeds the %d byte limit", maxBytes)
		}
		return zero, wrapAppArtifactError(err, "read app artifact")
	}
	if writer.total == 0 {
		return zero, platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact is empty")
	}

	detectedKind, mediaType, err := detectArtifactKind(kind, safeName, writer.head)
	if err != nil {
		return zero, err
	}
	shaHex := hex.EncodeToString(hasher.Sum(nil))

	existing, err := s.Store.GetAppArtifactBySHA256(ctx, engagementID, shaHex)
	if err == nil && existing != nil {
		if existing.TargetKind != kind || existing.Status != domain.AppArtifactValidated {
			return zero, platform.Errorf(platform.CodeAppArtifactInvalid,
				"app artifact with sha256 %s already exists for engagement in status %s",
				shaHex, existing.Status)
		}
		if err := s.Validate(ctx, existing.ID); err != nil {
			return zero, err
		}
		return *existing, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return zero, wrapAppArtifactError(err, "lookup existing app artifact")
	}

	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return zero, wrapAppArtifactError(err, "rewind artifact spool")
	}
	rec, err := s.Artifacts.PutReader(ctx, "", "v4:app_artifact:"+engagementID,
		domain.ArtifactUntrusted, mediaType, tmp, maxBytes)
	if err != nil {
		if errors.Is(err, artifacts.ErrTooLarge) {
			return zero, platform.Errorf(platform.CodeAppArtifactTooLarge,
				"app artifact exceeds the %d byte limit", maxBytes)
		}
		return zero, wrapAppArtifactError(err, "store app artifact bytes")
	}
	if rec.SHA256 != shaHex || rec.Size != writer.total {
		cleanupBackingArtifact(ctx, s.Artifacts, rec.ID)
		return zero, platform.Errorf(platform.CodeAppArtifactInvalid,
			"stored app artifact metadata does not match streamed content")
	}

	metadataJSON, err := json.Marshal(struct {
		Source            string `json:"source"`
		DetectedKind      string `json:"detected_kind"`
		MediaType         string `json:"media_type"`
		AuthorizationNote string `json:"authorization_note"`
	}{
		Source:            "upload",
		DetectedKind:      detectedKind,
		MediaType:         mediaType,
		AuthorizationNote: note,
	})
	if err != nil {
		cleanupBackingArtifact(ctx, s.Artifacts, rec.ID)
		return zero, wrapAppArtifactError(err, "encode app artifact metadata")
	}

	now := time.Now().UTC()
	app := domain.AppArtifact{
		ID:           uuid.NewString(),
		EngagementID: engagementID,
		ArtifactID:   rec.ID,
		Kind:         detectedKind,
		TargetKind:   kind,
		Filename:     safeName,
		SHA256:       shaHex,
		SizeBytes:    writer.total,
		Trust:        string(domain.ArtifactUntrusted),
		Status:       domain.AppArtifactValidated,
		MetadataJSON: string(metadataJSON),
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.Store.CreateValidatedAppArtifact(ctx, app); err != nil {
		cleanupBackingArtifact(ctx, s.Artifacts, rec.ID)
		return zero, wrapAppArtifactError(err, "record app artifact")
	}
	saved, err := s.Store.GetAppArtifact(ctx, app.ID)
	if err != nil {
		return zero, wrapAppArtifactError(err, "reload app artifact")
	}
	return *saved, nil
}

// cleanupBackingArtifact removes an unreferenced artifact record and file
// after a failed ingest. It detaches from the caller's cancellation so a
// canceled request context cannot leak partial upload state.
func cleanupBackingArtifact(parent context.Context, art *artifacts.Store, id string) {
	if art == nil || strings.TrimSpace(id) == "" {
		return
	}
	base := context.Background()
	if parent != nil {
		base = context.WithoutCancel(parent)
	}
	ctx, cancel := context.WithTimeout(base, artifactCleanupTimeout)
	defer cancel()
	_, _ = art.DeleteIfUnreferenced(ctx, id)
}

// Validate fails closed unless the app_artifacts row is validated and its
// backing artifact row, confined content file, size and SHA-256 all match.
func (s *ArtifactService) Validate(ctx context.Context, id string) error {
	if err := s.ready(); err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact id is required")
	}
	app, err := s.Store.GetAppArtifact(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact %q does not exist", id)
		}
		return wrapAppArtifactError(err, "load app artifact")
	}
	if app.Status != domain.AppArtifactValidated {
		return platform.Errorf(platform.CodeAppArtifactInvalid,
			"app artifact %q status %s is not validated", id, app.Status)
	}
	rec, err := s.Store.GetArtifact(ctx, app.ArtifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return platform.Errorf(platform.CodeAppArtifactInvalid,
				"app artifact %q backing artifact does not exist", id)
		}
		return wrapAppArtifactError(err, "load backing artifact")
	}
	if rec.SHA256 != app.SHA256 || rec.Size != app.SizeBytes {
		return platform.Errorf(platform.CodeAppArtifactInvalid,
			"app artifact %q hash or size does not match backing artifact", id)
	}
	if err := verifyArtifactFile(s.Artifacts.Dir, rec.Path, app.SizeBytes, app.SHA256); err != nil {
		return platform.Wrap(platform.CodeAppArtifactInvalid, err,
			fmt.Sprintf("app artifact %q backing content verification failed", id))
	}
	return nil
}

type boundedHashWriter struct {
	dst   io.Writer
	hash  hash.Hash
	head  []byte
	total int64
	max   int64
}

func (w *boundedHashWriter) Write(p []byte) (int, error) {
	if w.total > w.max-int64(len(p)) {
		return 0, errAppArtifactTooLarge
	}
	if w.dst != nil {
		if _, err := w.dst.Write(p); err != nil {
			return 0, err
		}
	}
	if _, err := w.hash.Write(p); err != nil {
		return 0, err
	}
	if len(w.head) < maxMagicProbeBytes {
		n := maxMagicProbeBytes - len(w.head)
		if n > len(p) {
			n = len(p)
		}
		w.head = append(w.head, p[:n]...)
	}
	w.total += int64(len(p))
	return len(p), nil
}

func validateIdentifier(field, v string) error {
	if v == "" || strings.TrimSpace(v) != v || len(v) > 128 || !utf8.ValidString(v) {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "%s is invalid", field)
	}
	for _, r := range v {
		if r < 0x21 || r > 0x7e {
			return platform.Errorf(platform.CodeAppArtifactInvalid, "%s contains invalid characters", field)
		}
	}
	return nil
}

func validateAuthorizationNote(note string) (string, error) {
	trimmed := strings.TrimSpace(note)
	if trimmed == "" {
		return "", platform.Errorf(platform.CodeAppArtifactInvalid, "authorization_note is required")
	}
	if len(note) > maxAuthorizationNoteBytes || !utf8.ValidString(note) {
		return "", platform.Errorf(platform.CodeAppArtifactInvalid, "authorization_note is invalid")
	}
	for _, r := range note {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return "", platform.Errorf(platform.CodeAppArtifactInvalid, "authorization_note contains a control character")
		}
	}
	return trimmed, nil
}

// sanitizeFilename strips path components and control characters, rejects
// traversal-only names and caps the byte length while preserving the extension.
func sanitizeFilename(raw string) string {
	s := strings.ToValidUTF8(raw, "")
	s = strings.ReplaceAll(s, `\`, "/")
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	var b strings.Builder
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	name := strings.TrimSpace(b.String())
	name = strings.TrimLeft(name, ".")
	name = strings.TrimSpace(name)
	if name == "" {
		return "artifact"
	}
	if len(name) <= maxFilenameBytes {
		return name
	}
	ext := filepath.Ext(name)
	if len(ext) > 64 {
		ext = ""
	}
	base := name[:len(name)-len(ext)]
	base = strings.TrimRight(base, ".")
	if base == "" {
		base = "artifact"
	}
	base = strings.TrimRight(truncateUTF8Bytes(base, maxFilenameBytes-len(ext)), ".")
	if base == "" {
		base = "artifact"
	}
	name = base + ext
	if len(name) > maxFilenameBytes {
		name = truncateUTF8Bytes(name, maxFilenameBytes)
	}
	if name == "" {
		return "artifact"
	}
	return name
}

func truncateUTF8Bytes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

func detectArtifactKind(targetKind domain.AppTargetKind, filename string, head []byte) (string, string, error) {
	ext := strings.ToLower(filepath.Ext(filename))
	invalid := func() (string, string, error) {
		return "", "", platform.Errorf(platform.CodeAppArtifactInvalid,
			"app artifact %q is not a supported %s artifact", filename, targetKind)
	}
	switch targetKind {
	case domain.AppTargetMobileAndroid:
		if ext == ".apk" && isAPKMagic(head) {
			return "apk", "application/vnd.android.package-archive", nil
		}
		if ext == ".aab" && isZIPMagic(head) {
			return "aab", "application/octet-stream", nil
		}
	case domain.AppTargetMobileIOS:
		if ext == ".ipa" && isZIPMagic(head) {
			return "ipa", "application/octet-stream", nil
		}
	case domain.AppTargetDesktopElectron:
		if ext == ".asar" && isASARMagic(head) {
			return "asar", "application/x-electron-asar", nil
		}
		if ext == ".zip" && isZIPMagic(head) {
			return "zip", "application/zip", nil
		}
	case domain.AppTargetDesktopNative:
		if kind, mediaType, ok := detectNativeKind(ext, head); ok {
			return kind, mediaType, nil
		}
	case domain.AppTargetGameIAP:
		switch ext {
		case ".apk":
			if isAPKMagic(head) {
				return "apk", "application/vnd.android.package-archive", nil
			}
		case ".zip":
			if isZIPMagic(head) {
				return "zip", "application/zip", nil
			}
		case ".asar":
			if isASARMagic(head) {
				return "asar", "application/x-electron-asar", nil
			}
		default:
			if kind, mediaType, ok := detectNativeKind(ext, head); ok {
				return kind, mediaType, nil
			}
		}
	default:
		return "", "", platform.Errorf(platform.CodeUnsupportedTargetKind,
			"target kind %q is not supported", targetKind)
	}
	return invalid()
}

func detectNativeKind(ext string, head []byte) (string, string, bool) {
	if isPEMagic(head) {
		switch ext {
		case ".exe", ".dll", ".sys":
			return "pe", "application/vnd.microsoft.portable-executable", true
		}
		return "", "", false
	}
	if isELFMagic(head) {
		switch ext {
		case "", ".elf", ".bin", ".so", ".out", ".appimage":
			return "elf", "application/x-elf", true
		}
		return "", "", false
	}
	if isMachOMagic(head) {
		switch ext {
		case "", ".macho", ".bin", ".dylib":
			return "macho", "application/x-mach-binary", true
		}
		return "", "", false
	}
	return "", "", false
}

func isAPKMagic(b []byte) bool {
	return len(b) >= 4 && b[0] == 'P' && b[1] == 'K' && b[2] == 0x03 && b[3] == 0x04
}

func isZIPMagic(b []byte) bool {
	if len(b) < 4 || b[0] != 'P' || b[1] != 'K' {
		return false
	}
	return (b[2] == 0x03 && b[3] == 0x04) ||
		(b[2] == 0x05 && b[3] == 0x06) ||
		(b[2] == 0x07 && b[3] == 0x08)
}

func isASARMagic(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	// @electron/asar writes a Pickle containing a uint32 header length: the
	// first uint32 is the 4-byte payload size and the second is the header.
	if binary.LittleEndian.Uint32(b[:4]) != 4 {
		return false
	}
	headerLen := binary.LittleEndian.Uint32(b[4:8])
	return headerLen >= 8 && headerLen <= 1<<30
}

func isPEMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 'M' && b[1] == 'Z'
}

func isELFMagic(b []byte) bool {
	return len(b) >= 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F'
}

func isMachOMagic(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	magic := binary.BigEndian.Uint32(b[:4])
	switch magic {
	case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe,
		0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca:
		return true
	}
	return false
}

func verifyArtifactFile(dir, recPath string, wantSize int64, wantSHA string) error {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(recPath) == "" {
		return errors.New("artifact directory or path is empty")
	}
	dirAbs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	dirAbs = filepath.Clean(dirAbs)
	p := recPath
	if !filepath.IsAbs(p) {
		p = filepath.Join(dirAbs, p)
	} else {
		p = filepath.Clean(p)
	}
	pAbs, err := filepath.Abs(p)
	if err != nil {
		return err
	}
	if err := pathInsideDir(dirAbs, pAbs); err != nil {
		return err
	}
	realDir, err := filepath.EvalSymlinks(dirAbs)
	if err != nil {
		return err
	}
	realPath, err := filepath.EvalSymlinks(pAbs)
	if err != nil {
		return err
	}
	if err := pathInsideDir(realDir, realPath); err != nil {
		return err
	}
	f, err := os.Open(realPath)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.IsDir() || fi.Size() != wantSize {
		return errors.New("artifact content size mismatch")
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != wantSize {
		return errors.New("artifact content size mismatch")
	}
	if hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return errors.New("artifact content hash mismatch")
	}
	return nil
}

func pathInsideDir(dirAbs, pAbs string) error {
	rel, err := filepath.Rel(dirAbs, pAbs)
	if err != nil {
		return err
	}
	if rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) ||
		filepath.IsAbs(rel) {
		return errors.New("artifact path is outside artifact directory")
	}
	return nil
}

func wrapAppArtifactError(err error, detail string) error {
	if err == nil {
		return nil
	}
	if platform.Code(err) != "" {
		return err
	}
	return platform.Wrap(platform.CodeAppArtifactInvalid, err, detail)
}
