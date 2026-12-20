package campaign

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ExtractedSource is the safe extraction result for an untrusted lab source
// archive: the destination root, regular file count and actual expanded bytes.
type ExtractedSource struct {
	Dir   string
	Files int
	Bytes int64
}

const maxArchiveInputSlack = 4 << 20

// ExtractLabSourceArchive safely extracts a ZIP or tar lab source archive into
// dstDir. It never executes or follows links from archive content, rejects
// absolute/traversal paths, symlinks/hardlinks/device nodes/special files,
// duplicate files, excessive depth/entry counts and oversized actual
// expansion (measured from streamed bytes, not trusted declared sizes), and
// rolls back partial extraction on any error. maxBytes <= 0 uses
// EffectiveLabSourceMaxBytes(0); maxEntries <= 0 uses
// DefaultLabSourceMaxEntries.
func ExtractLabSourceArchive(dstDir string, r io.Reader, maxBytes int64, maxEntries int) (ExtractedSource, error) {
	if strings.TrimSpace(dstDir) == "" {
		return ExtractedSource{}, errors.New("lab archive: destination directory is required")
	}
	if r == nil {
		return ExtractedSource{}, errors.New("lab archive: reader is required")
	}
	if maxBytes <= 0 {
		maxBytes = EffectiveLabSourceMaxBytes(0)
	}
	if maxBytes > MaxLabSourceMaxBytes {
		maxBytes = MaxLabSourceMaxBytes
	}
	if maxEntries <= 0 {
		maxEntries = DefaultLabSourceMaxEntries
	}
	root, err := filepath.Abs(filepath.Clean(dstDir))
	if err != nil {
		return ExtractedSource{}, fmt.Errorf("lab archive: resolve destination: %w", err)
	}
	if fi, statErr := os.Lstat(root); statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return ExtractedSource{}, errors.New("lab archive: destination path is not a directory")
		}
	} else if !os.IsNotExist(statErr) {
		return ExtractedSource{}, fmt.Errorf("lab archive: inspect destination: %w", statErr)
	}

	// Bound the compressed/stream input to avoid unbounded memory; extracted
	// expansion is independently enforced below with streaming counts.
	inputLimit := maxBytes
	if inputLimit <= math.MaxInt64-maxArchiveInputSlack {
		inputLimit += maxArchiveInputSlack
	}
	data, err := io.ReadAll(io.LimitReader(r, inputLimit+1))
	if err != nil {
		return ExtractedSource{}, fmt.Errorf("lab archive: read archive: %w", err)
	}
	if int64(len(data)) > inputLimit {
		return ExtractedSource{}, errors.New("lab archive size exceeds configured limit")
	}
	if len(data) == 0 {
		return ExtractedSource{}, errors.New("lab archive is empty")
	}

	createdRoot := false
	if _, statErr := os.Stat(root); os.IsNotExist(statErr) {
		if mkErr := os.MkdirAll(root, 0o700); mkErr != nil {
			return ExtractedSource{}, fmt.Errorf("lab archive: create destination: %w", mkErr)
		}
		createdRoot = true
	}
	ex := &archiveExtractor{
		root: root, maxBytes: maxBytes, maxEntries: maxEntries,
		seenFiles: map[string]struct{}{},
	}
	var extractErr error
	switch {
	case isZipArchive(data):
		extractErr = ex.extractZip(data)
	default:
		extractErr = ex.extractTar(data)
	}
	if extractErr != nil {
		ex.rollback(createdRoot)
		return ExtractedSource{}, extractErr
	}
	return ExtractedSource{Dir: root, Files: ex.files, Bytes: ex.totalBytes}, nil
}

func isZipArchive(data []byte) bool {
	return bytes.HasPrefix(data, []byte("PK\x03\x04")) ||
		bytes.HasPrefix(data, []byte("PK\x05\x06")) ||
		bytes.HasPrefix(data, []byte("PK\x07\x08"))
}

type archiveExtractor struct {
	root       string
	maxBytes   int64
	maxEntries int
	entries    int
	files      int
	totalBytes int64
	created    []string
	seenFiles  map[string]struct{}
}

func (ex *archiveExtractor) rollback(createdRoot bool) {
	for i := len(ex.created) - 1; i >= 0; i-- {
		_ = os.Remove(ex.created[i])
	}
	if createdRoot {
		_ = os.Remove(ex.root)
	}
}

func (ex *archiveExtractor) countEntry() error {
	ex.entries++
	if ex.entries > ex.maxEntries {
		return fmt.Errorf("lab archive entries exceed limit %d", ex.maxEntries)
	}
	return nil
}

// validateArchiveEntry validates and normalizes one archive member name. It
// returns the clean relative slash path and segment depth.
func validateArchiveEntry(raw string, isDir bool) (string, int, error) {
	if raw == "" {
		return "", 0, errors.New("lab archive path is empty")
	}
	if strings.ContainsRune(raw, '\x00') || strings.Contains(raw, "\\") {
		return "", 0, fmt.Errorf("lab archive path %q contains invalid characters", raw)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", 0, fmt.Errorf("lab archive path %q contains a control character", raw)
		}
	}
	name := raw
	if strings.HasPrefix(name, "/") {
		return "", 0, fmt.Errorf("lab archive path %q must be relative", raw)
	}
	if len(name) >= 2 && name[1] == ':' {
		return "", 0, fmt.Errorf("lab archive path %q must be relative", raw)
	}
	for strings.HasPrefix(name, "./") {
		name = strings.TrimPrefix(name, "./")
	}
	if name == "." {
		if isDir {
			return "", 0, nil
		}
		return "", 0, fmt.Errorf("lab archive path %q is empty", raw)
	}
	if strings.HasSuffix(name, "/") {
		if !isDir {
			return "", 0, fmt.Errorf("lab archive path %q is not a clean file path", raw)
		}
		name = strings.TrimSuffix(name, "/")
	}
	if name == "" {
		if isDir {
			return "", 0, nil
		}
		return "", 0, fmt.Errorf("lab archive path %q is empty", raw)
	}
	segments := strings.Split(name, "/")
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", 0, fmt.Errorf("lab archive path %q contains an unsafe segment", raw)
		}
	}
	if len(segments) > DefaultLabSourceMaxDepth {
		return "", 0, fmt.Errorf("lab archive path %q exceeds maximum depth %d", raw, DefaultLabSourceMaxDepth)
	}
	clean := strings.Join(segments, "/")
	if path.Clean(clean) != clean {
		return "", 0, fmt.Errorf("lab archive path %q is not clean", raw)
	}
	return clean, len(segments), nil
}

func (ex *archiveExtractor) targetPath(rel string) (string, error) {
	target := filepath.Join(ex.root, filepath.FromSlash(rel))
	relCheck, err := filepath.Rel(ex.root, target)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", fmt.Errorf("lab archive path %q escapes destination", rel)
	}
	return target, nil
}

func (ex *archiveExtractor) ensureDir(rel string) error {
	target, err := ex.targetPath(rel)
	if err != nil {
		return err
	}
	segments := strings.Split(rel, "/")
	current := ex.root
	for _, segment := range segments {
		current = filepath.Join(current, segment)
		if fi, statErr := os.Lstat(current); statErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return fmt.Errorf("lab archive path %q conflicts with existing non-directory", rel)
			}
			continue
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("lab archive: inspect path %q: %w", rel, statErr)
		}
		if mkErr := os.Mkdir(current, 0o700); mkErr != nil {
			return fmt.Errorf("lab archive: create directory %q: %w", rel, mkErr)
		}
		ex.created = append(ex.created, current)
	}
	_ = target
	return nil
}

func (ex *archiveExtractor) writeFile(rel string, r io.Reader) error {
	if _, dup := ex.seenFiles[rel]; dup {
		return fmt.Errorf("lab archive contains duplicate path %q", rel)
	}
	ex.seenFiles[rel] = struct{}{}
	parent := path.Dir(rel)
	if parent != "." && parent != "" {
		if err := ex.ensureDir(parent); err != nil {
			return err
		}
	}
	target, err := ex.targetPath(rel)
	if err != nil {
		return err
	}
	if _, statErr := os.Lstat(target); statErr == nil {
		return fmt.Errorf("lab archive path %q already exists", rel)
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("lab archive: inspect path %q: %w", rel, statErr)
	}
	remaining := ex.maxBytes - ex.totalBytes
	if remaining < 0 {
		return fmt.Errorf("lab archive expanded size exceeds limit %d bytes", ex.maxBytes)
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("lab archive: create file %q: %w", rel, err)
	}
	ex.created = append(ex.created, target)
	written, copyErr := io.Copy(f, io.LimitReader(r, remaining+1))
	closeErr := f.Close()
	if copyErr != nil {
		return fmt.Errorf("lab archive: extract %q: %w", rel, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("lab archive: close %q: %w", rel, closeErr)
	}
	if written > remaining {
		return fmt.Errorf("lab archive expanded size exceeds limit %d bytes", ex.maxBytes)
	}
	ex.totalBytes += written
	ex.files++
	return nil
}

func (ex *archiveExtractor) extractZip(data []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("lab archive: invalid zip archive: %w", err)
	}
	for _, f := range zr.File {
		if err := ex.countEntry(); err != nil {
			return err
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return fmt.Errorf("lab archive symlink entry %q is not allowed", f.Name)
		}
		if mode&(os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
			return fmt.Errorf("lab archive device or special file entry %q is not allowed", f.Name)
		}
		isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") || mode.IsDir()
		if !isDir && mode != 0 && !mode.IsRegular() {
			return fmt.Errorf("lab archive special file entry %q is not allowed", f.Name)
		}
		if f.Flags&0x1 != 0 {
			return fmt.Errorf("lab archive encrypted entry %q is not allowed", f.Name)
		}
		rel, _, err := validateArchiveEntry(f.Name, isDir)
		if err != nil {
			return err
		}
		if isDir {
			if rel != "" {
				if err := ex.ensureDir(rel); err != nil {
					return err
				}
			}
			continue
		}
		remaining := ex.maxBytes - ex.totalBytes
		if remaining < 0 || f.UncompressedSize64 > uint64(remaining) {
			return fmt.Errorf("lab archive expanded size exceeds limit %d bytes", ex.maxBytes)
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("lab archive: open entry %q: %w", rel, err)
		}
		writeErr := ex.writeFile(rel, rc)
		_ = rc.Close()
		if writeErr != nil {
			return writeErr
		}
	}
	return nil
}

func (ex *archiveExtractor) extractTar(data []byte) error {
	tr := tar.NewReader(bytes.NewReader(data))
	recognized := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if !recognized {
				return fmt.Errorf("lab archive: unsupported archive format or invalid tar: %w", err)
			}
			return fmt.Errorf("lab archive: read tar entry: %w", err)
		}
		recognized = true
		if err := ex.countEntry(); err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			rel, _, err := validateArchiveEntry(hdr.Name, true)
			if err != nil {
				return err
			}
			if rel != "" {
				if err := ex.ensureDir(rel); err != nil {
					return err
				}
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Linkname != "" {
				return fmt.Errorf("lab archive hardlink/link entry %q is not allowed", hdr.Name)
			}
			rel, _, err := validateArchiveEntry(hdr.Name, false)
			if err != nil {
				return err
			}
			remaining := ex.maxBytes - ex.totalBytes
			if remaining < 0 || hdr.Size < 0 || hdr.Size > remaining {
				return fmt.Errorf("lab archive expanded size exceeds limit %d bytes", ex.maxBytes)
			}
			if err := ex.writeFile(rel, tr); err != nil {
				return err
			}
		case tar.TypeSymlink:
			return fmt.Errorf("lab archive symlink entry %q is not allowed", hdr.Name)
		case tar.TypeLink:
			return fmt.Errorf("lab archive hardlink entry %q is not allowed", hdr.Name)
		case tar.TypeChar, tar.TypeBlock:
			return fmt.Errorf("lab archive device node entry %q is not allowed", hdr.Name)
		case tar.TypeFifo:
			return fmt.Errorf("lab archive special file entry %q is not allowed", hdr.Name)
		default:
			return fmt.Errorf("lab archive special file entry %q (type %d) is not allowed", hdr.Name, hdr.Typeflag)
		}
	}
	if !recognized {
		return errors.New("lab archive: empty or unsupported tar archive")
	}
	return nil
}
