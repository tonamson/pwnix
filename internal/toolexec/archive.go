package toolexec

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

const (
	maxSourceArchiveBytes             = 8 << 20
	maxSourceArchiveEntries           = 1000
	maxSourceArchiveFileBytes         = 2 << 20
	maxSourceArchiveTotalBytes        = 8 << 20
	maxSourceArchiveDecompressedBytes = 16 << 20
)

// ExtractSourceArchive safely extracts a bounded source archive (zip, tar, or
// tar.gz) into a map of clean relative paths to file bytes. Compressed input
// is limited to 8 MiB, at most 1000 entries, 2 MiB per file and 8 MiB total
// extracted bytes. Absolute/traversal/backslash/NUL paths, duplicates,
// symlinks, hardlinks, devices, unsupported entry types, and bombs are
// rejected fail-closed.
func ExtractSourceArchive(archive []byte) (map[string][]byte, error) {
	if len(archive) == 0 {
		return nil, errors.New("toolexec: source archive is empty")
	}
	if len(archive) > maxSourceArchiveBytes {
		return nil, fmt.Errorf("toolexec: source archive exceeds %d bytes", maxSourceArchiveBytes)
	}
	if len(archive) >= 2 && archive[0] == 0x1f && archive[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(archive))
		if err != nil {
			return nil, fmt.Errorf("toolexec: open gzip source archive: %w", err)
		}
		decompressed, readErr := readBoundedArchiveBytes(gz, maxSourceArchiveDecompressedBytes)
		closeErr := gz.Close()
		if readErr != nil {
			return nil, fmt.Errorf("toolexec: read gzip source archive: %w", readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("toolexec: close gzip source archive: %w", closeErr)
		}
		files, err := extractTarSourceArchive(bytes.NewReader(decompressed))
		if err != nil {
			return nil, fmt.Errorf("toolexec: extract tar.gz source archive: %w", err)
		}
		return files, nil
	}
	if isZipArchive(archive) {
		files, err := extractZipSourceArchive(archive)
		if err != nil {
			return nil, fmt.Errorf("toolexec: extract zip source archive: %w", err)
		}
		return files, nil
	}
	files, err := extractTarSourceArchive(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("toolexec: unsupported or invalid source archive: %w", err)
	}
	return files, nil
}

func isZipArchive(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	return bytes.Equal(data[:4], []byte{'P', 'K', 0x03, 0x04}) ||
		bytes.Equal(data[:4], []byte{'P', 'K', 0x05, 0x06}) ||
		bytes.Equal(data[:4], []byte{'P', 'K', 0x07, 0x08})
}

func readBoundedArchiveBytes(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("decompressed archive exceeds %d bytes", limit)
	}
	return data, nil
}

func validateSourceArchivePath(name string) (string, error) {
	if name == "" {
		return "", errors.New("archive entry path is empty")
	}
	if strings.ContainsRune(name, '\x00') {
		return "", fmt.Errorf("archive entry path %q contains NUL bytes", name)
	}
	if strings.Contains(name, "\\") {
		return "", fmt.Errorf("archive entry path %q contains backslashes", name)
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("archive entry path %q must be relative", name)
	}
	if strings.Contains(name, "..") {
		return "", fmt.Errorf("archive entry path %q contains path traversal", name)
	}
	clean := path.Clean(name)
	if clean != name || clean == "." || clean == "/" || clean == ".." {
		return "", fmt.Errorf("archive entry path %q must be a clean relative path", name)
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("archive entry path %q contains an unsafe segment", name)
		}
	}
	return clean, nil
}

func validateSourceArchiveDirPath(name string) (string, error) {
	trimmed := strings.TrimSuffix(name, "/")
	if trimmed == "" {
		return "", fmt.Errorf("archive directory path %q is invalid", name)
	}
	if strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("archive directory path %q must be relative", name)
	}
	if strings.Contains(trimmed, "\\") || strings.ContainsRune(trimmed, '\x00') || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("archive directory path %q is unsafe", name)
	}
	clean := path.Clean(trimmed)
	if clean != trimmed || clean == "." || clean == ".." {
		return "", fmt.Errorf("archive directory path %q must be clean", name)
	}
	return clean, nil
}

func extractTarSourceArchive(r io.Reader) (map[string][]byte, error) {
	tr := tar.NewReader(r)
	files := make(map[string][]byte)
	var (
		entries int
		total   int64
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		entries++
		if entries > maxSourceArchiveEntries {
			return nil, fmt.Errorf("archive exceeds %d entries", maxSourceArchiveEntries)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if _, err := validateSourceArchiveDirPath(hdr.Name); err != nil {
				return nil, err
			}
			continue
		case tar.TypeReg, tar.TypeRegA:
		default:
			return nil, fmt.Errorf("unsupported archive entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
		if hdr.Linkname != "" {
			return nil, fmt.Errorf("archive entry %q must not be a link", hdr.Name)
		}
		name, err := validateSourceArchivePath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if _, exists := files[name]; exists {
			return nil, fmt.Errorf("archive contains duplicate path %q", name)
		}
		if hdr.Size < 0 || hdr.Size > maxSourceArchiveFileBytes {
			return nil, fmt.Errorf("archive entry %q exceeds %d bytes", name, maxSourceArchiveFileBytes)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxSourceArchiveFileBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read archive entry %q: %w", name, err)
		}
		if int64(len(data)) > maxSourceArchiveFileBytes {
			return nil, fmt.Errorf("archive entry %q exceeds %d bytes", name, maxSourceArchiveFileBytes)
		}
		if int64(len(data)) != hdr.Size {
			return nil, fmt.Errorf("archive entry %q size mismatch", name)
		}
		total += int64(len(data))
		if total > maxSourceArchiveTotalBytes {
			return nil, fmt.Errorf("archive extracted content exceeds %d bytes", maxSourceArchiveTotalBytes)
		}
		files[name] = data
	}
	if len(files) == 0 {
		return nil, errors.New("archive contains no regular files")
	}
	return files, nil
}

func extractZipSourceArchive(archive []byte) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	if len(zr.File) > maxSourceArchiveEntries {
		return nil, fmt.Errorf("archive exceeds %d entries", maxSourceArchiveEntries)
	}
	files := make(map[string][]byte)
	var total int64
	for _, f := range zr.File {
		mode := f.Mode()
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") || mode.IsDir() {
			if _, err := validateSourceArchiveDirPath(f.Name); err != nil {
				return nil, err
			}
			continue
		}
		if mode&os.ModeType != 0 {
			return nil, fmt.Errorf("unsupported archive entry type for %q", f.Name)
		}
		name, err := validateSourceArchivePath(f.Name)
		if err != nil {
			return nil, err
		}
		if _, exists := files[name]; exists {
			return nil, fmt.Errorf("archive contains duplicate path %q", name)
		}
		if f.UncompressedSize64 > uint64(maxSourceArchiveFileBytes) {
			return nil, fmt.Errorf("archive entry %q exceeds %d bytes", name, maxSourceArchiveFileBytes)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open archive entry %q: %w", name, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, maxSourceArchiveFileBytes+1))
		closeErr := rc.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read archive entry %q: %w", name, readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close archive entry %q: %w", name, closeErr)
		}
		if len(data) > maxSourceArchiveFileBytes {
			return nil, fmt.Errorf("archive entry %q exceeds %d bytes", name, maxSourceArchiveFileBytes)
		}
		total += int64(len(data))
		if total > maxSourceArchiveTotalBytes {
			return nil, fmt.Errorf("archive extracted content exceeds %d bytes", maxSourceArchiveTotalBytes)
		}
		files[name] = data
	}
	if len(files) == 0 {
		return nil, errors.New("archive contains no regular files")
	}
	return files, nil
}
