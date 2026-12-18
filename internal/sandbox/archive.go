package sandbox

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"rtresearch/internal/dind"
)

const (
	// ReadOnlyFileMode is the tar mode for read-only input/data files.
	ReadOnlyFileMode int64 = 0o444
	// CredentialFileMode is the tar mode for ephemeral credential files.
	CredentialFileMode int64 = 0o400
	// SandboxFileUID and SandboxFileGID are the unprivileged container ids
	// used for read-only and credential uploads.
	SandboxFileUID = 65532
	SandboxFileGID = 65532

	// MaxCollectFiles bounds CollectFiles entries per tool run.
	MaxCollectFiles = 8
	// MaxCollectFileBytes bounds one collected output file.
	MaxCollectFileBytes int64 = 4 << 20
	// MaxCollectTotalBytes bounds all collected output files per run.
	MaxCollectTotalBytes int64 = 12 << 20
)

// CollectedFile is one bounded regular file collected from a tool's /work/out
// tree after the container exits.
type CollectedFile struct {
	Path string
	Data []byte
}

// BuildSingleFileTar builds a deterministic single-regular-file tar archive
// with explicit mode/uid/gid metadata. It is used for read-only (0444) and
// credential (0400) uploads and by M7 runtime plumbing. Unsafe absolute or
// traversal names, NUL/backslash paths, invalid modes, and negative ids are
// rejected fail-closed.
func BuildSingleFileTar(name string, data []byte, mode int64, uid, gid int) ([]byte, error) {
	if err := validateSingleTarName(name); err != nil {
		return nil, err
	}
	if mode <= 0 || mode&^int64(0o7777) != 0 {
		return nil, fmt.Errorf("sandbox: invalid tar file mode %o", mode)
	}
	if uid < 0 || gid < 0 {
		return nil, fmt.Errorf("sandbox: tar file uid/gid must be non-negative")
	}
	return dind.BuildTarArchive([]dind.TarFile{{
		Name: name,
		Data: data,
		Mode: mode,
		UID:  uid,
		GID:  gid,
	}})
}

func validateSingleTarName(name string) error {
	if name == "" {
		return errors.New("sandbox: tar file name is required")
	}
	if strings.ContainsRune(name, '\x00') {
		return fmt.Errorf("sandbox: tar file name %q must not contain NUL bytes", name)
	}
	if strings.Contains(name, "\\") {
		return fmt.Errorf("sandbox: tar file name %q must not contain backslashes", name)
	}
	if strings.Contains(name, "..") {
		return fmt.Errorf("sandbox: tar file name %q must not contain path traversal", name)
	}
	if strings.HasPrefix(name, "/") {
		return fmt.Errorf("sandbox: tar file name %q must be relative", name)
	}
	if strings.HasSuffix(name, "/") {
		return fmt.Errorf("sandbox: tar file name %q must name a regular file", name)
	}
	clean := path.Clean(name)
	if clean != name || clean == "." || clean == "/" || clean == ".." {
		return fmt.Errorf("sandbox: tar file name %q must be a clean relative file path", name)
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("sandbox: tar file name %q contains an unsafe path segment", name)
		}
	}
	return nil
}

func validateCollectPath(p string) error {
	if p == "" {
		return errors.New("sandbox: collect path is required")
	}
	if strings.ContainsRune(p, '\x00') {
		return fmt.Errorf("sandbox: collect path %q must not contain NUL bytes", p)
	}
	if strings.Contains(p, "\\") {
		return fmt.Errorf("sandbox: collect path %q must not contain backslashes", p)
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("sandbox: collect path %q must be absolute", p)
	}
	clean := path.Clean(p)
	if clean != p {
		return fmt.Errorf("sandbox: collect path %q must be clean (got %q)", p, clean)
	}
	if strings.HasPrefix(clean, "/work/out/../") || clean == "/work/out" {
		return fmt.Errorf("sandbox: collect path %q must name a file under /work/out", p)
	}
	if !strings.HasPrefix(clean, "/work/out/") {
		return fmt.Errorf("sandbox: collect path %q must be under /work/out", p)
	}
	rel := strings.TrimPrefix(clean, "/work/out/")
	if rel == "" {
		return fmt.Errorf("sandbox: collect path %q must name a file", p)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("sandbox: collect path %q contains an unsafe path segment", p)
		}
	}
	return nil
}

// extractCollectedTar safely extracts the single regular file returned by the
// Docker archive API for an allowlisted file path. Symlinks, hardlinks,
// devices, directories, duplicate entries, absolute/traversal/NUL names, and
// oversize entries are rejected fail-closed.
func extractCollectedTar(tarBytes []byte, requestedPath string) ([]byte, error) {
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	seen := map[string]bool{}
	var (
		found    bool
		fileData []byte
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("sandbox: read collected archive for %q: %w", requestedPath, err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("sandbox: collected archive for %q contains non-regular entry %q", requestedPath, hdr.Name)
		}
		if hdr.Linkname != "" {
			return nil, fmt.Errorf("sandbox: collected archive for %q contains link entry %q", requestedPath, hdr.Name)
		}
		if err := validateSingleTarName(hdr.Name); err != nil {
			return nil, fmt.Errorf("sandbox: collected archive for %q: %w", requestedPath, err)
		}
		if seen[hdr.Name] {
			return nil, fmt.Errorf("sandbox: collected archive for %q contains duplicate entry %q", requestedPath, hdr.Name)
		}
		seen[hdr.Name] = true
		if found {
			return nil, fmt.Errorf("sandbox: collected archive for %q contains multiple files", requestedPath)
		}
		if hdr.Size < 0 || hdr.Size > MaxCollectFileBytes {
			return nil, fmt.Errorf("sandbox: collected file %q exceeds %d bytes", requestedPath, MaxCollectFileBytes)
		}
		data, err := io.ReadAll(io.LimitReader(tr, MaxCollectFileBytes+1))
		if err != nil {
			return nil, fmt.Errorf("sandbox: read collected file %q: %w", requestedPath, err)
		}
		if int64(len(data)) > MaxCollectFileBytes {
			return nil, fmt.Errorf("sandbox: collected file %q exceeds %d bytes", requestedPath, MaxCollectFileBytes)
		}
		if int64(len(data)) != hdr.Size {
			return nil, fmt.Errorf("sandbox: collected file %q size mismatch", requestedPath)
		}
		found = true
		fileData = data
	}
	if !found {
		return nil, fmt.Errorf("sandbox: collected archive for %q contains no regular file", requestedPath)
	}
	return fileData, nil
}
