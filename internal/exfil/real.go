package exfil

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	MaxRealCollectionFiles = 10000
	maxRealExtensionLen    = 32
)

var realExtRE = regexp.MustCompile(`^\.[a-z0-9][a-z0-9.+-]{0,30}$`)

// FileEntry describes one source file/directory entry without content.
type FileEntry struct {
	Path      string
	Size      int64
	Mode      uint32
	ModTime   time.Time
	IsDir     bool
	IsSymlink bool
}

// FileSource is the bounded read boundary for operator-selected real files.
// Production assigned-target/session sources implement this over approved
// downloads; tests use LocalFileSource over a temp fixture directory.
type FileSource interface {
	List(ctx context.Context, root string) ([]FileEntry, error)
	ReadFile(ctx context.Context, path string, maxBytes int64) ([]byte, error)
}

// LocalFileSource reads operator-selected local paths (temp fixtures/assigned
// mounted paths). It performs no network access and rejects symlinks.
type LocalFileSource struct{}

func NewLocalFileSource() *LocalFileSource { return &LocalFileSource{} }

func (s *LocalFileSource) List(ctx context.Context, root string) ([]FileEntry, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return []FileEntry{{Path: root, IsSymlink: true}}, nil
	}
	if !info.IsDir() {
		return []FileEntry{{Path: root, Size: info.Size(), Mode: uint32(info.Mode().Perm()), ModTime: info.ModTime().UTC(), IsDir: false}}, nil
	}
	var out []FileEntry
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if p == root {
			return nil
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		entry := FileEntry{Path: filepath.ToSlash(p), Mode: uint32(info.Mode().Perm()), ModTime: info.ModTime().UTC()}
		if info.Mode()&os.ModeSymlink != 0 {
			entry.IsSymlink = true
			out = append(out, entry)
			return nil
		}
		if info.IsDir() {
			entry.IsDir = true
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		entry.Size = info.Size()
		out = append(out, entry)
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, err
}

func (s *LocalFileSource) ReadFile(ctx context.Context, path string, maxBytes int64) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("exfil: source path is not a regular file")
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, ErrExfilSize
	}
	return os.ReadFile(path)
}

// RealCollectionPolicy is the operator-selected path/cap/filter allowlist for
// real data collection. ProfileAuthorized must be true (M12 profile required).
type RealCollectionPolicy struct {
	ProfileAuthorized bool
	AllowedRoots      []string
	AllowedExtensions []string
	MaxFiles          int
	MaxTotalBytes     int64
	MaxFileBytes      int64
}

func normalizeRealExtension(ext string) (string, error) {
	ext = strings.ToLower(strings.TrimSpace(ext))
	if ext == "" || !strings.HasPrefix(ext, ".") || len(ext) > maxRealExtensionLen || !realExtRE.MatchString(ext) {
		return "", fmt.Errorf("%w: invalid extension %q", ErrExfilSize, ext)
	}
	return ext, nil
}

func cleanAllowedRoot(root string) (string, error) {
	root = strings.TrimSpace(root)
	if root == "" || len(root) > 1024 || strings.ContainsAny(root, "\x00\r\n*?[]{}") || strings.Contains(root, "..") {
		return "", fmt.Errorf("%w: invalid allowed root", ErrExfilSize)
	}
	if !filepath.IsAbs(root) {
		return "", fmt.Errorf("%w: allowed root must be absolute", ErrExfilSize)
	}
	return filepath.Clean(root), nil
}

func (p RealCollectionPolicy) Validate() error {
	if !p.ProfileAuthorized {
		return fmt.Errorf("%w: m12 autonomous profile authorization is required", ErrExfilSize)
	}
	if len(p.AllowedRoots) == 0 || len(p.AllowedRoots) > 64 {
		return fmt.Errorf("%w: allowed_roots must be 1..64 operator-selected paths", ErrExfilSize)
	}
	seen := map[string]bool{}
	for i, r := range p.AllowedRoots {
		clean, err := cleanAllowedRoot(r)
		if err != nil {
			return err
		}
		if seen[clean] {
			return fmt.Errorf("%w: duplicate allowed root %q", ErrExfilSize, clean)
		}
		seen[clean] = true
		p.AllowedRoots[i] = clean
	}
	extSeen := map[string]bool{}
	for i, ext := range p.AllowedExtensions {
		norm, err := normalizeRealExtension(ext)
		if err != nil {
			return err
		}
		if extSeen[norm] {
			return fmt.Errorf("%w: duplicate extension %q", ErrExfilSize, norm)
		}
		extSeen[norm] = true
		p.AllowedExtensions[i] = norm
	}
	if p.MaxFiles <= 0 || p.MaxFiles > MaxRealCollectionFiles {
		return fmt.Errorf("%w: max_files must be in [1,%d]", ErrExfilSize, MaxRealCollectionFiles)
	}
	if p.MaxTotalBytes <= 0 || p.MaxTotalBytes > MaxRealTotalBytes {
		return fmt.Errorf("%w: max_total_bytes must be in [1,%d]", ErrExfilSize, MaxRealTotalBytes)
	}
	if p.MaxFileBytes <= 0 || p.MaxFileBytes > MaxRealFileBytes || p.MaxFileBytes > p.MaxTotalBytes {
		return fmt.Errorf("%w: max_file_bytes is out of range", ErrExfilSize)
	}
	return nil
}

func pathUnderRoot(path string, roots []string) bool {
	clean := filepath.Clean(filepath.FromSlash(path))
	for _, root := range roots {
		rel, err := filepath.Rel(filepath.Clean(root), clean)
		if err != nil {
			continue
		}
		if rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			continue
		}
		return true
	}
	return false
}

func extensionAllowed(path string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	ext := strings.ToLower(filepath.Ext(path))
	for _, a := range allowed {
		if ext == a {
			return true
		}
	}
	return false
}

// CollectedFile is one collected real file with metadata and content.
type CollectedFile struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	Mode    uint32    `json:"mode"`
	ModTime time.Time `json:"mod_time"`
	SHA256  string    `json:"sha256"`
	Data    []byte    `json:"-"`
}

func (f CollectedFile) Meta() CollectedFileMeta {
	return CollectedFileMeta{Path: f.Path, Size: f.Size, Mode: f.Mode, ModTime: f.ModTime, SHA256: f.SHA256}
}

// CollectReal collects bounded regular files from operator-selected roots,
// preserving metadata/SHA-256, applying extension filters and caps. Symlinks
// and paths outside allowed roots fail closed.
func CollectReal(ctx context.Context, source FileSource, policy RealCollectionPolicy) ([]CollectedFile, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if source == nil {
		return nil, errors.New("exfil: file source is required")
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	var out []CollectedFile
	seenPath := map[string]bool{}
	var total int64
	for _, root := range policy.AllowedRoots {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, err := source.List(ctx, root)
		if err != nil {
			return nil, err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			cleanPath := filepath.ToSlash(filepath.Clean(filepath.FromSlash(entry.Path)))
			if entry.IsSymlink {
				return nil, fmt.Errorf("%w: symlink rejected %q", ErrExfilTamper, cleanPath)
			}
			if entry.IsDir {
				continue
			}
			if !pathUnderRoot(entry.Path, policy.AllowedRoots) {
				return nil, fmt.Errorf("%w: path outside allowed roots %q", ErrExfilTamper, cleanPath)
			}
			if seenPath[cleanPath] {
				continue
			}
			if !extensionAllowed(entry.Path, policy.AllowedExtensions) {
				continue
			}
			if entry.Size < 0 || entry.Size > policy.MaxFileBytes {
				return nil, fmt.Errorf("%w: file %q exceeds max_file_bytes", ErrExfilSize, cleanPath)
			}
			if len(out)+1 > policy.MaxFiles {
				return nil, fmt.Errorf("%w: max_files exceeded", ErrExfilSize)
			}
			if total+entry.Size > policy.MaxTotalBytes {
				return nil, fmt.Errorf("%w: max_total_bytes exceeded", ErrExfilSize)
			}
			data, err := source.ReadFile(ctx, entry.Path, policy.MaxFileBytes)
			if err != nil {
				return nil, err
			}
			if int64(len(data)) > policy.MaxFileBytes {
				return nil, fmt.Errorf("%w: file %q exceeds max_file_bytes", ErrExfilSize, cleanPath)
			}
			if int64(len(data)) != entry.Size {
				return nil, fmt.Errorf("%w: file %q size changed during collection", ErrExfilTamper, cleanPath)
			}
			sum := sha256.Sum256(data)
			sha := hex.EncodeToString(sum[:])
			seenPath[cleanPath] = true
			total += int64(len(data))
			out = append(out, CollectedFile{
				Path: cleanPath, Size: int64(len(data)), Mode: entry.Mode,
				ModTime: entry.ModTime.UTC(), SHA256: sha, Data: data,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}
