package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

type extractSink func(e Entry, content io.Reader) error

// writeEncryptedArchive streams gzip(tar) with manifest.json first into dst
// using the RTBAKV1 header and chunked AES-256-GCM encryption.
func writeEncryptedArchive(ctx context.Context, dst io.Writer, passphrase []byte, iterations, chunkSize int, m Manifest, sources map[string]string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validatePassphrase(passphrase); err != nil {
		return err
	}
	if err := validateKDFIterations(iterations); err != nil {
		return err
	}
	if err := validateChunkSize(chunkSize); err != nil {
		return err
	}
	if err := validateManifest(m); err != nil {
		return err
	}
	manifestJSON, err := marshalManifest(m)
	if err != nil {
		return err
	}
	var header archiveHeader
	if _, err := cryptorand.Read(header.Salt[:]); err != nil {
		return fmt.Errorf("backup: generate salt: %w", err)
	}
	if _, err := cryptorand.Read(header.BaseNonce[:]); err != nil {
		return fmt.Errorf("backup: generate nonce: %w", err)
	}
	header.Iterations = uint32(iterations)
	header.ChunkSize = uint32(chunkSize)
	headerRaw := header.marshal()
	key, err := deriveArchiveKey(passphrase, header.Salt[:], iterations)
	if err != nil {
		return err
	}
	if err := writeFull(dst, headerRaw); err != nil {
		return fmt.Errorf("backup: write header: %w", err)
	}
	cw, err := newChunkWriter(dst, key, headerRaw, chunkSize)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(cw)
	tw := tar.NewWriter(gz)

	modTime := m.CreatedAt.UTC()
	if err := tw.WriteHeader(&tar.Header{
		Name: "manifest.json", Mode: 0o600, Size: int64(len(manifestJSON)),
		ModTime: modTime, Typeflag: tar.TypeReg,
	}); err != nil {
		return fmt.Errorf("backup: write manifest header: %w", err)
	}
	if _, err := tw.Write(manifestJSON); err != nil {
		return fmt.Errorf("backup: write manifest: %w", err)
	}
	for _, e := range m.Entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		src, ok := sources[e.Path]
		if !ok || src == "" {
			return fmt.Errorf("backup: missing source for entry %s", e.Path)
		}
		if err := writeEntryToTar(ctx, tw, src, e, modTime); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("backup: finish tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("backup: finish gzip: %w", err)
	}
	if err := cw.Close(); err != nil {
		return err
	}
	return nil
}

func writeEntryToTar(ctx context.Context, tw *tar.Writer, srcPath string, e Entry, modTime time.Time) error {
	info, err := os.Lstat(srcPath)
	if err != nil {
		return fmt.Errorf("backup: stat source for %s: %w", e.Path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("backup: symlink rejected in managed data: %s", e.Path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("backup: non-regular file rejected in managed data: %s", e.Path)
	}
	if info.Size() != e.Size {
		return fmt.Errorf("%w: %s changed size during backup", ErrSizeMismatch, e.Path)
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("backup: open source for %s: %w", e.Path, err)
	}
	defer f.Close()
	if err := tw.WriteHeader(&tar.Header{
		Name: e.Path, Mode: 0o600, Size: e.Size,
		ModTime: modTime, Typeflag: tar.TypeReg,
	}); err != nil {
		return fmt.Errorf("backup: write tar header for %s: %w", e.Path, err)
	}
	h := sha256.New()
	mw := io.MultiWriter(tw, h)
	buf := make([]byte, 32*1024)
	remaining := e.Size
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk := int64(len(buf))
		if chunk > remaining {
			chunk = remaining
		}
		if _, err := io.ReadFull(f, buf[:chunk]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return fmt.Errorf("%w: %s shortened during backup", ErrSizeMismatch, e.Path)
			}
			return fmt.Errorf("backup: read source for %s: %w", e.Path, err)
		}
		if _, err := mw.Write(buf[:chunk]); err != nil {
			return fmt.Errorf("backup: write entry %s: %w", e.Path, err)
		}
		remaining -= chunk
	}
	var one [1]byte
	if n, err := f.Read(one[:]); n > 0 {
		return fmt.Errorf("%w: %s grew during backup", ErrSizeMismatch, e.Path)
	} else if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("backup: read source for %s: %w", e.Path, err)
	}
	if hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
		return fmt.Errorf("%w: %s changed content during backup", ErrHashMismatch, e.Path)
	}
	return nil
}

// walkArchive opens and authenticates an archive, validates the manifest and
// every tar entry hash/size/path, and optionally calls onManifest after the
// manifest is parsed and sink for each regular entry payload.
func walkArchive(ctx context.Context, archivePath string, passphrase []byte, onManifest func(Manifest) error, sink extractSink) (Manifest, error) {
	var zero Manifest
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if err := validatePassphrase(passphrase); err != nil {
		return zero, err
	}
	if archivePath == "" {
		return zero, fmt.Errorf("%w: archive path is required", ErrInvalidArchive)
	}
	info, err := os.Lstat(archivePath)
	if err != nil {
		return zero, fmt.Errorf("backup: stat archive: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return zero, fmt.Errorf("%w: archive must not be a symlink", ErrInvalidArchive)
	}
	if !info.Mode().IsRegular() {
		return zero, fmt.Errorf("%w: archive must be a regular file", ErrInvalidArchive)
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return zero, fmt.Errorf("backup: open archive: %w", err)
	}
	defer f.Close()

	headerRaw := make([]byte, headerSize)
	if _, err := io.ReadFull(f, headerRaw); err != nil {
		return zero, fmt.Errorf("%w: truncated header", ErrInvalidArchive)
	}
	header, err := parseHeader(headerRaw)
	if err != nil {
		return zero, err
	}
	key, err := deriveArchiveKey(passphrase, header.Salt[:], int(header.Iterations))
	if err != nil {
		return zero, err
	}
	cr, err := newChunkReader(f, key, headerRaw, int(header.ChunkSize))
	if err != nil {
		return zero, err
	}
	gz, err := gzip.NewReader(cr)
	if err != nil {
		if errors.Is(err, ErrCorruptArchive) {
			return zero, err
		}
		return zero, fmt.Errorf("%w: invalid compressed payload", ErrCorruptArchive)
	}
	tr := tar.NewReader(gz)

	// Require manifest.json first.
	hdr, err := tr.Next()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return zero, fmt.Errorf("%w: missing manifest", ErrManifestInvalid)
		}
		return zero, fmt.Errorf("%w: read manifest entry", ErrCorruptArchive)
	}
	if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
		if hdr.Name == "manifest.json" || hdr.Name == "" {
			return zero, fmt.Errorf("%w: manifest must be first regular entry", ErrManifestInvalid)
		}
		return zero, fmt.Errorf("%w: manifest must be first", ErrManifestInvalid)
	}
	if hdr.Name != "manifest.json" {
		return zero, fmt.Errorf("%w: manifest must be first", ErrManifestInvalid)
	}
	if hdr.Size <= 0 || hdr.Size > MaxManifestBytes {
		return zero, fmt.Errorf("%w: manifest size invalid", ErrManifestInvalid)
	}
	manifestBytes := make([]byte, hdr.Size)
	if _, err := io.ReadFull(tr, manifestBytes); err != nil {
		return zero, fmt.Errorf("%w: read manifest payload", ErrCorruptArchive)
	}
	m, err := parseManifestJSON(manifestBytes)
	if err != nil {
		return zero, err
	}
	if onManifest != nil {
		if err := onManifest(m); err != nil {
			return m, err
		}
	}
	expected := make(map[string]Entry, len(m.Entries))
	for _, e := range m.Entries {
		expected[e.Path] = e
	}
	seen := make(map[string]bool, len(m.Entries))

	for {
		if err := ctx.Err(); err != nil {
			return m, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return m, fmt.Errorf("%w: corrupt tar stream", ErrCorruptArchive)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return m, fmt.Errorf("%w: %s", ErrSymlinkEntry, hdr.Name)
		}
		if err := validateArchivePath(hdr.Name); err != nil {
			return m, err
		}
		if hdr.Name == "manifest.json" {
			return m, fmt.Errorf("%w: duplicate manifest entry", ErrDuplicateEntry)
		}
		if hdr.Size < 0 {
			return m, fmt.Errorf("%w: negative entry size", ErrCorruptArchive)
		}
		if hdr.Size > MaxEntryBytes {
			return m, fmt.Errorf("%w: %s", ErrEntryTooLarge, hdr.Name)
		}
		e, ok := expected[hdr.Name]
		if !ok {
			return m, fmt.Errorf("%w: %s", ErrUnexpectedEntry, hdr.Name)
		}
		if seen[hdr.Name] {
			return m, fmt.Errorf("%w: %s", ErrDuplicateEntry, hdr.Name)
		}
		if hdr.Size != e.Size {
			return m, fmt.Errorf("%w: %s", ErrSizeMismatch, hdr.Name)
		}
		seen[hdr.Name] = true
		h := sha256.New()
		lr := &io.LimitedReader{R: io.TeeReader(tr, h), N: e.Size}
		if sink != nil {
			if err := sink(e, lr); err != nil {
				return m, err
			}
		}
		if lr.N > 0 {
			if _, err := io.Copy(io.Discard, lr); err != nil {
				return m, fmt.Errorf("%w: read entry %s", ErrCorruptArchive, hdr.Name)
			}
		}
		if lr.N != 0 {
			return m, fmt.Errorf("%w: %s", ErrSizeMismatch, hdr.Name)
		}
		if hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
			return m, fmt.Errorf("%w: %s", ErrHashMismatch, hdr.Name)
		}
	}
	for _, e := range m.Entries {
		if !seen[e.Path] {
			return m, fmt.Errorf("%w: missing entry %s", ErrCorruptArchive, e.Path)
		}
	}
	extra, err := io.Copy(io.Discard, gz)
	if err != nil {
		return m, fmt.Errorf("%w: gzip trailer invalid", ErrCorruptArchive)
	}
	if extra != 0 {
		return m, fmt.Errorf("%w: trailing payload data", ErrCorruptArchive)
	}
	if err := gz.Close(); err != nil {
		return m, fmt.Errorf("%w: gzip close failed", ErrCorruptArchive)
	}
	if _, err := io.Copy(io.Discard, cr); err != nil {
		if errors.Is(err, ErrCorruptArchive) || errors.Is(err, ErrInvalidArchive) {
			return m, err
		}
		return m, fmt.Errorf("%w: encrypted stream trailer invalid", ErrCorruptArchive)
	}
	return m, nil
}
