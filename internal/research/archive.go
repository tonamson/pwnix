package research

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/domain"
)

type extractedArchiveFile struct {
	Path     string
	TempPath string
	Size     int64
}

type archiveEntryInfo struct {
	rel   string
	isDir bool
}

type archiveExtractionState struct {
	workspace    string
	limits       Limits
	archiveSize  int64
	entriesCount int
	files        int
	tempSeq      int
	totalBytes   int64
	entries      map[string]archiveEntryInfo
}

func newArchiveExtractionState(workspace string, archiveSize int64, limits Limits) *archiveExtractionState {
	return &archiveExtractionState{
		workspace:   workspace,
		limits:      limits,
		archiveSize: archiveSize,
		entries:     map[string]archiveEntryInfo{},
	}
}

func (ex *archiveExtractionState) countEntry() error {
	ex.entriesCount++
	if ex.entriesCount > ex.limits.MaxArchiveEntries {
		return newReasonError(ErrArchiveRejected, "entry_count_exceeded")
	}
	return nil
}

func (ex *archiveExtractionState) recordEntry(rel string, isDir bool) error {
	lower := strings.ToLower(rel)
	if existing, ok := ex.entries[lower]; ok {
		if existing.rel == rel {
			return newReasonError(ErrArchiveRejected, "duplicate_path")
		}
		return newReasonError(ErrArchiveRejected, "case_collision")
	}
	parts := strings.Split(lower, "/")
	for i := 1; i < len(parts); i++ {
		ancestor := strings.Join(parts[:i], "/")
		if existing, ok := ex.entries[ancestor]; ok && !existing.isDir {
			return newReasonError(ErrArchiveRejected, "path_conflict")
		}
	}
	if !isDir {
		prefix := lower + "/"
		for existingKey := range ex.entries {
			if strings.HasPrefix(existingKey, prefix) {
				return newReasonError(ErrArchiveRejected, "path_conflict")
			}
		}
	}
	ex.entries[lower] = archiveEntryInfo{rel: rel, isDir: isDir}
	return nil
}

func (ex *archiveExtractionState) writeExtractedFile(r io.Reader, maxFileBytes int64) (string, int64, error) {
	remaining := ex.limits.MaxExtractedBytes - ex.totalBytes
	if remaining < 0 {
		return "", 0, newReasonError(ErrArchiveTooLarge, "extracted_too_large")
	}
	limit := maxFileBytes
	if remaining < limit {
		limit = remaining
	}
	name := filepath.Join(ex.workspace, fmt.Sprintf("entry-%06d", ex.tempSeq))
	ex.tempSeq++
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, newReasonError(errSourceIngestFailed, "workspace_write_failed")
	}
	written, copyErr := io.Copy(f, io.LimitReader(r, limit+1))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(name)
		var re interface{ Reason() string }
		if errors.As(copyErr, &re) {
			return "", 0, copyErr
		}
		return "", 0, newReasonError(ErrArchiveRejected, "archive_read_failed")
	}
	if closeErr != nil {
		_ = os.Remove(name)
		return "", 0, newReasonError(errSourceIngestFailed, "workspace_write_failed")
	}
	if written > limit {
		_ = os.Remove(name)
		if written > maxFileBytes {
			return "", 0, newReasonError(ErrArchiveTooLarge, "file_too_large")
		}
		return "", 0, newReasonError(ErrArchiveTooLarge, "extracted_too_large")
	}
	return name, written, nil
}

func (ex *archiveExtractionState) addTotal(written int64) error {
	if written < 0 || ex.totalBytes > ex.limits.MaxExtractedBytes-written {
		return newReasonError(ErrArchiveTooLarge, "extracted_too_large")
	}
	ex.totalBytes += written
	return nil
}

func (ex *archiveExtractionState) checkCumulativeRatio() error {
	if exceedsRatio(ex.totalBytes, ex.archiveSize, ex.limits.MaxCompressionRatio) {
		return newReasonError(ErrArchiveRejected, "compression_ratio_exceeded")
	}
	return nil
}

func exceedsRatio(expanded, compressed int64, ratio int) bool {
	if expanded <= 0 {
		return false
	}
	if compressed <= 0 || ratio <= 0 {
		return true
	}
	r := int64(ratio)
	if compressed > math.MaxInt64/r {
		return false
	}
	return expanded > compressed*r
}

func rejectArchivePath(reason string) error {
	return newReasonError(ErrArchiveRejected, reason)
}

// normalizeArchivePath validates and normalizes one archive member path into a
// clean relative slash path. It rejects absolute paths, drive letters, ".."
// traversal, backslashes, empty/control characters and NUL bytes.
func normalizeArchivePath(raw string, isDir bool, maxLen int) (string, string) {
	if raw == "" || !utf8.ValidString(raw) {
		return "", "unsafe_path"
	}
	for _, r := range raw {
		if r == 0 || r == 0x7f || r < 0x20 || unicode.IsControl(r) {
			return "", "unsafe_path"
		}
	}
	if strings.Contains(raw, `\`) {
		return "", "unsafe_path"
	}
	if strings.HasPrefix(raw, "/") {
		return "", "unsafe_path"
	}
	if len(raw) >= 2 && raw[1] == ':' {
		c := raw[0]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			return "", "unsafe_path"
		}
	}
	name := raw
	if isDir {
		name = strings.TrimRight(name, "/")
	} else if strings.HasSuffix(name, "/") {
		return "", "unsafe_path"
	}
	for strings.HasPrefix(name, "./") {
		name = strings.TrimPrefix(name, "./")
	}
	if name == "" || name == "." {
		if isDir {
			return "", ""
		}
		return "", "unsafe_path"
	}
	segments := strings.Split(name, "/")
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", "unsafe_path"
		}
	}
	clean := strings.Join(segments, "/")
	if path.Clean(clean) != clean {
		return "", "unsafe_path"
	}
	if utf8.RuneCountInString(clean) > maxLen {
		return "", "path_too_long"
	}
	if err := domain.ValidateSourcePath(clean); err != nil {
		return "", "unsafe_path"
	}
	return clean, ""
}

// extractArchive detects zip/tar.gz by content magic and extracts regular
// files into bounded temp files inside workspace (0700) while enforcing
// incremental limits. Raw archive bytes are never trusted for expansion sizes.
func extractArchive(f *os.File, archiveSize int64, workspace string, limits Limits) ([]extractedArchiveFile, error) {
	limits = limits.normalized()
	if f == nil {
		return nil, newReasonError(ErrArchiveRejected, "archive_missing")
	}
	if archiveSize <= 0 {
		return nil, newReasonError(ErrArchiveRejected, "empty_archive")
	}
	if strings.TrimSpace(workspace) == "" {
		return nil, newReasonError(errSourceIngestFailed, "workspace_missing")
	}
	header := make([]byte, 4)
	n, err := f.ReadAt(header, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, newReasonError(ErrArchiveRejected, "archive_read_failed")
	}
	header = header[:n]
	var files []extractedArchiveFile
	switch {
	case len(header) >= 4 && bytes.Equal(header[:4], []byte("PK\x03\x04")):
		files, err = extractZipArchive(f, archiveSize, workspace, limits)
	case len(header) >= 2 && header[0] == 0x1f && header[1] == 0x8b:
		files, err = extractTarGzArchive(f, archiveSize, workspace, limits)
	default:
		return nil, newReasonError(ErrArchiveRejected, "unsupported_format")
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func extractZipArchive(f *os.File, archiveSize int64, workspace string, limits Limits) ([]extractedArchiveFile, error) {
	zr, err := zip.NewReader(f, archiveSize)
	if err != nil {
		return nil, newReasonError(ErrArchiveRejected, "invalid_archive")
	}
	ex := newArchiveExtractionState(workspace, archiveSize, limits)
	files := []extractedArchiveFile{}
	for _, zf := range zr.File {
		if err := ex.countEntry(); err != nil {
			return nil, err
		}
		if zf.Flags&0x1 != 0 || zf.Flags&0x40 != 0 {
			return nil, newReasonError(ErrArchiveRejected, "encrypted_entry")
		}
		mode := zf.Mode()
		if mode&os.ModeSymlink != 0 {
			return nil, newReasonError(ErrArchiveRejected, "symlink_entry")
		}
		if mode&(os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
			return nil, newReasonError(ErrArchiveRejected, "special_entry")
		}
		isDir := zf.FileInfo().IsDir() || strings.HasSuffix(zf.Name, "/") || mode.IsDir()
		if !isDir && mode != 0 && !mode.IsRegular() {
			return nil, newReasonError(ErrArchiveRejected, "special_entry")
		}
		if isDir {
			rel, reason := normalizeArchivePath(zf.Name, true, limits.MaxPathLen)
			if reason != "" {
				return nil, rejectArchivePath(reason)
			}
			if rel != "" {
				if err := ex.recordEntry(rel, true); err != nil {
					return nil, err
				}
			}
			continue
		}
		rel, reason := normalizeArchivePath(zf.Name, false, limits.MaxPathLen)
		if reason != "" {
			return nil, rejectArchivePath(reason)
		}
		if err := ex.recordEntry(rel, false); err != nil {
			return nil, err
		}
		if zf.UncompressedSize64 > uint64(limits.MaxFileBytes) {
			return nil, newReasonError(ErrArchiveTooLarge, "file_too_large")
		}
		if zf.UncompressedSize64 > uint64(math.MaxInt64) {
			return nil, newReasonError(ErrArchiveTooLarge, "file_too_large")
		}
		if zf.UncompressedSize64 > 0 {
			if zf.CompressedSize64 == 0 {
				return nil, newReasonError(ErrArchiveRejected, "compression_ratio_exceeded")
			}
			if exceedsRatio(int64(zf.UncompressedSize64), int64(zf.CompressedSize64), limits.MaxCompressionRatio) {
				return nil, newReasonError(ErrArchiveRejected, "compression_ratio_exceeded")
			}
		}
		if ex.files+1 > limits.MaxFiles {
			return nil, newReasonError(ErrArchiveRejected, "file_count_exceeded")
		}
		if int64(zf.UncompressedSize64) > limits.MaxExtractedBytes-ex.totalBytes {
			return nil, newReasonError(ErrArchiveTooLarge, "extracted_too_large")
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, newReasonError(ErrArchiveRejected, "archive_read_failed")
		}
		out, written, err := ex.writeExtractedFile(rc, limits.MaxFileBytes)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		if written > 0 {
			if zf.CompressedSize64 == 0 || exceedsRatio(written, int64(zf.CompressedSize64), limits.MaxCompressionRatio) {
				_ = os.Remove(out)
				return nil, newReasonError(ErrArchiveRejected, "compression_ratio_exceeded")
			}
		}
		if err := ex.addTotal(written); err != nil {
			_ = os.Remove(out)
			return nil, err
		}
		if err := ex.checkCumulativeRatio(); err != nil {
			_ = os.Remove(out)
			return nil, err
		}
		ex.files++
		files = append(files, extractedArchiveFile{Path: rel, TempPath: out, Size: written})
	}
	return files, nil
}

const tarBlockSize = 512

// limitedDecompressReader enforces cumulative decompressed stream byte and
// compression-ratio limits on every Read. It wraps the gzip output for tar.gz
// archives so PAX/GNU meta headers, file data, block padding, and EOF padding
// cannot bypass Limits.
type limitedDecompressReader struct {
	r           io.Reader
	maxBytes    int64
	archiveSize int64
	ratio       int
	read        int64
}

func (l *limitedDecompressReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if l.maxBytes > 0 && l.read > l.maxBytes {
		return 0, newReasonError(ErrArchiveTooLarge, "extracted_too_large")
	}
	limit := int64(len(p))
	if l.maxBytes > 0 {
		remaining := l.maxBytes - l.read
		if remaining < int64(len(p)) {
			limit = remaining + 1
		}
		if limit > int64(len(p)) {
			limit = int64(len(p))
		}
	}
	if limit <= 0 {
		limit = 1
	}
	n, err := l.r.Read(p[:limit])
	if n > 0 {
		l.read += int64(n)
		if l.maxBytes > 0 && l.read > l.maxBytes {
			return 0, newReasonError(ErrArchiveTooLarge, "extracted_too_large")
		}
		if exceedsRatio(l.read, l.archiveSize, l.ratio) {
			return 0, newReasonError(ErrArchiveRejected, "compression_ratio_exceeded")
		}
	}
	return n, err
}

func reasonErrOr(err error, fallbackReason string) error {
	if err == nil {
		return nil
	}
	var re interface{ Reason() string }
	if errors.As(err, &re) {
		return err
	}
	return newReasonError(ErrArchiveRejected, fallbackReason)
}

func extractTarGzArchive(f *os.File, archiveSize int64, workspace string, limits Limits) ([]extractedArchiveFile, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, newReasonError(ErrArchiveRejected, "archive_read_failed")
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, newReasonError(ErrArchiveRejected, "invalid_archive")
	}
	defer gz.Close()
	stream := &limitedDecompressReader{
		r:           gz,
		maxBytes:    limits.MaxExtractedBytes,
		archiveSize: archiveSize,
		ratio:       limits.MaxCompressionRatio,
	}
	metaLimit := limits.MaxFileBytes
	if metaLimit > 1<<20 {
		metaLimit = 1 << 20
	}
	if metaLimit <= 0 {
		metaLimit = 1 << 20
	}
	ex := newArchiveExtractionState(workspace, archiveSize, limits)
	p := &tarStreamExtractor{stream: stream, ex: ex, limits: limits, metaLimit: metaLimit}
	files, err := p.extract()
	if err != nil {
		return nil, err
	}
	// Drain remaining decompressed bytes (second EOF block, block/trailer
	// padding, and gzip trailer) under the same byte/ratio limits and verify
	// the gzip checksum.
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return nil, reasonErrOr(err, "invalid_archive")
	}
	return files, nil
}

type tarStreamExtractor struct {
	stream          *limitedDecompressReader
	ex              *archiveExtractionState
	limits          Limits
	metaLimit       int64
	pendingLongName string
	pendingLongLink string
	pendingPax      map[string]string
	pendingMeta     bool
	recognized      bool
	files           []extractedArchiveFile
}

func isZeroTarBlock(block []byte) bool {
	for _, b := range block {
		if b != 0 {
			return false
		}
	}
	return true
}

func tarCString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func parseTarNumber(field []byte) (int64, error) {
	if len(field) == 0 {
		return 0, errors.New("empty tar number")
	}
	if field[0]&0x80 != 0 {
		if field[0]&0x40 != 0 {
			return 0, errors.New("negative tar base-256 number")
		}
		v := uint64(field[0] & 0x7f)
		for _, b := range field[1:] {
			if v > (^uint64(0) >> 8) {
				return 0, errors.New("tar base-256 overflow")
			}
			v = (v << 8) | uint64(b)
			if v > uint64(math.MaxInt64) {
				return 0, errors.New("tar base-256 overflow")
			}
		}
		return int64(v), nil
	}
	s := strings.Trim(string(field), " \x00")
	if s == "" {
		return 0, nil
	}
	var v int64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '7' {
			return 0, errors.New("invalid tar octal number")
		}
		if v > (math.MaxInt64-7)/8 {
			return 0, errors.New("tar number overflow")
		}
		v = v*8 + int64(c-'0')
	}
	return v, nil
}

func validateTarChecksum(header []byte) error {
	want, err := parseTarNumber(header[148:156])
	if err != nil || want < 0 {
		return errors.New("invalid tar checksum field")
	}
	var unsigned int64
	var signed int64
	for i, b := range header {
		if i >= 148 && i < 156 {
			b = ' '
		}
		unsigned += int64(b)
		signed += int64(int8(b))
	}
	if want != unsigned && want != signed {
		return errors.New("tar checksum mismatch")
	}
	return nil
}

func parsePAXRecords(data []byte) (map[string]string, error) {
	records := map[string]string{}
	for i := 0; i < len(data); {
		if data[i] == 0 {
			for j := i; j < len(data); j++ {
				if data[j] != 0 {
					return nil, errors.New("invalid pax padding")
				}
			}
			break
		}
		sp := bytes.IndexByte(data[i:], ' ')
		if sp <= 0 {
			return nil, errors.New("invalid pax record")
		}
		recLen, err := strconv.ParseInt(string(data[i:i+sp]), 10, 64)
		if err != nil || recLen <= int64(sp) || recLen > int64(len(data)-i) {
			return nil, errors.New("invalid pax record length")
		}
		rec := data[i : i+int(recLen)]
		if rec[len(rec)-1] != '\n' {
			return nil, errors.New("invalid pax record terminator")
		}
		body := rec[sp+1 : len(rec)-1]
		eq := bytes.IndexByte(body, '=')
		if eq <= 0 {
			return nil, errors.New("invalid pax record key")
		}
		records[string(body[:eq])] = string(body[eq+1:])
		i += int(recLen)
	}
	return records, nil
}

func (p *tarStreamExtractor) extract() ([]extractedArchiveFile, error) {
	p.files = []extractedArchiveFile{}
	header := make([]byte, tarBlockSize)
	for {
		_, err := io.ReadFull(p.stream, header)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if p.pendingMeta {
					return nil, newReasonError(ErrArchiveRejected, "invalid_archive")
				}
				if !p.recognized {
					return nil, newReasonError(ErrArchiveRejected, "empty_archive")
				}
				return p.files, nil
			}
			return nil, reasonErrOr(err, "invalid_archive")
		}
		if isZeroTarBlock(header) {
			if p.pendingMeta {
				return nil, newReasonError(ErrArchiveRejected, "invalid_archive")
			}
			if !p.recognized {
				return nil, newReasonError(ErrArchiveRejected, "empty_archive")
			}
			return p.files, nil
		}
		p.recognized = true
		if err := p.ex.countEntry(); err != nil {
			return nil, err
		}
		if err := validateTarChecksum(header); err != nil {
			return nil, newReasonError(ErrArchiveRejected, "invalid_archive")
		}
		size, err := parseTarNumber(header[124:136])
		if err != nil || size < 0 {
			return nil, newReasonError(ErrArchiveRejected, "invalid_archive")
		}
		typeflag := header[156]
		switch typeflag {
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			if err := p.readMetaHeader(typeflag, size); err != nil {
				return nil, err
			}
			continue
		}
		name := tarCString(header[0:100])
		if string(header[257:263]) == "ustar\x00" {
			if prefix := tarCString(header[345:500]); prefix != "" {
				name = prefix + "/" + name
			}
		}
		link := tarCString(header[157:257])
		name, link, size, err = p.applyPending(name, link, size)
		if err != nil {
			return nil, err
		}
		switch typeflag {
		case tar.TypeDir:
			rel, reason := normalizeArchivePath(name, true, p.limits.MaxPathLen)
			if reason != "" {
				return nil, rejectArchivePath(reason)
			}
			if rel != "" {
				if err := p.ex.recordEntry(rel, true); err != nil {
					return nil, err
				}
			}
			if size > p.limits.MaxFileBytes {
				return nil, newReasonError(ErrArchiveTooLarge, "file_too_large")
			}
			if err := p.discardData(size); err != nil {
				return nil, err
			}
		case tar.TypeReg, tar.TypeRegA:
			if link != "" {
				return nil, newReasonError(ErrArchiveRejected, "hardlink_entry")
			}
			rel, reason := normalizeArchivePath(name, false, p.limits.MaxPathLen)
			if reason != "" {
				return nil, rejectArchivePath(reason)
			}
			if err := p.ex.recordEntry(rel, false); err != nil {
				return nil, err
			}
			if size > p.limits.MaxFileBytes {
				return nil, newReasonError(ErrArchiveTooLarge, "file_too_large")
			}
			if size > p.limits.MaxExtractedBytes-p.ex.totalBytes {
				return nil, newReasonError(ErrArchiveTooLarge, "extracted_too_large")
			}
			if p.ex.files+1 > p.limits.MaxFiles {
				return nil, newReasonError(ErrArchiveRejected, "file_count_exceeded")
			}
			out, written, err := p.ex.writeExtractedFile(io.LimitReader(p.stream, size), p.limits.MaxFileBytes)
			if err != nil {
				return nil, err
			}
			if written != size {
				_ = os.Remove(out)
				return nil, newReasonError(ErrArchiveRejected, "invalid_archive")
			}
			if err := p.consumePadding(size); err != nil {
				_ = os.Remove(out)
				return nil, err
			}
			if err := p.ex.addTotal(written); err != nil {
				_ = os.Remove(out)
				return nil, err
			}
			if err := p.ex.checkCumulativeRatio(); err != nil {
				_ = os.Remove(out)
				return nil, err
			}
			p.ex.files++
			p.files = append(p.files, extractedArchiveFile{Path: rel, TempPath: out, Size: written})
		case tar.TypeSymlink:
			return nil, newReasonError(ErrArchiveRejected, "symlink_entry")
		case tar.TypeLink:
			return nil, newReasonError(ErrArchiveRejected, "hardlink_entry")
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return nil, newReasonError(ErrArchiveRejected, "special_entry")
		default:
			return nil, newReasonError(ErrArchiveRejected, "special_entry")
		}
	}
}

func (p *tarStreamExtractor) applyPending(name, link string, size int64) (string, string, int64, error) {
	if p.pendingLongName != "" {
		name = p.pendingLongName
	}
	if p.pendingLongLink != "" {
		link = p.pendingLongLink
	}
	if p.pendingPax != nil {
		if v, ok := p.pendingPax["path"]; ok {
			name = v
		}
		if v, ok := p.pendingPax["linkpath"]; ok {
			link = v
		}
		if v, ok := p.pendingPax["size"]; ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return "", "", 0, newReasonError(ErrArchiveRejected, "invalid_archive")
			}
			size = n
		}
	}
	p.pendingLongName = ""
	p.pendingLongLink = ""
	p.pendingPax = nil
	p.pendingMeta = false
	return name, link, size, nil
}

func (p *tarStreamExtractor) readMetaHeader(typeflag byte, size int64) error {
	if size < 0 || size > p.metaLimit {
		return newReasonError(ErrArchiveRejected, "meta_too_large")
	}
	body := make([]byte, size)
	if size > 0 {
		if _, err := io.ReadFull(p.stream, body); err != nil {
			return reasonErrOr(err, "invalid_archive")
		}
	}
	if err := p.consumePadding(size); err != nil {
		return err
	}
	switch typeflag {
	case tar.TypeGNULongName:
		name := strings.TrimRight(string(body), "\x00")
		if strings.ContainsRune(name, 0) {
			return newReasonError(ErrArchiveRejected, "unsafe_path")
		}
		p.pendingLongName = name
		p.pendingMeta = true
	case tar.TypeGNULongLink:
		link := strings.TrimRight(string(body), "\x00")
		if strings.ContainsRune(link, 0) {
			return newReasonError(ErrArchiveRejected, "unsafe_path")
		}
		p.pendingLongLink = link
		p.pendingMeta = true
	case tar.TypeXHeader, tar.TypeXGlobalHeader:
		records, err := parsePAXRecords(body)
		if err != nil {
			return newReasonError(ErrArchiveRejected, "invalid_archive")
		}
		for key := range records {
			if strings.HasPrefix(key, "GNU.sparse.") {
				return newReasonError(ErrArchiveRejected, "special_entry")
			}
		}
		if typeflag == tar.TypeXGlobalHeader {
			return nil
		}
		if p.pendingPax == nil {
			p.pendingPax = map[string]string{}
		}
		for key, value := range records {
			p.pendingPax[key] = value
		}
		p.pendingMeta = true
	}
	return nil
}

func (p *tarStreamExtractor) consumePadding(size int64) error {
	pad := (int64(tarBlockSize) - size%int64(tarBlockSize)) % int64(tarBlockSize)
	if pad == 0 {
		return nil
	}
	var padding [tarBlockSize]byte
	if _, err := io.ReadFull(p.stream, padding[:pad]); err != nil {
		return reasonErrOr(err, "invalid_archive")
	}
	return nil
}

func (p *tarStreamExtractor) discardData(size int64) error {
	if size > 0 {
		if _, err := io.CopyN(io.Discard, p.stream, size); err != nil {
			return reasonErrOr(err, "invalid_archive")
		}
	}
	return p.consumePadding(size)
}

// isBinarySource reports whether bytes are not plain UTF-8 text (any NUL byte
// or invalid UTF-8). Binary files are skipped and never persisted.
func isBinarySource(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 {
		return true
	}
	return !utf8.Valid(data)
}

type linePart struct {
	content string
	ending  string
}

func splitLinesPreserve(s string) []linePart {
	parts := make([]linePart, 0, strings.Count(s, "\n")+1)
	start := 0
	for i := 0; i < len(s); {
		switch s[i] {
		case '\r':
			if i+1 < len(s) && s[i+1] == '\n' {
				parts = append(parts, linePart{content: s[start:i], ending: "\r\n"})
				i += 2
				start = i
			} else {
				parts = append(parts, linePart{content: s[start:i], ending: "\r"})
				i++
				start = i
			}
		case '\n':
			parts = append(parts, linePart{content: s[start:i], ending: "\n"})
			i++
			start = i
		default:
			i++
		}
	}
	if start < len(s) || len(parts) == 0 {
		parts = append(parts, linePart{content: s[start:]})
	}
	return parts
}

// sanitizeSourceText preserves existing line endings, strips dangerous
// control characters except \n, \t and \r, truncates overlong lines with
// "…[truncated-line]", and caps content at domain.MaxSourceContentBytes on a
// UTF-8 rune boundary with "\n...[truncated-content]".
func sanitizeSourceText(content string, limits Limits) (string, bool) {
	limits = limits.normalized()
	var cleanedBuilder strings.Builder
	cleanedBuilder.Grow(len(content))
	for _, r := range content {
		if r == '\n' || r == '\t' || r == '\r' {
			cleanedBuilder.WriteRune(r)
			continue
		}
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		cleanedBuilder.WriteRune(r)
	}
	cleaned := cleanedBuilder.String()
	parts := splitLinesPreserve(cleaned)
	var out strings.Builder
	out.Grow(len(cleaned))
	truncated := false
	for _, part := range parts {
		line := part.content
		runes := []rune(line)
		if len(runes) > limits.MaxLineRunes {
			line = string(runes[:limits.MaxLineRunes]) + "…[truncated-line]"
			truncated = true
		}
		out.WriteString(line)
		out.WriteString(part.ending)
	}
	result := out.String()
	if len(result) > domain.MaxSourceContentBytes {
		suffix := "\n...[truncated-content]"
		maxPrefix := domain.MaxSourceContentBytes - len(suffix)
		if maxPrefix < 0 {
			maxPrefix = 0
		}
		var prefix strings.Builder
		prefix.Grow(maxPrefix)
		for _, r := range result {
			size := utf8.RuneLen(r)
			if size < 0 {
				size = 1
			}
			if prefix.Len()+size > maxPrefix {
				break
			}
			prefix.WriteRune(r)
		}
		result = prefix.String() + suffix
		truncated = true
	}
	return result, truncated
}
