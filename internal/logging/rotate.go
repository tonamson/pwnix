package logging

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	// DefaultMaxLogBytes is the default maximum active log file size (10 MiB)
	// used when RotatingWriter.MaxBytes is zero or negative.
	DefaultMaxLogBytes int64 = 10 << 20
	// DefaultMaxLogFiles is the default maximum total number of log files
	// (active file plus rotated backups) used when RotatingWriter.MaxFiles is
	// zero or negative.
	DefaultMaxLogFiles = 5
)

// RotatingWriter appends bytes to Path and rotates the file when a write would
// make it exceed MaxBytes. Safe for concurrent use by multiple goroutines.
//
// Rotation semantics:
//   - MaxFiles is the total number of files kept on disk, including the active
//     file: active Path plus backups Path.1 .. Path.(MaxFiles-1). Older backups
//     are pruned. MaxFiles <= 1 keeps only the active file.
//   - The parent directory is created with mode 0700 and new files with mode
//     0600. An existing active file is appended to on startup; if it is already
//     at or above MaxBytes it is rotated lazily on the next non-empty write.
//   - A single write larger than MaxBytes is written to a fresh (or existing
//     empty) file without rotating in a loop.
//   - Rotation is best-effort: if a rename/remove fails, Write falls back to
//     appending to the active file so log data is not lost. Errors creating
//     the directory or opening/writing the active file are returned to the
//     caller (slog handlers ignore write errors; they never panic).
type RotatingWriter struct {
	Path     string
	MaxBytes int64
	MaxFiles int

	mu sync.Mutex
}

// Write implements io.Writer.
func (rw *RotatingWriter) Write(p []byte) (int, error) {
	if rw == nil || strings.TrimSpace(rw.Path) == "" {
		return 0, errors.New("rotating writer: empty path")
	}

	rw.mu.Lock()
	defer rw.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(rw.Path), 0o700); err != nil {
		return 0, fmt.Errorf("rotating writer: create directory: %w", err)
	}
	if len(p) > 0 {
		rw.rotateIfNeededLocked(len(p))
	}

	f, err := os.OpenFile(rw.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, fmt.Errorf("rotating writer: open log file: %w", err)
	}
	n, werr := f.Write(p)
	cerr := f.Close()
	if werr != nil {
		return n, fmt.Errorf("rotating writer: write: %w", werr)
	}
	if cerr != nil {
		return n, fmt.Errorf("rotating writer: close: %w", cerr)
	}
	return n, nil
}

// Close implements io.Closer. The writer opens the active file per write, so
// Close only synchronizes with in-flight writes and has no persistent handle
// to release.
func (rw *RotatingWriter) Close() error {
	if rw == nil {
		return nil
	}
	rw.mu.Lock()
	defer rw.mu.Unlock()
	return nil
}

func (rw *RotatingWriter) maxBytes() int64 {
	if rw.MaxBytes <= 0 {
		return DefaultMaxLogBytes
	}
	return rw.MaxBytes
}

func (rw *RotatingWriter) maxFiles() int {
	if rw.MaxFiles <= 0 {
		return DefaultMaxLogFiles
	}
	return rw.MaxFiles
}

// rotateIfNeededLocked rotates Path when the current file is non-empty and
// appending writeLen bytes would exceed MaxBytes. Rotation errors are ignored
// by the caller so the write can still be appended to the active file.
func (rw *RotatingWriter) rotateIfNeededLocked(writeLen int) {
	info, err := os.Stat(rw.Path)
	if err != nil || info.IsDir() {
		return
	}
	size := info.Size()
	if size <= 0 || size+int64(writeLen) <= rw.maxBytes() {
		return
	}
	_ = rw.rotateLocked()
}

func (rw *RotatingWriter) rotateLocked() error {
	maxFiles := rw.maxFiles()
	if maxFiles <= 1 {
		if err := os.Remove(rw.Path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}

	oldest := fmt.Sprintf("%s.%d", rw.Path, maxFiles-1)
	if err := os.Remove(oldest); err != nil && !os.IsNotExist(err) {
		return err
	}
	for i := maxFiles - 2; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", rw.Path, i)
		dst := fmt.Sprintf("%s.%d", rw.Path, i+1)
		if err := os.Rename(src, dst); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Rename(rw.Path, rw.Path+".1"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// NewFileLogger composes os.Stdout and a RotatingWriter in dir/filename into a
// JSON slog logger. The directory is created with mode 0700 if needed. The
// returned writer must be closed on shutdown (Close is a synchronization
// barrier; files are opened per write).
func NewFileLogger(level, dir, filename string, maxBytes int64, maxFiles int) (*slog.Logger, *RotatingWriter, error) {
	return NewFileLoggerTo(level, os.Stdout, dir, filename, maxBytes, maxFiles)
}

// NewFileLoggerTo is NewFileLogger with an explicit stdout writer. When stdout
// is nil only the rotating file receives log lines.
func NewFileLoggerTo(level string, stdout io.Writer, dir, filename string, maxBytes int64, maxFiles int) (*slog.Logger, *RotatingWriter, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil, errors.New("log directory is required")
	}
	if filename == "" || filename == "." || filename == ".." || filename != filepath.Base(filename) ||
		strings.ContainsAny(filename, `/\`) || strings.ContainsRune(filename, 0) {
		return nil, nil, errors.New("invalid log filename")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("create log directory: %w", err)
	}
	rw := &RotatingWriter{
		Path:     filepath.Join(dir, filename),
		MaxBytes: maxBytes,
		MaxFiles: maxFiles,
	}
	var w io.Writer = rw
	if stdout != nil {
		w = io.MultiWriter(stdout, rw)
	}
	return New(level, w), rw, nil
}
