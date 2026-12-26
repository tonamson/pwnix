package anon

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"pwnix/internal/logging"
)

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

// NewRedactingFileLogger builds the JSON slog logger with every redactor
// applied to both stdout and the rotating log file before bytes are written.
// When dir is empty it logs to redacted stdout only.
func NewRedactingFileLogger(level, dir, filename string, maxBytes int64, maxFiles int, redactors ...ByteRedactor) (*slog.Logger, io.Closer, error) {
	if strings.TrimSpace(dir) == "" {
		return logging.New(level, NewRedactingWriter(os.Stdout, redactors...)), nopCloser{}, nil
	}
	if filename == "" || filename == "." || filename == ".." || filename != filepath.Base(filename) ||
		strings.ContainsAny(filename, `/\`) || strings.ContainsRune(filename, 0) {
		return nil, nil, errors.New("invalid log filename")
	}
	rw := &logging.RotatingWriter{Path: filepath.Join(dir, filename), MaxBytes: maxBytes, MaxFiles: maxFiles}
	stdout := NewRedactingWriter(os.Stdout, redactors...)
	combined := NewRedactingWriter(io.MultiWriter(stdout, rw), redactors...)
	return logging.New(level, combined), rw, nil
}
