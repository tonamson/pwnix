package logging

import (
	"io"
	"log/slog"
	"strings"
)

func New(level string, w io.Writer) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl}))
}

// NewWithWriter is an explicit-named alias for New.
func NewWithWriter(level string, w io.Writer) *slog.Logger {
	return New(level, w)
}
