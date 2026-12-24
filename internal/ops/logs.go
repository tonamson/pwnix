package ops

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LogVerifyOptions configures log rotation verification.
type LogVerifyOptions struct {
	LogDir     string
	ActiveName string // active log file name (default "pwnix.log")
	MaxBytes   int64  // per-file size budget; 0 disables the check
	MaxFiles   int    // active+rotated file budget; 0 disables the check
	Now        func() time.Time
}

// LogVerifyReport summarizes log-rotation health. It carries counts, byte
// totals and booleans only — never log contents or absolute paths.
type LogVerifyReport struct {
	OK            bool  `json:"ok"`
	ActivePresent bool  `json:"active_present"`
	ActiveBytes   int64 `json:"active_bytes"`
	RotatedFiles  int   `json:"rotated_files"`
	TotalFiles    int   `json:"total_files"`
	TotalBytes    int64 `json:"total_bytes"`
	OldestAgeSec  int64 `json:"oldest_age_seconds"`
	OverMaxBytes  int   `json:"over_max_bytes"`
	OverMaxFiles  bool  `json:"over_max_files"`
}

// VerifyLogs inspects the log directory: it counts the active and rotated
// files, totals their sizes, measures the oldest file's age, and flags any file
// over MaxBytes or a file count over MaxFiles. It never reads file contents and
// never deletes the active file.
func VerifyLogs(opts LogVerifyOptions) (LogVerifyReport, error) {
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	active := opts.ActiveName
	if active == "" {
		active = "pwnix.log"
	}
	entries, err := os.ReadDir(opts.LogDir)
	if err != nil {
		if os.IsNotExist(err) {
			return LogVerifyReport{OK: false}, nil
		}
		return LogVerifyReport{}, err
	}
	var rep LogVerifyReport
	var oldest time.Time
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, active) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return LogVerifyReport{}, err
		}
		rep.TotalFiles++
		rep.TotalBytes += info.Size()
		if oldest.IsZero() || info.ModTime().Before(oldest) {
			oldest = info.ModTime()
		}
		if opts.MaxBytes > 0 && info.Size() > opts.MaxBytes {
			rep.OverMaxBytes++
		}
		if name == active {
			rep.ActivePresent = true
			rep.ActiveBytes = info.Size()
		} else {
			rep.RotatedFiles++
		}
	}
	if !oldest.IsZero() {
		age := int64(now.Sub(oldest).Seconds())
		if age < 0 {
			age = 0
		}
		rep.OldestAgeSec = age
	}
	if opts.MaxFiles > 0 && rep.TotalFiles > opts.MaxFiles {
		rep.OverMaxFiles = true
	}
	rep.OK = rep.ActivePresent && rep.OverMaxBytes == 0 && !rep.OverMaxFiles
	return rep, nil
}

// LogDirFor resolves the log directory for a data dir when none is configured.
func LogDirFor(dataDir string) string {
	return filepath.Join(dataDir, "logs")
}
