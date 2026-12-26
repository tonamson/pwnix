package impact

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// Sentinels for the impact service.
var (
	ErrImpactPathInvalid       = errors.New("impact: target path is invalid")
	ErrImpactCommandInvalid    = errors.New("impact: fixed command is invalid")
	ErrImpactActionDenied      = errors.New("impact: action not allowed")
	ErrImpactDestructiveDenied = errors.New("impact: destructive mode denied")
	ErrImpactPreconditions     = errors.New("impact: preconditions not met")
	ErrImpactApprovalRequired  = errors.New("impact: approval required")
	ErrImpactApprovalPartial   = errors.New("impact: two-key approval partially consumed")
	ErrImpactCleanupFailed     = errors.New("impact: restore/cleanup failed")
	ErrImpactBackupFailed      = errors.New("impact: backup failed")
	ErrImpactTargetDenied      = errors.New("impact: target denied")
)

const (
	targetPathMaxBytes  = 512
	linuxImpactPrefix   = "/tmp/rt-impact/"
	windowsImpactPrefix = `C:\ProgramData\rt\impact\`
)

// SessionExecRequest is one fixed command executed through a U1 session
// workload on the assigned target.
type SessionExecRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	SessionID    string
	Action       string
	Purpose      string // backup | action | restore | verify
	Argv         []string
	Command      string
}

// SessionExecResult is the bounded outcome of one session command.
type SessionExecResult struct {
	ExitCode int
	Output   string
}

// SessionExec executes fixed commands through the U1 session exec action.
type SessionExec interface {
	ExecImpact(ctx context.Context, req SessionExecRequest) (SessionExecResult, error)
}

// SessionExecFunc adapts a function to SessionExec.
type SessionExecFunc func(ctx context.Context, req SessionExecRequest) (SessionExecResult, error)

// ExecImpact implements SessionExec.
func (f SessionExecFunc) ExecImpact(ctx context.Context, req SessionExecRequest) (SessionExecResult, error) {
	return f(ctx, req)
}

// Backup describes one verified backup/restore pair.
type Backup struct {
	ID         string
	Path       string
	BackupPath string
	SHA256     string
	Size       int64
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r == 0 || r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func platformForPath(p string) string {
	switch {
	case strings.HasPrefix(p, "/"):
		return "linux"
	case strings.HasPrefix(p, `C:\`) || strings.HasPrefix(p, `c:\`):
		return "windows"
	}
	return ""
}

// PlatformForPath derives the target platform ("linux" or "windows") from an
// allowlisted impact path prefix; it returns "" for unknown forms.
func PlatformForPath(p string) string { return platformForPath(strings.TrimSpace(p)) }

// ValidateTargetPath enforces the canonical absolute target path under the
// platform impact prefix, rejecting relative paths, traversal, control
// characters, trailing separators, >512-byte paths and prefix escapes.
func ValidateTargetPath(platform, p string) (string, error) {
	if platform != "linux" && platform != "windows" {
		return "", fmt.Errorf("%w: unsupported platform %q", ErrImpactPathInvalid, platform)
	}
	if p == "" || len(p) > targetPathMaxBytes {
		return "", fmt.Errorf("%w: path must be 1..%d bytes", ErrImpactPathInvalid, targetPathMaxBytes)
	}
	if p != strings.TrimSpace(p) || hasControlChars(p) {
		return "", fmt.Errorf("%w: path contains whitespace/control characters", ErrImpactPathInvalid)
	}
	if strings.Contains(p, "..") {
		return "", fmt.Errorf("%w: path must not contain traversal", ErrImpactPathInvalid)
	}
	switch platform {
	case "linux":
		if !strings.HasPrefix(p, linuxImpactPrefix) {
			return "", fmt.Errorf("%w: path must be under %s", ErrImpactPathInvalid, linuxImpactPrefix)
		}
		if strings.HasSuffix(p, "/") || strings.Contains(p, `\`) || strings.Contains(p, "//") {
			return "", fmt.Errorf("%w: path is not canonical", ErrImpactPathInvalid)
		}
		rest := strings.TrimPrefix(p, linuxImpactPrefix)
		if rest == "" || strings.HasPrefix(rest, "/") {
			return "", fmt.Errorf("%w: path is outside the allowed prefix", ErrImpactPathInvalid)
		}
	case "windows":
		prefix := windowsImpactPrefix
		if strings.HasPrefix(p, `c:\ProgramData\rt\impact\`) {
			p = `C:\` + p[3:]
		}
		if !strings.HasPrefix(p, prefix) {
			return "", fmt.Errorf("%w: path must be under %s", ErrImpactPathInvalid, prefix)
		}
		if strings.HasSuffix(p, `\`) || strings.HasSuffix(p, "/") || strings.Contains(p, "/") || strings.Contains(p, `\\`) {
			return "", fmt.Errorf("%w: path is not canonical", ErrImpactPathInvalid)
		}
		rest := strings.TrimPrefix(p, prefix)
		if rest == "" || strings.HasPrefix(rest, `\`) {
			return "", fmt.Errorf("%w: path is outside the allowed prefix", ErrImpactPathInvalid)
		}
	}
	return p, nil
}

func backupDirFor(platform, id string) (dir, sep string) {
	if platform == "windows" {
		return windowsImpactPrefix + "backup-" + id, `\`
	}
	return linuxImpactPrefix + "backup-" + id, "/"
}

func hashCommand(platform, p string) []string {
	if platform == "windows" {
		return []string{"powershell", "-NoProfile", "-NonInteractive", "-Command",
			"(Get-FileHash -Algorithm SHA256 -LiteralPath '" + p + "').Hash"}
	}
	return []string{"sha256sum", p}
}

func sizeCommand(platform, p string) []string {
	if platform == "windows" {
		return []string{"powershell", "-NoProfile", "-NonInteractive", "-Command",
			"(Get-Item -LiteralPath '" + p + "').Length"}
	}
	return []string{"stat", "-c", "%s", p}
}

func mkdirCommand(platform, dir string) []string {
	if platform == "windows" {
		return []string{"powershell", "-NoProfile", "-NonInteractive", "-Command",
			"New-Item -ItemType Directory -Force -Path '" + dir + "' | Out-Null"}
	}
	return []string{"mkdir", "-p", dir}
}

func copyCommand(platform, src, dst string) []string {
	if platform == "windows" {
		return []string{"powershell", "-NoProfile", "-NonInteractive", "-Command",
			"Copy-Item -Force -LiteralPath '" + src + "' -Destination '" + dst + "'"}
	}
	return []string{"cp", "-p", src, dst}
}

func findSHA256(s string) string {
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'f') && !(r >= 'A' && r <= 'F')
	}) {
		if len(field) == 64 {
			return strings.ToLower(field)
		}
	}
	return ""
}

func runFixed(ctx context.Context, sess SessionExec, purpose string, argv []string) (SessionExecResult, error) {
	if sess == nil {
		return SessionExecResult{}, errors.New("impact: session executor is not configured")
	}
	res, err := sess.ExecImpact(ctx, SessionExecRequest{Purpose: purpose, Argv: append([]string(nil), argv...), Command: strings.Join(argv, " ")})
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		return res, fmt.Errorf("impact: %s command exited %d", purpose, res.ExitCode)
	}
	return res, nil
}

// CreateBackup computes the SHA-256 and size of path on the target and copies
// it into the allowlisted backup directory using fixed commands.
func CreateBackup(ctx context.Context, sess SessionExec, p string) (Backup, error) {
	platform := platformForPath(p)
	validated, err := ValidateTargetPath(platform, p)
	if err != nil {
		return Backup{}, err
	}
	hashRes, err := runFixed(ctx, sess, "backup", hashCommand(platform, validated))
	if err != nil {
		return Backup{}, fmt.Errorf("%w: hash: %v", ErrImpactBackupFailed, err)
	}
	sha := findSHA256(hashRes.Output)
	if sha == "" {
		return Backup{}, fmt.Errorf("%w: hash output is not a SHA-256 digest", ErrImpactBackupFailed)
	}
	sizeRes, err := runFixed(ctx, sess, "backup", sizeCommand(platform, validated))
	if err != nil {
		return Backup{}, fmt.Errorf("%w: size: %v", ErrImpactBackupFailed, err)
	}
	size, err := strconv.ParseInt(strings.TrimSpace(sizeRes.Output), 10, 64)
	if err != nil || size < 0 {
		return Backup{}, fmt.Errorf("%w: invalid file size", ErrImpactBackupFailed)
	}
	id := uuid.NewString()
	dir, sep := backupDirFor(platform, id)
	backupPath := dir + sep + "backup.bin"
	if _, err := runFixed(ctx, sess, "backup", mkdirCommand(platform, dir)); err != nil {
		return Backup{}, fmt.Errorf("%w: mkdir: %v", ErrImpactBackupFailed, err)
	}
	if _, err := runFixed(ctx, sess, "backup", copyCommand(platform, validated, backupPath)); err != nil {
		return Backup{}, fmt.Errorf("%w: copy: %v", ErrImpactBackupFailed, err)
	}
	return Backup{ID: id, Path: validated, BackupPath: backupPath, SHA256: sha, Size: size}, nil
}

// RestoreBackup copies the backup back over the original target path.
func RestoreBackup(ctx context.Context, sess SessionExec, b Backup) error {
	platform := platformForPath(b.Path)
	validated, err := ValidateTargetPath(platform, b.Path)
	if err != nil {
		return err
	}
	if strings.TrimSpace(b.BackupPath) == "" || hasControlChars(b.BackupPath) {
		return fmt.Errorf("%w: invalid backup path", ErrImpactBackupFailed)
	}
	if _, err := runFixed(ctx, sess, "restore", copyCommand(platform, b.BackupPath, validated)); err != nil {
		return err
	}
	return nil
}

// VerifyRestore recomputes the SHA-256 of path and compares it in constant
// time with wantSHA256.
func VerifyRestore(ctx context.Context, sess SessionExec, p, wantSHA256 string) error {
	platform := platformForPath(p)
	validated, err := ValidateTargetPath(platform, p)
	if err != nil {
		return err
	}
	want := strings.ToLower(strings.TrimSpace(wantSHA256))
	if len(want) != 64 {
		return fmt.Errorf("%w: invalid expected sha256", ErrImpactBackupFailed)
	}
	res, err := runFixed(ctx, sess, "verify", hashCommand(platform, validated))
	if err != nil {
		return err
	}
	got := findSHA256(res.Output)
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("%w: restored hash mismatch", ErrImpactBackupFailed)
	}
	return nil
}
