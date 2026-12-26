package impact_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/impact"
)

type fakeSession struct {
	mu                sync.Mutex
	files             map[string][]byte
	calls             []impact.SessionExecRequest
	failRestoreCopy   bool
	failRestoreAlways bool
	restoreCfailures  int
}

func newFakeSession(files map[string][]byte) *fakeSession {
	if files == nil {
		files = map[string][]byte{}
	}
	return &fakeSession{files: files}
}

func (f *fakeSession) ExecImpact(_ context.Context, req impact.SessionExecRequest) (impact.SessionExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, impact.SessionExecRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		SessionID: req.SessionID, Action: req.Action, Purpose: req.Purpose,
		Argv: append([]string(nil), req.Argv...), Command: req.Command,
	})
	argv := req.Argv
	if len(argv) == 0 {
		return impact.SessionExecResult{ExitCode: 1}, nil
	}
	base := filepath.Base(argv[0])
	switch base {
	case "sha256sum":
		if len(argv) < 2 {
			return impact.SessionExecResult{ExitCode: 1}, nil
		}
		data, ok := f.files[argv[1]]
		if !ok {
			return impact.SessionExecResult{ExitCode: 1}, nil
		}
		sum := sha256.Sum256(data)
		return impact.SessionExecResult{ExitCode: 0, Output: hex.EncodeToString(sum[:]) + "  " + argv[1]}, nil
	case "stat":
		p := argv[len(argv)-1]
		data, ok := f.files[p]
		if !ok {
			return impact.SessionExecResult{ExitCode: 1}, nil
		}
		return impact.SessionExecResult{ExitCode: 0, Output: itoa(len(data))}, nil
	case "mkdir":
		return impact.SessionExecResult{ExitCode: 0}, nil
	case "cp":
		if len(argv) < 3 {
			return impact.SessionExecResult{ExitCode: 1}, nil
		}
		src, dst := argv[len(argv)-2], argv[len(argv)-1]
		if strings.Contains(src, "/backup-") {
			if f.failRestoreAlways {
				return impact.SessionExecResult{ExitCode: 1}, nil
			}
			if f.failRestoreCopy {
				f.restoreCfailures++
				if f.restoreCfailures == 1 {
					return impact.SessionExecResult{ExitCode: 1}, nil
				}
			}
		}
		data, ok := f.files[src]
		if !ok {
			return impact.SessionExecResult{ExitCode: 1}, nil
		}
		f.files[dst] = append([]byte(nil), data...)
		return impact.SessionExecResult{ExitCode: 0}, nil
	case "rm":
		if len(argv) >= 3 && argv[1] == "-f" {
			delete(f.files, argv[2])
		}
		return impact.SessionExecResult{ExitCode: 0}, nil
	case "sh":
		// Fixed action template: sh -c <script> rt-impact <path>.
		if len(argv) < 5 {
			return impact.SessionExecResult{ExitCode: 1}, nil
		}
		script, p := argv[2], argv[len(argv)-1]
		cur := f.files[p]
		switch {
		case strings.Contains(script, "rt-impact-encrypted"):
			f.files[p] = []byte("rt-impact-encrypted")
		case strings.Contains(script, "rt-impact-deface-marker"):
			f.files[p] = []byte("rt-impact-deface-marker")
		case strings.Contains(script, "rt-impact-service-stop"):
			f.files[p] = []byte("rt-impact-service-stop")
		case strings.Contains(script, "rt-impact-service-start"):
			f.files[p] = append(cur, []byte("rt-impact-service-start")...)
		case strings.Contains(script, "rt-impact-canary"):
			f.files[p] = []byte("rt-impact-canary")
		default:
			f.files[p] = append(cur, []byte("rt-impact-modified")...)
		}
		return impact.SessionExecResult{ExitCode: 0}, nil
	default:
		return impact.SessionExecResult{ExitCode: 0}, nil
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func (f *fakeSession) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestImpactBackup(t *testing.T) {
	ctx := context.Background()
	const p = "/tmp/rt-impact/canary.bin"
	files := map[string][]byte{p: []byte("original-canary-content")}
	sess := newFakeSession(files)

	b, err := impact.CreateBackup(ctx, sess, p)
	require.NoError(t, err)
	require.Equal(t, p, b.Path)
	require.True(t, strings.HasPrefix(b.BackupPath, "/tmp/rt-impact/backup-"))
	require.Equal(t, int64(len("original-canary-content")), b.Size)
	sum := sha256.Sum256([]byte("original-canary-content"))
	require.Equal(t, hex.EncodeToString(sum[:]), b.SHA256)

	// Modify then restore and verify.
	sess.files[p] = []byte("modified")
	require.NoError(t, impact.RestoreBackup(ctx, sess, b))
	require.Equal(t, []byte("original-canary-content"), sess.files[p])
	require.NoError(t, impact.VerifyRestore(ctx, sess, p, b.SHA256))
	require.Error(t, impact.VerifyRestore(ctx, sess, p, strings.Repeat("0", 64)))

	// Invalid paths denied before any command.
	before := sess.callCount()
	_, err = impact.CreateBackup(ctx, sess, "/etc/passwd")
	require.ErrorIs(t, err, impact.ErrImpactPathInvalid)
	require.Equal(t, before, sess.callCount())

	// Missing target file fails backup clearly.
	_, err = impact.CreateBackup(ctx, sess, "/tmp/rt-impact/missing.bin")
	require.ErrorIs(t, err, impact.ErrImpactBackupFailed)
}
