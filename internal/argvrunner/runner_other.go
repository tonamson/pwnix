//go:build !linux

package argvrunner

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// openRegularFileNoFollow rejects symlinks and non-regular files before
// opening. This fallback is portable; the Linux implementation uses
// O_NOFOLLOW at open time to close the TOCTOU window.
func openRegularFileNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return os.Open(path)
}

func setProcessGroup(cmd *exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return os.ErrProcessDone
	}
	return cmd.Process.Kill()
}

func exitStatus(ps *os.ProcessState) int {
	if ps == nil {
		return ExitError
	}
	if code := ps.ExitCode(); code >= 0 {
		return code
	}
	return ExitError
}

func openOutRedirect(outDir, leaf string, appendMode bool) (*os.File, error) {
	if leaf == "" || leaf == "." || leaf == ".." || strings.ContainsAny(leaf, "/\\") || strings.Contains(leaf, "..") {
		return nil, errors.New("unsafe redirect leaf")
	}
	if err := os.Mkdir(outDir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	dirInfo, err := os.Lstat(outDir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("redirect parent is not a regular directory")
	}
	target := filepath.Join(outDir, leaf)
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("redirect target is not a regular file")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	flags := os.O_WRONLY | os.O_CREATE
	if appendMode {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(target, flags, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("redirect target is not a regular file")
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
