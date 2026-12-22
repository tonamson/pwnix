//go:build linux

package argvrunner

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// openRegularFileNoFollow opens path read-only without following a final
// symlink and without blocking on FIFOs (O_NONBLOCK). The caller verifies the
// resulting file is a bounded regular file via Stat.
func openRegularFileNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcessGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return os.ErrProcessDone
	}
	pid := cmd.Process.Pid
	if pid <= 0 {
		return cmd.Process.Kill()
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
		return nil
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
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ExitError
}

// openOutRedirect creates/truncates or appends a safe leaf directly under
// outDir using openat with O_NOFOLLOW on both the parent directory and the
// leaf file. The parent must be a regular directory (not a symlink) and the
// opened target must be a regular file; mode is forced to 0600.
func openOutRedirect(outDir, leaf string, appendMode bool) (*os.File, error) {
	if leaf == "" || leaf == "." || leaf == ".." || strings.ContainsAny(leaf, "/\\") || strings.Contains(leaf, "..") {
		return nil, errors.New("unsafe redirect leaf")
	}
	if err := os.Mkdir(outDir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	dirfd, err := syscall.Open(outDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(dirfd)
	var dst syscall.Stat_t
	if err := syscall.Fstat(dirfd, &dst); err != nil {
		return nil, err
	}
	if dst.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return nil, errors.New("redirect parent is not a directory")
	}
	flags := syscall.O_WRONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	if appendMode {
		flags |= syscall.O_APPEND | syscall.O_CREAT
	} else {
		flags |= syscall.O_CREAT | syscall.O_TRUNC
	}
	fd, err := syscall.Openat(dirfd, leaf, flags, 0o600)
	if err != nil {
		return nil, err
	}
	var fst syscall.Stat_t
	if err := syscall.Fstat(fd, &fst); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if fst.Mode&syscall.S_IFMT != syscall.S_IFREG {
		syscall.Close(fd)
		return nil, errors.New("redirect target is not a regular file")
	}
	if err := syscall.Fchmod(fd, 0o600); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), filepath.Join(outDir, leaf)), nil
}
