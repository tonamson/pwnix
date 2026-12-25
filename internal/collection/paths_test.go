package collection_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/collection"
)

func TestCollectPathAllowlist(t *testing.T) {
	// Every documented Linux prefix is accepted with a relative child.
	for _, p := range []string{
		"/tmp/rt-collect/a.txt",
		"/var/tmp/rt-collect/dir/b.log",
		"/home/rt/collect/notes.txt",
		"/var/log/rt-collect/system.log",
	} {
		got, err := collection.ValidateRemotePath(collection.PlatformLinux, p)
		require.NoError(t, err, p)
		require.Equal(t, p, got)
		cmd, err := collection.FixedInspectCommand(collection.PlatformLinux, p)
		require.NoError(t, err)
		require.NotEmpty(t, cmd)
		require.Equal(t, p, cmd[len(cmd)-1])
	}
	// Every documented Windows prefix is accepted (case-insensitive prefix).
	for _, p := range []string{
		`C:\ProgramData\rt\collect\out.txt`,
		`C:\Windows\Temp\rt-collect\tmp.log`,
		`c:\ProgramData\rt\collect\lower.txt`,
	} {
		got, err := collection.ValidateRemotePath(collection.PlatformWindows, p)
		require.NoError(t, err, p)
		require.Equal(t, p, got)
		cmd, err := collection.FixedInspectCommand(collection.PlatformWindows, p)
		require.NoError(t, err)
		require.Equal(t, p, cmd[len(cmd)-1])
		// No shell interpolation: path is a separate argv element.
		require.Contains(t, strings.ToLower(cmd[0]), "powershell")
	}

	// Rejections per platform.
	badLinux := []string{
		"",
		"relative/path.txt",
		"/tmp/rt-collect/../etc/passwd",
		"/tmp/rt-collect/a..b",
		"/tmp/rt-collect/file*",
		"/tmp/rt-collect/file?",
		"/tmp/rt-collect/file[0]",
		"/tmp/rt-collect/{a,b}",
		"/tmp/rt-collect/",
		"/tmp/rt-collect",
		"/tmp/rt-collect/a\x00b",
		"/tmp/rt-collect/a\nb",
		"/tmp/rt-collect/a\x1fb",
		"/etc/passwd",
		"/home/rt/collect",
		"/home/rt/collect/../x",
		"/" + strings.Repeat("a", 1030),
	}
	for _, p := range badLinux {
		_, err := collection.ValidateRemotePath(collection.PlatformLinux, p)
		require.Error(t, err, "linux path %q must be rejected", p)
		_, err = collection.FixedInspectCommand(collection.PlatformLinux, p)
		require.Error(t, err)
	}
	badWindows := []string{
		"",
		`relative.txt`,
		`C:\ProgramData\rt\collect\..\secret.txt`,
		`C:\ProgramData\rt\collect\a*b`,
		`C:\ProgramData\rt\collect\dir\`,
		`C:\ProgramData\rt\collect`,
		`C:\Windows\System32\cmd.exe`,
		`C:\ProgramData\rt\collect/a.txt`,
		`\\server\share\file.txt`,
		`C:\ProgramData\rt\collect\` + strings.Repeat("a", 1030),
	}
	for _, p := range badWindows {
		_, err := collection.ValidateRemotePath(collection.PlatformWindows, p)
		require.Error(t, err, "windows path %q must be rejected", p)
	}
	_, err := collection.ValidateRemotePath(collection.Platform("solaris"), "/tmp/rt-collect/a")
	require.Error(t, err)
}
