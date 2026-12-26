package collection_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/collection"
)

func TestM9CollectionE2ESecurity(t *testing.T) {
	// Allowed absolute prefixes per platform.
	for _, tc := range []struct {
		p    collection.Platform
		path string
	}{
		{collection.PlatformLinux, "/tmp/rt-collect/evidence.txt"},
		{collection.PlatformLinux, "/var/tmp/rt-collect/a/b.txt"},
		{collection.PlatformWindows, `C:\ProgramData\rt\collect\evidence.txt`},
	} {
		got, err := collection.ValidateRemotePath(tc.p, tc.path)
		require.NoError(t, err, tc.path)
		require.NotEmpty(t, got)
		argv, err := collection.FixedInspectCommand(tc.p, got)
		require.NoError(t, err)
		require.NotEmpty(t, argv)
	}
	// Traversal/glob/prefix escape/control chars are rejected.
	for _, bad := range []string{
		"/etc/passwd", "/tmp/rt-collect/../etc/passwd", "/tmp/rt-collect/*.txt",
		"/tmp/rt-collect/a\nb", "/tmp/rt-collect/", "relative.txt",
		`C:\Windows\Temp\x.txt`,
	} {
		_, err := collection.ValidateRemotePath(collection.PlatformLinux, bad)
		require.Error(t, err, bad)
	}
}
