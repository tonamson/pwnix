package engine

import (
	"encoding/json"
	"testing"

	"pwnix/internal/toolcatalog"

	"github.com/stretchr/testify/require"
)

func TestFirstBlockedDestructiveCommand(t *testing.T) {
	t.Cleanup(func() { toolcatalog.SetOwnerAuthorizedDestructive(nil) })

	// Destructive command anywhere in the args (nested) is found.
	cmd, blocked := firstBlockedDestructiveCommand(json.RawMessage(`{"command":"rm -rf /var/lib"}`))
	require.True(t, blocked)
	require.Equal(t, "rm -rf /var/lib", cmd)

	cmd, blocked = firstBlockedDestructiveCommand(json.RawMessage(`{"steps":[{"run":"mkfs.ext4 /dev/sda"}]}`))
	require.True(t, blocked)
	require.Equal(t, "mkfs.ext4 /dev/sda", cmd)

	// Benign local command is not blocked.
	_, blocked = firstBlockedDestructiveCommand(json.RawMessage(`{"command":"cat /etc/hosts"}`))
	require.False(t, blocked)

	// Owner pre-authorization lifts the block for that specific command only.
	toolcatalog.SetOwnerAuthorizedDestructive([]string{"rm -rf /var/lib/scratch"})
	_, blocked = firstBlockedDestructiveCommand(json.RawMessage(`{"command":"rm -rf /var/lib/scratch"}`))
	require.False(t, blocked)
	_, blocked = firstBlockedDestructiveCommand(json.RawMessage(`{"command":"rm -rf /etc"}`))
	require.True(t, blocked)
}

func TestIsLocalExecNetworkMode(t *testing.T) {
	for _, m := range []string{"local", "offline", "none", "LOCAL", " local "} {
		require.True(t, isLocalExecNetworkMode(m), m)
	}
	for _, m := range []string{"gated", "remote", "l3", ""} {
		require.False(t, isLocalExecNetworkMode(m), m)
	}
}
