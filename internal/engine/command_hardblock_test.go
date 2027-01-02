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
	cmd, _, blocked := toolcatalog.BlockedArgs("local", json.RawMessage(`{"command":"rm -rf /var/lib"}`))
	require.True(t, blocked)
	require.Equal(t, "rm -rf /var/lib", cmd)

	cmd, _, blocked = toolcatalog.BlockedArgs("local", json.RawMessage(`{"steps":[{"run":"mkfs.ext4 /dev/sda"}]}`))
	require.True(t, blocked)
	require.Equal(t, "mkfs.ext4 /dev/sda", cmd)

	// Benign local command is not blocked.
	_, _, blocked = toolcatalog.BlockedArgs("local", json.RawMessage(`{"command":"cat /etc/hosts"}`))
	require.False(t, blocked)

	// Owner pre-authorization lifts the block for that specific command only.
	toolcatalog.SetOwnerAuthorizedDestructive([]string{"rm -rf /var/lib/scratch"})
	_, _, blocked = toolcatalog.BlockedArgs("local", json.RawMessage(`{"command":"rm -rf /var/lib/scratch"}`))
	require.False(t, blocked)
	_, _, blocked = toolcatalog.BlockedArgs("local", json.RawMessage(`{"command":"rm -rf /etc"}`))
	require.True(t, blocked)
}

func TestIsLocalExecNetworkMode(t *testing.T) {
	for _, m := range []string{"local", "offline", "none", "LOCAL", " local "} {
		require.True(t, toolcatalog.IsLocalExecNetworkMode(m), m)
	}
	for _, m := range []string{"gated", "remote", "l3", ""} {
		require.False(t, toolcatalog.IsLocalExecNetworkMode(m), m)
	}
}

func TestBlockedArgsByNetworkMode(t *testing.T) {
	args := json.RawMessage(`{"url":"http://v/?q=1%27%3B+DROP+TABLE+users--"}`)
	for _, mode := range []string{"gateway", "proxy", "lab_isolated", "lab_windows", "l2_isolated", "cloud_lab"} {
		_, rule, blocked := toolcatalog.BlockedArgs(mode, args)
		require.True(t, blocked, mode)
		require.Equal(t, "drop table", rule)
	}
	// Research queries and read-only payloads are not damage.
	_, _, blocked := toolcatalog.BlockedArgs("research", args)
	require.False(t, blocked)
	_, _, blocked = toolcatalog.BlockedArgs("gateway", json.RawMessage(`{"url":"http://v/?q=1 UNION SELECT 1","note":"halt"}`))
	require.False(t, blocked)
	// Owner pre-authorization still applies to target payloads.
	t.Cleanup(func() { toolcatalog.SetOwnerAuthorizedDestructive(nil) })
	toolcatalog.SetOwnerAuthorizedDestructive([]string{"drop table users"})
	_, _, blocked = toolcatalog.BlockedArgs("gateway", json.RawMessage(`{"q":"drop table users"}`))
	require.False(t, blocked)
}
