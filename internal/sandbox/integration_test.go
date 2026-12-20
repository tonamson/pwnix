package sandbox

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
)

// TestLiveRunToolUploadsFile exercises RunTool against a real dind engine.
// It is skipped unless PWNIX_DIND_INTEGRATION=1. In Task 9 it runs from a test
// container attached to dind-net, reaching dind at tcp://dind:2375.
func TestLiveRunToolUploadsFile(t *testing.T) {
	if os.Getenv("PWNIX_DIND_INTEGRATION") != "1" {
		t.Skip("set PWNIX_DIND_INTEGRATION=1 to run live dind integration tests")
	}
	host := strings.TrimSpace(os.Getenv("PWNIX_DIND_HOST"))
	if host == "" {
		host = "tcp://dind:2375"
	}
	client, err := dind.New(host, nil)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))

	image := "alpine:3.22"
	present, err := client.ImageInspect(ctx, image)
	require.NoError(t, err)
	if !present {
		require.NoError(t, client.PullImage(ctx, image))
	}

	networkName := fmt.Sprintf("rt-eng-live-%d", time.Now().UnixNano())
	_, err = client.NetworkCreate(ctx, networkName, true, "", map[string]string{"rt.integration": "1"})
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = client.NetworkRemove(cleanupCtx, networkName)
	})

	m := NewManager(client, "")
	result, err := m.RunTool(ctx, ToolRunSpec{
		EngagementID:  "live-engagement",
		RunID:         "live-run",
		ContainerName: fmt.Sprintf("rt-tool-live-%d", time.Now().UnixNano()),
		Image:         image,
		NetworkName:   networkName,
		ProxyURL:      "http://live-engagement:secret@rtguard:8080",
		Cmd:           []string{"/bin/sh", "-c", "cat /work/poc.txt; echo stderr-marker >&2"},
		Timeout:       60 * time.Second,
		Files:         map[string][]byte{"/work/poc.txt": []byte("hello from /work\n")},
	})
	require.NoError(t, err)
	require.Equal(t, 0, result.ExitCode)
	require.Contains(t, string(result.Stdout), "hello from /work")
	require.Contains(t, string(result.Stderr), "stderr-marker")
	require.False(t, result.Truncated)
}
