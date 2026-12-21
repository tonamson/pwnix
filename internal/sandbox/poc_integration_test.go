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

// Guarded live sandbox PoC smoke tests. They never fake success: without the
// explicit operator env vars they skip with the exact variable names; when the
// gates are set they execute real containers against the dind engine.
func livePOCDindClient(t *testing.T) *dind.Client {
	t.Helper()
	host := strings.TrimSpace(os.Getenv("PWNIX_DIND_HOST"))
	if host == "" {
		host = "tcp://dind:2375"
	}
	client, err := dind.New(host, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, client.Ping(ctx), "dind is not reachable at %s", host)
	return client
}

func livePOCImage(t *testing.T, ctx context.Context, client *dind.Client, envKey, fallback string) string {
	t.Helper()
	image := strings.TrimSpace(os.Getenv(envKey))
	if image == "" {
		image = fallback
	}
	present, err := client.ImageInspect(ctx, image)
	require.NoError(t, err)
	if !present {
		require.NoError(t, client.PullImage(ctx, image), "pull %s for live PoC smoke", image)
	}
	return image
}

func TestLivePOCRun(t *testing.T) {
	if os.Getenv("PWNIX_DIND_INTEGRATION") != "1" {
		t.Skip("SKIP TestLivePOCRun: set PWNIX_DIND_INTEGRATION=1 to run against dind")
	}
	client := livePOCDindClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	image := livePOCImage(t, ctx, client, "PWNIX_POC_IMAGE", "alpine:3.22")
	m := NewManager(client, "")

	engagementID := "livepoc"
	netInfo, err := m.EnsureOfflineNetwork(ctx, engagementID)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = client.NetworkRemove(cleanupCtx, netInfo.Name)
	})
	result, err := m.RunPOC(ctx, POCRunSpec{
		EngagementID:  engagementID,
		RunID:         "live-run",
		NodeID:        "live-node",
		ContainerName: fmt.Sprintf("rt-poc-live-%d", time.Now().UnixNano()),
		Image:         image,
		NetworkName:   netInfo.Name,
		Offline:       true,
		Cmd:           []string{"/bin/sh", "-c", "cat /work/poc/poc.txt"},
		Files:         map[string][]byte{"poc.txt": []byte("PWNED\n")},
		Timeout:       30 * time.Second,
	})
	require.NoError(t, err)
	require.Equal(t, 0, result.ExitCode)
	require.Contains(t, string(result.Stdout), "PWNED")
	require.True(t, result.ContainerCleaned)
	require.True(t, result.CleanStateVerified)
	require.True(t, result.SnapshotReset)
}

func TestLivePOCRunLabHTTP(t *testing.T) {
	if os.Getenv("PWNIX_LAB_POC_LIVE") != "1" {
		t.Skip("SKIP TestLivePOCRunLabHTTP: set PWNIX_LAB_POC_LIVE=1 and PWNIX_LAB_POC_TARGET to run against an explicit operator-supplied target")
	}
	target := strings.TrimSpace(os.Getenv("PWNIX_LAB_POC_TARGET"))
	if target == "" {
		t.Skip("SKIP TestLivePOCRunLabHTTP: PWNIX_LAB_POC_TARGET is required")
	}
	client := livePOCDindClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	image := livePOCImage(t, ctx, client, "PWNIX_LAB_POC_IMAGE", "alpine:3.22")
	m := NewManager(client, "")

	networkName := fmt.Sprintf("rt-poc-live-http-%d", time.Now().UnixNano())
	_, err := client.NetworkCreate(ctx, networkName, false, "", map[string]string{"rt.integration": "1"})
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = client.NetworkRemove(cleanupCtx, networkName)
	})
	result, err := m.RunPOC(ctx, POCRunSpec{
		EngagementID:  "livehttp",
		RunID:         "live-http-run",
		NodeID:        "live-http-node",
		ContainerName: fmt.Sprintf("rt-poc-live-http-%d", time.Now().UnixNano()),
		Image:         image,
		NetworkName:   networkName,
		Offline:       true,
		// Direct argv with "$1" avoids shell interpolation of the operator URL.
		Cmd:     []string{"/bin/sh", "-c", `wget -qO- -T 15 -- "$1"`, "sh", target},
		Files:   map[string][]byte{"probe.txt": []byte("live")},
		Timeout: 45 * time.Second,
	})
	require.NoError(t, err)
	if result.ExitCode != 0 {
		t.Fatalf("live lab HTTP PoC failed against %s: exit=%d stderr=%s", target, result.ExitCode, string(result.Stderr))
	}
	require.True(t, result.ContainerCleaned)
	require.True(t, result.CleanStateVerified)
	require.True(t, result.SnapshotReset)
}
