package cloud

import (
	"context"
	"fmt"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
)

// TestCloudRuntimeRealDindSecretInjection is the guarded real-dind smoke for
// the vault-backed broker materialization post-start injection sequence. It
// is skipped with an explicit reason unless PWNIX_DIND_LAB=1 and the cloud
// tools image is built in dind.
func TestCloudRuntimeRealDindSecretInjection(t *testing.T) {
	if os.Getenv("PWNIX_DIND_LAB") != "1" {
		t.Skip("reason: PWNIX_DIND_LAB not set; real-dind cloud broker post-start secret injection smoke skipped")
	}
	host := strings.TrimSpace(os.Getenv("PWNIX_DIND_HOST"))
	if host == "" {
		host = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	if host == "" {
		host = "tcp://dind:2375"
	}
	client, err := dind.New(host, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	require.NoError(t, client.Ping(ctx))
	image := "pwnix-cloud-tools:local"
	present, err := client.ImageInspect(ctx, image)
	require.NoError(t, err)
	if !present {
		t.Skipf("reason: %s is not built in dind; run PWNIX_TOOLS_BUILD_LIVE=1 build first", image)
	}
	f := newCloudFixture(t, true, "", "", "")
	mat, err := f.broker.Materialize(ctx, cloudbroker.MaterializeInput{
		EngagementID: testEngagement, RunID: "run-dind", InvocationID: "inv-dind",
		CredentialRef: f.cred.ID, CloudAccountID: testAccountID,
		Provider: domain.CloudProviderAWS, Region: testRegion, Tool: "prowler_scan",
	})
	require.NoError(t, err)
	defer mat.Zero()

	pids := int64(64)
	spec := dind.ContainerSpec{
		Image:          image,
		Entrypoint:     []string{"/usr/local/bin/pwnix-cloud-wait"},
		Cmd:            []string{"/bin/sh", "-c", "stat -c '%a %u %g' /run/pwnix-cloud/credentials"},
		User:           fmt.Sprintf("%d:%d", 65532, 65532),
		WorkingDir:     "/work",
		ReadOnlyRootfs: true,
		Tmpfs: map[string]string{
			"/run/pwnix-cloud": "rw,noexec,nosuid,size=1m,mode=0700,uid=65532",
			"/tmp":             "rw,noexec,nosuid,size=64m",
		},
		Mounts:      []dind.Mount{{Type: "volume", Target: "/work"}},
		Memory:      128 << 20,
		PidsLimit:   &pids,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		NetworkMode: "none",
		AutoRemove:  false,
	}
	name := fmt.Sprintf("pwnix-cloud-u3-dind-smoke-%d", time.Now().UnixNano())
	id, err := client.ContainerCreate(ctx, name, spec)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		_ = client.ContainerRemoveWithVolumes(cleanupCtx, id, true, true)
	})
	require.NoError(t, client.ContainerStart(ctx, id))
	_, err = client.CopyFromContainer(ctx, id, "/run/pwnix-cloud/credentials")
	require.Error(t, err, "credential file must not exist before post-start upload")
	archives := make([]dind.ArchiveFile, 0, len(mat.Files))
	for _, file := range mat.Files {
		archives = append(archives, dind.ArchiveFile{
			Path: path.Base(file.Path), Data: file.Data, Mode: file.Mode, UID: 65532, GID: 65532,
		})
	}
	require.NoError(t, client.PutArchiveFiles(ctx, id, "/run/pwnix-cloud", archives))
	require.NoError(t, client.PutArchiveFiles(ctx, id, "/run/pwnix-cloud", []dind.ArchiveFile{{
		Path: ".ready", Mode: 0o400, UID: 65532, GID: 65532,
	}}))
	code, err := client.ContainerWait(ctx, id)
	require.NoError(t, err)
	require.Equal(t, 0, code)
	stdout, stderr, err := client.ContainerLogs(ctx, id)
	require.NoError(t, err)
	out := string(stdout) + string(stderr)
	require.Contains(t, out, "400 65532 65532")
	require.NotContains(t, out, testAccessKey)
	require.NotContains(t, out, testSecretKey)
}
