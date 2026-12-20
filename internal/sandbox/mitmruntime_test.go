package sandbox

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/mitm"
)

type mitmTarEntry struct {
	Name     string
	Typeflag byte
	Mode     int64
	UID      int
	GID      int
	Data     []byte
}

func readMITMTar(t *testing.T, data []byte) map[string]mitmTarEntry {
	t.Helper()
	tr := tar.NewReader(strings.NewReader(string(data)))
	out := map[string]mitmTarEntry{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		content, err := io.ReadAll(tr)
		require.NoError(t, err)
		name := strings.TrimSuffix(hdr.Name, "/")
		out[name] = mitmTarEntry{Name: hdr.Name, Typeflag: hdr.Typeflag, Mode: hdr.Mode, UID: hdr.Uid, GID: hdr.Gid, Data: content}
	}
	return out
}

func mitmReadyArchive(t *testing.T, engagementID, caRef, fingerprint string) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"ready":                 true,
		"engagement_id":         engagementID,
		"ca_ref":                caRef,
		"ca_fingerprint_sha256": fingerprint,
	})
	require.NoError(t, err)
	archive, err := BuildSingleFileTar("ready.json", payload, 0o600, SandboxFileUID, SandboxFileGID)
	require.NoError(t, err)
	return archive
}

func newMITMRuntimeFixture(t *testing.T) (*fakeEngine, *MITMRuntime, mitm.RuntimeSpec) {
	t.Helper()
	ctx := context.Background()
	fe := newFakeEngine(t)
	fe.setImageID(MITMToolsImageRef, "sha256:"+strings.Repeat("9", 64))
	fe.setImageLabels(MITMToolsImageRef, MITMToolsProvenanceLabels())
	fe.markImage(MITMToolsImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	rt := NewMITMRuntime(m)
	ca, err := mitm.NewMemoryCAStore().Ensure(ctx, "eng-1")
	require.NoError(t, err)
	spec := mitm.RuntimeSpec{
		SessionID:        "mitm-runtime-1",
		EngagementID:     "eng-1",
		TargetID:         "target-1",
		AppArtifactID:    "artifact-1",
		ImageRef:         MITMToolsImageRef,
		Network:          "lab-v4-mitm",
		Listen:           "0.0.0.0:8080",
		CARef:            ca.Ref,
		CAFingerprint:    ca.FingerprintSHA256,
		CACertificatePEM: ca.CertificatePEM,
		CAPrivateKeyPEM:  ca.PrivateKeyPEM,
		AddonPath:        mitm.AddonPath,
		ConfigPath:       mitm.ConfigPath,
		ScopeRules:       []domain.ScopeRule{{ID: "allow-app", Type: domain.ScopeDomain, Value: "app.example"}},
		MaxBytes:         1 << 20,
	}
	fe.setCopiedArchive(mitmReadyArchive(t, spec.EngagementID, spec.CARef, spec.CAFingerprint))
	return fe, rt, spec
}

func TestMITMRuntimeStartStopInstallsCAAndVerifiesFingerprint(t *testing.T) {
	ctx := context.Background()
	fe, rt, spec := newMITMRuntimeFixture(t)
	require.NoError(t, rt.Start(ctx, spec))
	fp, ok := rt.SessionCAFingerprint(spec.SessionID)
	require.True(t, ok)
	require.Equal(t, spec.CAFingerprint, fp)

	// Internal lab network is created with masquerade/gateway disabled.
	netReqs := fe.requestsFor("network-create")
	require.Len(t, netReqs, 1)
	netBody := decodeBodyMap(t, netReqs[0].Body)
	require.Equal(t, "lab-v4-mitm", netBody["Name"])
	require.Equal(t, true, netBody["Internal"])
	options, ok := netBody["Options"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "false", options["com.docker.network.bridge.enable_ip_masquerade"])

	// Container creation uses the pinned image, read-only rootfs, non-root,
	// isolated network and fixed argv; no host env or secrets.
	createReqs := fe.requestsFor("container-create")
	require.Len(t, createReqs, 1)
	body := decodeBodyMap(t, createReqs[0].Body)
	require.Equal(t, MITMToolsImageRef, body["Image"])
	require.Equal(t, "65532:65532", body["User"])
	require.Equal(t, map[string]string{"HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1"}, envMap(t, body["Env"]))
	cmd := body["Cmd"].([]any)
	var cmdStrings []string
	for _, item := range cmd {
		cmdStrings = append(cmdStrings, item.(string))
	}
	joinedCmd := strings.Join(cmdStrings, " ")
	require.Contains(t, joinedCmd, "cadir=/work/pwnix-mitm/ca")
	require.Contains(t, joinedCmd, "confdir=/work/pwnix-mitm/conf")
	require.Contains(t, joinedCmd, "body_size_limit=32768")
	require.Contains(t, joinedCmd, "stream_large_bodies=32768")
	require.Contains(t, joinedCmd, "--scripts "+mitm.AddonPath)
	require.NotContains(t, joinedCmd, "latest")
	require.NotContains(t, joinedCmd, "host.docker.internal")
	require.NotContains(t, joinedCmd, "sh -c")
	hc := hostConfigOf(t, body)
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, "lab-v4-mitm", hc["NetworkMode"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
	labels := body["Labels"].(map[string]any)
	require.Equal(t, spec.CAFingerprint, labels["rt.mitm.ca_fingerprint"])
	require.Equal(t, spec.CARef, labels["rt.mitm.ca_ref"])
	require.Equal(t, spec.SessionID, labels["rt.mitm.session"])

	// Explicit directory entries and fixed modes/ownership are uploaded.
	archiveReqs := fe.requestsFor("container-archive")
	require.Len(t, archiveReqs, 2)
	byDir := map[string]map[string]mitmTarEntry{}
	for _, req := range archiveReqs {
		byDir[req.Query.Get("path")] = readMITMTar(t, req.Body)
	}
	etc := byDir["/etc"]
	require.Contains(t, etc, "pwnix-mitm")
	require.Equal(t, byte(tar.TypeDir), etc["pwnix-mitm"].Typeflag)
	require.Equal(t, int64(0o555), etc["pwnix-mitm"].Mode)
	require.Contains(t, etc, "pwnix-mitm/config.json")
	require.Equal(t, int64(0o444), etc["pwnix-mitm/config.json"].Mode)
	require.Contains(t, etc, "pwnix-mitm/ca-cert.pem")
	require.Equal(t, string(spec.CACertificatePEM), string(etc["pwnix-mitm/ca-cert.pem"].Data))
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(etc["pwnix-mitm/config.json"].Data, &cfg))
	require.Equal(t, "eng-1", cfg["engagement_id"])
	require.Equal(t, spec.CARef, cfg["ca_ref"])
	require.Equal(t, spec.CAFingerprint, cfg["ca_fingerprint_sha256"])
	require.Equal(t, "/etc/pwnix-mitm/ca-cert.pem", cfg["ca_cert_path"])
	require.Equal(t, float64(spec.MaxBytes), cfg["max_bytes"])
	require.Len(t, cfg["scope_rules"], 1)

	work := byDir["/work"]
	for name, mode := range map[string]int64{
		"pwnix-mitm": 0o755, "pwnix-mitm/conf": 0o750, "pwnix-mitm/ca": 0o700,
		"out": 0o755, "out/mitm": 0o750,
	} {
		require.Contains(t, work, name)
		require.Equal(t, byte(tar.TypeDir), work[name].Typeflag, name)
		require.Equal(t, mode, work[name].Mode, name)
		require.Equal(t, SandboxFileUID, work[name].UID, name)
		require.Equal(t, SandboxFileGID, work[name].GID, name)
	}
	require.Contains(t, work, "pwnix-mitm/ca/mitmproxy-ca.pem")
	require.Contains(t, work, "pwnix-mitm/ca/mitmproxy-ca-cert.pem")
	require.Equal(t, int64(0o400), work["pwnix-mitm/ca/mitmproxy-ca.pem"].Mode)
	require.Equal(t, int64(0o444), work["pwnix-mitm/ca/mitmproxy-ca-cert.pem"].Mode)
	bundle := string(work["pwnix-mitm/ca/mitmproxy-ca.pem"].Data)
	require.Contains(t, bundle, "BEGIN EC PRIVATE KEY")
	require.Contains(t, bundle, "BEGIN CERTIFICATE")
	require.Equal(t, string(spec.CACertificatePEM), string(work["pwnix-mitm/ca/mitmproxy-ca-cert.pem"].Data))

	// Readiness file was verified via container archive read.
	require.NotEmpty(t, fe.requestsFor("container-archive-get"))
	view := fe.containerView("cid-1")
	require.True(t, view.Started)
	require.False(t, view.Removed)

	require.NoError(t, rt.Stop(ctx, spec.SessionID))
	_, ok = rt.SessionCAFingerprint(spec.SessionID)
	require.False(t, ok)
	view = fe.containerView("cid-1")
	require.True(t, view.Killed)
	require.True(t, view.Removed)
	require.True(t, view.VolumesRemoved)
	fe.requireRemovedWithVolumes(t, "cid-1")
	require.Len(t, fe.requestsFor("network-remove"), 1, "owned lab network must be removed on last stop")
	require.NoError(t, rt.Stop(ctx, spec.SessionID), "stop must be idempotent")
	require.Len(t, fe.requestsFor("network-remove"), 1)
}

func TestMITMRuntimeNetworkRemovedOnLastSessionStop(t *testing.T) {
	ctx := context.Background()
	fe, rt, spec := newMITMRuntimeFixture(t)
	require.NoError(t, rt.Start(ctx, spec))
	spec2 := spec
	spec2.SessionID = "mitm-runtime-2"
	require.NoError(t, rt.Start(ctx, spec2))
	require.Len(t, fe.requestsFor("container-create"), 2)
	require.Len(t, fe.requestsFor("network-create"), 1)

	require.NoError(t, rt.Stop(ctx, spec.SessionID))
	require.Empty(t, fe.requestsFor("network-remove"), "network must remain while another session uses it")
	require.False(t, fe.containerView("cid-2").Removed)

	require.NoError(t, rt.Stop(ctx, spec2.SessionID))
	require.Len(t, fe.requestsFor("network-remove"), 1)
}

func TestMITMRuntimeRejectsBadCAAndNetworks(t *testing.T) {
	ctx := context.Background()

	t.Run("fingerprint mismatch", func(t *testing.T) {
		fe, rt, spec := newMITMRuntimeFixture(t)
		spec.CAFingerprint = "sha256:" + strings.Repeat("0", 64)
		err := rt.Start(ctx, spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "fingerprint")
		require.Empty(t, fe.requestsFor("container-create"))
		require.Empty(t, fe.requestsFor("container-archive"))
	})

	t.Run("CA ref mismatch", func(t *testing.T) {
		fe, rt, spec := newMITMRuntimeFixture(t)
		spec.CARef = "ca_deadbeefdeadbeef"
		err := rt.Start(ctx, spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "reference")
		require.Empty(t, fe.requestsFor("container-create"))
	})

	t.Run("non-internal existing network", func(t *testing.T) {
		fe, rt, spec := newMITMRuntimeFixture(t)
		_, err := fe.client(t).NetworkCreateWithOptions(ctx, dind.NetworkCreateOptions{Name: "lab-v4-mitm", Internal: false})
		require.NoError(t, err)
		err = rt.Start(ctx, spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "not internal")
		require.Empty(t, fe.requestsFor("container-create"))
	})

	t.Run("empty scope fails closed", func(t *testing.T) {
		fe, rt, spec := newMITMRuntimeFixture(t)
		spec.ScopeRules = nil
		err := rt.Start(ctx, spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "scope")
		require.Empty(t, fe.requestsFor("container-create"))
	})

	t.Run("invalid scope rules fail before launch", func(t *testing.T) {
		fe, rt, spec := newMITMRuntimeFixture(t)
		spec.ScopeRules = []domain.ScopeRule{{ID: "bad", Type: domain.ScopeRuleType("bogus"), Value: "x"}}
		err := rt.Start(ctx, spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "scope rules")
		require.Empty(t, fe.requestsFor("network-create"))
		require.Empty(t, fe.requestsFor("container-create"))
	})

	t.Run("addon readiness mismatch fails and cleans up", func(t *testing.T) {
		fe, rt, spec := newMITMRuntimeFixture(t)
		fe.setCopiedArchive(mitmReadyArchive(t, "other-engagement", spec.CARef, spec.CAFingerprint))
		err := rt.Start(ctx, spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "readiness")
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
		require.True(t, view.VolumesRemoved)
		require.Len(t, fe.requestsFor("network-remove"), 1)
		_, ok := rt.SessionCAFingerprint(spec.SessionID)
		require.False(t, ok)
	})

	t.Run("addon readiness timeout/process failure fails closed", func(t *testing.T) {
		fe, rt, spec := newMITMRuntimeFixture(t)
		rt.ReadinessTimeout = 50 * time.Millisecond
		fe.setCopiedArchive(nil)
		err := rt.Start(ctx, spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "readiness")
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
		require.True(t, view.VolumesRemoved)
		require.Len(t, fe.requestsFor("network-remove"), 1)
	})

	t.Run("start failure removes container volume and network", func(t *testing.T) {
		fe, rt, spec := newMITMRuntimeFixture(t)
		fe.fail("container-start", 500)
		err := rt.Start(ctx, spec)
		require.Error(t, err)
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
		require.True(t, view.VolumesRemoved)
		require.Len(t, fe.requestsFor("network-remove"), 1)
		_, ok := rt.SessionCAFingerprint(spec.SessionID)
		require.False(t, ok)
	})
}
