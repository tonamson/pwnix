package sandbox

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/mitm"
)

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
	require.NotContains(t, strings.ToLower(joinedCmd), "telegram")
	labels := body["Labels"].(map[string]any)
	require.Equal(t, spec.CAFingerprint, labels["rt.mitm.ca_fingerprint"])
	require.Equal(t, spec.CARef, labels["rt.mitm.ca_ref"])
	require.Equal(t, spec.SessionID, labels["rt.mitm.session"])

	// CA files installed into the mitmdump cadir and config dirs with bounded
	// modes; config carries CA ref/fingerprint/scope and bounded limits.
	archiveReqs := fe.requestsFor("container-archive")
	require.Len(t, archiveReqs, 4)
	byDir := map[string]map[string]tarEntry{}
	for _, req := range archiveReqs {
		dir := req.Query.Get("path")
		entries := tarEntriesMap(t, req.Body)
		if byDir[dir] == nil {
			byDir[dir] = map[string]tarEntry{}
		}
		for name, entry := range entries {
			byDir[dir][name] = entry
		}
	}
	configDir := byDir["/etc/pwnix-mitm"]
	require.Contains(t, configDir, "config.json")
	require.Contains(t, configDir, "ca-cert.pem")
	require.Equal(t, int64(0o444), configDir["config.json"].Mode)
	require.Equal(t, string(spec.CACertificatePEM), string(configDir["ca-cert.pem"].Data))
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(configDir["config.json"].Data, &cfg))
	require.Equal(t, "eng-1", cfg["engagement_id"])
	require.Equal(t, spec.CARef, cfg["ca_ref"])
	require.Equal(t, spec.CAFingerprint, cfg["ca_fingerprint_sha256"])
	require.Equal(t, "/etc/pwnix-mitm/ca-cert.pem", cfg["ca_cert_path"])
	require.Equal(t, float64(spec.MaxBytes), cfg["max_bytes"])
	require.Len(t, cfg["scope_rules"], 1)

	caDir := byDir["/work/pwnix-mitm/ca"]
	require.Contains(t, caDir, "mitmproxy-ca.pem")
	require.Contains(t, caDir, "mitmproxy-ca-cert.pem")
	require.Equal(t, int64(0o400), caDir["mitmproxy-ca.pem"].Mode)
	require.Equal(t, int64(0o444), caDir["mitmproxy-ca-cert.pem"].Mode)
	bundle := string(caDir["mitmproxy-ca.pem"].Data)
	require.Contains(t, bundle, "BEGIN EC PRIVATE KEY")
	require.Contains(t, bundle, "BEGIN CERTIFICATE")
	require.Contains(t, bundle, string(spec.CAPrivateKeyPEM))
	require.Contains(t, bundle, string(spec.CACertificatePEM))
	require.Equal(t, string(spec.CACertificatePEM), string(caDir["mitmproxy-ca-cert.pem"].Data))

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
	require.NoError(t, rt.Stop(ctx, spec.SessionID), "stop must be idempotent")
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

	t.Run("start failure removes container and volume", func(t *testing.T) {
		fe, rt, spec := newMITMRuntimeFixture(t)
		fe.fail("container-start", 500)
		err := rt.Start(ctx, spec)
		require.Error(t, err)
		view := fe.containerView("cid-1")
		require.True(t, view.Removed)
		require.True(t, view.VolumesRemoved)
		_, ok := rt.SessionCAFingerprint(spec.SessionID)
		require.False(t, ok)
	})
}
