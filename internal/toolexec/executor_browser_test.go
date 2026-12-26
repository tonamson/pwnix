package toolexec

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/toolcatalog"
)

func injectBrowserManifest(h *harness, networkMode string) {
	h.t.Helper()
	m, ok := toolcatalog.Get("http_fetch")
	require.True(h.t, ok)
	m.Image = "pwnix-tools-browser:local"
	m.NetworkMode = networkMode
	m.RequiresApproval = true
	h.ex.ManifestLookup = func(name string) (toolcatalog.Manifest, bool) {
		if name == "http_fetch" {
			return m, true
		}
		return toolcatalog.Get(name)
	}
}

func TestBrowserHygieneExecutor(t *testing.T) {
	h := newHarness(t)
	injectBrowserManifest(h, "proxy")
	req := h.httpRequest("")

	h.ex.BrowserImageVerified = false

	_, err := h.ex.Execute(h.ctx, req)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.Contains(t, err.Error(), "browser_image_unverified")
	require.Empty(t, h.sb.getRunSpecs())
	invs, ierr := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, ierr)
	require.Empty(t, invs)

	// Verified image: flags are injected into the sandbox environment.
	h.ex.BrowserImageVerified = true
	are := h.requireApproval(req)
	h.approve(are.ApprovalID)
	req.ApprovalID = are.ApprovalID
	h.sb.setRunResult(httpFetchResult("ok", false, 0))
	_, err = h.ex.Execute(h.ctx, req)
	require.NoError(t, err)
	specs := h.sb.getRunSpecs()
	require.NotEmpty(t, specs)
	flags := specs[len(specs)-1].Env["PWNIX_BROWSER_FLAGS"]
	for _, want := range []string{
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--host-resolver-rules=MAP * ~NOTFOUND",
		"--proxy-server={rtguard}",
	} {
		require.Contains(t, flags, want)
	}

	// Offline lab browser runs are the explicit local/private exception.
	hLab := newHarness(t)
	hLab.engagement.Environment = domain.EnvironmentLab
	injectBrowserManifest(hLab, "offline")
	reqLab := hLab.httpRequest("")
	reqLab.Engagement = hLab.engagement

	_, err = hLab.ex.Execute(hLab.ctx, reqLab)
	if err != nil {
		require.False(t, strings.Contains(err.Error(), "browser_image_unverified"), "lab offline browser must be exempt: %v", err)
	}
}
