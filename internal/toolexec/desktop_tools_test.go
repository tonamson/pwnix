package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/sandbox"
)

type fakeDesktopCapabilitySource struct {
	mu   sync.Mutex
	caps map[platform.CapabilityName]platform.Capability
	err  error
}

func (f *fakeDesktopCapabilitySource) Capability(_ context.Context, name platform.CapabilityName) (platform.Capability, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return platform.Capability{}, false, f.err
	}
	row, ok := f.caps[name]
	return row, ok, nil
}

func desktopAvailableCapability(name platform.CapabilityName) platform.Capability {
	return platform.Capability{
		Name:       name,
		Status:     platform.CapabilityAvailable,
		VerifiedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		ProbeHash:  "sha256:" + strings.Repeat("a", 64),
	}
}

type fakeDesktopLabVerifier struct {
	mu    sync.Mutex
	calls []DesktopLabNamespaceRequest
	err   error
}

func (f *fakeDesktopLabVerifier) VerifyDesktopLabNamespace(_ context.Context, req DesktopLabNamespaceRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, req)
	return f.err
}

func (f *fakeDesktopLabVerifier) recorded() []DesktopLabNamespaceRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]DesktopLabNamespaceRequest, len(f.calls))
	copy(out, f.calls)
	return out
}

func TestDesktopOfflineManifestsStageRawArtifactsEndToEnd(t *testing.T) {
	cases := []struct {
		toolName     string
		raw          []byte
		expectedPath string
		image        string
		stdout       string
		parser       string
		argv         []string
	}{
		{
			toolName:     "electron_asar_inspect",
			raw:          []byte("pwnix-raw-asar-fixture-not-a-zip-archive\n"),
			expectedPath: "/work/input/artifact.asar",
			image:        "pwnix-desktop-tools:local",
			stdout:       `{"files":["app/main.js","package.json"],"main":"app/main.js","preload":"app/preload.js","executed":false}`,
			parser:       "desktop-asar-json",
			argv:         []string{"/usr/local/bin/asar", "list", "/work/input/artifact.asar"},
		},
		{
			toolName:     "desktop_native_analyze",
			raw:          []byte("\x7fELFpwnix-raw-native-fixture-not-a-zip"),
			expectedPath: "/work/input/artifact.bin",
			image:        "pwnix-tools-rea:local",
			stdout:       `{"provider":"rea","format":"ELF64","architecture":"x86-64","facts":["format: ELF64"],"evidence_ids":["ev-1"],"limitations":["bounded"]}`,
			parser:       "desktop-native-json",
			argv:         []string{"/usr/local/bin/rea", "inspect-artifact", "/work/input/artifact.bin", "--detail", "complete", "--no-retain", "--json"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.toolName, func(t *testing.T) {
			h := newHarness(t)
			h.ex.CapabilitySource = &fakeDesktopCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
				platform.CapREAProvider: desktopAvailableCapability(platform.CapREAProvider),
			}}
			art, err := h.art.Put(h.ctx, testRunID, "agent:raw-desktop", domain.ArtifactUntrusted, "application/octet-stream", tc.raw)
			require.NoError(t, err)

			req := h.scanRequest("", tc.toolName, art.ID, nil)
			are := h.requireApproval(req)
			h.approve(are.ApprovalID)
			h.sb.setRunResult(sandbox.ToolRunResult{ContainerID: "cid-desktop", ExitCode: 0, Stdout: []byte(tc.stdout)})
			req.ApprovalID = are.ApprovalID
			res, err := h.ex.Execute(h.ctx, req)
			require.NoError(t, err)
			require.Equal(t, domain.InvocationDone, res.Invocation.Status)
			require.Contains(t, res.Output, `"parser":"`+tc.parser+`"`)

			specs := h.sb.getRunSpecs()
			require.Len(t, specs, 1)
			spec := specs[0]
			require.Equal(t, tc.image, spec.Image)
			require.True(t, spec.Offline)
			require.Empty(t, spec.ProxyURL)
			require.Equal(t, tc.argv, spec.Cmd)
			require.Equal(t, map[string][]byte{tc.expectedPath: tc.raw}, spec.ReadOnlyFiles)
			require.Nil(t, spec.Files)
			require.Nil(t, spec.CredentialFiles)
		})
	}

	t.Run("missing artifact fails closed through executor", func(t *testing.T) {
		h := newHarness(t)
		h.ex.CapabilitySource = &fakeDesktopCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
			platform.CapREAProvider: desktopAvailableCapability(platform.CapREAProvider),
		}}
		req := h.scanRequest("", "electron_asar_inspect", "missing-artifact", nil)
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.Contains(t, err.Error(), "load raw input artifact")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("empty artifact fails closed through executor", func(t *testing.T) {
		h := newHarness(t)
		h.ex.CapabilitySource = &fakeDesktopCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
			platform.CapREAProvider: desktopAvailableCapability(platform.CapREAProvider),
		}}
		art, err := h.art.Put(h.ctx, testRunID, "agent:raw-desktop", domain.ArtifactUntrusted, "application/octet-stream", nil)
		require.NoError(t, err)
		req := h.scanRequest("", "desktop_native_analyze", art.ID, nil)
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.Contains(t, err.Error(), "is empty")
		require.Equal(t, domain.InvocationFailed, res.Invocation.Status)
		require.Empty(t, h.sb.getRunSpecs())
	})

	t.Run("missing artifact and invalid destinations fail closed", func(t *testing.T) {
		h := newHarness(t)
		h.ex.CapabilitySource = &fakeDesktopCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
			platform.CapREAProvider: desktopAvailableCapability(platform.CapREAProvider),
		}}
		_, err := h.ex.prepareRawInput(h.ctx, map[string]any{"input_artifact_id": "missing-artifact"}, "/work/input/artifact.asar")
		require.Error(t, err)
		require.Contains(t, err.Error(), "load raw input artifact")

		for _, invalid := range []string{
			"",
			"/work/input/../etc/passwd",
			"/etc/passwd",
			"/work/input/sub/artifact.asar",
			"/work/input/bad name",
			"/work/input/artifact.asar\x00",
		} {
			_, err := validateRawInputDestination(invalid)
			require.Error(t, err, invalid)
		}
		valid, err := validateRawInputDestination("/work/input/artifact.asar")
		require.NoError(t, err)
		require.Equal(t, "/work/input/artifact.asar", valid)
	})
}

func TestDesktopManifestCapabilityPreflight(t *testing.T) {
	skipEvents := func(t *testing.T, h *harness) []domain.Event {
		t.Helper()
		events, err := h.records.ListEventsByKindAndActor(h.ctx, DesktopCapabilitySkipEventKind, testEngagementID)
		require.NoError(t, err)
		return events
	}
	requireNoWork := func(t *testing.T, h *harness) {
		t.Helper()
		require.Empty(t, h.sb.getRunSpecs(), "no sandbox run may happen on capability denial")
		approvals, err := h.records.ListApprovalsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, approvals, "no approval may be created on capability denial")
		invs, err := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
		require.NoError(t, err)
		require.Empty(t, invs, "no invocation may be created on capability denial")
	}

	t.Run("asar missing capability row rejects before approval", func(t *testing.T) {
		h := newHarness(t)
		h.ex.CapabilitySource = &fakeDesktopCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{}}
		req := h.scanRequest("", "electron_asar_inspect", "artifact-1", nil)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.Equal(t, platform.CodeREAProviderUnavailable, platform.Code(err), err)
		requireNoWork(t, h)
		events := skipEvents(t, h)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, `"tool":"electron_asar_inspect"`)
		require.Contains(t, events[0].PayloadJSON, `"capability":"rea_provider"`)
	})

	t.Run("skipped persisted capability returns capability_skip", func(t *testing.T) {
		h := newHarness(t)
		h.ex.CapabilitySource = &fakeDesktopCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
			platform.CapREAProvider: {
				Name:   platform.CapREAProvider,
				Status: platform.CapabilitySkipped,
				Reason: "REA image is not verified on this host",
			},
		}}
		req := h.scanRequest("", "electron_asar_inspect", "artifact-1", nil)
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
		requireNoWork(t, h)
		events := skipEvents(t, h)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, `"code":"capability_skip"`)
		require.Contains(t, events[0].PayloadJSON, `REA image is not verified on this host`)
	})

	t.Run("cdp probe requires lab namespace hook", func(t *testing.T) {
		h := newHarness(t)
		h.ex.CapabilitySource = &fakeDesktopCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
			platform.CapDesktopLab: desktopAvailableCapability(platform.CapDesktopLab),
		}}
		req := ExecuteRequest{
			Engagement: h.engagement, Policy: h.policy,
			ScopeRules: h.scopeRules, RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: testRunID, NodeID: testNodeID, ToolName: "electron_cdp_probe",
			Args: json.RawMessage(`{"endpoint":"http://127.0.0.1:9222"}`),
		}
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
		requireNoWork(t, h)
		events := skipEvents(t, h)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, `"hook":"desktop_lab_namespace"`)
		require.Contains(t, events[0].PayloadJSON, `"capability":"desktop_lab"`)
	})

	t.Run("cdp probe lab hook failure fails closed", func(t *testing.T) {
		h := newHarness(t)
		h.ex.CapabilitySource = &fakeDesktopCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
			platform.CapDesktopLab: desktopAvailableCapability(platform.CapDesktopLab),
		}}
		h.ex.DesktopLab = &fakeDesktopLabVerifier{err: errors.New("namespace unreachable")}
		req := ExecuteRequest{
			Engagement: h.engagement, Policy: h.policy,
			ScopeRules: h.scopeRules, RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: testRunID, NodeID: testNodeID, ToolName: "electron_cdp_probe",
			Args: json.RawMessage(`{"endpoint":"http://127.0.0.1:9222"}`),
		}
		_, err := h.ex.Execute(h.ctx, req)
		require.Error(t, err)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
		require.Contains(t, err.Error(), "namespace unreachable")
		requireNoWork(t, h)
		require.Len(t, skipEvents(t, h), 1)
	})

	t.Run("cdp probe allowed with capability and lab hook", func(t *testing.T) {
		h := newHarness(t)
		h.ex.CapabilitySource = &fakeDesktopCapabilitySource{caps: map[platform.CapabilityName]platform.Capability{
			platform.CapDesktopLab: desktopAvailableCapability(platform.CapDesktopLab),
		}}
		lab := &fakeDesktopLabVerifier{}
		h.ex.DesktopLab = lab
		req := ExecuteRequest{
			Engagement: h.engagement, Policy: h.policy,
			ScopeRules: h.scopeRules, RateRules: h.rateRules, RateSettings: h.rateSettings,
			RunID: testRunID, NodeID: testNodeID, ToolName: "electron_cdp_probe",
			Args: json.RawMessage(`{"endpoint":"http://127.0.0.1:9222","target_id":"target-1"}`),
		}
		are := h.requireApproval(req)
		h.approve(are.ApprovalID)
		h.sb.setRunResult(sandbox.ToolRunResult{
			ContainerID: "cid-cdp", ExitCode: 0,
			Stdout: []byte(`[{"id":"target-1","type":"page","title":"lab","url":"http://127.0.0.1:3000/"}]`),
		})
		req.ApprovalID = are.ApprovalID
		res, err := h.ex.Execute(h.ctx, req)
		require.NoError(t, err)
		require.Equal(t, domain.InvocationDone, res.Invocation.Status)
		require.Contains(t, res.Output, `"parser":"desktop-cdp-json"`)
		specs := h.sb.getRunSpecs()
		require.Len(t, specs, 1)
		require.Equal(t, "rt-eng-"+testEngagementID, specs[0].NetworkName)
		calls := lab.recorded()
		require.NotEmpty(t, calls)
		require.Equal(t, "http://127.0.0.1:9222", calls[len(calls)-1].Endpoint)
		require.Equal(t, "target-1", calls[len(calls)-1].TargetID)
		require.Empty(t, skipEvents(t, h))
	})
}
