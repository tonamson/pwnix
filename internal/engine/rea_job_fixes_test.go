package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/reaadapter"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type reaJobTestExecutor struct {
	mu         sync.Mutex
	analyzeRaw []byte
	versionRaw []byte
	doctorRaw  []byte
	calls      [][]string
}

func (f *reaJobTestExecutor) Run(_ context.Context, argv []string, _ []byte) ([]byte, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string(nil), argv...))
	f.mu.Unlock()
	if len(argv) == 0 {
		return nil, nil, fmt.Errorf("empty argv")
	}
	joined := strings.Join(argv, " ")
	switch {
	case strings.Contains(joined, "--version"):
		if f.versionRaw != nil {
			return append([]byte(nil), f.versionRaw...), nil, nil
		}
		return []byte(`{"name":"rea-agents","version":"7.1.0","runtime":{"id":"node","version":"24.22.1"},"supported_runtime":{"range":"^22.23.4 || ^24.22.1 || >=26.12.1","satisfied":true}}`), nil, nil
	case len(argv) > 1 && argv[1] == "doctor":
		if f.doctorRaw != nil {
			return append([]byte(nil), f.doctorRaw...), nil, nil
		}
		return []byte(`{"healthy":true,"providerInspections":[{"id":"rea","configured":true,"available":true,"providerVersion":"7.1.0","checks":[]}],"checks":[]}`), nil, nil
	default:
		if f.analyzeRaw != nil {
			return append([]byte(nil), f.analyzeRaw...), nil, nil
		}
		return []byte(`{"facts":[{"id":"f-1","kind":"permission","summary":"uses INTERNET","evidence_id":"ev-1"}],"evidence_ids":["ev-1"],"limitations":["summary detail"]}`), nil, nil
	}
}

func (f *reaJobTestExecutor) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestREAAnalysisRealAdapterCapturesRawFromSideChannel(t *testing.T) {
	pemRaw := "-----BEGIN PRIVATE KEY-----\nMIIErealAdapterPrivateSentinel\n-----END PRIVATE KEY-----\n"
	bearerRaw := "Bearer real-adapter-bearer-sentinel-123456"
	opaqueCred := "opaque-credential-sentinel-654321"
	authRaw := "Basic opaque-auth-sentinel-value"
	passcodeRaw := "opaque-passcode-sentinel"
	masterRaw := "opaque-masterkey-sentinel"
	materialRaw := "opaque-keymaterial-sentinel"
	rawJSON := fmt.Sprintf(`{
		"authorization": %q,
		"passcode": %q,
		"masterkey": %q,
		"keymaterial": %q,
		"facts": [
			{"id":"f-1","kind":"private_key","summary":"embedded private key","value":%q,"evidence_id":"rea-1"},
			{"id":"f-2","kind":"auth_token","summary":"session token","value":%q,"evidence_id":"rea-2"},
			{"id":"f-3","kind":"credential","summary":"opaque credential","value":%q,"evidence_id":"rea-3"}
		],
		"evidence_ids": ["rea-1","rea-2","rea-3"],
		"limitations": ["summary detail"]
	}`, authRaw, passcodeRaw, masterRaw, materialRaw, pemRaw, bearerRaw, opaqueCred)
	exec := &reaJobTestExecutor{analyzeRaw: []byte(rawJSON)}
	analyzer := reaadapter.NewCLI(exec)
	env := newREAJobTestEnvWithOptions(t, reaadapter.Result{}, reaJobTestOptions{analyzer: analyzer})
	require.NoError(t, env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
		EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
		ArtifactID: env.app.ID, TargetKind: "mobile_android",
	}))
	an, err := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
	require.NoError(t, err)
	require.Equal(t, domain.REAAnalysisCompleted, an.Status)
	require.NotEmpty(t, an.EvidenceIDs)

	evs, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, evs, 7)
	rawValues := map[string]bool{}
	for _, ev := range evs {
		rc, _, openErr := env.ev.OpenRaw(env.ctx, ev.ID, "verifier-1")
		require.NoError(t, openErr)
		var buf bytes.Buffer
		_, readErr := buf.ReadFrom(rc)
		require.NoError(t, rc.Close())
		require.NoError(t, readErr)
		rawValues[buf.String()] = true
	}
	for _, want := range []string{pemRaw, bearerRaw, opaqueCred, authRaw, passcodeRaw, masterRaw, materialRaw} {
		require.True(t, rawValues[want], "missing raw captured value %q", want)
	}

	// Model-facing summary artifact, coverage JSON and events must never
	// contain any of the raw proof values.
	var artifactBytes []byte
	if an.EvidenceArtifactID != "" {
		artifactBytes = mustReadREAJobArtifact(t, env, an.EvidenceArtifactID)
	}
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	var allEvents strings.Builder
	for i := range events {
		allEvents.WriteString(events[i].PayloadJSON)
		allEvents.WriteByte('\n')
	}
	for _, secret := range []string{
		"MIIErealAdapterPrivateSentinel", "real-adapter-bearer-sentinel", "opaque-credential-sentinel",
		"opaque-auth-sentinel", "opaque-passcode-sentinel", "opaque-masterkey-sentinel", "opaque-keymaterial-sentinel",
	} {
		require.NotContains(t, string(artifactBytes), secret)
		require.NotContains(t, an.CoverageJSON, secret)
		require.NotContains(t, strings.Join(an.Limitations, " "), secret)
		require.NotContains(t, allEvents.String(), secret)
	}
	require.Contains(t, string(artifactBytes), "[REDACTED]")
}

func TestREAAnalysisBindingFailClosed(t *testing.T) {
	rawResult := func() reaadapter.Result {
		return reaadapter.Result{Facts: []reaadapter.Fact{{
			ID: "f-key", Kind: "private_key", Summary: "key",
			Value: "-----BEGIN PRIVATE KEY-----\nMIIEbindFail\n-----END PRIVATE KEY-----\n", EvidenceID: "rea-key",
		}}}
	}
	runPayload := func(env *reaJobTestEnv) error {
		return env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
	}
	cases := []struct {
		name        string
		requestJSON string
		mutate      func(t *testing.T, env *reaJobTestEnv)
	}{
		{name: "missing approval", requestJSON: `{"scope_ref":"brief-1"}`},
		{name: "missing scope", requestJSON: `{"approval_id":"apr-1"}`},
		{name: "malformed approval whitespace", requestJSON: `{"scope_ref":"brief-1","approval_id":" apr-1 "}`},
		{name: "malformed approval wildcard", requestJSON: `{"scope_ref":"brief-1","approval_id":"*"}`},
		{name: "malformed scope wildcard", requestJSON: `{"scope_ref":"brief-*","approval_id":"apr-1"}`},
		{name: "unknown scope", requestJSON: `{"scope_ref":"brief-missing","approval_id":"apr-1"}`},
		{name: "unknown approval", requestJSON: `{"scope_ref":"brief-1","approval_id":"apr-missing"}`},
		{name: "wrong approval kind", requestJSON: `{"scope_ref":"brief-1","approval_id":"apr-1"}`, mutate: func(t *testing.T, env *reaJobTestEnv) {
			_, err := env.st.DB().ExecContext(env.ctx, `UPDATE approvals SET approval_kind='cloud_action' WHERE id='apr-1'`)
			require.NoError(t, err)
		}},
		{name: "approval wrong artifact", requestJSON: `{"scope_ref":"brief-1","approval_id":"apr-1"}`, mutate: func(t *testing.T, env *reaJobTestEnv) {
			proposal, err := json.Marshal(map[string]any{
				"tool": reaToolAnalyzeArtifact, "approval_class": "rea_static", "artifact_id": "other-artifact", "scope_ref": "brief-1",
			})
			require.NoError(t, err)
			_, err = env.st.DB().ExecContext(env.ctx, `UPDATE approvals SET proposed_action_json=? WHERE id='apr-1'`, string(proposal))
			require.NoError(t, err)
		}},
		{name: "approval denied", requestJSON: `{"scope_ref":"brief-1","approval_id":"apr-1"}`, mutate: func(t *testing.T, env *reaJobTestEnv) {
			_, err := env.st.DB().ExecContext(env.ctx, `UPDATE approvals SET status='denied' WHERE id='apr-1'`)
			require.NoError(t, err)
		}},
		{name: "cross engagement run", requestJSON: `{"scope_ref":"brief-1","approval_id":"apr-1","run_id":"run-other"}`, mutate: func(t *testing.T, env *reaJobTestEnv) {
			now := env.now
			require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
				ID: "eng-2", Name: "other", Status: domain.EngagementActive,
				ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
			}))
			require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
				ID: "run-other", EngagementID: "eng-2", Goal: "other run", Origin: domain.OriginAPI,
				Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
			}))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newREAJobTestEnvWithOptions(t, rawResult(), reaJobTestOptions{requestJSON: tc.requestJSON})
			if tc.mutate != nil {
				tc.mutate(t, env)
			}
			err := runPayload(env)
			require.Error(t, err)
			require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
			an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
			require.NoError(t, getErr)
			require.Equal(t, domain.REAAnalysisFailed, an.Status)
			require.Equal(t, platform.CodeTargetEvidenceScopeDenied, an.ErrorCode)
			require.Equal(t, "{}", an.CoverageJSON)
			require.Empty(t, an.EvidenceIDs)
			require.Empty(t, an.EvidenceArtifactID)
			evs, listErr := env.st.ListTargetEvidence(env.ctx, "eng-1")
			require.NoError(t, listErr)
			require.Empty(t, evs)
			items, listErr := env.st.ListCampaignCoverageItems(env.ctx, "eng-1")
			require.NoError(t, listErr)
			require.Empty(t, items)
		})
	}

	t.Run("valid same-engagement run", func(t *testing.T) {
		env := newREAJobTestEnvWithOptions(t, rawResult(), reaJobTestOptions{
			requestJSON: `{"scope_ref":"brief-1","approval_id":"apr-1","run_id":"run-ok"}`,
		})
		now := env.now
		require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
			ID: "run-ok", EngagementID: "eng-1", Goal: "rea run", Origin: domain.OriginAPI,
			Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
		}))
		require.NoError(t, runPayload(env))
		an, err := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, err)
		require.Equal(t, domain.REAAnalysisCompleted, an.Status)
		evs, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
		require.NoError(t, err)
		require.Len(t, evs, 1)
		require.Equal(t, "run-ok", evs[0].RunID)
	})
}

func TestREAAnalysisSensitiveKeySummaryRedaction(t *testing.T) {
	sentinels := map[string]string{
		"auth":      "Basic opaqueAuthorizationSentinel",
		"passcode":  "opaquePasscodeSentinel",
		"master":    "opaqueMasterKeySentinel",
		"material":  "opaqueKeyMaterialSentinel",
		"cred":      "opaqueCredentialSentinel",
		"customKey": "opaqueCustomTokenSentinel",
	}
	evidenceJSON := fmt.Sprintf(`{
		"authorization": %q,
		"passcode": %q,
		"masterkey": %q,
		"keymaterial": %q,
		"customToken": %q,
		"facts": [{"id":"f-1","kind":"credential","summary":"credential value","value":%q,"evidence_id":"rea-1"}],
		"limitations": ["authorization: Basic opaqueAuthorizationSentinel"]
	}`,
		sentinels["auth"], sentinels["passcode"], sentinels["master"], sentinels["material"],
		sentinels["customKey"], sentinels["cred"])
	env := newREAJobTestEnv(t, reaadapter.Result{EvidenceJSON: []byte(evidenceJSON)})
	require.NoError(t, env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
		EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
		ArtifactID: env.app.ID, TargetKind: "mobile_android",
	}))
	an, err := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
	require.NoError(t, err)
	require.Equal(t, domain.REAAnalysisCompleted, an.Status)
	require.NotEmpty(t, an.EvidenceArtifactID)
	artifact := string(mustReadREAJobArtifact(t, env, an.EvidenceArtifactID))
	require.Contains(t, artifact, "[REDACTED]")
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	var eventsText strings.Builder
	for i := range events {
		eventsText.WriteString(events[i].PayloadJSON)
		eventsText.WriteByte('\n')
	}
	for _, raw := range sentinels {
		require.NotContains(t, artifact, raw)
		require.NotContains(t, an.CoverageJSON, raw)
		require.NotContains(t, strings.Join(an.Limitations, " "), raw)
		require.NotContains(t, eventsText.String(), raw)
	}
	// Sensitive-key raw values are captured encrypted into evidence.
	evs, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(evs), 4)
}

func TestREAAnalysisSuffixedSensitiveKeysCapturedAndRedacted(t *testing.T) {
	sentinels := []string{
		"opaqueUserSigningKeySentinel",
		"opaqueUserRecoveryPhraseSentinel",
		"opaqueUserKeystoreSentinel",
		"opaqueUserPasscodeSentinel",
		"opaqueUserMasterKeySentinel",
		"opaqueUserKeyMaterialSentinel",
	}
	rawJSON := fmt.Sprintf(`{
		"userSigningKey": %q,
		"userRecoveryPhrase": %q,
		"userKeystore": %q,
		"userPasscode": %q,
		"userMasterKey": %q,
		"userKeyMaterial": %q,
		"facts": [{"id":"f-1","kind":"permission","summary":"uses INTERNET","evidence_id":"rea-1"}],
		"evidence_ids": ["rea-1"]
	}`, sentinels[0], sentinels[1], sentinels[2], sentinels[3], sentinels[4], sentinels[5])
	exec := &reaJobTestExecutor{analyzeRaw: []byte(rawJSON)}
	env := newREAJobTestEnvWithOptions(t, reaadapter.Result{}, reaJobTestOptions{analyzer: reaadapter.NewCLI(exec)})
	require.NoError(t, env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
		EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
		ArtifactID: env.app.ID, TargetKind: "mobile_android",
	}))
	an, err := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
	require.NoError(t, err)
	require.Equal(t, domain.REAAnalysisCompleted, an.Status)
	evs, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, evs, len(sentinels))
	rawValues := map[string]bool{}
	for _, ev := range evs {
		rc, _, openErr := env.ev.OpenRaw(env.ctx, ev.ID, "verifier-1")
		require.NoError(t, openErr)
		var buf bytes.Buffer
		_, readErr := buf.ReadFrom(rc)
		require.NoError(t, rc.Close())
		require.NoError(t, readErr)
		rawValues[buf.String()] = true
	}
	for _, secret := range sentinels {
		require.True(t, rawValues[secret], "missing suffixed raw proof %q", secret)
	}
	artifact := string(mustReadREAJobArtifact(t, env, an.EvidenceArtifactID))
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Limit: 1000})
	require.NoError(t, err)
	var eventsText strings.Builder
	for i := range events {
		eventsText.WriteString(events[i].PayloadJSON)
		eventsText.WriteByte('\n')
	}
	for _, secret := range sentinels {
		require.NotContains(t, artifact, secret)
		require.NotContains(t, an.CoverageJSON, secret)
		require.NotContains(t, strings.Join(an.Limitations, " "), secret)
		require.NotContains(t, eventsText.String(), secret)
	}
}

func TestREAAnalysisEvidenceIDsPrioritizeCaptured(t *testing.T) {
	resultIDs := make([]string, 0, 300)
	for i := 0; i < 300; i++ {
		resultIDs = append(resultIDs, fmt.Sprintf("rea-result-evidence-%03d", i))
	}
	result := reaadapter.Result{
		Facts: []reaadapter.Fact{{
			ID: "f-flag", Kind: "flag", Summary: "flag",
			Value: "flag{priority_capture_sentinel}", EvidenceID: "rea-flag",
		}},
		EvidenceIDs: resultIDs,
	}
	env := newREAJobTestEnv(t, result)
	require.NoError(t, env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
		EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
		ArtifactID: env.app.ID, TargetKind: "mobile_android",
	}))
	an, err := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
	require.NoError(t, err)
	require.Equal(t, domain.REAAnalysisCompleted, an.Status)
	require.Len(t, an.EvidenceIDs, 256)
	evs, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Equal(t, evs[0].ID, an.EvidenceIDs[0], "captured evidence IDs must be prioritized before truncated adapter IDs")
	require.Contains(t, an.EvidenceIDs, evs[0].ID)
	require.Contains(t, strings.Join(an.Limitations, " "), "evidence IDs truncated to 256 entries")
	seen := map[string]bool{}
	for _, id := range an.EvidenceIDs {
		require.False(t, seen[id], "duplicate evidence id %s", id)
		seen[id] = true
	}
}

func TestREAAnalysisCandidateDedupeBoundsAndShapeKind(t *testing.T) {
	repeatedFacts := make([]reaadapter.Fact, 300)
	for i := range repeatedFacts {
		repeatedFacts[i] = reaadapter.Fact{ID: fmt.Sprintf("f-%d", i), Kind: "token", Value: "same-opaque-token-sentinel"}
	}
	candidates, err := extractREAProofCandidates(reaadapter.Result{Facts: repeatedFacts}, nil)
	require.NoError(t, err)
	require.Len(t, candidates, 1)

	distinctFacts := make([]reaadapter.Fact, 0, 257)
	for i := 0; i < 257; i++ {
		distinctFacts = append(distinctFacts, reaadapter.Fact{
			ID: fmt.Sprintf("d-%d", i), Kind: "auth_token",
			Value: fmt.Sprintf("opaque-distinct-token-%03d", i),
		})
	}
	_, err = extractREAProofCandidates(reaadapter.Result{Facts: distinctFacts}, nil)
	require.Error(t, err)
	require.Equal(t, platform.CodeREAEvidenceTooLarge, platform.Code(err))

	pemSummary := "-----BEGIN PRIVATE KEY-----\nMIIEshapeKindSentinel\n-----END PRIVATE KEY-----"
	shapeCandidates, err := extractREAProofCandidates(reaadapter.Result{Facts: []reaadapter.Fact{{
		ID: "shape-1", Kind: "permission", Summary: pemSummary,
	}}}, nil)
	require.NoError(t, err)
	require.Len(t, shapeCandidates, 1)
	require.Equal(t, domain.EvidenceKindPrivateKey, shapeCandidates[0].Kind)
	require.Equal(t, pemSummary, string(shapeCandidates[0].Raw))
}

func TestREAToolsRegisteredCallableAndDenyFiltered(t *testing.T) {
	env := newREAJobTestEnv(t, reaadapter.Result{})
	for _, name := range []string{
		reaToolAnalyzeArtifact, reaToolQueryEvidence, reaToolCapabilityStatus,
		reaToolCoverageImport, reaToolEvidenceImport,
	} {
		spec, ok := LookupInternalTool(name)
		require.True(t, ok, "missing registered internal tool %s", name)
		require.Equal(t, name, spec.Name)
		require.NotEmpty(t, spec.Roles)
		require.NotEmpty(t, spec.Schema)
		require.NotNil(t, spec.PolicyMeta)
		require.NotNil(t, spec.Validate)
		require.NotNil(t, spec.Sanitize)
		require.NotNil(t, spec.Execute)
		meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
		require.NoError(t, err)
		require.True(t, policy.ValidApprovalClass(meta.ApprovalClass))
		_, err = spec.Validate(json.RawMessage(`{"unknown_field":true}`))
		require.Error(t, err)
	}
	meta, ok := LookupInternalTool(reaToolAnalyzeArtifact)
	require.True(t, ok)
	pm, err := meta.PolicyMeta(json.RawMessage(`{}`))
	require.NoError(t, err)
	require.True(t, pm.RequiresApproval)
	require.Equal(t, "rea_static", pm.ApprovalClass)
	require.Equal(t, "offline", pm.NetworkMode)

	// Model-visible specs are deny-filtered for rea_analyst.
	visible := map[string]bool{}
	for _, spec := range toolSpecsForRole(agents.RoleREAAnalyst) {
		visible[spec.Name] = true
	}
	for _, allowed := range []string{
		reaToolAnalyzeArtifact, reaToolQueryEvidence, reaToolCapabilityStatus,
		reaToolCoverageImport, reaToolEvidenceImport,
	} {
		require.True(t, visible[allowed], "rea_analyst should see %s", allowed)
	}
	for _, denied := range []string{
		"adb_action", "frida_action", "platform_evidence_capture", "evidence_capture",
		"poc_runner", "http_fetch", "exploit", "shell", "metasploit_run",
	} {
		require.False(t, visible[denied], "rea_analyst must not see denied tool %s", denied)
		require.True(t, reaAnalystToolDenied(denied), denied)
	}

	// Read-only tools execute through the registered internal tool handlers.
	ctx := withInternalToolExecutors(env.ctx, env.eng)
	capSpec, _ := LookupInternalTool(reaToolCapabilityStatus)
	res, err := capSpec.Execute(ctx, InternalToolRequest{
		EngagementID: "eng-1", ToolName: reaToolCapabilityStatus, CanonicalArgs: `{}`,
	})
	require.NoError(t, err)
	require.Contains(t, res.Output, "capabilities")

	querySpec, _ := LookupInternalTool(reaToolQueryEvidence)
	res, err = querySpec.Execute(ctx, InternalToolRequest{
		EngagementID: "eng-1", ToolName: reaToolQueryEvidence,
		CanonicalArgs: fmt.Sprintf(`{"analysis_id":%q}`, env.analysis.ID),
	})
	require.NoError(t, err)
	require.Contains(t, res.Output, env.analysis.ID)
	require.NotContains(t, res.Output, "BEGIN PRIVATE KEY")

	// rea_analyze_artifact goes through policy/approval and enqueues an
	// analysis job when approved.
	env.eng.WorkerRoleContexts = fakeWorkerRoleContextProvider{ctx: WorkerRoleContext{HasREAProvider: true}}
	now := env.now
	run := &domain.Run{
		ID: "run-rea-tool", EngagementID: "eng-1", Goal: "rea tool approval",
		Origin: domain.OriginAPI, Status: domain.RunRunning,
		ModelRoutingJSON: "{}", CreatedAt: now, StartedAt: now,
	}
	require.NoError(t, env.st.CreateRun(env.ctx, *run))
	node := &domain.Node{
		ID: "node-rea-tool", RunID: run.ID, Type: domain.NodeAgent,
		AgentRole: agents.RoleREAAnalyst, Status: domain.NodeRunning,
		Title: "rea tool node", InputJSON: "{}", OutputJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, env.st.CreateNode(env.ctx, *node))
	call := providers.ToolCall{
		ID: "call-rea-analyze", Name: reaToolAnalyzeArtifact,
		Arguments: fmt.Sprintf(`{"artifact_id":%q,"scope_ref":"brief-1"}`, env.app.ID),
	}
	outcome, err := env.eng.executeToolCall(env.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	require.NotEmpty(t, outcome.ApprovalID)
	require.NoError(t, env.st.DecideApproval(env.ctx, outcome.ApprovalID, domain.ApprovalApproved, "approved", now))
	outcome, err = env.eng.executeApprovedToolCall(env.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Contains(t, outcome.Output, "analysis_id")
	require.Contains(t, outcome.Output, "job_id")
}

func TestREAAnalyzeArtifactToolRequiresScopeAndApprovedBinding(t *testing.T) {
	env := newREAJobTestEnv(t, reaadapter.Result{})
	spec, ok := LookupInternalTool(reaToolAnalyzeArtifact)
	require.True(t, ok)
	_, err := spec.Validate(json.RawMessage(fmt.Sprintf(`{"artifact_id":%q}`, env.app.ID)))
	require.Error(t, err, "scope_ref must be required in schema validation")
	canonical, err := spec.Validate(json.RawMessage(fmt.Sprintf(`{"artifact_id":%q,"scope_ref":"brief-1"}`, env.app.ID)))
	require.NoError(t, err)

	ctx := withInternalToolExecutors(env.ctx, env.eng)
	_, err = spec.Execute(ctx, InternalToolRequest{
		EngagementID: "eng-1", ToolName: reaToolAnalyzeArtifact,
		CanonicalArgs: string(canonical),
	})
	require.Error(t, err)
	require.Equal(t, platform.CodeApprovalRequired, platform.Code(err))

	_, err = spec.Execute(ctx, InternalToolRequest{
		EngagementID: "eng-1", ToolName: reaToolAnalyzeArtifact,
		CanonicalArgs: string(canonical), ApprovalID: "apr-missing",
	})
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
}

func TestREAEvidenceImportOwnershipAndPersistence(t *testing.T) {
	result := reaadapter.Result{Facts: []reaadapter.Fact{{
		ID: "f-flag", Kind: "flag", Summary: "flag",
		Value: "flag{evidence_import_owned}", EvidenceID: "rea-flag",
	}}}
	env := newREAJobTestEnv(t, result)
	require.NoError(t, env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
		EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
		ArtifactID: env.app.ID, TargetKind: "mobile_android",
	}))
	evs, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, evs, 1)
	ev := evs[0]

	// Cross-engagement local evidence row must be rejected.
	now := env.now
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: "eng-2", Name: "other evidence engagement", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	crossEv, err := env.ev.Capture(env.ctx, evidence.Capture{
		EngagementID: "eng-2", ScopeRef: "scope-2", ApprovalID: "apr-2",
		CaptureSource: "rea_static", Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Raw: []byte("flag{cross_engagement}"),
	})
	require.NoError(t, err)

	analysis := domain.REAAnalysis{
		ID: "an-import", EngagementID: "eng-1", ArtifactID: env.app.ID, ProviderID: env.provider.ID,
		TargetKind: env.app.TargetKind, Status: domain.REAAnalysisQueued,
		RequestJSON: "{}", CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, env.st.CreateREAAnalysis(env.ctx, analysis))

	ctx := withInternalToolExecutors(env.ctx, env.eng)
	spec, ok := LookupInternalTool(reaToolEvidenceImport)
	require.True(t, ok)
	callImport := func(evidenceIDs ...string) (string, error) {
		raw, marshalErr := json.Marshal(map[string]any{
			"analysis_id": "an-import", "evidence_ids": evidenceIDs,
		})
		require.NoError(t, marshalErr)
		res, execErr := spec.Execute(ctx, InternalToolRequest{
			EngagementID: "eng-1", ToolName: reaToolEvidenceImport, CanonicalArgs: string(raw),
		})
		return res.Output, execErr
	}

	_, err = callImport(crossEv.ID)
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
	got, err := env.st.GetREAAnalysis(env.ctx, "an-import")
	require.NoError(t, err)
	require.Empty(t, got.EvidenceIDs)

	_, err = callImport("ev_missing_unknown")
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceMissing, platform.Code(err))

	output, err := callImport(ev.ID)
	require.NoError(t, err)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(output), &parsed))
	require.Equal(t, "updated", parsed["status"])
	require.Equal(t, false, parsed["verified"])
	got, err = env.st.GetREAAnalysis(env.ctx, "an-import")
	require.NoError(t, err)
	require.Equal(t, []string{ev.ID}, got.EvidenceIDs)

	output, err = callImport(ev.ID)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(output), &parsed))
	require.Equal(t, "unchanged", parsed["status"])
	got, err = env.st.GetREAAnalysis(env.ctx, "an-import")
	require.NoError(t, err)
	require.Equal(t, []string{ev.ID}, got.EvidenceIDs)
}

func TestEffectiveRedactorIncludesVaultSecrets(t *testing.T) {
	env := newREAJobTestEnv(t, reaadapter.Result{})
	engineRed := vault.NewRedactor()
	engineRed.AddSecret("engine-secret-A")
	vaultRed := vault.NewRedactor()
	vaultRed.AddSecret("vault-secret-B")
	env.eng.Redactor = engineRed
	env.eng.Vault = &vault.Service{Redactor: vaultRed}
	eff := env.eng.effectiveRedactor()
	out := eff.RedactString("alpha engine-secret-A beta vault-secret-B gamma")
	require.NotContains(t, out, "engine-secret-A")
	require.NotContains(t, out, "vault-secret-B")
	require.Contains(t, out, "[REDACTED]")
	require.True(t, eff.ContainsExactSecret("engine-secret-A"))
	require.True(t, eff.ContainsExactSecret("vault-secret-B"))
	errorDetail := reaSafeErrorText(eff, "adapter error engine-secret-A vault-secret-B", 500)
	require.NotContains(t, errorDetail, "engine-secret-A")
	require.NotContains(t, errorDetail, "vault-secret-B")

	env.eng.Redactor = nil
	out = env.eng.effectiveRedactor().RedactString("vault-secret-B")
	require.NotContains(t, out, "vault-secret-B")
}

func TestREAAnalysisPartialFailureRollsBack(t *testing.T) {
	t.Run("capture failure rolls back earlier capture", func(t *testing.T) {
		first := "opaque-first-proof-sentinel"
		second := "opaque-second-proof-sentinel-longer-value"
		result := reaadapter.Result{Facts: []reaadapter.Fact{
			{ID: "f-1", Kind: "auth_token", Summary: "first", Value: first, EvidenceID: "rea-1"},
			{ID: "f-2", Kind: "auth_token", Summary: "second", Value: second, EvidenceID: "rea-2"},
		}}
		env := newREAJobTestEnv(t, result)
		env.ev.MaxItemBytes = int64(len(first)) + 1 // first fits, second fails closed
		err := env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeTargetEvidenceTooLarge, platform.Code(err))
		an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.REAAnalysisFailed, an.Status)
		require.Equal(t, platform.CodeTargetEvidenceTooLarge, an.ErrorCode)
		require.Equal(t, "{}", an.CoverageJSON)
		require.Empty(t, an.EvidenceIDs)
		require.Empty(t, an.EvidenceArtifactID)
		evs, listErr := env.st.ListTargetEvidence(env.ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, evs)
		items, listErr := env.st.ListCampaignCoverageItems(env.ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, items)
		require.Empty(t, evidenceFilesUnder(t, env.ev.Dir))
	})

	t.Run("coverage failure rolls back captures and summary artifact", func(t *testing.T) {
		result := reaadapter.Result{
			EvidenceJSON: []byte(`{"facts":[{"id":"f-1","kind":"auth_token","summary":"token","value":"opaque-coverage-rollback-token"}]}`),
			Facts: []reaadapter.Fact{{
				ID: "f-1", Kind: "auth_token", Summary: "token",
				Value: "opaque-coverage-rollback-token", EvidenceID: "rea-1",
			}},
		}
		env := newREAJobTestEnv(t, result)
		var artifactsBefore int
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM artifacts`).Scan(&artifactsBefore))
		env.eng.CoverageService = &campaign.CoverageService{
			Store: env.st, Now: func() time.Time { return env.now },
			NewID: func() string { return "" },
		}
		err := env.eng.handleREAAnalysis(env.ctx, REAAnalysisPayload{
			EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
			ArtifactID: env.app.ID, TargetKind: "mobile_android",
		})
		require.Error(t, err)
		an, getErr := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
		require.NoError(t, getErr)
		require.Equal(t, domain.REAAnalysisFailed, an.Status)
		require.Equal(t, "{}", an.CoverageJSON)
		require.Empty(t, an.EvidenceIDs)
		require.Empty(t, an.EvidenceArtifactID)
		evs, listErr := env.st.ListTargetEvidence(env.ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, evs)
		items, listErr := env.st.ListCampaignCoverageItems(env.ctx, "eng-1")
		require.NoError(t, listErr)
		require.Empty(t, items)
		var artifactsAfter int
		require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM artifacts`).Scan(&artifactsAfter))
		require.Equal(t, artifactsBefore, artifactsAfter, "summary artifact must be rolled back on failure")
		require.Empty(t, evidenceFilesUnder(t, env.ev.Dir))
	})
}

func TestREAAnalysisIdempotentRetry(t *testing.T) {
	result := reaadapter.Result{
		EvidenceJSON: []byte(`{"facts":[{"id":"f-1","kind":"flag","summary":"flag","value":"flag{idempotent_retry}"}]}`),
		Facts: []reaadapter.Fact{{
			ID: "f-1", Kind: "flag", Summary: "flag", Value: "flag{idempotent_retry}", EvidenceID: "rea-1",
		}},
	}
	env := newREAJobTestEnv(t, result)
	payload := REAAnalysisPayload{
		EngagementID: "eng-1", AnalysisID: env.analysis.ID, ProviderID: env.provider.ID,
		ArtifactID: env.app.ID, TargetKind: "mobile_android",
	}
	require.NoError(t, env.eng.handleREAAnalysis(env.ctx, payload))
	require.Len(t, env.adapter.snapshot(), 1)
	evs1, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, evs1, 1)
	items1, err := env.st.ListCampaignCoverageItems(env.ctx, "eng-1")
	require.NoError(t, err)
	require.NotEmpty(t, items1)
	var artifactCount1 int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM artifacts`).Scan(&artifactCount1))

	// Repeating the completed job is a no-op (no duplicate adapter call or rows).
	require.NoError(t, env.eng.handleREAAnalysis(env.ctx, payload))
	require.Len(t, env.adapter.snapshot(), 1)
	evs2, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, evs2, 1)
	items2, err := env.st.ListCampaignCoverageItems(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, items2, len(items1))
	var artifactCount2 int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM artifacts`).Scan(&artifactCount2))
	require.Equal(t, artifactCount1, artifactCount2)

	// Simulate a crash after the ready checkpoint was persisted while status is
	// still running: retry finalizes from checkpoint without rerunning adapter.
	an, err := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
	require.NoError(t, err)
	var coverage map[string]any
	require.NoError(t, json.Unmarshal([]byte(an.CoverageJSON), &coverage))
	cp := reaJobCheckpoint{
		Version:              1,
		Stage:                "ready",
		CapturedEvidenceIDs:  []string{evs1[0].ID},
		EvidenceArtifactID:   an.EvidenceArtifactID,
		FinalProviderID:      env.provider.ID,
		FinalEvidenceIDs:     append([]string(nil), an.EvidenceIDs...),
		FinalLimitations:     append([]string(nil), an.Limitations...),
		FinalCoverageJSON:    an.CoverageJSON,
		FinalFactCount:       int(coverage["fact_count"].(float64)),
		FinalHypothesisCount: len(items1),
		FinalCapturedCount:   1,
	}
	cpRaw, err := json.Marshal(map[string]any{"rea_job_checkpoint": cp})
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(env.ctx,
		`UPDATE rea_analyses SET status='running', coverage_json=?, completed_at='' WHERE id=?`,
		string(cpRaw), env.analysis.ID)
	require.NoError(t, err)
	require.NoError(t, env.eng.handleREAAnalysis(env.ctx, payload))
	require.Len(t, env.adapter.snapshot(), 1, "ready checkpoint resume must not rerun adapter")
	an2, err := env.st.GetREAAnalysis(env.ctx, env.analysis.ID)
	require.NoError(t, err)
	require.Equal(t, domain.REAAnalysisCompleted, an2.Status)
	require.Equal(t, an.EvidenceIDs, an2.EvidenceIDs)
	evs3, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, evs3, 1)

	// Simulate a crash with a stale capturing checkpoint: retry rolls back the
	// stale resources and reruns cleanly with no duplicate evidence/artifacts/
	// coverage rows.
	hypothesisIDs := make([]string, 0, len(items1))
	for _, item := range items1 {
		hypothesisIDs = append(hypothesisIDs, item.ID)
	}
	staleCP := reaJobCheckpoint{
		Version:             1,
		Stage:               "capturing",
		CapturedEvidenceIDs: []string{evs1[0].ID},
		EvidenceArtifactID:  an.EvidenceArtifactID,
		CoverageItemIDs:     hypothesisIDs,
	}
	staleRaw, err := json.Marshal(map[string]any{"rea_job_checkpoint": staleCP})
	require.NoError(t, err)
	_, err = env.st.DB().ExecContext(env.ctx,
		`UPDATE rea_analyses SET status='running', coverage_json=?, completed_at='', evidence_ids_json='[]', evidence_artifact_id='' WHERE id=?`,
		string(staleRaw), env.analysis.ID)
	require.NoError(t, err)
	require.NoError(t, env.eng.handleREAAnalysis(env.ctx, payload))
	require.Len(t, env.adapter.snapshot(), 2, "stale capturing checkpoint should rerun adapter")
	evs4, err := env.st.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, evs4, 1)
	items4, err := env.st.ListCampaignCoverageItems(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, items4, len(items1))
	var artifactCount4 int
	require.NoError(t, env.st.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM artifacts`).Scan(&artifactCount4))
	require.Equal(t, artifactCount1, artifactCount4)
}

func evidenceFilesUnder(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	return files
}
