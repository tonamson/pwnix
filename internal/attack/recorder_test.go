package attack

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/store"
	"rtresearch/internal/toolcatalog"
)

func attackTestStore(t *testing.T) (*store.Store, context.Context) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "attack.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "Lab", Client: "Acme", ContractRef: "C-1", AuthorizedBy: "tester",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-1", EngagementID: "eng-1", Goal: "test", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	return st, ctx
}

func TestInvocationMappingIDsAreVerified(t *testing.T) {
	ids := MappingTechniqueIDs()
	require.NotEmpty(t, ids)
	for _, id := range ids {
		tech, ok := playbooks.LookupTechnique(id)
		require.True(t, ok, "mapped ATT&CK ID %s must exist in the verified playbook map", id)
		require.NotEmpty(t, tech.Tactic)
		require.NotEmpty(t, tech.Name)
	}
	// No evil-winrm mapping and the core APT tools are represented.
	_, ok := invocationTechniques["evil_winrm_exec"]
	require.False(t, ok)
	for _, name := range []string{"nmap_scan", "netexec_action", "impacket_action", "bloodhound_collect", "certipy_action", "kerbrute_enum", "winrm_powershell"} {
		_, ok := invocationTechniques[name]
		require.True(t, ok, name)
	}
}

func TestRecordForInvocationMapsActionsAndTechniques(t *testing.T) {
	st, ctx := attackTestStore(t)
	rec := NewRecorder(st, func() time.Time { return time.Date(2026, 12, 19, 12, 30, 0, 0, time.UTC) })
	cases := []struct {
		tool string
		args map[string]any
		want []string
	}{
		{"nmap_scan", map[string]any{"targets": []any{"10.0.0.10"}}, []string{"T1046"}},
		{"netexec_action", map[string]any{"action": "enum_groups", "targets": []any{"10.0.0.10"}}, []string{"T1069.002"}},
		{"netexec_action", map[string]any{"action": "auth_check", "targets": []any{"10.0.0.10"}}, []string{"T1078"}},
		{"impacket_action", map[string]any{"action": "GetUserSPNs", "target": "10.0.0.10"}, []string{"T1558.003"}},
		{"impacket_action", map[string]any{"action": "wmiexec", "target": "10.0.0.10"}, []string{"T1047"}},
		{"certipy_action", map[string]any{"action": "find", "target": "10.0.0.10"}, []string{"T1649"}},
		{"kerbrute_enum", map[string]any{"action": "passwordspray", "dc": "10.0.0.10"}, []string{"T1110.003"}},
		{"bloodhound_collect", map[string]any{"domain": "acme.test", "dc": "10.0.0.10"}, []string{"T1087.002"}},
		{"winrm_powershell", map[string]any{"target": "10.0.0.10", "script": "Get-Process"}, []string{"T1021.006", "T1059.001"}},
	}
	for i, tc := range cases {
		manifest, ok := toolcatalog.Get(tc.tool)
		require.True(t, ok, tc.tool)
		resolved, err := toolcatalog.ActionPolicyForManifest(manifest, tc.args)
		require.NoError(t, err)
		inv := domain.ToolInvocation{
			ID: "inv-" + tc.tool + "-" + string(rune('a'+i)), RunID: "run-1", NodeID: "node-1",
			ToolName: tc.tool, Status: domain.InvocationDone, StdoutArtifactID: "art-1",
		}
		require.NoError(t, rec.RecordForInvocation(ctx, inv, manifest, tc.args, resolved, "done", nil, ""))
	}
	steps, err := st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	got := map[string]bool{}
	for _, step := range steps {
		got[step.TechniqueID] = true
	}
	for _, id := range []string{"T1046", "T1069.002", "T1078", "T1558.003", "T1047", "T1649", "T1110.003", "T1087.002", "T1021.006", "T1059.001"} {
		require.True(t, got[id], "missing attack step %s", id)
	}
	require.True(t, len(steps) >= 10)
	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-1", Kind: "attack_step_recorded", Limit: 50})
	require.NoError(t, err)
	require.Equal(t, len(steps), len(evs))
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(evs[0].PayloadJSON), &payload))
	require.Len(t, payload, 4)
	for _, key := range []string{"technique", "tactic", "target", "outcome"} {
		require.Contains(t, payload, key)
	}
	require.NotContains(t, evs[0].PayloadJSON, "art-1")
}

func TestPlaybookTechniqueOverrideAndUnknownMapping(t *testing.T) {
	st, ctx := attackTestStore(t)
	rec := NewRecorder(st, nil)
	manifest, ok := toolcatalog.Get("nmap_scan")
	require.True(t, ok)
	inv := domain.ToolInvocation{ID: "inv-x", RunID: "run-1", NodeID: "node-x", ToolName: "nmap_scan", Status: domain.InvocationDone}
	require.NoError(t, rec.RecordForInvocation(ctx, inv, manifest, map[string]any{"targets": []any{"10.0.0.10"}}, toolcatalog.ResolvedActionPolicy{}, "done", nil, "T1018"))
	steps, err := st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, "T1018", steps[0].TechniqueID)

	err = rec.RecordForInvocation(ctx, inv, manifest, map[string]any{"targets": []any{"10.0.0.10"}}, toolcatalog.ResolvedActionPolicy{}, "done", nil, "T9999")
	require.Error(t, err)

	netexec, ok := toolcatalog.Get("netexec_action")
	require.True(t, ok)
	err = rec.RecordForInvocation(ctx, inv, netexec, map[string]any{"action": "not_a_real_action"}, toolcatalog.ResolvedActionPolicy{}, "done", nil, "")
	require.Error(t, err)
}

func TestRecordStepRedactsEvidenceAndRejectsInvalid(t *testing.T) {
	st, ctx := attackTestStore(t)
	rec := NewRecorder(st, nil)
	err := rec.RecordStep(ctx, domain.AttackStep{
		ID: "step-1", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		TechniqueID: "T1046", Outcome: OutcomeSuccess, Target: "10.0.0.10",
		EvidenceRefJSON: `["artifact-1","AKIAABCDEFGHIJKLMNOP"]`,
	})
	require.NoError(t, err)
	steps, err := st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, "Network Service Discovery", steps[0].TechniqueName)
	require.Equal(t, "discovery", steps[0].Tactic)
	require.NotContains(t, steps[0].EvidenceRefJSON, "AKIAABCDEFGHIJKLMNOP")
	require.Contains(t, steps[0].EvidenceRefJSON, "artifact-1")

	require.Error(t, rec.RecordStep(ctx, domain.AttackStep{ID: "step-2", EngagementID: "eng-1", TechniqueID: "T9999", Tactic: "discovery", Target: "x"}))
	require.Error(t, rec.RecordStep(ctx, domain.AttackStep{ID: "step-3", EngagementID: "eng-1", TechniqueID: "T1046", Tactic: "persistence", Target: "x"}))
	require.Error(t, rec.RecordStep(ctx, domain.AttackStep{ID: "step-4", EngagementID: "eng-1", TechniqueID: "T1046", Tactic: "discovery", Target: "x", Outcome: "made-up"}))
	require.Error(t, rec.RecordStep(ctx, domain.AttackStep{ID: "step-5", EngagementID: "eng-1", TechniqueID: "T1046", Tactic: "discovery", Target: "x", EvidenceRefJSON: `{"bad":true}`}))
}

func TestRegisterCleanupForPersistenceCreatesLinkedRows(t *testing.T) {
	st, ctx := attackTestStore(t)
	rec := NewRecorder(st, nil)
	item := domain.PersistenceItem{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1053.005", Target: "10.0.0.10",
		Description: "scheduled task RT-Lab-T1053", DetectionGuidance: "schtasks create events",
	}
	action := domain.CleanupAction{
		EngagementID: "eng-1", RunID: "run-1", Kind: domain.CleanupKindPersistence,
		TargetRef: "10.0.0.10", CommandJSON: `{"tool":"winrm_powershell","description":"delete scheduled task"}`,
	}
	require.NoError(t, rec.RegisterCleanupForPersistence(ctx, item, action))
	items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, domain.RollbackStatusPending, items[0].RollbackStatus)
	require.NotEmpty(t, items[0].CleanupActionID)
	actions, err := st.ListCleanupActionsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, domain.CleanupStatusPending, actions[0].Status)
	require.Equal(t, items[0].CleanupActionID, actions[0].ID)

	bad := item
	bad.EngagementID = "eng-2"
	badAction := action
	badAction.EngagementID = "eng-1"
	require.Error(t, rec.RegisterCleanupForPersistence(ctx, bad, badAction))
	badKind := action
	badKind.Kind = domain.CleanupKindDNS
	require.Error(t, rec.RegisterCleanupForPersistence(ctx, item, badKind))
}

func TestCleanupEntriesAndPersistenceClassification(t *testing.T) {
	ctx := map[string]string{
		"technique_id":    "T1053.005",
		"tactic":          "persistence",
		"step_up_classes": "persistence,destructive",
		"cleanup":         "persistence: Delete scheduled task; account: Remove local account",
		"detection":       "Scheduled task creation | Event ID 4698",
	}
	require.True(t, CleanupDeclared(ctx))
	require.True(t, RequiresCleanupPlan(ctx, ""))
	require.True(t, RequiresCleanupPlan(nil, "destructive"))
	require.False(t, RequiresCleanupPlan(nil, "recon"))
	entries := CleanupEntries(ctx)
	require.Len(t, entries, 2)
	require.Equal(t, "persistence", entries[0].Kind)
	require.Equal(t, "Delete scheduled task", entries[0].Description)
}

func TestInvocationMappingCoversMergedManifestActions(t *testing.T) {
	cases := []struct {
		tool string
		args map[string]any
		want []string
	}{
		{"nmap_scan", map[string]any{}, []string{"T1046"}},
		{"netexec_action", map[string]any{"action": "enum_shares"}, []string{"T1021.002"}},
		{"netexec_action", map[string]any{"action": "enum_users"}, []string{"T1087.002"}},
		{"netexec_action", map[string]any{"action": "enum_computers"}, []string{"T1087.002"}},
		{"netexec_action", map[string]any{"action": "enum_groups"}, []string{"T1069.002"}},
		{"netexec_action", map[string]any{"action": "enum_pass_pol"}, []string{"T1078"}},
		{"netexec_action", map[string]any{"action": "auth_check"}, []string{"T1078"}},
		{"netexec_action", map[string]any{"action": "winrm_exec"}, []string{"T1021.006"}},
		{"impacket_action", map[string]any{"action": "secretsdump"}, []string{"T1003.006"}},
		{"impacket_action", map[string]any{"action": "GetNPUsers"}, []string{"T1558.004"}},
		{"impacket_action", map[string]any{"action": "GetUserSPNs"}, []string{"T1558.003"}},
		{"impacket_action", map[string]any{"action": "lookupsid"}, []string{"T1087.002"}},
		{"impacket_action", map[string]any{"action": "smbclient_ls"}, []string{"T1021.002"}},
		{"impacket_action", map[string]any{"action": "wmiexec"}, []string{"T1047"}},
		{"certipy_action", map[string]any{"action": "find"}, []string{"T1649"}},
		{"certipy_action", map[string]any{"action": "enum_ca"}, []string{"T1649"}},
		{"certipy_action", map[string]any{"action": "auth"}, []string{"T1649"}},
		{"kerbrute_enum", map[string]any{"action": "userenum"}, []string{"T1087.002"}},
		{"kerbrute_enum", map[string]any{"action": "passwordspray"}, []string{"T1110.003"}},
		{"bloodhound_collect", map[string]any{"domain": "acme.test"}, []string{"T1087.002"}},
		{"winrm_powershell", map[string]any{"target": "10.0.0.10"}, []string{"T1021.006"}},
		{"winrm_powershell", map[string]any{"target": "10.0.0.10", "script": "whoami"}, []string{"T1021.006", "T1059.001"}},
	}
	for _, tc := range cases {
		got, err := TechniquesForInvocation(tc.tool, tc.args)
		require.NoError(t, err, tc.tool)
		require.Equal(t, tc.want, got, "%s action %v", tc.tool, tc.args["action"])
		for _, id := range got {
			require.True(t, playbooks.IsVerifiedTechnique(id), id)
		}
	}
	_, err := TechniquesForInvocation("netexec_action", map[string]any{"action": "enum_sessions"})
	require.Error(t, err, "removed NetExec actions must not be mapped")
	_, err = TechniquesForInvocation("netexec_action", map[string]any{"action": "enum_instances"})
	require.Error(t, err)
}

func TestRecordForInvocationUsesArgsJSONFallback(t *testing.T) {
	st, ctx := attackTestStore(t)
	rec := NewRecorder(st, nil)
	manifest, ok := toolcatalog.Get("netexec_action")
	require.True(t, ok)
	inv := domain.ToolInvocation{
		ID: "inv-fallback", RunID: "run-1", NodeID: "node-1", ToolName: "netexec_action",
		ArgsJSON: `{"action":"enum_groups","targets":["10.0.0.10"]}`, Status: domain.InvocationDone,
	}
	require.NoError(t, rec.RecordForInvocation(ctx, inv, manifest, nil, toolcatalog.ResolvedActionPolicy{}, "done", nil, ""))
	steps, err := st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, "T1069.002", steps[0].TechniqueID)
	require.Equal(t, "10.0.0.10", steps[0].Target)
}

func TestRegisterDetectionAndTTPPreserveMetadata(t *testing.T) {
	st, ctx := attackTestStore(t)
	rec := NewRecorder(st, nil)
	rule := domain.DetectionRule{
		TechniqueID: "T1046", Source: "playbook:test-enum@1", Name: "Scan burst",
		Description: "monitor connection bursts", Content: "event 5156",
		License: "Apache-2.0", LicenseNote: "test license note",
		Trust: domain.PlaybookTrustDerived, ProvenanceJSON: `{"playbook_id":"pb-1","technique_id":"T1046"}`,
	}
	require.NoError(t, rec.RegisterDetection(ctx, rule))
	got, err := st.GetDetectionRule(ctx, "T1046", "playbook:test-enum@1", "Scan burst")
	require.NoError(t, err)
	require.Equal(t, "Apache-2.0", got.License)
	require.Equal(t, "test license note", got.LicenseNote)
	require.Equal(t, domain.PlaybookTrustDerived, got.EffectiveTrust())
	require.JSONEq(t, `{"playbook_id":"pb-1","technique_id":"T1046"}`, got.ProvenanceJSON)

	ttp := domain.KB_TTP{
		ID: "ttp-test", TechniqueID: "T1046", Tactic: "discovery", Platform: "network",
		Name: "Network Service Discovery", Description: "service discovery",
		Source: "test-pack", SourceVersion: "2026.1",
		License: "Apache-2.0", LicenseNote: "test license note",
		Trust: domain.PlaybookTrustDerived, ProvenanceJSON: `{"pack":"test-pack"}`,
	}
	require.NoError(t, rec.RegisterTTPSync(ctx, ttp))
	gotTTP, err := st.GetTTP(ctx, "ttp-test")
	require.NoError(t, err)
	require.Equal(t, "Apache-2.0", gotTTP.License)
	require.Equal(t, "test license note", gotTTP.LicenseNote)
	require.Equal(t, domain.PlaybookTrustDerived, gotTTP.EffectiveTrust())
	require.JSONEq(t, `{"pack":"test-pack"}`, gotTTP.ProvenanceJSON)
}

func TestRegisterCleanupForPersistenceFailureRollsBackCleanup(t *testing.T) {
	st, ctx := attackTestStore(t)
	rec := NewRecorder(st, nil)
	item := domain.PersistenceItem{
		ID: "persist-dup", EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1053.005",
		Target: "10.0.0.10", Description: "scheduled task",
	}
	action := domain.CleanupAction{
		ID: "cleanup-first", EngagementID: "eng-1", RunID: "run-1", Kind: domain.CleanupKindPersistence,
		TargetRef: "10.0.0.10", CommandJSON: `{"tool":"winrm_powershell"}`,
	}
	require.NoError(t, rec.RegisterCleanupForPersistence(ctx, item, action))
	second := action
	second.ID = "cleanup-second"
	err := rec.RegisterCleanupForPersistence(ctx, item, second)
	require.Error(t, err)
	actions, lerr := st.ListCleanupActionsByRun(ctx, "run-1")
	require.NoError(t, lerr)
	require.Len(t, actions, 1, "failed item insert must roll back its cleanup action")
	require.Equal(t, "cleanup-first", actions[0].ID)
	items, lerr := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, lerr)
	require.Len(t, items, 1)
}
