package attack

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func newPersistenceTestStore(t *testing.T) (*store.Store, context.Context, time.Time) {
	t.Helper()
	st, ctx := attackTestStore(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: "scope-cidr", EngagementID: "eng-1", Type: domain.ScopeCIDR,
		Value: "10.10.0.0/24", Ports: "", CreatedAt: now,
	}))
	return st, ctx, now
}

func newPersistenceRecorder(st *store.Store, now time.Time) *Recorder {
	clock := func() time.Time { return now }
	rec := NewRecorder(st, clock)
	rec.Caps = &policy.CapTracker{Store: st, Now: clock}
	rec.Redactor = vault.NewRedactor()
	return rec
}

const persistenceTestSecret = "Sup3rSecretValue123!"

func TestPersistenceRecordPersistenceValidationCapsAndSecrets(t *testing.T) {
	st, ctx, now := newPersistenceTestStore(t)
	rec := newPersistenceRecorder(st, now)
	var _ PersistenceRecorder = rec

	secret := persistenceTestSecret
	rec.Redactor.AddSecret(secret)
	actionID, err := rec.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		TechniqueID: "T1053.005", Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		Description:       "scheduled task with password=" + secret,
		DetectionGuidance: "event 4698 token=" + secret,
		CleanupKind:       domain.CleanupKindPersistence,
		CommandJSON:       `{"session_id":"sess-1","argv":["schtasks","/delete","/tn","RT-Lab-T1053"],"note":"token=` + secret + `","verify":{"type":"marker_absent","value":"RT-Lab-T1053"}}`,
	})
	require.NoError(t, err)
	require.NotEmpty(t, actionID)

	action, err := st.GetCleanupAction(ctx, actionID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupStatusPending, action.Status)
	require.Equal(t, domain.CleanupKindPersistence, action.Kind)
	require.Equal(t, "10.10.0.5", action.TargetRef)
	require.NotContains(t, action.CommandJSON, secret)
	require.Contains(t, action.CommandJSON, "[REDACTED]")
	require.NotContains(t, action.AttestationJSON, secret)

	items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, items, 1)
	item := items[0]
	require.Equal(t, actionID, item.CleanupActionID)
	require.Equal(t, domain.RollbackStatusPending, item.RollbackStatus)
	require.Equal(t, "T1053.005", item.TechniqueID)
	require.Equal(t, "10.10.0.5", item.Target)
	require.NotZero(t, item.InstalledAt)
	require.NotContains(t, item.Description, secret)
	require.NotContains(t, item.DetectionGuidance, secret)
	require.Contains(t, item.DetectionGuidance, "[REDACTED]")

	hosts, err := st.GetCapCounter(ctx, "eng-1", "run-1", domain.CapMetricHosts)
	require.NoError(t, err)
	require.Equal(t, 1, hosts)
	accounts, err := st.GetCapCounter(ctx, "eng-1", "run-1", domain.CapMetricAccounts)
	require.NoError(t, err)
	require.Equal(t, 0, accounts)

	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-1", Kind: "persistence_registered", Limit: 10})
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.NotContains(t, evs[0].PayloadJSON, secret)
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(evs[0].PayloadJSON), &payload))
	require.Equal(t, actionID, payload["cleanup_action_id"])
	require.Equal(t, "pending", payload["rollback_status"])
	require.NoError(t, st.VerifyEventChain(ctx))

	// Fail-closed: unknown kind, missing/empty spec, non-object spec, DNS
	// spec missing record, other spec missing executor, out-of-scope target.
	beforeActions, _ := st.ListCleanupActionsByRun(ctx, "run-1")
	beforeItems, _ := st.ListPersistenceItemsByRun(ctx, "run-1")
	beforeHosts, _ := st.GetCapCounter(ctx, "eng-1", "run-1", domain.CapMetricHosts)

	base := PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1053.005",
		Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		CommandJSON: `{"argv":["schtasks","/delete","/tn","RT-Lab-T1053"],"verify":{"type":"exit_zero"}}`,
	}
	cases := map[string]func(*PersistenceInput){
		"unknown kind":        func(in *PersistenceInput) { in.CleanupKind = domain.CleanupKind("bogus") },
		"missing spec":        func(in *PersistenceInput) { in.CommandJSON = "" },
		"empty spec":          func(in *PersistenceInput) { in.CommandJSON = "{}" },
		"non-object spec":     func(in *PersistenceInput) { in.CommandJSON = `["argv"]` },
		"unknown technique":   func(in *PersistenceInput) { in.TechniqueID = "T9999" },
		"out of scope target": func(in *PersistenceInput) { in.Target = "10.99.0.5"; in.ScopeTarget = "10.99.0.5" },
		"dns missing record":  func(in *PersistenceInput) { in.CleanupKind = domain.CleanupKindDNS; in.Target = "dns:stale.lab" },
		"other no executor": func(in *PersistenceInput) {
			in.CleanupKind = domain.CleanupKindOther
			in.CommandJSON = `{"argv":["x"]}`
		},
	}
	for name, mutate := range cases {
		in := base
		mutate(&in)
		_, err := rec.RecordPersistence(ctx, in)
		require.Error(t, err, name)
	}
	afterActions, _ := st.ListCleanupActionsByRun(ctx, "run-1")
	afterItems, _ := st.ListPersistenceItemsByRun(ctx, "run-1")
	afterHosts, _ := st.GetCapCounter(ctx, "eng-1", "run-1", domain.CapMetricHosts)
	require.Len(t, afterActions, len(beforeActions), "fail-closed validation must not create cleanup actions")
	require.Len(t, afterItems, len(beforeItems), "fail-closed validation must not create persistence items")
	require.Equal(t, beforeHosts, afterHosts, "fail-closed validation must not increment caps")

	// Account cleanup uses the accounts cap metric.
	accountActionID, err := rec.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-2",
		TechniqueID: "T1136.001", Target: "account:svc-lab", ScopeTarget: "10.10.0.5", TargetPort: 445,
		CleanupKind: domain.CleanupKindAccount,
		CommandJSON: `{"session_id":"sess-1","argv":["net","user","svc-lab","/delete"],"verify":{"type":"marker_absent","value":"svc-lab"}}`,
	})
	require.NoError(t, err)
	require.NotEmpty(t, accountActionID)
	accounts, err = st.GetCapCounter(ctx, "eng-1", "run-1", domain.CapMetricAccounts)
	require.NoError(t, err)
	require.Equal(t, 1, accounts)

	// Cap exceeded emits cap_reached and performs no side effect.
	pol, err := st.GetEngagementPolicy(ctx, "eng-1")
	require.Error(t, err)
	require.Nil(t, pol)
	require.NoError(t, st.UpsertEngagementPolicy(ctx, domain.EngagementPolicy{
		EngagementID: "eng-1", ApprovalMode: domain.ApprovalModeRiskBased,
		CapsJSON: `{"max_hosts":1}`, UpdatedAt: now,
	}))
	countBefore, _ := st.ListCleanupActionsByRun(ctx, "run-1")
	_, err = rec.RecordPersistence(ctx, base)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	countAfter, _ := st.ListCleanupActionsByRun(ctx, "run-1")
	require.Len(t, countAfter, len(countBefore))
	evs, err = st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-1", Kind: "cap_reached", Limit: 10})
	require.NoError(t, err)
	require.NotEmpty(t, evs)
	require.Contains(t, evs[0].PayloadJSON, `"metric":"hosts"`)
	require.Contains(t, evs[0].PayloadJSON, `"limit":1`)

	// Counter errors fail closed.
	recBroken := NewRecorder(st, func() time.Time { return now })
	recBroken.Caps = &policy.CapTracker{}
	_, err = recBroken.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1053.005",
		Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		CommandJSON: `{"argv":["schtasks","/delete"],"verify":{"type":"exit_zero"}}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "cap")
	counterErrEvents, _ := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-1", Kind: "cap_counter_error", Limit: 10})
	require.NotEmpty(t, counterErrEvents)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestRegisterCleanupForPersistenceU2PathSharesAPI(t *testing.T) {
	st, ctx, now := newPersistenceTestStore(t)
	rec := newPersistenceRecorder(st, now)

	// U2-style direct registration (used by engine playbook hooks).
	err := rec.RegisterCleanupForPersistence(ctx, domain.PersistenceItem{
		ID: "persist-u2", EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1053.005",
		Target: "10.10.0.5", Description: "scheduled task", DetectionGuidance: "event 4698",
	}, domain.CleanupAction{
		ID: "clean-u2", EngagementID: "eng-1", RunID: "run-1", Kind: domain.CleanupKindPersistence,
		TargetRef: "10.10.0.5", CommandJSON: `{"argv":["schtasks","/delete","/tn","RT-Lab-T1053"],"verify":{"type":"exit_zero"}}`,
	})
	require.NoError(t, err)

	// U3 helper registers through the same single API/table/event chain.
	u3ActionID, err := rec.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1547.001",
		Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		CleanupKind: domain.CleanupKindPersistence,
		CommandJSON: `{"argv":["reg","delete","HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","/v","RT-Lab-T1547","/f"],"marker":"RT-Lab-T1547"}`,
	})
	require.NoError(t, err)
	items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, items, 2)
	actions, err := st.ListCleanupActionsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, actions, 2)
	ids := map[string]bool{}
	for _, action := range actions {
		ids[action.ID] = true
		require.Equal(t, domain.CleanupStatusPending, action.Status)
	}
	require.True(t, ids["clean-u2"])
	require.True(t, ids[u3ActionID])
	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-1", Kind: "persistence_registered", Limit: 10})
	require.NoError(t, err)
	require.Len(t, evs, 2)
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestRecordEvasionRecordsStepDetectionAndStateChange(t *testing.T) {
	st, ctx, now := newPersistenceTestStore(t)
	rec := newPersistenceRecorder(st, now)
	rec.Redactor.AddSecret(persistenceTestSecret)

	err := rec.RecordEvasion(ctx, EvasionInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", SessionID: "sess-1",
		TechniqueID: "T1070", Target: "10.10.0.5", Outcome: OutcomeSuccess,
		Platform: "windows", EvidenceRefs: []string{"artifact-evasion-1", "AKIAABCDEFGHIJKLMNOP"},
		DetectionGuidance: "Event ID 1102 audit log cleared password=" + persistenceTestSecret,
		Description:       "clear audit log",
	})
	require.NoError(t, err)
	steps, err := st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, steps, 1)
	step := steps[0]
	require.Equal(t, "defense-evasion", step.Tactic)
	require.Equal(t, "T1070", step.TechniqueID)
	require.Equal(t, "Indicator Removal", step.TechniqueName)
	require.Equal(t, "windows", step.Platform)
	require.Equal(t, "10.10.0.5", step.Target)
	require.Equal(t, OutcomeSuccess, step.Outcome)
	require.Equal(t, "node-1", step.NodeID)
	require.Equal(t, "sess-1", step.SessionID)
	require.NotZero(t, step.Timestamp)
	require.Contains(t, step.EvidenceRefJSON, "artifact-evasion-1")
	require.NotContains(t, step.EvidenceRefJSON, "AKIAABCDEFGHIJKLMNOP")

	evs, err := st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-1", Kind: "attack_step_recorded", Limit: 10})
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Contains(t, evs[0].PayloadJSON, `"tactic":"defense-evasion"`)
	require.NotContains(t, evs[0].PayloadJSON, persistenceTestSecret)

	rules, err := st.ListDetectionRulesByTechnique(ctx, "T1070")
	require.NoError(t, err)
	require.NotEmpty(t, rules)
	require.NotContains(t, rules[0].Description, persistenceTestSecret)
	require.Contains(t, rules[0].Description, "[REDACTED]")

	// Defense-evasion without state change requires no cleanup/caps.
	items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Empty(t, items)
	hosts, err := st.GetCapCounter(ctx, "eng-1", "run-1", domain.CapMetricHosts)
	require.NoError(t, err)
	require.Equal(t, 0, hosts)

	// Non-defense-evasion or unknown techniques fail closed.
	require.Error(t, rec.RecordEvasion(ctx, EvasionInput{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1053.005", Target: "10.10.0.5",
	}))
	require.Error(t, rec.RecordEvasion(ctx, EvasionInput{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T9999", Target: "10.10.0.5",
	}))

	// State change requires a rollback spec and registers cleanup via the same
	// persistence/cleanup path, incrementing the hosts cap.
	err = rec.RecordEvasion(ctx, EvasionInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-2",
		TechniqueID: "T1564", Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		Outcome: OutcomeSuccess, Platform: "windows", StateChanged: true,
		DetectionGuidance: "hidden file creation event",
		Description:       "hide artifact",
	})
	require.Error(t, err)
	items, err = st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Empty(t, items, "state change without rollback spec must not create persistence rows")

	err = rec.RecordEvasion(ctx, EvasionInput{
		EngagementID: "eng-1", RunID: "run-1", NodeID: "node-2",
		TechniqueID: "T1564", Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		Outcome: OutcomeSuccess, Platform: "windows", StateChanged: true,
		DetectionGuidance: "hidden file creation event",
		Description:       "hide artifact",
		CommandJSON:       `{"session_id":"sess-1","argv":["attrib","-h","C:\\Temp\\rt.dll"],"verify":{"type":"marker_absent","value":"rt.dll"}}`,
	})
	require.NoError(t, err)
	items, err = st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, "T1564", items[0].TechniqueID)
	require.Equal(t, domain.RollbackStatusPending, items[0].RollbackStatus)
	require.NotEmpty(t, items[0].CleanupActionID)
	cleanup, err := st.GetCleanupAction(ctx, items[0].CleanupActionID)
	require.NoError(t, err)
	require.Equal(t, domain.CleanupKindPersistence, cleanup.Kind)
	require.Equal(t, domain.CleanupStatusPending, cleanup.Status)
	hosts, err = st.GetCapCounter(ctx, "eng-1", "run-1", domain.CapMetricHosts)
	require.NoError(t, err)
	require.Equal(t, 1, hosts)
	steps, err = st.ListAttackStepsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, steps, 2)
	foundHidden := false
	for _, s := range steps {
		if s.TechniqueID == "T1564" {
			foundHidden = true
			require.Equal(t, "defense-evasion", s.Tactic)
			require.Equal(t, "Hide Artifacts", s.TechniqueName)
		}
	}
	require.True(t, foundHidden, "state-changed evasion step T1564 must be recorded")
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestServiceTechniqueIDsAreVerified(t *testing.T) {
	want := []string{"T1071", "T1571", "T1572", "T1570", "T1219", "T1053", "T1136", "T1547", "T1033", "T1082", "T1057", "T1049"}
	got := map[string]bool{}
	for _, id := range ServiceTechniqueIDs {
		got[id] = true
		tech, ok := playbooks.LookupTechnique(id)
		require.True(t, ok, "service ATT&CK ID %s must be verified", id)
		require.NotEmpty(t, tech.Tactic)
		require.NotEmpty(t, tech.Name)
	}
	for _, id := range want {
		require.True(t, got[id], "missing service ATT&CK ID %s", id)
	}
	// Caldera discovery abilities resolve verified metadata.
	for _, id := range []string{"T1033", "T1082", "T1057", "T1049"} {
		tech, ok := playbooks.LookupTechnique(id)
		require.True(t, ok, id)
		require.Equal(t, "discovery", tech.Tactic)
	}
	// Defense-evasion hooks resolve verified metadata.
	for _, id := range []string{"T1070", "T1564", "T1036", "T1112", "T1562"} {
		tech, ok := playbooks.LookupTechnique(id)
		require.True(t, ok, id)
		require.Equal(t, "defense-evasion", tech.Tactic)
	}
}
