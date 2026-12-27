package stealthtools_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/stealth"
	"pwnix/internal/stealthtools"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type m12FakeExec struct {
	reqs   []stealth.CommandRequest
	result stealth.CommandResult
	err    error
}

func (f *m12FakeExec) ExecuteStealth(ctx context.Context, req stealth.CommandRequest) (stealth.CommandResult, error) {
	f.reqs = append(f.reqs, req)
	return f.result, f.err
}

type m12Profiles struct {
	profile stealth.Profile
	err     error
	calls   int
}

func (p *m12Profiles) ResolveProfile(ctx context.Context, engagementID string) (stealth.Profile, error) {
	p.calls++
	if p.err != nil {
		return stealth.Profile{}, p.err
	}
	return p.profile, nil
}

func TestM12StealthActionSpecsArgsPolicy(t *testing.T) {
	require.Equal(t, "stealth_action", stealthtools.StealthActionToolName)
	require.Equal(t, []string{"analyst", "verifier", "apt_operator", "exploit_researcher"}, stealthtools.StealthActionRoles)
	for _, action := range []string{"amsi_patch", "etw_patch", "process_inject", "log_tamper", "log_clear", "hook_evasion", "in_memory_exec", "obfuscate_loader"} {
		require.Contains(t, stealthtools.StealthActionSchemaJSON, `"`+action+`"`)
	}
	canonical, err := stealthtools.ValidateStealthActionArgs(json.RawMessage(`{"target_id":"tgt-1","session_id":"sess-1","platform":"windows","action":"amsi_patch","restore":true}`))
	require.NoError(t, err)
	args, err := stealthtools.DecodeStealthActionArgs(canonical)
	require.NoError(t, err)
	require.Equal(t, "tgt-1", args.TargetID)
	require.Equal(t, "windows", args.Platform)
	require.Equal(t, "amsi_patch", args.Action)
	require.True(t, args.Restore)
	require.Contains(t, string(canonical), `"restore":true`)

	for _, raw := range []string{
		`{}`,
		`{"target_id":"tgt-1","session_id":"sess-1","platform":"windows","action":"process_kill"}`,
		`{"target_id":"tgt-1","session_id":"sess-1","platform":"windows","action":"amsi_patch","command":"whoami"}`,
		`{"target_id":"tgt-1","session_id":"sess-1","platform":"windows","action":"amsi_patch","argv":["id"]}`,
		`{"target_id":"tgt-1","session_id":"sess-1","platform":"linux","action":"amsi_patch"}`,
		`{"target_id":"tgt-1","session_id":"sess-1","platform":"solaris","action":"in_memory_exec"}`,
		`{"target_id":"tgt-1","session_id":"sess-1","platform":"windows","action":"amsi_patch"} trailing`,
		strings.Repeat("a", 9<<10),
	} {
		_, err := stealthtools.ValidateStealthActionArgs(json.RawMessage(raw))
		require.Error(t, err, raw)
	}
	meta, err := stealthtools.StealthActionPolicyMeta(nil)
	require.NoError(t, err)
	require.Equal(t, "stealth_action", meta.Name)
	require.Equal(t, "autonomous_apt", meta.Pack)
	require.Equal(t, policy.ToolClass("stealth_evasion"), meta.Class)
	require.Equal(t, "high", meta.Risk)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, "stealth_evasion", meta.ApprovalClass)
	require.True(t, meta.RequiresApproval)
	require.Equal(t, "_default", meta.ActionKey)
	require.Equal(t, map[string]string{"_default": "stealth_evasion"}, meta.ActionClasses)

	eng := domain.Engagement{ID: "eng-1", Status: domain.EngagementActive}
	_, err = stealthtools.SanitizeStealthActionArgs(canonical, eng, nil, nil)
	require.NoError(t, err)
	_, err = stealthtools.SanitizeStealthActionArgs(canonical, domain.Engagement{}, nil, nil)
	require.Error(t, err)
	_, err = stealthtools.SanitizeStealthActionArgs(canonical, domain.Engagement{ID: "eng-1", Status: domain.EngagementArchived}, nil, nil)
	require.Error(t, err)
	approvalPayload, err := stealthtools.StealthActionApprovalBuilder(context.Background(), canonical)
	require.NoError(t, err)
	require.JSONEq(t, string(canonical), string(approvalPayload))
}

func TestM12StealthMetricsParserBounded(t *testing.T) {
	good := stealth.Metrics{
		Action: stealth.ActionAMSIPatch, TechniqueID: "T1562.001", Platform: "windows",
		Status: "reverted", ExitCode: 0, RestoreAttempted: true, RestoreExitCode: 0,
		ApprovalMode: "step_up", ArtifactID: "art-1", RecordID: "stealth_1",
	}
	raw, err := json.Marshal(good)
	require.NoError(t, err)
	parsed, err := stealthtools.ParseStealthMetrics(raw)
	require.NoError(t, err)
	require.Equal(t, good, parsed)
	for _, bad := range []string{
		`{"action":"amsi_patch","technique_id":"T1562.001","platform":"windows","status":"applied","exit_code":0,"restore_attempted":false,"restore_exit_code":0,"approval_mode":"auto","extra":1}`,
		`{"action":"amsi_patch","technique_id":"T1562.001","platform":"windows","status":"applied","exit_code":0,"restore_attempted":false,"restore_exit_code":0,"approval_mode":"auto"} trailing`,
		`{"action":"process_kill","technique_id":"T1562.001","platform":"windows","status":"applied","exit_code":0,"restore_attempted":false,"restore_exit_code":0,"approval_mode":"auto"}`,
		`{"action":"amsi_patch","technique_id":"T9999","platform":"windows","status":"applied","exit_code":0,"restore_attempted":false,"restore_exit_code":0,"approval_mode":"auto"}`,
		`{"action":"amsi_patch","technique_id":"T1562.001","platform":"windows","status":"bogus","exit_code":0,"restore_attempted":false,"restore_exit_code":0,"approval_mode":"auto"}`,
		`{"action":"process_inject","technique_id":"T1055","platform":"windows","status":"applied","exit_code":0,"restore_attempted":true,"restore_exit_code":0,"approval_mode":"auto"}`,
		strings.Repeat("a", 9<<10),
		``,
	} {
		_, err := stealthtools.ParseStealthMetrics([]byte(bad))
		require.Error(t, err, bad)
	}
}

func TestM12StealthExecutorProfileAndApproval(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "stealthtools.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 15, 30, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-m12", Name: "M12", Client: "owner", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-m12", EngagementID: "eng-m12", Goal: "stealth", Origin: domain.OriginAPI,
		Status: domain.RunRunning, CreatedAt: now,
	}))
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return now }}
	exec := &m12FakeExec{result: stealth.CommandResult{ExitCode: 0, Output: "applied token=PWNIX-M12-SECRET"}}
	svc, err := stealth.NewService(exec, st, func() time.Time { return now })
	require.NoError(t, err)
	red := vault.NewRedactor()
	red.AddSecret("PWNIX-M12-SECRET")
	svc.Redactor = red
	svc.Artifacts = arts

	profile := stealth.Profile{
		EngagementID: "eng-m12", ActionClasses: []string{domain.APTActionClassStealthEvasion},
		AllowedActions: []stealth.Action{stealth.ActionProcessInject}, AutoApproval: true,
	}
	resolver := &m12Profiles{profile: profile}
	executor := &stealthtools.M12Executor{Service: svc, Profiles: resolver}
	args := json.RawMessage(`{"target_id":"tgt-1","session_id":"sess-1","platform":"windows","action":"process_inject"}`)
	res, err := executor.Execute(ctx, stealthtools.M12ToolRequest{
		EngagementID: "eng-m12", RunID: "run-m12", NodeID: "node-1", CanonicalArgs: string(args),
	})
	require.NoError(t, err)
	require.Equal(t, 1, resolver.calls)
	require.Len(t, exec.reqs, 1)
	metrics, err := stealthtools.ParseStealthMetrics([]byte(res.Output))
	require.NoError(t, err)
	require.Equal(t, stealth.ActionProcessInject, metrics.Action)
	require.Equal(t, "applied", metrics.Status)
	require.Equal(t, "auto", metrics.ApprovalMode)
	require.NotContains(t, res.Output, "PWNIX-M12-SECRET")
	require.Len(t, res.ArtifactIDs, 1)

	// Resolver error and invalid/denied args fail closed.
	failingResolver := &m12Profiles{err: errors.New("profile missing")}
	_, err = (&stealthtools.M12Executor{Service: svc, Profiles: failingResolver}).Execute(ctx, stealthtools.M12ToolRequest{
		EngagementID: "eng-m12", RunID: "run-m12", CanonicalArgs: string(args),
	})
	require.Error(t, err)
	require.Equal(t, 1, failingResolver.calls)
	_, err = executor.Execute(ctx, stealthtools.M12ToolRequest{
		EngagementID: "eng-m12", RunID: "run-m12", CanonicalArgs: `{"target_id":"tgt-1","session_id":"sess-1","platform":"windows","action":"process_inject","command":"id"}`,
	})
	require.Error(t, err)
	_, err = (&stealthtools.M12Executor{}).Execute(ctx, stealthtools.M12ToolRequest{EngagementID: "eng-m12"})
	require.Error(t, err)

	// Step-up profile requires approval ID; approval ID succeeds.
	stepProfile := profile
	stepProfile.AutoApproval = false
	stepResolver := &m12Profiles{profile: stepProfile}
	stepExec := &stealthtools.M12Executor{Service: svc, Profiles: stepResolver}
	_, err = stepExec.Execute(ctx, stealthtools.M12ToolRequest{
		EngagementID: "eng-m12", RunID: "run-m12", CanonicalArgs: string(args),
	})
	require.ErrorIs(t, err, stealth.ErrApprovalRequired)
	stepRes, err := stepExec.Execute(ctx, stealthtools.M12ToolRequest{
		EngagementID: "eng-m12", RunID: "run-m12", CanonicalArgs: string(args), ApprovalID: "apr-1",
	})
	require.NoError(t, err)
	stepMetrics, err := stealthtools.ParseStealthMetrics([]byte(stepRes.Output))
	require.NoError(t, err)
	require.Equal(t, "step_up", stepMetrics.ApprovalMode)
	require.Equal(t, "applied", stepMetrics.Status)

	// Action not in profile denied.
	denyProfile := profile
	denyProfile.AllowedActions = []stealth.Action{stealth.ActionInMemoryExec}
	denyResolver := &m12Profiles{profile: denyProfile}
	_, err = (&stealthtools.M12Executor{Service: svc, Profiles: denyResolver}).Execute(ctx, stealthtools.M12ToolRequest{
		EngagementID: "eng-m12", RunID: "run-m12", CanonicalArgs: string(args),
	})
	require.ErrorIs(t, err, stealth.ErrActionDenied)
	// Action mapping stays bound to the fixed stealth catalog.
	for _, spec := range stealth.ActionCatalog() {
		require.Contains(t, stealthtools.StealthActionSchemaJSON, `"`+string(spec.Action)+`"`)
	}
	var _ = bytes.Equal
}
