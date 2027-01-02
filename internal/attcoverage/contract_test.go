package attcoverage_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/api"
	"pwnix/internal/approval"
	"pwnix/internal/attack"
	"pwnix/internal/attcoverage"
	"pwnix/internal/curator"
	"pwnix/internal/domain"
	"pwnix/internal/emulation"
	"pwnix/internal/engine"
	"pwnix/internal/hardening"
	"pwnix/internal/policy"
	"pwnix/internal/recon"
	"pwnix/internal/report"
	"pwnix/internal/research"
	"pwnix/internal/secrets"
	"pwnix/internal/services"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
	"pwnix/internal/winrm"
)

// Compile-time contract assertions against the final post-M8 exported APIs.
var (
	_ func(*approval.Service, context.Context, approval.RequestInput) (*domain.Approval, error)                 = (*approval.Service).Request
	_ func(*approval.Service, context.Context, string, domain.ApprovalStatus, string) (*domain.Approval, error) = (*approval.Service).Decide
	_ func(*approval.Service, context.Context, string, string, string, string) (*domain.Approval, error)        = (*approval.Service).Consume
	_                                                                                                           = vault.Redactor{}
	_ func(string, any) (string, error)                                                                         = policy.CanonicalApprovalHash
	_ func(policy.ActionContext) policy.DecisionV2                                                              = policy.EvaluateV2
	_ func(policy.ToolV2Context) policy.DecisionV2                                                              = policy.EvaluateToolV2
	_                                                                                                           = policy.CapTracker{}
	_                                                                                                           = attack.Recorder{}
	_                                                                                                           = engine.ExperimentNodeDispatcher{}
	_ func(*curator.OfflinePackStore, context.Context, string, []byte) (curator.PackIngestResult, error)        = (*curator.OfflinePackStore).IngestPack
	_                                                                                                           = emulation.Catalog{}
	_                                                                                                           = services.Manager{}
	_                                                                                                           = winrm.Client{}
	_ func(*report.Document) ([]byte, error)                                                                    = report.BuildAttackNavigatorLayer
	_                                                                                                           = research.OASTAdapter{}
	_                                                                                                           = research.BenchmarkRunner{}
	_                                                                                                           = research.BenchmarkMetrics{}
	_                                                                                                           = verify.Service{}
	_ func(string) ([]hardening.PinViolation, error)                                                            = hardening.CheckImagePins
	_                                                                                                           = recon.PackWebMVP
	_                                                                                                           = agents.PlannerToolAvailability{}
	_ func() error                                                                                              = engine.EnsureInternalToolsRegistered
	_                                                                                                           = attcoverage.Techniques
)

func attcoverageRepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	_, err = os.Stat(filepath.Join(root, "go.mod"))
	require.NoError(t, err)
	return root
}

func TestPostM8Contracts(t *testing.T) {
	root := attcoverageRepoRoot(t)

	// Required post-M8 runtime files/surfaces (U1-U6 + M8 + M9 foundation).
	for _, rel := range []string{
		"internal/approval/service.go",
		"internal/vault/redactor.go",
		"internal/policy/approval_hash.go",
		"internal/policy/policy_v2.go",
		"internal/policy/caps.go",
		"internal/domain/session.go",
		"internal/store/sessions.go",
		"internal/attack/recorder.go",
		"internal/engine/cleanup.go",
		"internal/store/cleanup.go",
		"internal/curator/kbpack.go",
		"internal/emulation/catalog.go",
		"internal/services/manager.go",
		"internal/winrm/client.go",
		"internal/report/navigator.go",
		"internal/research/oast.go",
		"internal/research/benchmark.go",
		"internal/hardening/pins.go",
		"internal/engine/internal_tools_init.go",
		"internal/engine/toolinventory.go",
		"internal/agents/planner.go",
		"scripts/race-tests.sh",
		"scripts/ci-docker.sh",
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("required post-M8 file missing: %s: %v", rel, err)
		}
	}
	// Unexported planner inventory function remains present in the engine.
	inventorySrc, err := os.ReadFile(filepath.Join(root, "internal", "engine", "toolinventory.go"))
	require.NoError(t, err)
	require.Contains(t, string(inventorySrc), "func toolInventoryForPlanner()")

	// Migration baseline: contiguous 00001..N with no M9 migration file. The
	// upper bound grows with every feature migration, so assert the baseline
	// floor + contiguity + the M9 exclusion rather than pinning the count.
	entries, err := os.ReadDir(filepath.Join(root, "internal", "store", "migrations"))
	require.NoError(t, err)
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		names = append(names, entry.Name())
	}
	require.GreaterOrEqual(t, len(names), 38, "unexpected migration count: %v", names)
	for i, name := range names {
		prefix := fmt.Sprintf("%05d_", i+1)
		require.True(t, strings.HasPrefix(name, prefix), "migration %d is %q, want prefix %q", i+1, name, prefix)
		require.NotContains(t, strings.ToLower(name), "m9")
		require.NotContains(t, strings.ToLower(name), "attack_coverage")
	}
	require.Contains(t, names, "00038_engagement_auto_approve_http_fetch.sql")

	// Migration tables reused by M9 exist in a fresh database.
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "contract.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	rows, err := st.DB().QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type IN ('table','view')`)
	require.NoError(t, err)
	tables := map[string]bool{}
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		tables[name] = true
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	for _, table := range []string{
		"approvals", "sessions", "session_actions", "loot_items", "artifacts",
		"attack_steps", "persistence_items", "cleanup_actions",
		"kb_ttps", "kb_detection_rules", "kb_playbooks",
		"engagement_policies", "scope_rules", "settings",
	} {
		require.True(t, tables[table], "required table %s missing", table)
	}

	// Approval kind impact_confirmation is the single V5-owned constant reused
	// by M9 (no duplicate constant/kind).
	require.Equal(t, domain.ApprovalKind("impact_confirmation"), domain.ApprovalKindImpactConfirmation)
	require.True(t, domain.ApprovalKindImpactConfirmation.Valid())
	srcFiles, err := filepath.Glob(filepath.Join(root, "internal", "domain", "*.go"))
	require.NoError(t, err)
	kindPattern := regexp.MustCompile(`ApprovalKind\w*\s+ApprovalKind\s*=\s*"impact_confirmation"`)
	decls := 0
	for _, file := range srcFiles {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, rerr := os.ReadFile(file)
		require.NoError(t, rerr)
		decls += len(kindPattern.FindAll(raw, -1))
	}
	require.Equal(t, 1, decls, "impact_confirmation kind must be declared exactly once in domain")

	// Domain default step-up classes include the M9 additions.
	for _, class := range []string{"exfiltration", "defense_impairment", "impact", "initial_access"} {
		require.Contains(t, domain.DefaultStepUpClasses(), class)
	}
}

func TestM9ApprovalKind(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "approval.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{4}, 32))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	approvals := &approval.Service{Store: st, Now: func() time.Time { return now }}
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: func() time.Time { return now }}

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-m9", Name: "M9 contract", Client: "lab", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))

	// Direct shared approval.Service request reuse.
	apr, err := approvals.Request(ctx, approval.RequestInput{
		EngagementID: "eng-m9", ApprovalKind: domain.ApprovalKindImpactConfirmation,
		Description: "M9 impact owner confirmation", Risk: "critical",
		ProposedActionJSON: `{"type":"impact_confirmation","destructive":false}`,
		InvocationHash:     "hash-m9-impact",
	})
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalKindImpactConfirmation, apr.ApprovalKind)
	require.Equal(t, domain.ApprovalPending, apr.Status)
	require.Equal(t, "eng-m9", apr.EngagementID)

	// U1 shared approvals API accepts and returns the reused kind.
	const token = "m9-contract-token"
	server := api.New(api.Deps{
		Store: st, Sealer: sealer, Auth: api.NewAuth(token),
		Approvals: approvals, Vault: vaultSvc, Now: func() time.Time { return now },
	})
	ts := httptest.NewServer(server.Handler())
	t.Cleanup(ts.Close)
	body := map[string]any{
		"approval_kind":        "impact_confirmation",
		"engagement_id":        "eng-m9",
		"description":          "M9 impact confirmation via API",
		"risk":                 "critical",
		"proposed_action_json": map[string]any{"type": "impact_confirmation", "destructive": false},
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/api/v1/approvals", bytes.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(respBody))
	require.Contains(t, string(respBody), `"approval_kind":"impact_confirmation"`)
}
