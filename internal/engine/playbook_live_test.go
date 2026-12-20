package engine

// Gated live lab suite for V2 U2 Task 13. It is skipped unless both
// PWNIX_LAB_APT_LIVE=1 and PWNIX_LAB_APT_PLAYBOOKS=1 are set, so default CI never
// touches Docker or the lab.
//
// Fixture mode (default): the engine, playbooks catalog, vault, ATT&CK hooks,
// cleanup orchestrator and artifacts are real; tool execution is fixture
// backed and checks the vault credential secret, so a wrong credential fails
// closed without a sandbox. Live Samba AD reachability/credentials are
// validated separately by scripts/lab-apt-validate.sh.
//
// PWNIX_LAB_APT_REAL_DIND=1 additionally requires a reachable real dind endpoint
// and the lab DC ports; it fails with "lab dependency unavailable" (never
// skips) when they are absent. Real sandbox tool orchestration is not started
// from this test: production rtw owns dind/rtnet provisioning, and mutating a
// shared running dind from a test is unsafe.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/secrets"
	"pwnix/internal/toolexec"
	"pwnix/internal/vault"
)

const labAPTDCIPDefault = "172.33.10.10"

func skipUnlessLabPlaybookGated(t *testing.T) {
	t.Helper()
	if os.Getenv("PWNIX_LAB_APT_LIVE") != "1" || os.Getenv("PWNIX_LAB_APT_PLAYBOOKS") != "1" {
		t.Skip("PWNIX_LAB_APT_LIVE and PWNIX_LAB_APT_PLAYBOOKS not set; live lab playbook suite not run")
	}
}

func labAPTGatedEnv(t *testing.T) (dcIP, realm, domainName, password string) {
	t.Helper()
	if os.Getenv("PWNIX_SAMBA_SEED_FIXTURES") != "1" {
		t.Fatalf("lab dependency unavailable: PWNIX_SAMBA_SEED_FIXTURES=1 is required for the gated suite")
	}
	password = os.Getenv("PWNIX_SAMBA_USER_PASSWORD")
	if strings.TrimSpace(password) == "" {
		t.Fatalf("lab dependency unavailable: PWNIX_SAMBA_USER_PASSWORD is required for the gated suite")
	}
	realm = strings.TrimSpace(os.Getenv("PWNIX_SAMBA_REALM"))
	if realm == "" {
		realm = "LAB.RT"
	}
	domainName = strings.TrimSpace(os.Getenv("PWNIX_SAMBA_DOMAIN"))
	if domainName == "" {
		domainName = "LAB"
	}
	dcIP = strings.TrimSpace(os.Getenv("PWNIX_LAB_APT_IP"))
	if dcIP == "" {
		dcIP = labAPTDCIPDefault
	}
	return dcIP, realm, domainName, password
}

func requireLabDependency(t *testing.T, target string, ports ...string) {
	t.Helper()
	for _, port := range ports {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(target, port), 2*time.Second)
		if err != nil {
			t.Fatalf("lab dependency unavailable: %s:%s unreachable: %v", target, port, err)
		}
		_ = conn.Close()
	}
}

func requireRealDind(t *testing.T) {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv("PWNIX_DIND_HOST"))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	raw = strings.TrimPrefix(strings.TrimPrefix(raw, "tcp://"), "http://")
	if raw == "" {
		t.Fatalf("lab dependency unavailable: PWNIX_LAB_APT_REAL_DIND=1 requires PWNIX_DIND_HOST or DOCKER_HOST")
	}
	conn, err := net.DialTimeout("tcp", raw, 2*time.Second)
	if err != nil {
		t.Fatalf("lab dependency unavailable: real dind %s unreachable: %v", raw, err)
	}
	_ = conn.Close()
}

type labPlaybookHarness struct {
	h              *harness
	vault          *vault.Service
	pieces         *artifacts.Store
	dcIP           string
	realm          string
	domainName     string
	credID         string
	credSecret     string
	expectedSecret string
}

func newLabPlaybookHarness(t *testing.T, dcIP, realm, domainName, password, secret string) *labPlaybookHarness {
	t.Helper()
	h := playbookHarness(t)
	_, err := h.eng.Playbooks.SyncCatalog(h.ctx)
	require.NoError(t, err)

	// Add the lab DC to the verified topology/scope; playbookHarness seeds an
	// unrelated 10.0.0.10 asset used by unit tests.
	now := *h.now
	require.NoError(t, h.st.CreateSegment(h.ctx, domain.Segment{
		ID: "seg-lab-dc", EngagementID: testEngagementID, Name: "lab-apt",
		Zone: domain.ZoneInternal, CIDR: dcIP + "/24", Profile: domain.SegmentProfileInternal,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-lab-dc", EngagementID: testEngagementID, Kind: domain.AssetHost,
		Name: "lab-dc", IP: dcIP, SegmentID: "seg-lab-dc", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-lab-apt", EngagementID: testEngagementID, Type: domain.ScopeCIDR,
		Value: dcIP + "/24", Ports: "88,389,445",
		Note: "isolated Samba AD lab", CreatedAt: now,
	}))

	sealer, err := secrets.New([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	v := &vault.Service{Store: h.st, Sealer: sealer, Redactor: redactor, Now: func() time.Time { return *h.now }}
	h.eng.Vault = v
	h.eng.Redactor = redactor
	credSecret := secret
	if credSecret == "" {
		credSecret = password
	}
	cred, err := v.AddCredential(h.ctx, vault.AddCredentialInput{
		EngagementID: testEngagementID, Kind: domain.CredentialPassword,
		Principal: "alice", Domain: realm, Target: dcIP, Secret: []byte(credSecret),
		MetadataJSON: `{"source":"lab-fixture"}`,
	})
	require.NoError(t, err)

	art := &artifacts.Store{
		Records: h.st,
		Dir:     filepath.Join(t.TempDir(), "artifacts"),
		Now:     func() time.Time { return *h.now },
	}
	h.eng.Artifacts = art
	h.eng.Cleanup = &CleanupOrchestrator{
		Store:     h.st,
		Executors: map[domain.CleanupKind]CleanupExecutor{},
		Now:       func() time.Time { return *h.now },
	}
	return &labPlaybookHarness{
		h: h, vault: v, pieces: art,
		dcIP: dcIP, realm: realm, domainName: domainName,
		credID: cred.ID, credSecret: credSecret, expectedSecret: password,
	}
}

func (l *labPlaybookHarness) fixtureFailure(req toolexec.ExecuteRequest, msg string) (toolexec.ExecuteResult, error) {
	return toolexec.ExecuteResult{
		Invocation: domain.ToolInvocation{
			ID: uuid.NewString(), RunID: req.RunID, NodeID: req.NodeID,
			ToolName: req.ToolName, Status: domain.InvocationFailed,
		},
	}, errors.New(msg)
}

func (l *labPlaybookHarness) fixtureExecutor(t *testing.T, failNetexec bool) func(context.Context, toolexec.ExecuteRequest, int) (toolexec.ExecuteResult, error) {
	t.Helper()
	return func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
		var args map[string]any
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &args); err != nil {
				return l.fixtureFailure(req, "fixture: decode args")
			}
		}
		if ref, _ := args["credential_ref"].(string); strings.TrimSpace(ref) != "" {
			got, err := l.vault.Resolve(ctx, ref, req.Engagement.ID)
			if err != nil {
				return l.fixtureFailure(req, "credential_unavailable")
			}
			if string(got) != l.expectedSecret {
				return l.fixtureFailure(req, "authentication failed: invalid credentials")
			}
			require.NotContains(t, string(req.Args), string(got), "credential plaintext must never be sent to tools")
		}
		if failNetexec && req.ToolName == "netexec_action" {
			return l.fixtureFailure(req, "authentication failed: invalid credentials")
		}
		body := []byte(fmt.Sprintf("fixture output for %s (iteration %d)", req.ToolName, idx))
		art, err := l.pieces.Put(ctx, req.RunID, "tool:"+req.ToolName, "untrusted", "text/plain", body)
		require.NoError(t, err)
		return toolexec.ExecuteResult{
			Invocation: domain.ToolInvocation{
				ID: uuid.NewString(), RunID: req.RunID, NodeID: req.NodeID,
				ToolName: req.ToolName, Status: domain.InvocationDone,
				StdoutArtifactID: art.ID,
			},
			Output:    string(body),
			Artifacts: []domain.Artifact{*art},
		}, nil
	}
}

var labTechniqueIDPattern = regexp.MustCompile(`technique id:\s*(T[0-9]{4}(?:\.[0-9]{3})?)`)

func labRequestText(req providers.Request) string {
	var b strings.Builder
	b.WriteString(req.System)
	for _, msg := range req.Messages {
		for _, part := range msg.Content {
			b.WriteString("\n")
			b.WriteString(part.Text)
			b.WriteString("\n")
			b.WriteString(part.Output)
		}
	}
	return b.String()
}

func labHasToolResult(req providers.Request) bool {
	for _, msg := range req.Messages {
		for _, part := range msg.Content {
			if part.Type == "tool_result" {
				return true
			}
		}
	}
	return false
}

func labHasToolError(req providers.Request) bool {
	for _, msg := range req.Messages {
		for _, part := range msg.Content {
			if part.Type == "tool_result" && part.IsError {
				return true
			}
		}
	}
	return false
}

func (l *labPlaybookHarness) techniqueID(t *testing.T, req gateway.CallRequest) string {
	t.Helper()
	match := labTechniqueIDPattern.FindStringSubmatch(labRequestText(req.Req))
	if len(match) != 2 {
		t.Fatalf("worker request for role %q did not carry a playbook technique id", req.AgentRole)
	}
	return match[1]
}

func (l *labPlaybookHarness) workerScript(t *testing.T, abortOnToolError bool) func(gateway.CallRequest, int) (gateway.CallResult, error) {
	t.Helper()
	return func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RoleRecon, agents.RoleExploit:
			if labHasToolResult(req.Req) {
				if abortOnToolError && labHasToolError(req.Req) {
					// A credential-backed tool failed; the operator/agent must
					// abort the node instead of reporting a successful step.
					// This drives the engine's failRun path (no fake completion).
					return gateway.CallResult{Text: "aborting after tool authentication failure"}, nil
				}
				return gateway.CallResult{Text: reportJSON(t, "fixture technique step completed", nil, nil, nil)}, nil
			}
			techID := l.techniqueID(t, req)
			call, err := l.toolCallFor(t, techID)
			if err != nil {
				return gateway.CallResult{}, err
			}
			return gateway.CallResult{ToolCalls: []providers.ToolCall{call}}, nil
		case agents.RoleVerifier:
			return gateway.CallResult{Text: reportJSON(t, "verified evidence and cleanup", nil, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "Lab playbook run finished. Persistence activity stayed inside the declared lab plan."}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected agent role %q", req.AgentRole)
		}
	}
}

func (l *labPlaybookHarness) toolCallFor(t *testing.T, techID string) (providers.ToolCall, error) {
	t.Helper()
	var tool, args string
	switch techID {
	case "T1046":
		tool = "nmap_scan"
		args = fmt.Sprintf(`{"targets":[%q],"ports":"88,389,445","service_detect":true}`, l.dcIP)
	case "T1087.002":
		tool = "netexec_action"
		args = fmt.Sprintf(`{"protocol":"smb","targets":[%q],"action":"enum_users","domain":%q,"credential_ref":%q}`,
			l.dcIP, l.realm, l.credID)
	case "T1069.002":
		tool = "netexec_action"
		args = fmt.Sprintf(`{"protocol":"ldap","targets":[%q],"action":"enum_groups","domain":%q,"credential_ref":%q}`,
			l.dcIP, l.realm, l.credID)
	case "T1482", "T1615":
		tool = "bloodhound_collect"
		args = fmt.Sprintf(`{"domain":%q,"credential_ref":%q,"collection":"Default"}`, l.realm, l.credID)
	case "T1053.005":
		tool = "winrm_powershell"
		args = fmt.Sprintf(`{"target":%q,"credential_ref":%q,"script":"schtasks /create /tn RT-Lab-T1053 /tr cmd.exe /sc once /st 23:59 /f"}`,
			l.dcIP, l.credID)
	case "T1136.001":
		tool = "winrm_powershell"
		args = fmt.Sprintf(`{"target":%q,"credential_ref":%q,"script":"New-LocalUser -Name rtlabuser -NoPassword -AccountNeverExpires"}`,
			l.dcIP, l.credID)
	case "T1547.001":
		tool = "winrm_powershell"
		args = fmt.Sprintf(`{"target":%q,"credential_ref":%q,"script":"reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v RT-Lab-T1547 /t REG_SZ /d cmd.exe /f"}`,
			l.dcIP, l.credID)
	default:
		return providers.ToolCall{}, fmt.Errorf("unhandled fixture technique %q", techID)
	}
	return providers.ToolCall{ID: "call-" + uuid.NewString(), Name: tool, Arguments: args}, nil
}

func (l *labPlaybookHarness) assertNoSecretLeak(t *testing.T, runID string) {
	t.Helper()
	secret := l.credSecret
	events, err := l.h.st.ListEvents(l.h.ctx, &runID, 0, 5000)
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, secret, "event payload leaked credential plaintext")
	}
	steps, err := l.h.st.ListAttackStepsByRun(l.h.ctx, runID)
	require.NoError(t, err)
	for _, step := range steps {
		require.NotContains(t, step.EvidenceRefJSON, secret)
	}
	artifacts, err := l.h.st.ListArtifactsByRun(l.h.ctx, runID)
	require.NoError(t, err)
	for _, art := range artifacts {
		if strings.TrimSpace(art.Path) == "" {
			continue
		}
		data, rerr := os.ReadFile(art.Path)
		if rerr != nil {
			continue
		}
		require.NotContains(t, string(data), secret, "artifact %s leaked credential plaintext", art.ID)
	}
}

func (l *labPlaybookHarness) assertNoOrphanCleanup(t *testing.T, runID string) {
	t.Helper()
	actions, err := l.h.st.ListCleanupActionsByRun(l.h.ctx, runID)
	require.NoError(t, err)
	for _, action := range actions {
		require.True(t, action.Status.Terminal(), "cleanup action %s left in %s", action.ID, action.Status)
	}
	items, err := l.h.st.ListPersistenceItemsByRun(l.h.ctx, runID)
	require.NoError(t, err)
	for _, item := range items {
		require.True(t, item.RollbackStatus.Terminal(), "persistence item %s left in %s", item.ID, item.RollbackStatus)
	}
}

func (l *labPlaybookHarness) runAndWait(t *testing.T) {
	t.Helper()
	require.NoError(t, handleRunJob(t, l.h))
}

func (l *labPlaybookHarness) runAllowingCleanupError(t *testing.T) {
	t.Helper()
	err := handleRunJob(t, l.h)
	if err != nil && !errors.Is(err, ErrCleanupFailed) {
		t.Fatalf("run job failed unexpectedly: %v", err)
	}
}

func TestLabAPTPlaybookE2ELive(t *testing.T) {
	skipUnlessLabPlaybookGated(t)
	dcIP, realm, domainName, password := labAPTGatedEnv(t)
	if os.Getenv("PWNIX_LAB_APT_REAL_DIND") == "1" {
		requireRealDind(t)
		requireLabDependency(t, dcIP, "88", "389", "445")
		t.Logf("real dind mode selected; lab DC %s reachable", dcIP)
	} else {
		t.Logf("fixture tool mode: live Samba AD checks are covered by scripts/lab-apt-validate.sh")
	}

	params := func(credID string) string {
		return fmt.Sprintf(`{"domain":%q,"dc_ip":%q,"credential_ref":%q}`, realm, dcIP, credID)
	}

	t.Run("pass run records evidence verification and cleanup attestation", func(t *testing.T) {
		l := newLabPlaybookHarness(t, dcIP, realm, domainName, password, "")
		l.h.gw.script = l.workerScript(t, false)
		l.h.tools.fn = l.fixtureExecutor(t, false)

		run, playbookRun, err := l.h.eng.StartPlaybookRun(l.h.ctx, testEngagementID, "ad-enumeration", "", params(l.credID), domain.OriginAPI)
		require.NoError(t, err)
		require.NotNil(t, run)
		require.NotNil(t, playbookRun)
		l.runAndWait(t)
		l.h.requireRunStatus(run.ID, domain.RunCompleted)

		stored, err := l.h.st.GetPlaybookRun(l.h.ctx, playbookRun.ID)
		require.NoError(t, err)
		require.Equal(t, domain.PlaybookRunCompleted, stored.Status)

		steps, err := l.h.st.ListAttackStepsByRun(l.h.ctx, run.ID)
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(steps), 5, "ad-enumeration must record every technique")
		verified := map[string]bool{}
		for _, step := range steps {
			require.Equal(t, "success", step.Outcome, "step %s must succeed", step.TechniqueID)
			require.NotEmpty(t, step.EvidenceRefJSON, "step %s must carry evidence refs", step.TechniqueID)
			verified[step.TechniqueID] = true
		}
		for _, tech := range []string{"T1046", "T1087.002", "T1069.002", "T1482", "T1615"} {
			require.True(t, verified[tech], "missing ATT&CK step for %s", tech)
		}

		arts, err := l.h.st.ListArtifactsByRun(l.h.ctx, run.ID)
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(arts), 5, "tool evidence artifacts must exist")
		detections, err := l.h.st.ListDetectionRulesByTechnique(l.h.ctx, "T1046")
		require.NoError(t, err)
		require.NotEmpty(t, detections, "playbook detection guidance must be registered")

		events := l.h.events(run.ID)
		require.GreaterOrEqual(t, eventCount(events, "cleanup_attestation"), 1, "cleanup attestation missing")
		var attestation map[string]any
		for _, ev := range events {
			if ev.Kind == "cleanup_attestation" {
				require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &attestation))
			}
		}
		require.Equal(t, true, attestation["all_done"])
		require.NoError(t, l.h.st.VerifyEventChain(l.h.ctx))
		l.assertNoSecretLeak(t, run.ID)
		t.Logf("pass run: run=%s playbook_run=%s steps=%d artifacts=%d", run.ID, playbookRun.ID, len(steps), len(arts))
	})

	t.Run("wrong credential fails closed without false evidence", func(t *testing.T) {
		wrongSecret := "wrong-" + uuid.NewString()
		l := newLabPlaybookHarness(t, dcIP, realm, domainName, password, wrongSecret)
		l.h.gw.script = l.workerScript(t, true)
		l.h.tools.fn = l.fixtureExecutor(t, false)

		run, playbookRun, err := l.h.eng.StartPlaybookRun(l.h.ctx, testEngagementID, "ad-enumeration", "", params(l.credID), domain.OriginAPI)
		require.NoError(t, err)
		jobErr := handleRunJob(t, l.h)
		require.Error(t, jobErr, "credential failure must fail the run job, not complete it")
		require.NotContains(t, jobErr.Error(), password, "run error leaked the fixture password")
		failedRun := l.h.requireRunStatus(run.ID, domain.RunFailed)
		require.NotEmpty(t, failedRun.Error, "failed run must record an error")
		t.Logf("wrong-credential run error: %s", failedRun.Error)
		require.NotContains(t, failedRun.Error, password, "run error leaked the fixture password")

		stored, err := l.h.st.GetPlaybookRun(l.h.ctx, playbookRun.ID)
		require.NoError(t, err)
		require.Equal(t, domain.PlaybookRunFailed, stored.Status)

		steps, err := l.h.st.ListAttackStepsByRun(l.h.ctx, run.ID)
		require.NoError(t, err)
		var nmapSuccess, netexecFailed bool
		for _, step := range steps {
			t.Logf("wrong-credential step: technique=%s outcome=%s evidence=%s", step.TechniqueID, step.Outcome, step.EvidenceRefJSON)
			switch step.TechniqueID {
			case "T1046":
				nmapSuccess = step.Outcome == "success"
			case "T1087.002":
				ev := strings.TrimSpace(step.EvidenceRefJSON)
				netexecFailed = step.Outcome == "failure" && (ev == "" || ev == "[]" || ev == "null")
			}
			if step.TechniqueID != "T1046" {
				require.NotEqual(t, "success", step.Outcome, "no credential-backed step may succeed without valid credentials", step.TechniqueID)
			}
		}
		require.True(t, nmapSuccess, "credential-free nmap step may still succeed")
		require.True(t, netexecFailed, "the credential-backed technique must be recorded as failed with no evidence")
		for _, step := range steps {
			if step.TechniqueID == "T1046" {
				require.NotEmpty(t, step.EvidenceRefJSON)
			}
		}

		arts, err := l.h.st.ListArtifactsByRun(l.h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, arts, 1, "only the credential-free scan may produce an artifact")
		require.Contains(t, arts[0].Provenance, "nmap")

		events := l.h.events(run.ID)
		require.GreaterOrEqual(t, eventCount(events, "cleanup_attestation"), 1)
		require.Equal(t, 0, eventCount(events, "cleanup_failed"))
		l.assertNoSecretLeak(t, run.ID)
		t.Logf("wrong-credential run: run=%s playbook_run=%s steps=%d artifacts=%d", run.ID, playbookRun.ID, len(steps), len(arts))
	})

	t.Run("persistence cleanup drains and attests without orphans", func(t *testing.T) {
		l := newLabPlaybookHarness(t, dcIP, realm, domainName, password, "")
		l.h.gw.script = l.workerScript(t, false)
		l.h.tools.fn = l.fixtureExecutor(t, false)
		cleanupExec := &playbookCleanupExecutor{}
		l.h.eng.Cleanup = &CleanupOrchestrator{
			Store: l.h.st,
			Executors: map[domain.CleanupKind]CleanupExecutor{
				domain.CleanupKindPersistence: cleanupExec,
				domain.CleanupKindAccount:     cleanupExec,
			},
			Now: func() time.Time { return *l.h.now },
		}

		persistParams := fmt.Sprintf(`{"domain":%q,"target":%q,"credential_ref":%q,"lab_user":"rtlabuser"}`,
			realm, dcIP, l.credID)
		run, playbookRun, err := l.h.eng.StartPlaybookRun(l.h.ctx, testEngagementID, "ad-persistence-cleanup-lab", "", persistParams, domain.OriginAPI)
		require.NoError(t, err)
		l.runAndWait(t)
		l.h.requireRunStatus(run.ID, domain.RunCompleted)

		stored, err := l.h.st.GetPlaybookRun(l.h.ctx, playbookRun.ID)
		require.NoError(t, err)
		require.Equal(t, domain.PlaybookRunCompleted, stored.Status)

		actions, err := l.h.st.ListCleanupActionsByRun(l.h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, actions, 3)
		for _, action := range actions {
			require.Equal(t, domain.CleanupStatusDone, action.Status, "cleanup action %s must be done", action.ID)
		}
		items, err := l.h.st.ListPersistenceItemsByRun(l.h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, items, 3)
		for _, item := range items {
			require.Equal(t, domain.RollbackStatusDone, item.RollbackStatus)
			require.NotEmpty(t, item.CleanupActionID)
		}
		events := l.h.events(run.ID)
		require.Equal(t, 0, eventCount(events, "cleanup_failed"))
		require.GreaterOrEqual(t, eventCount(events, "cleanup_attestation"), 1)
		for _, ev := range events {
			if ev.Kind != "cleanup_attestation" {
				continue
			}
			var attestation struct {
				AllDone bool `json:"all_done"`
				Actions []struct {
					Status string `json:"status"`
				} `json:"actions"`
			}
			require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &attestation))
			require.True(t, attestation.AllDone)
			for _, action := range attestation.Actions {
				require.Equal(t, string(domain.CleanupStatusDone), action.Status)
			}
		}
		require.Equal(t, 3, cleanupExec.calls)
		l.assertNoOrphanCleanup(t, run.ID)
		l.assertNoSecretLeak(t, run.ID)
		t.Logf("cleanup run: run=%s playbook_run=%s actions=%d executor_calls=%d", run.ID, playbookRun.ID, len(actions), cleanupExec.calls)
	})

	// Production rtw (Task 11 residual risk) wires no persistence/account
	// cleanup executor yet: the orchestrator must escalate honestly instead of
	// pretending cleanup succeeded. U3 owns real rollback executors.
	t.Run("missing production cleanup executor escalates honestly", func(t *testing.T) {
		l := newLabPlaybookHarness(t, dcIP, realm, domainName, password, "")
		l.h.gw.script = l.workerScript(t, false)
		l.h.tools.fn = l.fixtureExecutor(t, false)
		l.h.eng.Cleanup = &CleanupOrchestrator{Store: l.h.st, Executors: map[domain.CleanupKind]CleanupExecutor{}, Now: func() time.Time { return *l.h.now }}

		persistParams := fmt.Sprintf(`{"domain":%q,"target":%q,"credential_ref":%q,"lab_user":"rtlabuser"}`,
			realm, dcIP, l.credID)
		run, _, err := l.h.eng.StartPlaybookRun(l.h.ctx, testEngagementID, "ad-persistence-cleanup-lab", "", persistParams, domain.OriginAPI)
		require.NoError(t, err)
		l.runAllowingCleanupError(t)
		l.h.requireRunStatus(run.ID, domain.RunCompleted)

		actions, err := l.h.st.ListCleanupActionsByRun(l.h.ctx, run.ID)
		require.NoError(t, err)
		require.NotEmpty(t, actions)
		for _, action := range actions {
			require.Equal(t, domain.CleanupStatusFailed, action.Status, "no executor must fail closed")
		}
		events := l.h.events(run.ID)
		require.GreaterOrEqual(t, eventCount(events, "cleanup_failed"), 1)
		foundAttestation := false
		for _, ev := range events {
			if ev.Kind != "cleanup_attestation" {
				continue
			}
			foundAttestation = true
			require.Contains(t, ev.PayloadJSON, `"all_done":false`)
		}
		require.True(t, foundAttestation, "even failed cleanup must attest")
		l.assertNoSecretLeak(t, run.ID)
		t.Log("production executor gap verified: cleanup escalated with all_done=false")
	})
}
