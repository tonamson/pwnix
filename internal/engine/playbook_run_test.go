package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/approval"
	"rtresearch/internal/attack"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/playbooks"
	"rtresearch/internal/policy"
	"rtresearch/internal/providers"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
)

func setLabEngagement(t *testing.T, h *harness) {
	t.Helper()
	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng.Environment = domain.EnvironmentLab
	eng.Profile = domain.EngagementProfileAPTInternal
	eng.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
}

func seedTopologyAsset(t *testing.T, h *harness, id, ip string) {
	t.Helper()
	now := *h.now
	require.NoError(t, h.st.CreateSegment(h.ctx, domain.Segment{
		ID: "seg-" + id, EngagementID: testEngagementID, Name: "LAN " + id,
		Zone: domain.ZoneInternal, CIDR: "10.0.0.0/24", Profile: domain.SegmentProfileInternal,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateAsset(h.ctx, domain.Asset{
		ID: "asset-" + id, EngagementID: testEngagementID, Kind: domain.AssetHost,
		Name: "host " + id, IP: ip, SegmentID: "seg-" + id, Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}))
}

func playbookHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.seedAll(0)
	setLabEngagement(t, h)
	seedTopologyAsset(t, h, "dc", "10.0.0.10")
	clock := func() time.Time { return *h.now }
	h.eng.Playbooks = playbooks.NewService(h.st, clock)
	h.eng.Attack = attack.NewRecorder(h.st, clock)
	h.eng.Caps = &policy.CapTracker{Store: h.st, Now: clock}
	return h
}

func upsertTestPlaybook(t *testing.T, h *harness, name, environment string, techniques []playbooks.PlaybookTechnique) domain.Playbook {
	t.Helper()
	spec := playbooks.PlaybookSpec{
		Name:        name,
		Version:     "1",
		Profile:     "apt",
		Description: "Test playbook " + name,
		Environment: environment,
		Params: []playbooks.PlaybookParam{{
			Name: "credential_ref", Type: "credential_ref",
		}},
		Techniques: techniques,
	}
	require.NoError(t, playbooks.ValidateSpec(spec))
	body, err := playbooks.MarshalSpec(spec)
	require.NoError(t, err)
	now := *h.now
	p := domain.Playbook{
		ID:          uuid.NewString(),
		Name:        name,
		Version:     "1",
		Profile:     domain.PlaybookProfileAPT,
		Description: spec.Description,
		SpecJSON:    string(body),
		License:     "Apache-2.0",
		LicenseNote: "test license note",
		Trust:       domain.PlaybookTrustDerived,
		Enabled:     true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	got, err := h.st.UpsertPlaybook(h.ctx, p)
	require.NoError(t, err)
	return got
}

func nmapTechnique(title string) playbooks.PlaybookTechnique {
	return playbooks.PlaybookTechnique{
		ID:            "T1046",
		Tactic:        "discovery",
		Name:          "Network Service Discovery",
		NodeRole:      agents.RoleRecon,
		Title:         title,
		Instructions:  "Run the allowlisted nmap scan and attach the XML artifact.",
		ToolAllowlist: []string{"nmap_scan"},
		Inputs:        map[string]any{"targets": []any{"10.0.0.10"}, "ports": "445"},
		Risk:          "low",
		ApprovalHint:  "none",
		Verification:  "nmap output artifact referenced",
		Detection:     []string{"Network service scan detection: monitor connection bursts to AD ports"},
	}
}

func winrmPersistenceTechnique(title string, withCleanup bool) playbooks.PlaybookTechnique {
	tech := playbooks.PlaybookTechnique{
		ID:            "T1053.005",
		Tactic:        "persistence",
		Name:          "Scheduled Task",
		NodeRole:      agents.RoleExploit,
		Title:         title,
		Instructions:  "Create the scheduled task through the allowlisted WinRM/PowerShell tool.",
		ToolAllowlist: []string{"winrm_powershell"},
		Inputs: map[string]any{
			"target":         "10.0.0.10",
			"script":         "schtasks /create /tn RT-Lab-T1053 /tr cmd.exe /sc once /st 23:59",
			"credential_ref": "{{credential_ref}}",
		},
		Risk:         "high",
		ApprovalHint: "none",
		Verification: "scheduled task listed",
	}
	if withCleanup {
		tech.Cleanup = []playbooks.PlaybookCleanupEntry{{
			Kind:        "persistence",
			Description: "Delete scheduled task RT-Lab-T1053 and verify",
		}}
	}
	return tech
}

func workerReportJSON(t *testing.T) string {
	t.Helper()
	return reportJSON(t, "playbook step done", []string{"observed tool output"}, nil, nil)
}

func scriptPlaybookWorker(t *testing.T, h *harness, toolName, toolArgs string, plannerCalls *int) {
	t.Helper()
	turns := map[string]int{}
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		switch req.AgentRole {
		case agents.RolePlanner:
			if plannerCalls != nil {
				*plannerCalls = *plannerCalls + 1
			}
			return gateway.CallResult{}, fmt.Errorf("planner must not run for a compiled playbook")
		case agents.RoleRecon, agents.RoleExploit, agents.RoleAnalyst:
			turns[req.NodeID]++
			if turns[req.NodeID] == 1 {
				if len(req.Req.Tools) != 1 {
					return gateway.CallResult{}, fmt.Errorf("expected exactly one allowlisted tool, got %d", len(req.Req.Tools))
				}
				return gateway.CallResult{ToolCalls: []providers.ToolCall{{
					ID: "call-" + req.NodeID, Name: toolName, Arguments: toolArgs,
				}}}, nil
			}
			return gateway.CallResult{Text: workerReportJSON(t)}, nil
		case agents.RoleVerifier:
			if len(req.Req.Tools) != 0 {
				return gateway.CallResult{}, fmt.Errorf("verifier playbook node must see no tools, got %d", len(req.Req.Tools))
			}
			return gateway.CallResult{Text: reportJSON(t, "verified evidence and cleanup", []string{"cleanup checked"}, nil, nil)}, nil
		case agents.RoleReporter:
			return gateway.CallResult{Text: "Playbook run complete. Persistence and evasion activity was not performed beyond the lab plan."}, nil
		default:
			return gateway.CallResult{}, fmt.Errorf("unexpected role %q", req.AgentRole)
		}
	}
}

func toolCallWithArtifact(id, runID, nodeID, toolName string) toolexec.ExecuteResult {
	return toolexec.ExecuteResult{
		Invocation: domain.ToolInvocation{
			ID: id, RunID: runID, NodeID: nodeID, ToolName: toolName,
			Status: domain.InvocationDone, StdoutArtifactID: "stdout-" + id,
		},
		Output:    "tool output",
		Artifacts: []domain.Artifact{{ID: "artifact-" + id, RunID: runID, Provenance: "tool:" + toolName}},
	}
}

func handleRunJob(t *testing.T, h *harness) error {
	t.Helper()
	job := h.claimJob("test-worker")
	return h.eng.HandleJob(h.ctx, *job)
}

func TestPlaybookRunCompilesWithoutLLMAndRecordsAttackSteps(t *testing.T) {
	h := playbookHarness(t)
	pb := upsertTestPlaybook(t, h, "test-enum", "lab", []playbooks.PlaybookTechnique{nmapTechnique("Scan DC ports")})
	plannerCalls := 0
	scriptPlaybookWorker(t, h, "nmap_scan", `{"targets":["10.0.0.10"],"ports":"445","service_detect":true}`, &plannerCalls)
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
		require.Equal(t, "nmap_scan", req.ToolName)
		return toolCallWithArtifact(fmt.Sprintf("inv-%d", idx), req.RunID, req.NodeID, req.ToolName), nil
	}

	run, playbookRun, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-enum", "", "{}", domain.OriginAPI)
	require.NoError(t, err)
	require.NotNil(t, run)
	require.Equal(t, domain.RunQueued, run.Status)
	require.Contains(t, run.Goal, "Test playbook test-enum")
	require.Contains(t, run.Goal, "T1046 Network Service Discovery")
	require.Equal(t, domain.PlaybookRunPending, playbookRun.Status)

	nodes := h.nodes(run.ID)
	require.Len(t, nodes, 1)
	require.Equal(t, domain.NodePlan, nodes[0].Type)
	var planInput compiledPlanInput
	require.NoError(t, json.Unmarshal([]byte(nodes[0].InputJSON), &planInput))
	require.Equal(t, pb.ID, planInput.PlaybookID)
	require.Equal(t, playbookRun.ID, planInput.PlaybookRunID)
	require.NotEmpty(t, planInput.CompiledPlan)
	require.Len(t, planInput.TechniqueContext, 2)
	require.Equal(t, "pb-"+pb.ID+"-t0", planInput.TechniqueContext[0]["node_id"])

	require.NoError(t, handleRunJob(t, h))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Equal(t, 0, plannerCalls, "compiled playbook must not call the LLM planner")
	for _, role := range h.router.roleList() {
		require.NotEqual(t, agents.RolePlanner, role)
	}

	techNode := h.nodeByRole(run.ID, agents.RoleRecon)
	require.Equal(t, domain.NodeDone, techNode.Status)
	var techInput workerNodeInput
	require.NoError(t, json.Unmarshal([]byte(techNode.InputJSON), &techInput))
	require.True(t, techInput.PlaybookNode)
	require.Equal(t, []string{"nmap_scan"}, techInput.AllowedTools)
	require.Equal(t, "T1046", techInput.PlaybookContext["technique_id"])
	require.Equal(t, playbookRun.ID, techInput.PlaybookRunID)

	verifierNode := h.nodeByRole(run.ID, agents.RoleVerifier)
	require.Equal(t, domain.NodeDone, verifierNode.Status)
	require.Contains(t, verifierNode.Title, "Verify evidence and cleanup")
	var verifierInput workerNodeInput
	require.NoError(t, json.Unmarshal([]byte(verifierNode.InputJSON), &verifierInput))
	require.Empty(t, verifierInput.AllowedTools, "verifier sees no tools")
	require.Equal(t, "verify_cleanup", verifierInput.PlaybookContext["kind"])

	evs := h.events(run.ID)
	require.GreaterOrEqual(t, eventIndex(evs, "node_started", verifierNode.ID), 0)
	require.Greater(t, eventIndex(evs, "node_started", verifierNode.ID), eventIndex(evs, "node_started", techNode.ID), "final verifier must start after the technique node")
	require.Equal(t, 1, eventCount(evs, "attack_step_recorded"))
	require.Equal(t, 1, eventCount(evs, "playbook_run_started"))
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	steps, err := h.st.ListAttackStepsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, "T1046", steps[0].TechniqueID)
	require.Equal(t, "10.0.0.10", steps[0].Target)
	require.NotEmpty(t, steps[0].InvocationID)
	require.NotEmpty(t, steps[0].EvidenceRefJSON)

	stored, err := h.st.GetPlaybookRun(h.ctx, playbookRun.ID)
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookRunCompleted, stored.Status)
	require.False(t, stored.StartedAt.IsZero())
	require.False(t, stored.EndedAt.IsZero())

	detections, err := h.st.ListDetectionRulesByTechnique(h.ctx, "T1046")
	require.NoError(t, err)
	require.NotEmpty(t, detections)
	require.Equal(t, "playbook:test-enum@1", detections[0].Source)
	require.Equal(t, "Apache-2.0", detections[0].License)
	require.Equal(t, "test license note", detections[0].LicenseNote)
	require.Equal(t, domain.PlaybookTrustDerived, detections[0].EffectiveTrust())
	require.Contains(t, detections[0].ProvenanceJSON, pb.ID)
	require.Contains(t, detections[0].ProvenanceJSON, "T1046")
}

type playbookCleanupExecutor struct {
	calls int
}

func (f *playbookCleanupExecutor) Execute(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	f.calls++
	return "cleanup-artifact", `{"removed":true}`, nil
}

func TestPersistenceTechniqueRegistersCleanupOrFailsClosed(t *testing.T) {
	t.Run("declared cleanup is registered drained and attested", func(t *testing.T) {
		h := playbookHarness(t)
		exec := &playbookCleanupExecutor{}
		h.eng.Cleanup = &CleanupOrchestrator{
			Store:     h.st,
			Executors: map[domain.CleanupKind]CleanupExecutor{domain.CleanupKindPersistence: exec},
			Now:       func() time.Time { return *h.now },
		}
		upsertTestPlaybook(t, h, "test-persist", "lab", []playbooks.PlaybookTechnique{winrmPersistenceTechnique("Install scheduled task", true)})
		scriptPlaybookWorker(t, h, "winrm_powershell", `{"target":"10.0.0.10","script":"schtasks /create /tn RT-Lab-T1053","credential_ref":"cred-1"}`, nil)
		h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, idx int) (toolexec.ExecuteResult, error) {
			return toolCallWithArtifact(fmt.Sprintf("persist-%d", idx), req.RunID, req.NodeID, req.ToolName), nil
		}

		run, playbookRun, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-persist", "", `{"credential_ref":"cred-1"}`, domain.OriginAPI)
		require.NoError(t, err)
		require.NoError(t, handleRunJob(t, h))
		h.requireRunStatus(run.ID, domain.RunCompleted)
		require.Equal(t, 1, exec.calls)

		items, err := h.st.ListPersistenceItemsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, items, 1)
		require.Equal(t, domain.RollbackStatusDone, items[0].RollbackStatus)
		require.NotEmpty(t, items[0].CleanupActionID)
		actions, err := h.st.ListCleanupActionsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, actions, 1)
		require.Equal(t, domain.CleanupStatusDone, actions[0].Status)
		require.Equal(t, "cleanup-artifact", actions[0].ResultArtifactID)
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cleanup_attestation"))
		require.Equal(t, 1, eventCount(evs, "cleanup_action"))
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
		stored, err := h.st.GetPlaybookRun(h.ctx, playbookRun.ID)
		require.NoError(t, err)
		require.Equal(t, domain.PlaybookRunCompleted, stored.Status)
	})

	t.Run("missing cleanup plan denies before execution", func(t *testing.T) {
		h := playbookHarness(t)
		h.eng.Cleanup = &CleanupOrchestrator{Store: h.st, Executors: map[domain.CleanupKind]CleanupExecutor{domain.CleanupKindPersistence: &playbookCleanupExecutor{}}, Now: func() time.Time { return *h.now }}

		plan := agents.PlanResult{
			Rationale: "manual persistence without cleanup",
			AddNodes: []agents.PlanNode{{
				Title: "Persistence step", AgentRole: agents.RoleExploit,
				Instructions: "create task", SuccessCriteria: "done", ToolIntent: []string{"winrm_powershell"},
			}},
		}
		planRaw, err := json.Marshal(plan)
		require.NoError(t, err)
		inputRaw, err := json.Marshal(compiledPlanInput{
			PlaybookID: "test-no-cleanup", PlaybookRunID: "", PlaybookName: "test-no-cleanup",
			PlaybookVersion: "1", CompiledPlan: planRaw,
			TechniqueContext: []map[string]string{{
				"node_id": "pb-test-no-cleanup-t0", "technique_id": "T1053.005",
				"tactic": "persistence", "title": "Install scheduled task", "cleanup": "",
			}},
		})
		require.NoError(t, err)

		run, err := h.eng.StartRun(h.ctx, testEngagementID, "manual persistence", domain.OriginAPI, "")
		require.NoError(t, err)
		planNode := h.findNodeByType(run.ID, domain.NodePlan)
		planNode.InputJSON = string(inputRaw)
		require.NoError(t, h.st.UpdateNode(h.ctx, *planNode))
		scriptPlaybookWorker(t, h, "winrm_powershell", `{"target":"10.0.0.10","script":"schtasks /create","credential_ref":"cred-1"}`, nil)

		require.NoError(t, handleRunJob(t, h))
		h.requireRunStatus(run.ID, domain.RunCompleted)
		require.Empty(t, h.tools.snapshot(), "denied persistence action must not reach the sandbox")
		evs := h.events(run.ID)
		require.Equal(t, 1, eventCount(evs, "cleanup_plan_missing"))
		require.Equal(t, 0, eventCount(evs, "approval_requested"))
		items, err := h.st.ListPersistenceItemsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, items)
		actions, err := h.st.ListCleanupActionsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, actions)
		require.NoError(t, h.st.VerifyEventChain(h.ctx))
	})
}

func TestPlaybookEnvironmentGuard(t *testing.T) {
	h := playbookHarness(t)
	upsertTestPlaybook(t, h, "test-lab-only", "lab", []playbooks.PlaybookTechnique{nmapTechnique("Lab scan")})
	upsertTestPlaybook(t, h, "test-prod-only", "production", []playbooks.PlaybookTechnique{nmapTechnique("Prod scan")})
	upsertTestPlaybook(t, h, "test-any-env", "any", []playbooks.PlaybookTechnique{nmapTechnique("Any scan")})

	_, _, err := h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-prod-only", "", "{}", domain.OriginAPI)
	require.ErrorIs(t, err, ErrPlaybookEnvironmentMismatch)
	evs, lerr := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: "playbook_environment_mismatch", Limit: 5})
	require.NoError(t, lerr)
	require.NotEmpty(t, evs)

	_, _, err = h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-lab-only", "", "{}", domain.OriginAPI)
	require.NoError(t, err)
	_, _, err = h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-any-env", "", "{}", domain.OriginAPI)
	require.NoError(t, err)

	eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
	require.NoError(t, err)
	eng.Environment = domain.EnvironmentProduction
	eng.UpdatedAt = *h.now
	require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))
	_, _, err = h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-lab-only", "", "{}", domain.OriginAPI)
	require.ErrorIs(t, err, ErrPlaybookEnvironmentMismatch)
	_, _, err = h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-prod-only", "", "{}", domain.OriginAPI)
	require.NoError(t, err)
}

func TestSupervisorOrchestrationPlaybookTools(t *testing.T) {
	h := playbookHarness(t)
	upsertTestPlaybook(t, h, "test-supervisor", "lab", []playbooks.PlaybookTechnique{nmapTechnique("Supervisor scan")})
	require.NoError(t, h.st.CreateFinding(h.ctx, domain.Finding{
		ID: "finding-1", EngagementID: testEngagementID, RunID: "some-run", NodeID: "node-1",
		Title: "Exposed SMB", Severity: domain.SeverityHigh, VulnClass: "network",
		Status: domain.FindingStatusCandidate, Summary: "sensitive raw summary",
		Impact: "raw impact", Remediation: "raw remediation",
		AttackTechniqueIDsJSON: `["T1021.002"]`, ProvenanceAgent: agents.RoleRecon,
		VerificationPolicy: domain.VerificationPolicyStandard, CreatedAt: *h.now, UpdatedAt: *h.now,
	}))

	tools := &supervisorTools{engine: h.eng, threadID: "thread-1", engagementID: testEngagementID}
	runID, playbookRunID, err := tools.RunPlaybook(h.ctx, testEngagementID, "test-supervisor", "{}")
	require.NoError(t, err)
	require.NotEmpty(t, runID)
	require.NotEmpty(t, playbookRunID)
	evs, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: "supervisor_run_playbook", Limit: 5})
	require.NoError(t, err)
	require.Len(t, evs, 1)

	topo, err := tools.GetTopology(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.NotEmpty(t, topo.Segments)
	require.NotEmpty(t, topo.Assets)
	for _, seg := range topo.Segments {
		require.Equal(t, "{}", seg.AttributesJSON)
	}
	for _, asset := range topo.Assets {
		require.Equal(t, "{}", asset.AttributesJSON)
	}

	findings, err := tools.ListFindings(h.ctx, testEngagementID, "")
	require.NoError(t, err)
	require.Len(t, findings, 1)
	require.Equal(t, "Exposed SMB", findings[0].Title)
	require.Empty(t, findings[0].Summary, "raw evidence-ish summary must be stripped")
	require.Empty(t, findings[0].Impact)
	require.JSONEq(t, `["T1021.002"]`, findings[0].AttackTechniqueIDsJSON)

	require.Error(t, tools.ProposeCleanup(h.ctx, testEngagementID, "other-run", "stop it"))
	require.NoError(t, tools.ProposeCleanup(h.ctx, testEngagementID, runID, "remove lab artifact AKIAABCDEFGHIJKLMNOP password=hunter2"))
	props, err := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: "cleanup_proposed", Limit: 5})
	require.NoError(t, err)
	require.Len(t, props, 1)
	require.NotContains(t, props[0].PayloadJSON, "AKIAABCDEFGHIJKLMNOP")
	require.NotContains(t, props[0].PayloadJSON, "hunter2")
	actions, err := h.st.ListCleanupActionsByRun(h.ctx, runID)
	require.NoError(t, err)
	require.Empty(t, actions, "proposal must never execute or create cleanup")

	spec, ok := LookupInternalTool(agents.ToolRunPlaybook)
	require.True(t, ok)
	require.Equal(t, []string{agents.RoleSupervisor}, spec.Roles)
	for _, role := range []string{agents.RoleRecon, agents.RoleAnalyst, agents.RoleExploit, agents.RoleVerifier} {
		for _, listed := range ListInternalTools(role) {
			require.NotEqual(t, agents.ToolRunPlaybook, listed.Name, "run_playbook must never be visible to worker role %s", role)
		}
	}

	otherEng := domain.Engagement{
		ID: "eng-2", Name: "Other", Client: "Acme", ContractRef: "C-2", AuthorizedBy: "tester",
		Status: domain.EngagementActive, ValidFrom: h.now.Add(-time.Hour), ValidTo: h.now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateEngagement(h.ctx, otherEng))
	require.Error(t, tools.ProposeCleanup(h.ctx, otherEng.ID, runID, "cross engagement"))
}

func TestPlaybookApprovalPendingDoesNotRecordAttackStep(t *testing.T) {
	h := playbookHarness(t)
	h.eng.Approvals = &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	run, node := newInternalRunNode(h, agents.RoleRecon)
	input, err := json.Marshal(workerNodeInput{
		Instructions: "scan", SuccessCriteria: "done",
		PlaybookNode: true, AllowedTools: []string{"nmap_scan"},
		PlaybookContext: map[string]string{"technique_id": "T1046", "tactic": "discovery"},
	})
	require.NoError(t, err)
	node.InputJSON = string(input)
	require.NoError(t, h.st.UpdateNode(h.ctx, *node))

	toolCalls := 0
	h.tools.fn = func(ctx context.Context, req toolexec.ExecuteRequest, _ int) (toolexec.ExecuteResult, error) {
		if req.ApprovalID == "" {
			return toolexec.ExecuteResult{}, &toolexec.ApprovalRequiredError{
				ApprovalID: "appr-attack",
				Approval: domain.Approval{
					RunID: req.RunID, NodeID: req.NodeID, ToolInvocationID: "inv-attack",
					Risk: "medium", ProposedActionJSON: `{"tool":"nmap_scan"}`, Status: domain.ApprovalPending,
				},
			}
		}
		toolCalls++
		return toolexec.ExecuteResult{
			Invocation: domain.ToolInvocation{
				ID: "inv-attack", RunID: req.RunID, NodeID: req.NodeID,
				ToolName: req.ToolName, Status: domain.InvocationDone,
			},
			Output: "ok",
		}, nil
	}
	call := providers.ToolCall{ID: "call-attack", Name: "nmap_scan", Arguments: `{"targets":["10.0.0.10"],"ports":"445"}`}
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	require.Equal(t, 0, toolCalls)
	steps, err := h.st.ListAttackStepsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, steps, "approval-pending invocation must not record an ATT&CK step")

	require.NoError(t, h.st.DecideApproval(h.ctx, "appr-attack", domain.ApprovalApproved, "ok", *h.now))
	outcome, err = h.eng.executeApprovedToolCall(h.ctx, run, node, call, "appr-attack")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.Equal(t, 1, toolCalls)
	steps, err = h.st.ListAttackStepsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, steps, 1, "only the executed invocation records one ATT&CK step")
	require.Equal(t, "T1046", steps[0].TechniqueID)
	require.Equal(t, "success", steps[0].Outcome)
}

func TestRunPlaybookInternalToolApprovalHashDeterministic(t *testing.T) {
	spec, ok := LookupInternalTool(agents.ToolRunPlaybook)
	require.True(t, ok)
	meta, err := spec.PolicyMeta(nil)
	require.NoError(t, err)
	args := json.RawMessage(`{"engagement_id":"eng-1","playbook":"ad-enumeration"}`)
	first, err := computeInternalApprovalHash(spec, "eng-1", agents.ToolRunPlaybook, args, meta)
	require.NoError(t, err)
	second, err := computeInternalApprovalHash(spec, "eng-1", agents.ToolRunPlaybook, args, meta)
	require.NoError(t, err)
	require.Equal(t, first, second)
	require.Len(t, first, 64)
	other, err := computeInternalApprovalHash(spec, "eng-1", agents.ToolRunPlaybook, json.RawMessage(`{"engagement_id":"eng-1","playbook":"other"}`), meta)
	require.NoError(t, err)
	require.NotEqual(t, first, other)
}

func TestStartPlaybookRunRejectsInactiveAndExpiredEngagement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*domain.Engagement, time.Time)
	}{
		{name: "inactive", mutate: func(e *domain.Engagement, now time.Time) {
			e.Status = domain.EngagementArchived
		}},
		{name: "expired", mutate: func(e *domain.Engagement, now time.Time) {
			e.ValidTo = now.Add(-time.Minute)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := playbookHarness(t)
			upsertTestPlaybook(t, h, "test-auth-guard", "any", []playbooks.PlaybookTechnique{nmapTechnique("Auth guard scan")})
			eng, err := h.st.GetEngagement(h.ctx, testEngagementID)
			require.NoError(t, err)
			tc.mutate(eng, *h.now)
			eng.UpdatedAt = *h.now
			require.NoError(t, h.st.UpdateEngagement(h.ctx, *eng))

			_, _, err = h.eng.StartPlaybookRun(h.ctx, testEngagementID, "test-auth-guard", "", "{}", domain.OriginAPI)
			require.ErrorIs(t, err, ErrEngagementNotAuthorized)
			runs, lerr := h.st.ListRunsByEngagement(h.ctx, testEngagementID)
			require.NoError(t, lerr)
			require.Empty(t, runs, "rejected start must not create a run")
			prs, lerr := h.st.ListPlaybookRunsByEngagement(h.ctx, testEngagementID)
			require.NoError(t, lerr)
			require.Empty(t, prs, "rejected start must not create a playbook run")
			evs, lerr := h.st.ListEventsFiltered(h.ctx, store.EventFilter{Kind: "playbook_run_started", Limit: 5})
			require.NoError(t, lerr)
			require.Empty(t, evs, "rejected start must not emit playbook_run_started")
		})
	}
}
