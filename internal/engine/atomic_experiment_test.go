package engine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/emulation"
	"pwnix/internal/gateway"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func TestAtomicRunnerEngineSessionArtifactAndCredentialWiring(t *testing.T) {
	env := newSessionTestEnv(t, `{"max_actions":10}`)
	pol, err := env.st.GetEngagementPolicy(env.ctx, env.engagementID)
	require.NoError(t, err)
	pol.Phase3Enabled = true
	pol.LabProfiles = []string{"lab-isolated"}
	pol.CampaignRulesJSON = "[]"
	require.NoError(t, env.st.UpsertEngagementPolicy(env.ctx, *pol))

	cred, err := env.vault.AddCredential(env.ctx, vault.AddCredentialInput{
		EngagementID: env.engagementID, Kind: domain.CredentialPassword, Principal: "atomic-user",
		Secret: []byte("AtomicSecretValue987!"), MetadataJSON: `{"source":"test"}`,
	})
	require.NoError(t, err)
	metadata := `{"secret_refs":["` + cred.ID + `"],"secret_files":{"` + cred.ID + `":"/work/.pwnix/creds/pw"}}`
	sess := env.seedSession("sess-atomic", domain.SessionKindShell, metadata)
	require.NoError(t, env.eng.ExecuteSessionOp(env.ctx, SessionOpPayload{Op: SessionOpStart, SessionID: sess.ID}))

	env.rt.execFn = func(_ runtime.WorkloadRef, cmd []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		if strings.Contains(strings.Join(cmd, " "), "rm -f") {
			return runtime.ExecResult{ExitCode: 0, Stdout: []byte("cleanup ok")}, nil
		}
		return runtime.ExecResult{
			ExitCode: 0,
			Stdout:   []byte("atomic output AtomicSecretValue987!"),
			Stderr:   []byte("password=AtomicSecretValue987!"),
		}, nil
	}
	cat, err := emulation.LoadCatalog(filepath.Join("..", "emulation", "testdata", "atomics"))
	require.NoError(t, err)
	runner := &emulation.Runner{
		Store: env.st, Attack: attack.NewRecorder(env.st, func() time.Time { return env.now }),
		Sessions: &AtomicSessionExecutor{Engine: env.eng}, Caps: env.eng.Caps, Approvals: env.eng.Approvals,
		Catalog: cat, Artifacts: env.sm, Vault: env.vault, Redactor: env.redactor,
		Now: func() time.Time { return env.now },
	}
	in := emulation.RunInput{
		EngagementID: env.engagementID, RunID: "run-atomic", NodeID: "node-atomic",
		SessionID: sess.ID, ActionID: "act-atomic", TechniqueID: "T1053.005", AtomicIndex: 0,
		CredentialRef: cred.ID,
	}
	_, err = runner.Run(env.ctx, in)
	var step *emulation.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	approved, err := env.eng.Approvals.Decide(env.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	in.ApprovalID, in.ApprovalHash = approved.ID, step.ApprovalHash
	res, err := runner.Run(env.ctx, in)
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode)
	require.NotEmpty(t, res.ArtifactID)
	require.NotEmpty(t, res.AttackStepID)
	require.NotEmpty(t, res.CleanupActionID)

	// The real session exec artifact was preserved (not overwritten by an
	// empty artifact) and contains bounded redacted bytes.
	acts, err := env.st.ListSessionActionsBySession(env.ctx, sess.ID)
	require.NoError(t, err)
	var execArtifact string
	for _, act := range acts {
		if act.ID == "act-atomic" {
			require.Equal(t, domain.SessionActionDone, act.Status)
			execArtifact = act.OutputArtifactID
		}
	}
	require.NotEmpty(t, execArtifact)
	require.Equal(t, execArtifact, res.ArtifactID)
	data, rec, err := env.sm.Read(env.ctx, res.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
	require.Contains(t, string(data), "atomic output")
	require.Contains(t, string(data), "[REDACTED]")
	require.NotContains(t, string(data), "AtomicSecretValue987!")
	require.NotContains(t, res.Output, "AtomicSecretValue987!")

	// Credential use was recorded through the production vault, and cleanup
	// completed with attestation.
	uses, err := env.st.ListSecretUses(env.ctx, cred.ID)
	require.NoError(t, err)
	require.Len(t, uses, 1)
	require.Equal(t, "atomic_run:T1053.005", uses[0].Purpose)
	cleanups, err := env.st.ListCleanupActionsByRun(env.ctx, "run-atomic")
	require.NoError(t, err)
	require.Len(t, cleanups, 1)
	require.Equal(t, domain.CleanupStatusDone, cleanups[0].Status)
	require.Contains(t, cleanups[0].AttestationJSON, `"verified":true`)
	evs, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{RunID: "run-atomic"})
	require.NoError(t, err)
	require.NotEmpty(t, evs)
	for _, ev := range evs {
		require.NotContains(t, ev.PayloadJSON, "AtomicSecretValue987!")
	}
}

func TestExperimentStepUpPausesForApprovalAndResumes(t *testing.T) {
	h := newHarness(t)
	h.seedAll(0)
	apprSvc := &approval.Service{Store: h.st, Now: func() time.Time { return *h.now }}
	h.eng.Approvals = apprSvc
	h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
		return gateway.CallResult{Text: "# Report\n\nAtomic experiment completed."}, nil
	}
	now := *h.now
	run := domain.Run{
		ID: "run-exp-stepup", EngagementID: testEngagementID, Goal: "atomic experiment",
		Origin: domain.OriginAPI, Status: domain.RunRunning, ModelRoutingJSON: "{}",
		CreatedAt: now, StartedAt: now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, run))
	node := domain.Node{
		ID: "node-exp-stepup", RunID: run.ID, Type: domain.NodeExperiment, Status: domain.NodeReady,
		Title: "atomic", InputJSON: `{"kind":"atomic","technique_id":"T1087.002"}`, OutputJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, h.st.CreateNode(h.ctx, node))

	hash := strings.Repeat("a", 64)
	calls := 0
	require.NoError(t, h.eng.RegisterExperimentKind("atomic", ExperimentNodeHandlerFunc(func(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error {
		calls++
		var in map[string]any
		require.NoError(t, json.Unmarshal([]byte(inputJSON), &in))
		approvalID, _ := in["approval_id"].(string)
		if approvalID == "" {
			pend, err := apprSvc.Request(ctx, approval.RequestInput{
				EngagementID: run.EngagementID, ApprovalKind: domain.ApprovalKindServiceAction,
				RunID: run.ID, NodeID: node.ID, Description: "atomic step", Risk: "high",
				ProposedActionJSON: `{"tool":"atomic_run"}`, InvocationHash: hash,
			})
			require.NoError(t, err)
			return &emulation.StepUpRequiredError{
				Class: "exploit", ApprovalID: pend.ID, ApprovalHash: hash,
				RequiredClasses: []string{"exploit"}, Reason: "explicit step-up required",
			}
		}
		require.Equal(t, hash, in["approval_hash"])
		_, err := apprSvc.Consume(ctx, approvalID, hash, "experiment", "atomic_run:"+node.ID)
		require.NoError(t, err)
		return nil
	})))

	require.NoError(t, h.eng.ExecuteRun(h.ctx, run.ID))
	paused := h.requireRunStatus(run.ID, domain.RunPaused)
	require.False(t, paused.PauseRequested)
	nodes := h.nodes(run.ID)
	var got domain.Node
	for _, n := range nodes {
		if n.ID == node.ID {
			got = n
		}
	}
	require.Equal(t, domain.NodeWaitingApproval, got.Status)
	var st workerNodeState
	require.NoError(t, json.Unmarshal([]byte(got.OutputJSON), &st))
	require.Equal(t, "awaiting_approval", st.Phase)
	require.NotEmpty(t, st.ApprovalID)
	require.Equal(t, hash, st.ApprovalHash)
	require.NotNil(t, st.ToolCall)
	require.Equal(t, "atomic_experiment:atomic", st.ToolCall.Name)
	require.Equal(t, 1, calls)
	require.Contains(t, h.events(run.ID), h.mustEvent(run.ID, "approval_requested"))
	require.True(t, hasEventKind(h.events(run.ID), "run_paused"))
	require.Equal(t, "awaiting_approval", lastCheckpointPhase(t, h, run.ID))
	require.False(t, hasEventKind(h.events(run.ID), "node_failed"), "step-up must pause, not fail the node")

	// Approve and resume: the scheduler retries the waiting experiment node
	// with approval_id/approval_hash injected, consumes the approval once and
	// completes the node.
	_, err := apprSvc.Decide(h.ctx, st.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	require.NoError(t, h.eng.ResumeRun(h.ctx, run.ID))
	job := h.claimJob("test-worker")
	require.Equal(t, JobKindResume, job.Kind)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))
	h.requireRunStatus(run.ID, domain.RunCompleted)
	require.Equal(t, 2, calls)
	nodes = h.nodes(run.ID)
	for _, n := range nodes {
		if n.ID == node.ID {
			got = n
		}
	}
	require.Equal(t, domain.NodeDone, got.Status)
	apr, err := h.st.GetApproval(h.ctx, st.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, apr.Status)
	require.False(t, apr.ConsumedAt.IsZero())
	require.Equal(t, "atomic_run:"+node.ID, apr.ConsumedRef)
}

func (h *harness) mustEvent(runID, kind string) domain.Event {
	h.t.Helper()
	for _, ev := range h.events(runID) {
		if ev.Kind == kind {
			return ev
		}
	}
	h.t.Fatalf("missing %s event for run %s", kind, runID)
	return domain.Event{}
}
