package services

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func TestCalderaProfileContract(t *testing.T) {
	p, ok := BuiltinRegistry().Get("caldera")
	require.True(t, ok)
	require.Equal(t, "caldera", p.Name)
	require.Equal(t, domain.ServiceKindC2, p.Kind)
	require.Equal(t, "pwnix-lab-caldera:local", p.ImageRef)
	require.False(t, p.LabOnly)
	require.True(t, p.RequiresLabDefault)
	require.Equal(t, "c2_listener", p.StepUpClass)
	require.Equal(t, "lab-isolated", p.LabProfile)
	require.Empty(t, p.PortsJSON, "caldera admin API must not publish host/public ports")
	require.Contains(t, p.LicenseNote, "Apache-2.0")
	require.ElementsMatch(t, []string{
		"start", "health", "rotate", "stop", "start_operation", "stop_operation",
		"list_agents", "list_abilities",
	}, p.AllowedActions)
	require.ElementsMatch(t, []string{
		"rt-lab-discovery", "rt-lab-credential",
	}, CalderaAdversaryIDs())
	require.ElementsMatch(t, []string{
		"rt-ability-whoami", "rt-ability-hostname", "rt-ability-ps", "rt-ability-netstat", "rt-ability-c2",
	}, CalderaAbilityIDs())

	var startSpec domain.ServiceActionSpec
	for _, a := range p.Actions {
		if a.Name == "start_operation" {
			startSpec = a
		}
	}
	require.Equal(t, "high", startSpec.Risk)
	require.True(t, startSpec.RequiresApproval)
	require.Equal(t, "c2_listener", startSpec.ApprovalClass)
	var schema map[string]any
	require.NoError(t, json.Unmarshal(startSpec.InputSchema, &schema))
	require.Equal(t, false, schema["additionalProperties"])
	props := schema["properties"].(map[string]any)
	require.ElementsMatch(t, []any{"atomic", "batch"}, props["planner"].(map[string]any)["enum"])
	require.ElementsMatch(t, []any{"red"}, props["group"].(map[string]any)["enum"])
	// Arbitrary adversary/ability/planner values fail strict schema validation.
	for _, bad := range []string{
		`{"adversary_id":"arbitrary-adversary"}`,
		`{"adversary_id":"rt-lab-discovery","ability_ids":["arbitrary-ability"]}`,
		`{"adversary_id":"rt-lab-discovery","planner":"custom"}`,
		`{"adversary_id":"rt-lab-discovery","group":"blue"}`,
		`{"adversary_id":"rt-lab-discovery","extra":"x"}`,
	} {
		_, err := ValidateActionInput(startSpec.InputSchema, bad)
		require.Error(t, err, bad)
	}
	_, err := ValidateActionInput(startSpec.InputSchema, `{"adversary_id":"rt-lab-discovery","ability_ids":["rt-ability-whoami"],"planner":"atomic","group":"red"}`)
	require.NoError(t, err)
}

func TestCalderaOperationAllowlistAndApproval(t *testing.T) {
	f := newSvcFixture(t)
	f.manager.Attack = attack.NewRecorder(f.st, func() time.Time { return f.now })
	sess := f.createWithApproval(t, CreateInput{
		EngagementID: "eng-lab", RunID: "run-caldera", NodeID: "node-caldera",
		Profile: "caldera", SegmentID: "seg-eng-lab",
	})
	require.NoError(t, f.manager.Start(f.ctx, sess.ID))
	started, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionKindC2, started.Kind)
	require.Equal(t, domain.SessionStatusRunning, started.Status)
	// Service container receives no host/public port mapping or host network.
	for _, spec := range f.rt.created {
		if spec.SessionID != sess.ID {
			continue
		}
		require.Equal(t, domain.EnvironmentLab, spec.Environment)
		require.NotContains(t, strings.Join(spec.Cmd, " "), "0.0.0.0")
		for _, n := range spec.Networks {
			require.NotContains(t, n.SegmentID, "host")
		}
	}

	// Schema-invalid operation submissions are rejected before an approval row
	// or exec is created.
	approvalsBefore, err := f.st.ListApprovals(f.ctx, "", "eng-lab")
	require.NoError(t, err)
	for i, bad := range []string{
		`{"adversary_id":"unknown-adversary"}`,
		`{"adversary_id":"rt-lab-discovery","ability_ids":["unknown-ability"]}`,
		`{"adversary_id":"rt-lab-discovery","planner":"custom"}`,
		`{"adversary_id":"rt-lab-discovery","group":"blue"}`,
	} {
		err = f.manager.Action(f.ctx, ActionRequest{
			SessionID: sess.ID, ActionID: "act-bad-op-" + string(rune('a'+i)),
			Action: "start_operation", InputJSON: bad,
		})
		var denied *DeniedError
		require.ErrorAs(t, err, &denied, bad)
	}
	approvalsAfterBad, err := f.st.ListApprovals(f.ctx, "", "eng-lab")
	require.NoError(t, err)
	require.Len(t, approvalsAfterBad, len(approvalsBefore))
	require.Empty(t, f.rt.execs)

	// Valid operation requests step-up approval; hash/tamper/replay all fail
	// closed and approval works single-use.
	opInput := `{"adversary_id":"rt-lab-credential","ability_ids":["rt-ability-whoami","rt-ability-c2"],"planner":"atomic","group":"red"}`
	req := ActionRequest{
		SessionID: sess.ID, ActionID: "act-start-op", Action: "start_operation", InputJSON: opInput,
	}
	err = f.manager.Action(f.ctx, req)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, "c2_listener", step.Class)
	require.NotEmpty(t, step.ApprovalID)
	require.Len(t, step.ApprovalHash, 64)
	require.Empty(t, f.rt.execs)
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "approved")
	require.NoError(t, err)
	tampered := req
	tampered.ApprovalID = step.ApprovalID
	tampered.ApprovalHash = strings.Repeat("b", 64)
	err = f.manager.Action(f.ctx, tampered)
	require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
	require.Empty(t, f.rt.execs)
	req.ApprovalID = step.ApprovalID
	req.ApprovalHash = step.ApprovalHash
	require.NoError(t, f.manager.Action(f.ctx, req))
	require.Len(t, f.rt.execs, 1)
	argv := strings.Join(f.rt.execs[0], " ")
	require.Contains(t, argv, "--adversary rt-lab-credential")
	require.Contains(t, argv, "--planner atomic")
	require.Contains(t, argv, "--group red")
	require.Contains(t, argv, "--ability rt-ability-whoami")
	require.Contains(t, argv, "--ability rt-ability-c2")
	for _, forbidden := range []string{"0.0.0.0", "127.0.0.1"} {
		require.NotContains(t, argv, forbidden)
	}
	sessNow, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Contains(t, sessNow.MetadataJSON, `"operation"`)
	require.Contains(t, sessNow.MetadataJSON, `"rt-lab-credential"`)
	consumed, err := f.st.GetApproval(f.ctx, step.ApprovalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "session_action:act-start-op", consumed.ConsumedRef)

	// Operation results map to ATT&CK steps through the U2 recorder, including
	// the shared WS4 service hook for remote-access software (T1219).
	steps, err := f.st.ListAttackStepsByRun(f.ctx, "run-caldera")
	require.NoError(t, err)
	require.Len(t, steps, 3)
	require.ElementsMatch(t, []string{"T1033", "T1071", "T1219"}, []string{steps[0].TechniqueID, steps[1].TechniqueID, steps[2].TechniqueID})
	for _, s := range steps {
		require.Equal(t, "success", s.Outcome)
		require.Equal(t, sess.ID, s.SessionID)
	}
	// Replay rejected.
	replay := req
	replay.ActionID = "act-start-op-replay"
	err = f.manager.Action(f.ctx, replay)
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)

	// list_abilities/list_agents require approval too and are read-only.
	for _, action := range []string{"list_abilities", "list_agents"} {
		listReq := ActionRequest{SessionID: sess.ID, ActionID: "act-" + action, Action: action, InputJSON: `{}`}
		err = f.manager.Action(f.ctx, listReq)
		var listStep *StepUpRequiredError
		require.ErrorAs(t, err, &listStep)
		_, err = f.approvals.Decide(f.ctx, listStep.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		listReq.ApprovalID, listReq.ApprovalHash = listStep.ApprovalID, listStep.ApprovalHash
		require.NoError(t, f.manager.Action(f.ctx, listReq))
	}

	// stop_operation requires approval and clears operation metadata.
	stopReq := ActionRequest{
		SessionID: sess.ID, ActionID: "act-stop-op", Action: "stop_operation",
		InputJSON: `{"operation_id":"op-rt-lab-credential"}`,
	}
	err = f.manager.Action(f.ctx, stopReq)
	require.ErrorAs(t, err, &step)
	_, err = f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	stopReq.ApprovalID, stopReq.ApprovalHash = step.ApprovalID, step.ApprovalHash
	require.NoError(t, f.manager.Action(f.ctx, stopReq))
	sessStopped, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.NotContains(t, sessStopped.MetadataJSON, `"operation"`)

	// Teardown cleans the service container and records cleanup attestation.
	require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{Op: "stop", SessionID: sess.ID}))
	require.Contains(t, f.rt.stopped, started.ContainerID)
	require.Contains(t, f.rt.cleaned, started.ContainerID)
	cleaned, err := f.st.GetSession(f.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusCleaned, cleaned.Status)
	cleanups, err := f.st.ListCleanupActionsByRun(f.ctx, "run-caldera")
	require.NoError(t, err)
	require.Len(t, cleanups, 1)
	require.Equal(t, domain.CleanupStatusDone, cleanups[0].Status)
	require.Contains(t, cleanups[0].AttestationJSON, `"verified":true`)
	attestations, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
	require.NoError(t, err)
	require.NotEmpty(t, attestations)

	// Production caldera without explicit campaign rule denied; with rule and
	// step-up approval allowed.
	f2 := newSvcFixture(t)
	_, err = f2.manager.Create(f2.ctx, CreateInput{
		EngagementID: "eng-prod", RunID: "run-caldera-prod", Profile: "caldera", SegmentID: "seg-eng-prod",
	})
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "explicit production campaign rule")
	pol, err := f2.st.GetEngagementPolicy(f2.ctx, "eng-prod")
	require.NoError(t, err)
	pol.CampaignRulesJSON = `[{"id":"prod-caldera","tool":"caldera","action_class":"c2_listener","environment":"production","decision":"auto_allow"}]`
	require.NoError(t, f2.st.UpsertEngagementPolicy(f2.ctx, *pol))
	prodSess := f2.createWithApproval(t, CreateInput{
		EngagementID: "eng-prod", RunID: "run-caldera-prod", NodeID: "n-prod",
		Profile: "caldera", SegmentID: "seg-eng-prod",
	})
	require.NotNil(t, prodSess)

	// Expired action approval rejected.
	f3 := newSvcFixture(t)
	sess3 := f3.createWithApproval(t, CreateInput{
		EngagementID: "eng-lab", RunID: "run-caldera-exp", Profile: "caldera", SegmentID: "seg-eng-lab",
	})
	require.NoError(t, f3.manager.Start(f3.ctx, sess3.ID))
	expReq := ActionRequest{
		SessionID: sess3.ID, ActionID: "act-exp-op", Action: "start_operation",
		InputJSON: `{"adversary_id":"rt-lab-discovery","planner":"atomic","group":"red"}`,
	}
	err = f3.manager.Action(f3.ctx, expReq)
	require.ErrorAs(t, err, &step)
	_, err = f3.approvals.Decide(f3.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	f3.now = f3.now.Add(16 * time.Minute)
	f3.manager.Now = func() time.Time { return f3.now }
	f3.approvals.Now = func() time.Time { return f3.now }
	f3.adapter.Now = func() time.Time { return f3.now }
	expReq.ApprovalID, expReq.ApprovalHash = step.ApprovalID, step.ApprovalHash
	err = f3.manager.Action(f3.ctx, expReq)
	require.ErrorIs(t, err, approval.ErrApprovalExpired)
}
