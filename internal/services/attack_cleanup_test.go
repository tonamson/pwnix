package services

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func attachAttackRecorder(f *svcFixture) *attack.Recorder {
	clock := func() time.Time { return f.now }
	rec := attack.NewRecorder(f.st, clock)
	rec.Caps = f.manager.Caps
	rec.Redactor = vault.NewRedactor()
	f.manager.Attack = rec
	return rec
}

func TestServiceHooksRecordAttackStepsAndC2TeardownCleanup(t *testing.T) {
	t.Run("sliver listener steps and teardown verification", func(t *testing.T) {
		f := newSvcFixture(t)
		attachAttackRecorder(f)
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-attack-1", NodeID: "node-1",
			Profile: "sliver", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(f.ctx, sess.ID))
		listenerInput := `{"op":"start","protocol":"https","port":8443,"segment_id":"seg-eng-lab"}`
		err := f.manager.HandleOp(f.ctx, OpRequest{Op: "listener", SessionID: sess.ID, ActionID: "act-listener-attack", InputJSON: listenerInput})
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		_, derr := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, derr)
		require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{
			Op: "listener", SessionID: sess.ID, ActionID: "act-listener-attack", InputJSON: listenerInput,
			ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
		}))

		steps, err := f.st.ListAttackStepsByRun(f.ctx, "run-attack-1")
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(steps), 2)
		byTech := map[string]domain.AttackStep{}
		for _, s := range steps {
			byTech[s.TechniqueID] = s
			require.Equal(t, "command-and-control", s.Tactic)
			require.NotEmpty(t, s.TechniqueName)
			require.Equal(t, sess.ID, s.SessionID)
			require.Equal(t, "seg-eng-lab", s.Target)
			require.Equal(t, "success", s.Outcome)
			require.NotZero(t, s.Timestamp)
		}
		require.Equal(t, "Application Layer Protocol", byTech["T1071"].TechniqueName)
		require.Equal(t, "Non-Standard Port", byTech["T1571"].TechniqueName)
		require.NoError(t, f.st.VerifyEventChain(f.ctx))

		// Stop verifies listener/session teardown and writes the cleanup
		// attestation through the services manager cleanup action.
		require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test-teardown"))
		stopped, err := f.st.GetSession(f.ctx, sess.ID)
		require.NoError(t, err)
		require.Equal(t, domain.SessionStatusCleaned, stopped.Status)
		actions, err := f.st.ListCleanupActionsByRun(f.ctx, "run-attack-1")
		require.NoError(t, err)
		require.Len(t, actions, 1)
		require.Equal(t, domain.CleanupStatusDone, actions[0].Status)
		require.Contains(t, actions[0].AttestationJSON, `"teardown_verified":true`)
		require.Contains(t, actions[0].AttestationJSON, `"sessions_cleared":true`)
		require.Contains(t, actions[0].AttestationJSON, `"agents_checked":true`)
		require.Contains(t, actions[0].AttestationJSON, `"verified":true`)
		attEvents, err := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
		require.NoError(t, err)
		require.NotEmpty(t, attEvents)
		require.NoError(t, f.st.VerifyEventChain(f.ctx))

		// Idempotent second Stop keeps cleanup done and adds no failure.
		require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "test-teardown-again"))
		actions, err = f.st.ListCleanupActionsByRun(f.ctx, "run-attack-1")
		require.NoError(t, err)
		require.Equal(t, domain.CleanupStatusDone, actions[0].Status)
		require.NoError(t, f.st.VerifyEventChain(f.ctx))
	})

	t.Run("c2 teardown verification failure escalates", func(t *testing.T) {
		f := newSvcFixture(t)
		attachAttackRecorder(f)
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-attack-2", NodeID: "node-2",
			Profile: "sliver", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(f.ctx, sess.ID))
		f.rt.stdout = []byte("session-1 still active\n")
		err := f.manager.Stop(f.ctx, sess.ID, "teardown-fail")
		require.Error(t, err)
		require.Contains(t, err.Error(), "lingering")
		sessAfter, gerr := f.st.GetSession(f.ctx, sess.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.SessionStatusFailed, sessAfter.Status)
		actions, aerr := f.st.ListCleanupActionsByRun(f.ctx, "run-attack-2")
		require.NoError(t, aerr)
		require.Len(t, actions, 1)
		require.Equal(t, domain.CleanupStatusFailed, actions[0].Status)
		require.Contains(t, actions[0].AttestationJSON, `"teardown_verified":false`)
		evs, eerr := f.st.ListEventsFiltered(f.ctx, store.EventFilter{RunID: "run-attack-2", Kind: "cleanup_failed", Limit: 10})
		require.NoError(t, eerr)
		require.NotEmpty(t, evs)
		require.Contains(t, evs[0].PayloadJSON, `"escalation":true`)
		require.NoError(t, f.st.VerifyEventChain(f.ctx))
	})

	t.Run("metasploit job teardown coverage", func(t *testing.T) {
		f := newSvcFixture(t)
		attachAttackRecorder(f)
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-attack-3", NodeID: "node-3",
			Profile: "metasploit", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(f.ctx, sess.ID))
		require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "msf-cleanup"))
		actions, err := f.st.ListCleanupActionsByRun(f.ctx, "run-attack-3")
		require.NoError(t, err)
		require.Len(t, actions, 1)
		require.Equal(t, domain.CleanupStatusDone, actions[0].Status)
		require.Contains(t, actions[0].AttestationJSON, `"jobs_killed":true`)
		require.Contains(t, actions[0].AttestationJSON, `"jobs_cleared":true`)
		require.Contains(t, actions[0].AttestationJSON, `"teardown_verified":true`)
		require.NoError(t, f.st.VerifyEventChain(f.ctx))
	})
}
