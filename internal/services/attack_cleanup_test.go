package services

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/runtime"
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
		require.Contains(t, actions[0].AttestationJSON, `"verified":false`)
		require.NotContains(t, actions[0].AttestationJSON, `"verified":true`)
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
		f.rt.execHook = func(cmd []string) (runtime.ExecResult, error) {
			switch strings.Join(cmd, " ") {
			case "/usr/local/bin/pwnix-msf --kill-jobs":
				return runtime.ExecResult{ExitCode: 0, Stdout: []byte(`{"action":"kill_jobs","status":"completed","jobs_killed":true}`)}, nil
			case "/usr/local/bin/pwnix-msf --list-jobs":
				return runtime.ExecResult{ExitCode: 0, Stdout: []byte(`{"action":"list_jobs","status":"completed","jobs":[],"count":0}`)}, nil
			default:
				return runtime.ExecResult{ExitCode: 64, Stderr: []byte("unsupported argv")}, nil
			}
		}
		require.NoError(t, f.manager.Stop(f.ctx, sess.ID, "msf-cleanup"))
		require.Equal(t, [][]string{
			{"/usr/local/bin/pwnix-msf", "--kill-jobs"},
			{"/usr/local/bin/pwnix-msf", "--list-jobs"},
		}, f.rt.execs, "metasploit teardown must call the synchronized wrapper flags in order")
		actions, err := f.st.ListCleanupActionsByRun(f.ctx, "run-attack-3")
		require.NoError(t, err)
		require.Len(t, actions, 1)
		require.Equal(t, domain.CleanupStatusDone, actions[0].Status)
		require.Contains(t, actions[0].AttestationJSON, `"jobs_killed":true`)
		require.Contains(t, actions[0].AttestationJSON, `"jobs_cleared":true`)
		require.Contains(t, actions[0].AttestationJSON, `"teardown_verified":true`)
		require.Contains(t, actions[0].AttestationJSON, `"verified":true`)
		require.NoError(t, f.st.VerifyEventChain(f.ctx))
	})

	t.Run("metasploit unsupported or failing job flags fail closed", func(t *testing.T) {
		cases := []struct {
			name        string
			killStdout  string
			killExit    int
			listStdout  string
			listExit    int
			wantErr     string
			wantCleared bool
		}{
			{
				name: "kill flag unsupported exit 64", killStdout: "", killExit: 64,
				listStdout: `{"jobs":[]}`, listExit: 0, wantErr: "metasploit kill jobs exited 64",
			},
			{
				name: "list flag unsupported exit 64", killStdout: `{"jobs_killed":true}`, killExit: 0,
				listStdout: "usage: pwnix-msf", listExit: 64, wantErr: "metasploit verify jobs exited 64",
			},
			{
				name: "lingering jobs JSON", killStdout: `{"jobs_killed":true}`, killExit: 0,
				listStdout: `{"action":"list_jobs","status":"completed","jobs":[{"id":"0"}],"count":1}`, listExit: 0,
				wantErr: "lingering jobs/sessions",
			},
			{
				name: "no active jobs text is not a false positive", killStdout: `{"jobs_killed":true}`, killExit: 0,
				listStdout: "No active sessions or jobs.\n", listExit: 0, wantCleared: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newSvcFixture(t)
				attachAttackRecorder(f)
				sess := f.createWithApproval(t, CreateInput{
					EngagementID: "eng-lab", RunID: "run-attack-msf-" + strings.ReplaceAll(tc.name, " ", "-"),
					NodeID: "node-msf", Profile: "metasploit", SegmentID: "seg-eng-lab",
				})
				require.NoError(t, f.manager.Start(f.ctx, sess.ID))
				f.rt.execHook = func(cmd []string) (runtime.ExecResult, error) {
					switch strings.Join(cmd, " ") {
					case "/usr/local/bin/pwnix-msf --kill-jobs":
						return runtime.ExecResult{ExitCode: tc.killExit, Stdout: []byte(tc.killStdout)}, nil
					case "/usr/local/bin/pwnix-msf --list-jobs":
						return runtime.ExecResult{ExitCode: tc.listExit, Stdout: []byte(tc.listStdout)}, nil
					default:
						return runtime.ExecResult{ExitCode: 64, Stderr: []byte("unsupported argv")}, nil
					}
				}
				err := f.manager.Stop(f.ctx, sess.ID, "msf-failure")
				actions, aerr := f.st.ListCleanupActionsByRun(f.ctx, "run-attack-msf-"+strings.ReplaceAll(tc.name, " ", "-"))
				require.NoError(t, aerr)
				require.Len(t, actions, 1)
				if tc.wantCleared {
					require.NoError(t, err)
					require.Equal(t, domain.CleanupStatusDone, actions[0].Status)
					require.Contains(t, actions[0].AttestationJSON, `"jobs_killed":true`)
					require.Contains(t, actions[0].AttestationJSON, `"jobs_cleared":true`)
					require.Contains(t, actions[0].AttestationJSON, `"teardown_verified":true`)
					require.Contains(t, actions[0].AttestationJSON, `"verified":true`)
					return
				}
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.wantErr)
				require.Equal(t, domain.CleanupStatusFailed, actions[0].Status)
				require.Contains(t, actions[0].AttestationJSON, `"teardown_verified":false`)
				require.Contains(t, actions[0].AttestationJSON, `"verified":false`)
				require.NotContains(t, actions[0].AttestationJSON, `"verified":true`)
				require.NotContains(t, actions[0].AttestationJSON, `"jobs_cleared":true`)
				require.Equal(t, [][]string{
					{"/usr/local/bin/pwnix-msf", "--kill-jobs"},
					{"/usr/local/bin/pwnix-msf", "--list-jobs"},
				}, f.rt.execs)
				sessAfter, gerr := f.st.GetSession(f.ctx, sess.ID)
				require.NoError(t, gerr)
				require.Equal(t, domain.SessionStatusFailed, sessAfter.Status)
				require.NoError(t, f.st.VerifyEventChain(f.ctx))
			})
		}
	})

	t.Run("caldera discovery abilities record verified ATT&CK steps", func(t *testing.T) {
		f := newSvcFixture(t)
		attachAttackRecorder(f)
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-attack-caldera-1", NodeID: "node-caldera",
			Profile: "caldera", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(f.ctx, sess.ID))
		input := `{"adversary_id":"rt-lab-discovery","planner":"atomic","group":"red","ability_ids":["rt-ability-whoami","rt-ability-hostname","rt-ability-ps","rt-ability-netstat"]}`
		err := f.manager.HandleOp(f.ctx, OpRequest{Op: "service_action", SessionID: sess.ID, ActionID: "act-caldera-start", Action: "start_operation", InputJSON: input})
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		_, derr := f.approvals.Decide(f.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, derr)
		require.NoError(t, f.manager.HandleOp(f.ctx, OpRequest{
			Op: "service_action", SessionID: sess.ID, ActionID: "act-caldera-start", Action: "start_operation",
			InputJSON: input, ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
		}))
		steps, serr := f.st.ListAttackStepsByRun(f.ctx, "run-attack-caldera-1")
		require.NoError(t, serr)
		byTech := map[string]domain.AttackStep{}
		for _, s := range steps {
			byTech[s.TechniqueID] = s
		}
		for _, id := range []string{"T1033", "T1082", "T1057", "T1049"} {
			step, ok := byTech[id]
			require.True(t, ok, "missing Caldera ATT&CK step %s", id)
			require.Equal(t, "discovery", step.Tactic)
			require.NotEmpty(t, step.TechniqueName)
			require.Equal(t, "success", step.Outcome)
		}
		require.Contains(t, byTech, "T1219")
		require.NoError(t, f.st.VerifyEventChain(f.ctx))
	})
}

func TestLingeringC2OutputHeuristic(t *testing.T) {
	positives := []string{
		"session-1 still active\n",
		"agent-abc running\n",
		"listener-https-8443 active\n",
		"1 active job\n",
		"Active sessions: 2\n",
		"jobs: 1\n",
		`{"action":"list_jobs","status":"completed","jobs":[{"id":"0"}],"count":1}`,
		`{"jobs":{"0":{"name":"exploit"}}}`,
		`{"sessions":["sess-1"]}`,
		`{"status":"failed","jobs":[]}`,
	}
	for _, out := range positives {
		require.True(t, lingeringC2Output([]byte(out)), "expected lingering output for %q", out)
	}
	negatives := []string{
		"",
		"ok\n",
		"No active sessions.\n",
		"No active jobs.\n",
		"No active sessions or jobs.\n",
		"No lingering sessions or agents found.\n",
		"0 active jobs\n",
		"Active sessions: 0\n",
		"Jobs\n====\n\nNo active jobs.\n",
		`{"action":"list_jobs","status":"completed","jobs":[],"count":0}`,
		`{"jobs":{}}`,
		`{"sessions":[],"agents":[]}`,
	}
	for _, out := range negatives {
		require.False(t, lingeringC2Output([]byte(out)), "unexpected lingering false positive for %q", out)
	}
}

type failingCleanupRegistrar struct {
	err error
}

func (f failingCleanupRegistrar) RegisterCleanup(context.Context, domain.CleanupAction) error {
	return f.err
}

func TestManagerStopFailsClosedWhenCleanupRegistrationFails(t *testing.T) {
	t.Run("registrar error", func(t *testing.T) {
		f := newSvcFixture(t)
		attachAttackRecorder(f)
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-attack-registrar", NodeID: "node-1",
			Profile: "sliver", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(f.ctx, sess.ID))
		// Remove the creation cleanup action so Stop must register a new
		// obligation and exercise the failing registrar path.
		require.NoError(t, deleteCleanupActionsForRun(f.ctx, f, "run-attack-registrar"))
		f.manager.Cleanup = failingCleanupRegistrar{err: errors.New("registrar unavailable")}

		err := f.manager.Stop(f.ctx, sess.ID, "registrar-fail")
		require.Error(t, err)
		require.Contains(t, err.Error(), "register cleanup action")
		require.Contains(t, err.Error(), "registrar unavailable")
		after, gerr := f.st.GetSession(f.ctx, sess.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.SessionStatusFailed, after.Status)
		require.True(t, after.StoppedAt.IsZero(), "failed Stop must not mark session stopped/cleaned")
		actions, aerr := f.st.ListCleanupActionsByRun(f.ctx, "run-attack-registrar")
		require.NoError(t, aerr)
		require.Empty(t, actions)
		attEvents, eerr := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
		require.NoError(t, eerr)
		require.Empty(t, attEvents)
		failedEvents, ferr := f.st.ListEventsFiltered(f.ctx, store.EventFilter{RunID: "run-attack-registrar", Kind: "cleanup_failed", Limit: 10})
		require.NoError(t, ferr)
		require.NotEmpty(t, failedEvents)
		require.Contains(t, failedEvents[0].PayloadJSON, `"escalation":true`)
		require.NoError(t, f.st.VerifyEventChain(f.ctx))
	})

	t.Run("store insert error", func(t *testing.T) {
		f := newSvcFixture(t)
		attachAttackRecorder(f)
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-attack-store", NodeID: "node-2",
			Profile: "sliver", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(f.ctx, sess.ID))
		require.NoError(t, deleteCleanupActionsForRun(f.ctx, f, "run-attack-store"))
		_, err := f.st.DB().ExecContext(f.ctx, `CREATE TRIGGER fail_cleanup_register BEFORE INSERT ON cleanup_actions BEGIN SELECT RAISE(ABORT,'store unavailable'); END;`)
		require.NoError(t, err)

		err = f.manager.Stop(f.ctx, sess.ID, "store-fail")
		require.Error(t, err)
		require.Contains(t, err.Error(), "register cleanup action")
		require.Contains(t, err.Error(), "store unavailable")
		after, gerr := f.st.GetSession(f.ctx, sess.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.SessionStatusFailed, after.Status)
		actions, aerr := f.st.ListCleanupActionsByRun(f.ctx, "run-attack-store")
		require.NoError(t, aerr)
		require.Empty(t, actions)
		attEvents, eerr := f.st.ListEventsFiltered(f.ctx, store.EventFilter{Kind: "cleanup_attestation"})
		require.NoError(t, eerr)
		require.Empty(t, attEvents)
		require.NoError(t, f.st.VerifyEventChain(f.ctx))
	})
}

func deleteCleanupActionsForRun(ctx context.Context, f *svcFixture, runID string) error {
	_, err := f.st.DB().ExecContext(ctx, `DELETE FROM cleanup_actions WHERE run_id=?`, runID)
	return err
}
