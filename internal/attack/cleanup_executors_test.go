package attack

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type fakeCleanupCommandRunner struct {
	mu       sync.Mutex
	requests []CleanupCommandRequest
	fn       func(req CleanupCommandRequest) (CleanupCommandResult, error)
}

func (f *fakeCleanupCommandRunner) RunCommand(ctx context.Context, req CleanupCommandRequest) (CleanupCommandResult, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	fn := f.fn
	f.mu.Unlock()
	if fn == nil {
		if req.Verify {
			return CleanupCommandResult{ExitCode: 0, Stdout: []byte("no matching object\n"), Verified: true}, nil
		}
		return CleanupCommandResult{ExitCode: 0, Stdout: []byte("removed\n"), Verified: true}, nil
	}
	return fn(req)
}

func (f *fakeCleanupCommandRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeCleanupCommandRunner) snapshot() []CleanupCommandRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]CleanupCommandRequest(nil), f.requests...)
}

type fakeCloudCleanup struct {
	mu      sync.Mutex
	calls   int
	actions []domain.CleanupAction
	fn      func(ctx context.Context, action domain.CleanupAction) (string, string, error)
}

func (f *fakeCloudCleanup) Execute(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	f.mu.Lock()
	f.calls++
	f.actions = append(f.actions, action)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, action)
	}
	return "art-cloud", `{"provider":"aws","account":"123456789012","checked":2,"deleted":1,"failed":0,"verified":true}`, nil
}

type fakeSessionStopper struct {
	mu     sync.Mutex
	calls  []string
	onStop func(ctx context.Context, sessionID string) error
}

func (f *fakeSessionStopper) Stop(ctx context.Context, sessionID, reason string) error {
	f.mu.Lock()
	f.calls = append(f.calls, sessionID+":"+reason)
	fn := f.onStop
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, sessionID)
	}
	return nil
}

func newCleanupTestFixture(t *testing.T) (*store.Store, context.Context, time.Time, *artifacts.Store) {
	t.Helper()
	st, ctx, now := newPersistenceTestStore(t)
	art := &artifacts.Store{Records: st, Dir: t.TempDir(), Now: func() time.Time { return now }}
	return st, ctx, now, art
}

func TestCleanupExecutorsAllCommandKindsVerifiedAndRedacted(t *testing.T) {
	st, ctx, now, art := newCleanupTestFixture(t)
	rec := newPersistenceRecorder(st, now)
	rec.Redactor.AddSecret(persistenceTestSecret)

	runner := &fakeCleanupCommandRunner{fn: func(req CleanupCommandRequest) (CleanupCommandResult, error) {
		if req.Verify {
			return CleanupCommandResult{
				ExitCode: 0,
				Stdout:   []byte("no matching object\n"),
				Stderr:   []byte("verify note token=" + persistenceTestSecret + "\n"),
				Verified: true,
			}, nil
		}
		return CleanupCommandResult{
			ExitCode: 0,
			Stdout:   []byte("rollback done password=" + persistenceTestSecret + "\n"),
			Stderr:   []byte("stderr token=" + persistenceTestSecret + "\n"),
			Verified: true,
		}, nil
	}}
	execs := &CleanupExecutors{
		Store: st, Redactor: rec.Redactor, Now: func() time.Time { return now },
		Timeout: 2 * time.Second, Artifacts: art, CommandRunner: runner,
	}

	cases := []struct {
		name        string
		techniqueID string
		target      string
		scopeTarget string
		kind        domain.CleanupKind
		command     string
	}{
		{
			name: "persistence", techniqueID: "T1053.005", target: "10.10.0.5", scopeTarget: "10.10.0.5",
			kind:    domain.CleanupKindPersistence,
			command: `{"session_id":"sess-1","argv":["schtasks","/delete","/tn","RT-Lab-T1053"],"verify":{"type":"marker_absent","value":"RT-Lab-T1053"}}`,
		},
		{
			name: "account", techniqueID: "T1136.001", target: "account:svc-lab", scopeTarget: "10.10.0.5",
			kind:    domain.CleanupKindAccount,
			command: `{"session_id":"sess-1","scope_target":"10.10.0.5","argv":["net","user","svc-lab","/delete"],"verify":{"type":"marker_absent","value":"svc-lab"}}`,
		},
		{
			name: "file", techniqueID: "T1070.004", target: "file:/tmp/rt-data", scopeTarget: "10.10.0.5",
			kind:    domain.CleanupKindFile,
			command: `{"session_id":"sess-1","scope_target":"10.10.0.5","argv":["rm","-f","/tmp/rt-data"],"verify":{"type":"marker_absent","value":"/tmp/rt-data"}}`,
		},
		{
			name: "dns", techniqueID: "T1071", target: "dns:stale.lab", scopeTarget: "10.10.0.5",
			kind:    domain.CleanupKindDNS,
			command: `{"session_id":"sess-1","scope_target":"10.10.0.5","record":"stale.lab","record_type":"A","argv":["dns-delete","stale.lab"],"verify":{"type":"marker_absent","value":"stale.lab"}}`,
		},
		{
			name: "other", techniqueID: "T1070", target: "10.10.0.5", scopeTarget: "10.10.0.5",
			kind:    domain.CleanupKindOther,
			command: `{"session_id":"sess-1","scope_target":"10.10.0.5","executor":"session_command","argv":["cleanup-helper","--all"],"verify":{"type":"exit_zero"}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			actionID, err := rec.RecordPersistence(ctx, PersistenceInput{
				EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
				TechniqueID: tc.techniqueID, Target: tc.target, ScopeTarget: tc.scopeTarget, TargetPort: 445,
				CleanupKind: tc.kind, CommandJSON: tc.command, Description: tc.name + " rollback",
			})
			require.NoError(t, err)
			action, err := st.GetCleanupAction(ctx, actionID)
			require.NoError(t, err)

			artifactID, attestation, err := execs.Execute(ctx, *action)
			require.NoError(t, err)
			require.NotEmpty(t, artifactID)
			require.NotContains(t, attestation, persistenceTestSecret)
			var att map[string]any
			require.NoError(t, json.Unmarshal([]byte(attestation), &att))
			require.Equal(t, true, att["verified"])
			require.NotEmpty(t, att["verified_at"])
			require.Equal(t, string(tc.kind), att["kind"])
			require.Equal(t, artifactID, att["output_artifact_id"])

			data, recArt, err := art.Read(ctx, artifactID, 1<<20)
			require.NoError(t, err)
			require.Equal(t, domain.ArtifactUntrusted, recArt.Trust)
			require.NotContains(t, string(data), persistenceTestSecret)
			require.Contains(t, string(data), "[REDACTED]")
			require.NotContains(t, action.CommandJSON, persistenceTestSecret)

			items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
			require.NoError(t, err)
			var linked *domain.PersistenceItem
			for i := range items {
				if items[i].CleanupActionID == action.ID {
					linked = &items[i]
				}
			}
			require.NotNil(t, linked)
			require.Equal(t, domain.RollbackStatusDone, linked.RollbackStatus)

			// Idempotent double-run: repeating the executor is safe and keeps
			// rollback status terminal/done.
			_, attestation2, err := execs.Execute(ctx, *action)
			require.NoError(t, err)
			require.NotContains(t, attestation2, persistenceTestSecret)
			items, err = st.ListPersistenceItemsByRun(ctx, "run-1")
			require.NoError(t, err)
			for _, item := range items {
				if item.CleanupActionID == action.ID {
					require.Equal(t, domain.RollbackStatusDone, item.RollbackStatus)
				}
			}
			require.NoError(t, st.VerifyEventChain(ctx))
		})
	}
}

func TestCleanupExecutorsFailClosedAndVerificationTransitions(t *testing.T) {
	st, ctx, now, art := newCleanupTestFixture(t)
	rec := newPersistenceRecorder(st, now)
	runner := &fakeCleanupCommandRunner{}
	execs := &CleanupExecutors{
		Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now },
		Artifacts: art, CommandRunner: runner,
	}
	actionID, err := rec.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1053.005",
		Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		CommandJSON: `{"session_id":"sess-1","argv":["schtasks","/delete","/tn","RT-Lab-T1053"],"verify":{"type":"marker_absent","value":"RT-Lab-T1053"}}`,
	})
	require.NoError(t, err)
	action, err := st.GetCleanupAction(ctx, actionID)
	require.NoError(t, err)

	// Unknown kind fails closed before any store/runner side effect.
	badKind := *action
	badKind.Kind = domain.CleanupKind("bogus")
	_, _, err = execs.Execute(ctx, badKind)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown cleanup kind")
	require.Zero(t, runner.count())

	// Out-of-scope target fails closed and marks rollback failed without
	// executing the command.
	outOfScope := *action
	outOfScope.CommandJSON = `{"session_id":"sess-1","scope_target":"10.99.0.5","argv":["schtasks","/delete"],"verify":{"type":"exit_zero"}}`
	_, _, err = execs.Execute(ctx, outOfScope)
	require.Error(t, err)
	require.Contains(t, err.Error(), "scope")
	require.Zero(t, runner.count())
	items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, domain.RollbackStatusFailed, items[0].RollbackStatus)

	// Missing executable spec, unknown executor and missing scope fail closed.
	for name, spec := range map[string]string{
		"no argv":         `{"session_id":"sess-1","verify":{"type":"exit_zero"}}`,
		"unknown exec":    `{"session_id":"sess-1","executor":"evil","argv":["x"],"verify":{"type":"exit_zero"}}`,
		"no scope":        `{"session_id":"sess-1","argv":["x"],"verify":{"type":"exit_zero"}}`,
		"bad verify type": `{"session_id":"sess-1","scope_target":"10.10.0.5","argv":["x"],"verify":{"type":"magic"}}`,
	} {
		probe := *action
		probe.CommandJSON = `{"target":"10.10.0.5","scope_target":"10.10.0.5",` + strings.TrimPrefix(spec, "{") // ensure host scope unless testing no scope
		if name == "no scope" {
			probe.CommandJSON = spec
			probe.TargetRef = "account:svc"
		}
		_, _, err := execs.Execute(ctx, probe)
		require.Error(t, err, name)
	}
	require.Zero(t, runner.count())

	// Verification failure (marker still present) marks rollback failed.
	runner.fn = func(req CleanupCommandRequest) (CleanupCommandResult, error) {
		return CleanupCommandResult{ExitCode: 0, Stdout: []byte("RT-Lab-T1053 still present password=" + persistenceTestSecret), Verified: true}, nil
	}
	_, _, err = execs.Execute(ctx, *action)
	require.Error(t, err)
	require.Contains(t, err.Error(), "marker")
	require.NotContains(t, err.Error(), persistenceTestSecret)
	items, err = st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, domain.RollbackStatusFailed, items[0].RollbackStatus)

	// Retry success transitions failed -> done (orchestrator retries).
	runner.fn = func(req CleanupCommandRequest) (CleanupCommandResult, error) {
		if req.Verify {
			return CleanupCommandResult{ExitCode: 0, Stdout: []byte("removed\n"), Verified: true}, nil
		}
		return CleanupCommandResult{ExitCode: 0, Stdout: []byte("removed\n"), Verified: true}, nil
	}
	_, _, err = execs.Execute(ctx, *action)
	require.NoError(t, err)
	items, err = st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, domain.RollbackStatusDone, items[0].RollbackStatus)

	// Missing verification spec with unverified runner and Present=true fail.
	noVerify := *action
	noVerify.CommandJSON = `{"target":"10.10.0.5","session_id":"sess-1","argv":["cleanup-helper"]}`
	runner.fn = func(req CleanupCommandRequest) (CleanupCommandResult, error) {
		return CleanupCommandResult{ExitCode: 0, Stdout: []byte("ok\n"), Verified: false}, nil
	}
	_, _, err = execs.Execute(ctx, noVerify)
	require.Error(t, err)
	require.Contains(t, err.Error(), "verification required")

	present := true
	runner.fn = func(req CleanupCommandRequest) (CleanupCommandResult, error) {
		return CleanupCommandResult{ExitCode: 0, Stdout: []byte("removed\n"), Verified: true, Present: &present}, nil
	}
	runner.requests = nil
	withPresent := *action
	withPresent.CommandJSON = `{"target":"10.10.0.5","session_id":"sess-1","argv":["schtasks","/delete"],"verify":{"type":"exit_zero"}}`
	_, _, err = execs.Execute(ctx, withPresent)
	require.Error(t, err)
	require.Contains(t, err.Error(), "still present")

	// "other" allowlist: unknown executor rejected; configured allowlist works.
	other := *action
	other.Kind = domain.CleanupKindOther
	other.CommandJSON = `{"target":"10.10.0.5","session_id":"sess-1","executor":"custom","argv":["x"],"verify":{"type":"exit_zero"}}`
	_, _, err = execs.Execute(ctx, other)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not allowlisted")
	execs.AllowedOtherExecutors = map[string]bool{"custom": true}
	runner.fn = func(req CleanupCommandRequest) (CleanupCommandResult, error) {
		return CleanupCommandResult{ExitCode: 0, Stdout: []byte("ok\n"), Verified: true}, nil
	}
	_, _, err = execs.Execute(ctx, other)
	require.NoError(t, err)

	// Bounded timeout cancels a hanging runner.
	execs.Timeout = 25 * time.Millisecond
	execs.AllowedOtherExecutors = nil
	execs.CommandRunner = &blockingCleanupRunner{}
	_, _, err = execs.Execute(ctx, withPresent)
	require.Error(t, err)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, st.VerifyEventChain(ctx))
}

type blockingCleanupRunner struct{}

func (b *blockingCleanupRunner) RunCommand(ctx context.Context, req CleanupCommandRequest) (CleanupCommandResult, error) {
	<-ctx.Done()
	return CleanupCommandResult{}, ctx.Err()
}

func TestCleanupExecutorsCloudDelegateAndSessionStopper(t *testing.T) {
	st, ctx, now, art := newCleanupTestFixture(t)
	rec := newPersistenceRecorder(st, now)

	cloud := &fakeCloudCleanup{}
	execs := &CleanupExecutors{
		Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now },
		Artifacts: art, CloudCleanup: cloud,
	}
	cloudID, err := rec.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1530",
		Target: "cloud:aws:123456789012:us-east-1:bucket-1", CleanupKind: domain.CleanupKindCloudResource,
		CommandJSON: `{"provider":"aws","account":"123456789012","region":"us-east-1","resource_id":"bucket-1","verify":{"type":"exit_zero"}}`,
	})
	require.NoError(t, err)
	cloudAction, err := st.GetCleanupAction(ctx, cloudID)
	require.NoError(t, err)
	artifactID, attestation, err := execs.Execute(ctx, *cloudAction)
	require.NoError(t, err)
	require.Equal(t, "art-cloud", artifactID)
	require.Equal(t, 1, cloud.calls)
	require.Contains(t, attestation, `"verified":true`)
	var att map[string]any
	require.NoError(t, json.Unmarshal([]byte(attestation), &att))
	require.Equal(t, "aws", att["provider"])
	items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, domain.RollbackStatusDone, items[0].RollbackStatus)
	capCounter, err := st.GetCapCounter(ctx, "eng-1", "run-1", domain.CapMetricCloudResource)
	require.NoError(t, err)
	require.Equal(t, 1, capCounter)

	// Missing cloud delegate fails closed.
	noCloud := &CleanupExecutors{Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now }}
	cloudFailID, err := rec.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1530",
		Target: "cloud:aws:123456789012:us-east-1:bucket-2", CleanupKind: domain.CleanupKindCloudResource,
		CommandJSON: `{"provider":"aws","resource_id":"bucket-2"}`,
	})
	require.NoError(t, err)
	cloudFailAction, _ := st.GetCleanupAction(ctx, cloudFailID)
	_, _, err = noCloud.Execute(ctx, *cloudFailAction)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cloud_resource cleanup executor is not configured")

	// Session service teardown delegates to the session stopper and verifies
	// the session row reaches cleaned; the second run is idempotent.
	require.NoError(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-svc-1", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindC2,
		Status: domain.SessionStatusRunning, ImageRef: "pwnix-lab-sliver:local",
		ContainerID: "cid-1", CleanupSpecJSON: "{}",
		MetadataJSON: `{"service_profile":"sliver"}`,
		CreatedAt:    now, UpdatedAt: now,
	}))
	action := domain.CleanupAction{
		ID: "clean-sess-1", EngagementID: "eng-1", RunID: "run-1", Kind: domain.CleanupKindSession,
		TargetRef: "session:sess-svc-1", CommandJSON: `{"session_id":"sess-svc-1","service_profile":"sliver"}`,
		Status: domain.CleanupStatusPending, AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCleanupAction(ctx, action))
	stopper := &fakeSessionStopper{onStop: func(ctx context.Context, sessionID string) error {
		sess, gerr := st.GetSession(ctx, sessionID)
		if gerr != nil {
			return gerr
		}
		sess.Status = domain.SessionStatusCleaned
		sess.StoppedAt = now
		sess.UpdatedAt = now
		if uerr := st.UpdateSession(ctx, *sess); uerr != nil {
			return uerr
		}
		require.NoError(t, st.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusRunning, "", "{}"))
		rich, merr := json.Marshal(map[string]any{
			"executor": "session_service", "kind": "session", "target_ref": action.TargetRef,
			"provider": "dind", "container_id": "cid-1", "session_id": "sess-svc-1",
			"service_profile": "sliver", "status": "cleaned", "routes_removed": 0,
			"routes_cleaned": true, "teardown_verified": true, "sessions_cleared": true,
			"agents_checked": true, "verified": true, "verified_at": now.Format(time.RFC3339Nano),
		})
		require.NoError(t, merr)
		return st.UpdateCleanupAction(ctx, action.ID, domain.CleanupStatusDone, "", string(rich))
	}}
	execs.SessionStopper = stopper
	artID, attJSON, err := execs.Execute(ctx, action)
	require.NoError(t, err)
	require.NotEmpty(t, artID)
	require.Len(t, stopper.calls, 1)
	require.Contains(t, stopper.calls[0], "sess-svc-1:")
	require.Contains(t, attJSON, `"executor":"session_service"`)
	require.Contains(t, attJSON, `"routes_cleaned":true`)
	require.Contains(t, attJSON, `"teardown_verified":true`)
	require.Contains(t, attJSON, `"sessions_cleared":true`)
	require.Contains(t, attJSON, `"verified":true`)
	_, att2, err := execs.Execute(ctx, action)
	require.NoError(t, err)
	require.Contains(t, att2, `"already_cleaned":true`)
	require.Len(t, stopper.calls, 1, "already-cleaned session must be idempotent")

	// Service session without a stopper fails closed.
	require.NoError(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-svc-2", EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindC2,
		Status: domain.SessionStatusRunning, ImageRef: "pwnix-lab-sliver:local",
		ContainerID: "cid-2", CleanupSpecJSON: "{}",
		MetadataJSON: `{"service_profile":"sliver"}`,
		CreatedAt:    now, UpdatedAt: now,
	}))
	noStopper := &CleanupExecutors{Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now }}
	_, _, err = noStopper.Execute(ctx, domain.CleanupAction{
		ID: "clean-sess-2", EngagementID: "eng-1", RunID: "run-1", Kind: domain.CleanupKindSession,
		TargetRef: "session:sess-svc-2", CommandJSON: `{"session_id":"sess-svc-2"}`,
		Status: domain.CleanupStatusPending, AttestationJSON: "{}", CreatedAt: now, UpdatedAt: now,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "session stopper is not configured")
	require.NoError(t, st.VerifyEventChain(ctx))
}

func TestCleanupExecutorsOrphanPersistenceSweepStatic(t *testing.T) {
	st, ctx, now, _ := newCleanupTestFixture(t)
	rec := newPersistenceRecorder(st, now)
	// Orphan item with no cleanup action -> escalated to failed.
	require.NoError(t, st.CreatePersistenceItem(ctx, domain.PersistenceItem{
		ID: "persist-orphan", EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1053.005",
		Target: "10.10.0.5", Description: "orphan", RollbackStatus: domain.RollbackStatusPending,
		CleanupActionID: "",
	}))
	// Item whose cleanup action is already done -> repaired to done.
	actionID, err := rec.RecordPersistence(ctx, PersistenceInput{
		EngagementID: "eng-1", RunID: "run-1", TechniqueID: "T1053.005",
		Target: "10.10.0.5", ScopeTarget: "10.10.0.5", TargetPort: 445,
		CommandJSON: `{"argv":["schtasks","/delete"],"verify":{"type":"exit_zero"}}`,
	})
	require.NoError(t, err)
	require.NoError(t, st.UpdateCleanupAction(ctx, actionID, domain.CleanupStatusRunning, "", "{}"))
	require.NoError(t, st.UpdateCleanupAction(ctx, actionID, domain.CleanupStatusDone, "", `{"verified":true}`))
	execs := &CleanupExecutors{Store: st, Redactor: vault.NewRedactor(), Now: func() time.Time { return now }}
	report, err := execs.SweepOrphanPersistence(ctx, "eng-1")
	require.NoError(t, err)
	require.Equal(t, 1, report.Escalated)
	require.Equal(t, 1, report.Repaired)
	items, err := st.ListPersistenceItemsByRun(ctx, "run-1")
	require.NoError(t, err)
	byID := map[string]domain.PersistenceItem{}
	for _, item := range items {
		byID[item.ID] = item
	}
	require.Equal(t, domain.RollbackStatusFailed, byID["persist-orphan"].RollbackStatus)
	foundDone := false
	for _, item := range items {
		if item.CleanupActionID == actionID {
			require.Equal(t, domain.RollbackStatusDone, item.RollbackStatus)
			foundDone = true
		}
	}
	require.True(t, foundDone)
	require.NoError(t, st.VerifyEventChain(ctx))
}
