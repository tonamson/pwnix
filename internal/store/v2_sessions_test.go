package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

// V2 U1 Task 3: session and session action store tests.

func newV2Session(id, engID string, created time.Time) domain.Session {
	return domain.Session{
		ID: id, EngagementID: engID, Provider: domain.SessionProviderDind,
		Kind: domain.SessionKindShell, Status: domain.SessionStatusCreating,
		ImageRef: "alpine:3.22", CreatedAt: created, UpdatedAt: created,
	}
}

func TestSessionLifecycleAndActions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	s := domain.Session{ID: "sess-1", EngagementID: engID, Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell, Status: domain.SessionStatusCreating, ImageRef: "alpine:3.22", CleanupSpecJSON: `{"remove":true}`}
	require.NoError(t, st.CreateSession(ctx, s))
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusRunning, "cid-1", ""))
	got, err := st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	require.Equal(t, "cid-1", got.ContainerID)
	act := domain.SessionAction{ID: "act-1", SessionID: s.ID, RunID: "run-1", Action: "exec", InputJSON: `{"cmd":["id"]}`, Status: domain.SessionActionPending}
	require.NoError(t, st.CreateSessionAction(ctx, act))
	require.NoError(t, st.UpdateSessionAction(ctx, act.ID, domain.SessionActionDone, "art-out", ""))
	acts, err := st.ListSessionActionsBySession(ctx, s.ID)
	require.NoError(t, err)
	require.Len(t, acts, 1)
	require.ErrorIs(t, st.UpdateSessionStatus(ctx, "missing", domain.SessionStatusStopped, "", ""), ErrNotFound)
}

func TestSessionCreateDefaultsAndValidation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)

	s := newV2Session("sess-defaults", engID, t0)
	require.NoError(t, st.CreateSession(ctx, s))
	got, err := st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	require.Equal(t, "{}", got.CleanupSpecJSON)
	require.Equal(t, "{}", got.MetadataJSON)
	require.Equal(t, "", got.RunID)
	require.Equal(t, "", got.NodeID)
	require.Equal(t, "", got.ContainerID)
	require.True(t, got.ExpiresAt.IsZero())
	require.True(t, got.StoppedAt.IsZero())
	require.Equal(t, t0, got.CreatedAt)
	require.Equal(t, t0, got.UpdatedAt)

	base := newV2Session("sess-bad", engID, t0)
	cases := []struct {
		name   string
		mutate func(*domain.Session)
	}{
		{"missing id", func(x *domain.Session) { x.ID = "" }},
		{"missing engagement", func(x *domain.Session) { x.EngagementID = "" }},
		{"bad provider", func(x *domain.Session) { x.Provider = "podman" }},
		{"provider alias is not canonical", func(x *domain.Session) { x.Provider = "container" }},
		{"bad kind", func(x *domain.Session) { x.Kind = "daemon" }},
		{"bad status", func(x *domain.Session) { x.Status = "zombie" }},
		{"dind without image", func(x *domain.Session) { x.ImageRef = "" }},
		{"bad cleanup json", func(x *domain.Session) { x.CleanupSpecJSON = `[1]` }},
		{"bad metadata json", func(x *domain.Session) { x.MetadataJSON = `"x"` }},
		{"bad secret refs", func(x *domain.Session) { x.MetadataJSON = `{"secret_refs":"cred-1"}` }},
		{"bad container id", func(x *domain.Session) { x.ContainerID = "bad\x00id" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := base
			tc.mutate(&x)
			require.Error(t, st.CreateSession(ctx, x))
		})
	}

	// Unknown engagement is rejected by the FK.
	require.Error(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-orphan", EngagementID: "missing-engagement",
		Provider: domain.SessionProviderCloud, Kind: domain.SessionKindCloudRunner,
		Status: domain.SessionStatusCreating,
	}))

	// Cloud sessions may omit image_ref; qemu sessions may not.
	require.NoError(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-cloud", EngagementID: engID, Provider: domain.SessionProviderCloud,
		Kind: domain.SessionKindCloudRunner, Status: domain.SessionStatusCreating,
	}))
	require.Error(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-qemu-noimg", EngagementID: engID, Provider: domain.SessionProviderQemu,
		Kind: domain.SessionKindVM, Status: domain.SessionStatusCreating,
	}))

	// Duplicate ID maps to ErrConflict; missing row to ErrNotFound.
	require.ErrorIs(t, st.CreateSession(ctx, s), ErrConflict)
	_, err = st.GetSession(ctx, "nope")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestSessionUpdateAndStatusTransitions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
	s := newV2Session("sess-upd", engID, t0)
	require.NoError(t, st.CreateSession(ctx, s))

	got, err := st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	got.RunID = "run-1"
	got.NodeID = "node-1"
	got.NetworkID = "net-1"
	got.SegmentID = "seg-1"
	got.ContainerID = "cid-full"
	got.VMID = "vm-1"
	got.LogsArtifactID = "art-logs"
	got.ExpiresAt = t0.Add(time.Hour)
	got.MetadataJSON = `{"secret_refs":["cred-1"]}`
	got.CleanupSpecJSON = `{"remove":true}`
	got.UpdatedAt = t0.Add(time.Minute)
	require.NoError(t, st.UpdateSession(ctx, *got))
	reloaded, err := st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	require.Equal(t, "run-1", reloaded.RunID)
	require.Equal(t, "node-1", reloaded.NodeID)
	require.Equal(t, "net-1", reloaded.NetworkID)
	require.Equal(t, "seg-1", reloaded.SegmentID)
	require.Equal(t, "cid-full", reloaded.ContainerID)
	require.Equal(t, "vm-1", reloaded.VMID)
	require.Equal(t, "art-logs", reloaded.LogsArtifactID)
	require.Equal(t, t0.Add(time.Hour), reloaded.ExpiresAt)
	require.Equal(t, `{"secret_refs":["cred-1"]}`, reloaded.MetadataJSON)
	require.Equal(t, t0.Add(time.Minute), reloaded.UpdatedAt)

	// UpdateSession validates enums and maps a missing row to ErrNotFound.
	bad := *reloaded
	bad.Provider = "bogus"
	require.Error(t, st.UpdateSession(ctx, bad))
	missing := *reloaded
	missing.ID = "missing"
	require.ErrorIs(t, st.UpdateSession(ctx, missing), ErrNotFound)

	// creating -> running stores the container id and clears stopped_at.
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusRunning, "cid-1", ""))
	got, err = st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusRunning, got.Status)
	require.Equal(t, "cid-1", got.ContainerID)
	require.True(t, got.StoppedAt.IsZero())

	// running -> stopped records stopped_at and keeps the container id.
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusStopped, "", ""))
	got, err = st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusStopped, got.Status)
	require.False(t, got.StoppedAt.IsZero())
	require.Equal(t, "cid-1", got.ContainerID)

	// A same-status idempotent call preserves the recorded stopped_at.
	stoppedAt := got.StoppedAt
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusStopped, "", ""))
	got, err = st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	require.Equal(t, stoppedAt, got.StoppedAt)

	// stopped -> running restarts and clears stopped_at.
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusRunning, "", ""))
	got, err = st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	require.True(t, got.StoppedAt.IsZero())

	// An explicit stopped_at is validated and normalized.
	explicit := t0.Add(2 * time.Hour)
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusStopped, "", formatTime(explicit)))
	got, err = st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	require.Equal(t, explicit, got.StoppedAt)
	require.Error(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusRunning, "", "not-a-time"))

	// cleaned is terminal.
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusRunning, "", ""))
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusCleaned, "", ""))
	require.ErrorIs(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusRunning, "", ""), ErrConflict)

	// Same-status updates are idempotent (stopped_at preserved); invalid enums
	// and missing rows fail.
	cleaned, err := st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	require.False(t, cleaned.StoppedAt.IsZero())
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusCleaned, "", ""))
	got, err = st.GetSession(ctx, s.ID)
	require.NoError(t, err)
	require.Equal(t, cleaned.StoppedAt, got.StoppedAt)
	require.Error(t, st.UpdateSessionStatus(ctx, s.ID, "bogus", "", ""))
	require.ErrorIs(t, st.UpdateSessionStatus(ctx, "missing", domain.SessionStatusStopped, "", ""), ErrNotFound)
}

func TestSessionListsByEngagementAndRun(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engA := seedV2Engagement(t, st)
	engB := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)

	create := func(id, eng, run string, created time.Time) {
		s := newV2Session(id, eng, created)
		s.RunID = run
		require.NoError(t, st.CreateSession(ctx, s))
	}
	create("a-1", engA, "run-1", t0)
	create("a-2", engA, "run-1", t0.Add(time.Minute))
	create("a-3", engA, "run-2", t0.Add(2*time.Minute))
	create("b-1", engB, "run-1", t0.Add(3*time.Minute))

	ids := func(sessions []domain.Session) []string {
		out := make([]string, len(sessions))
		for i, s := range sessions {
			out[i] = s.ID
		}
		return out
	}

	listA, err := st.ListSessionsByEngagement(ctx, engA)
	require.NoError(t, err)
	require.Equal(t, []string{"a-1", "a-2", "a-3"}, ids(listA))
	listB, err := st.ListSessionsByEngagement(ctx, engB)
	require.NoError(t, err)
	require.Equal(t, []string{"b-1"}, ids(listB))

	byRun1, err := st.ListSessionsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Equal(t, []string{"a-1", "a-2", "b-1"}, ids(byRun1))
	byRun2, err := st.ListSessionsByRun(ctx, "run-2")
	require.NoError(t, err)
	require.Equal(t, []string{"a-3"}, ids(byRun2))

	// Empty results are empty (non-nil) slices.
	empty, err := st.ListSessionsByRun(ctx, "run-missing")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
	empty, err = st.ListSessionsByEngagement(ctx, "eng-missing")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
}

func TestSessionProviderAliasParseAndPersist(t *testing.T) {
	cases := map[string]domain.SessionProvider{
		"container": domain.SessionProviderDind,
		"dind":      domain.SessionProviderDind,
		"qemu":      domain.SessionProviderQemu,
		"cloud":     domain.SessionProviderCloud,
	}
	for raw, want := range cases {
		got, err := domain.ParseSessionProvider(raw)
		require.NoError(t, err, raw)
		require.Equal(t, want, got, raw)
	}
	for _, raw := range []string{"", "Container", "DIND", "podman", " container"} {
		_, err := domain.ParseSessionProvider(raw)
		require.Error(t, err, raw)
	}

	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	provider, err := domain.ParseSessionProvider("container")
	require.NoError(t, err)
	require.NoError(t, st.CreateSession(ctx, domain.Session{
		ID: "sess-alias", EngagementID: engID, Provider: provider,
		Kind: domain.SessionKindShell, Status: domain.SessionStatusCreating, ImageRef: "alpine:3.22",
	}))
	got, err := st.GetSession(ctx, "sess-alias")
	require.NoError(t, err)
	require.Equal(t, domain.SessionProviderDind, got.Provider)
	require.NotEqual(t, domain.SessionProvider("container"), got.Provider)
}

func TestSessionMetadataSecretRefs(t *testing.T) {
	s := domain.Session{MetadataJSON: `{"service":"web","secret_refs":["cred-1","cred-2"]}`}
	refs, err := s.SecretRefs()
	require.NoError(t, err)
	require.Equal(t, []string{"cred-1", "cred-2"}, refs)

	for _, raw := range []string{"", "{}", `{"secret_refs":null}`, `{"secret_refs":[]}`} {
		refs, err := domain.Session{MetadataJSON: raw}.SecretRefs()
		require.NoError(t, err, raw)
		require.Empty(t, refs, raw)
	}

	invalid := []string{
		`{"secret_refs":"cred-1"}`,
		`{"secret_refs":[1]}`,
		`{"secret_refs":[""]}`,
		`{"secret_refs":[" cred-1"]}`,
		`{"secret_refs":["cred-1",null]}`,
		`[]`,
		`not-json`,
	}
	for _, raw := range invalid {
		_, err := domain.Session{MetadataJSON: raw}.SecretRefs()
		require.Error(t, err, raw)
	}

	tooMany := `{"secret_refs":[` + strings.TrimSuffix(strings.Repeat(`"cred-x",`, 33), ",") + `]}`
	_, err = domain.Session{MetadataJSON: tooMany}.SecretRefs()
	require.Error(t, err)

	// The store validates secret_refs on create and round-trips valid metadata.
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	bad := newV2Session("sess-bad-meta", engID, time.Now().UTC())
	bad.MetadataJSON = `{"secret_refs":"cred-1"}`
	require.Error(t, st.CreateSession(ctx, bad))
	good := newV2Session("sess-meta", engID, time.Now().UTC())
	good.MetadataJSON = `{"service":"web","secret_refs":["cred-1"]}`
	require.NoError(t, st.CreateSession(ctx, good))
	got, err := st.GetSession(ctx, good.ID)
	require.NoError(t, err)
	refs, err = got.SecretRefs()
	require.NoError(t, err)
	require.Equal(t, []string{"cred-1"}, refs)
}

func TestSessionActionLifecycleAndTransitions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 18, 17, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateSession(ctx, newV2Session("sess-act", engID, t0)))
	require.NoError(t, st.CreateSession(ctx, newV2Session("sess-other", engID, t0)))

	a1 := domain.SessionAction{ID: "act-1", SessionID: "sess-act", RunID: "run-1", Action: "exec", InputJSON: `{"cmd":["id"]}`, Status: domain.SessionActionPending, CreatedAt: t0}
	require.NoError(t, st.CreateSessionAction(ctx, a1))

	// pending -> running records started_at only.
	require.NoError(t, st.UpdateSessionAction(ctx, a1.ID, domain.SessionActionRunning, "", ""))
	acts, err := st.ListSessionActionsBySession(ctx, "sess-act")
	require.NoError(t, err)
	require.Len(t, acts, 1)
	require.False(t, acts[0].StartedAt.IsZero())
	require.True(t, acts[0].EndedAt.IsZero())

	// running -> done records ended_at and the output artifact.
	require.NoError(t, st.UpdateSessionAction(ctx, a1.ID, domain.SessionActionDone, "art-out", ""))
	acts, err = st.ListSessionActionsBySession(ctx, "sess-act")
	require.NoError(t, err)
	require.Equal(t, domain.SessionActionDone, acts[0].Status)
	require.Equal(t, "art-out", acts[0].OutputArtifactID)
	require.False(t, acts[0].EndedAt.IsZero())

	// Terminal actions cannot go back to running.
	require.ErrorIs(t, st.UpdateSessionAction(ctx, a1.ID, domain.SessionActionRunning, "", ""), ErrConflict)

	// pending -> failed records the error; pending -> denied is terminal too.
	a2 := domain.SessionAction{ID: "act-2", SessionID: "sess-act", Action: "file_upload", Status: domain.SessionActionPending, CreatedAt: t0.Add(time.Minute)}
	require.NoError(t, st.CreateSessionAction(ctx, a2))
	require.NoError(t, st.UpdateSessionAction(ctx, a2.ID, domain.SessionActionFailed, "", "boom"))
	a3 := domain.SessionAction{ID: "act-3", SessionID: "sess-act", Action: "listener", Status: domain.SessionActionPending, CreatedAt: t0.Add(2 * time.Minute)}
	require.NoError(t, st.CreateSessionAction(ctx, a3))
	require.NoError(t, st.UpdateSessionAction(ctx, a3.ID, domain.SessionActionDenied, "", ""))
	acts, err = st.ListSessionActionsBySession(ctx, "sess-act")
	require.NoError(t, err)
	require.Equal(t, []string{"act-1", "act-2", "act-3"}, []string{acts[0].ID, acts[1].ID, acts[2].ID})
	require.Equal(t, "boom", acts[1].Error)
	require.False(t, acts[1].EndedAt.IsZero())
	require.Equal(t, domain.SessionActionDenied, acts[2].Status)

	// Invalid enum, missing action, invalid input JSON, orphan session FK.
	require.Error(t, st.UpdateSessionAction(ctx, a1.ID, "bogus", "", ""))
	require.ErrorIs(t, st.UpdateSessionAction(ctx, "missing", domain.SessionActionDone, "", ""), ErrNotFound)
	require.Error(t, st.CreateSessionAction(ctx, domain.SessionAction{ID: "act-bad", SessionID: "sess-act", Action: "exec", Status: domain.SessionActionPending, InputJSON: `[1]`}))
	require.Error(t, st.CreateSessionAction(ctx, domain.SessionAction{ID: "act-orphan", SessionID: "missing", Action: "exec", Status: domain.SessionActionPending}))
	require.ErrorIs(t, st.CreateSessionAction(ctx, a1), ErrConflict)

	// Empty action lists are empty (non-nil) slices.
	other, err := st.ListSessionActionsBySession(ctx, "sess-other")
	require.NoError(t, err)
	require.NotNil(t, other)
	require.Empty(t, other)
}

func TestSessionUpdatePathRuntimeFieldValidation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 18, 17, 30, 0, 0, time.UTC)
	s := newV2Session("sess-runtime", engID, t0)
	require.NoError(t, st.CreateSession(ctx, s))

	// container_id must be valid UTF-8 without control runes.
	for _, bad := range []string{"cid-\xff", "cid\x01", " cid", strings.Repeat("x", maxSessionRuntimeIDLen+1)} {
		require.Error(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusRunning, bad, ""), bad)
	}
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusRunning, "cid-ok", ""))

	act := domain.SessionAction{ID: "act-runtime", SessionID: s.ID, Action: "exec", Status: domain.SessionActionPending, CreatedAt: t0}
	require.NoError(t, st.CreateSessionAction(ctx, act))

	// output_artifact_id must be valid UTF-8 without control runes.
	for _, bad := range []string{"art-\xff", "art\x01", " art", strings.Repeat("x", maxSessionRuntimeIDLen+1)} {
		require.Error(t, st.UpdateSessionAction(ctx, act.ID, domain.SessionActionDone, bad, ""), bad)
	}
	// error must be valid UTF-8 without control runes.
	for _, bad := range []string{"boom\xff", "boom\x01", strings.Repeat("x", maxSessionActionErrorLen+1)} {
		require.Error(t, st.UpdateSessionAction(ctx, act.ID, domain.SessionActionDone, "", bad), bad)
	}
	require.NoError(t, st.UpdateSessionAction(ctx, act.ID, domain.SessionActionDone, "art-ok", "boom ok"))
}

func TestSessionStatusCASConflict(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	s := newV2Session("sess-cas", engID, time.Date(2026, 12, 18, 17, 45, 0, 0, time.UTC))
	require.NoError(t, st.CreateSession(ctx, s))
	require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusRunning, "", ""))

	tx, err := st.db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	// Simulate a concurrent writer that moved the row to stopped after the
	// caller read running: the CAS update matches no row and maps to ErrConflict.
	_, err = tx.ExecContext(ctx, `UPDATE sessions SET status='stopped' WHERE id=?`, s.ID)
	require.NoError(t, err)
	err = applySessionStatusUpdate(ctx, tx, s.ID, domain.SessionStatusRunning, domain.SessionStatusStopped, "", "", time.Now().UTC())
	require.ErrorIs(t, err, ErrConflict)
}

// --- Migration tests ---

func TestV2SessionsMigrationFreshUpAndCascade(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	for _, table := range []string{"sessions", "session_actions"} {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	cols := tableColumns(t, db, "sessions")
	for _, col := range []string{
		"id", "engagement_id", "run_id", "node_id", "provider", "kind", "status",
		"network_id", "segment_id", "image_ref", "container_id", "vm_id", "expires_at",
		"cleanup_spec_json", "metadata_json", "logs_artifact_id", "created_at",
		"updated_at", "stopped_at",
	} {
		require.True(t, cols[col], "sessions missing %s", col)
	}
	actionCols := tableColumns(t, db, "session_actions")
	for _, col := range []string{
		"id", "session_id", "run_id", "node_id", "approval_id", "action", "input_json",
		"output_artifact_id", "status", "error", "started_at", "ended_at", "created_at",
	} {
		require.True(t, actionCols[col], "session_actions missing %s", col)
	}

	ts := formatTime(time.Date(2026, 12, 18, 18, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-sess', 'Sess', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO sessions (id, engagement_id, provider, kind, status, image_ref, created_at, updated_at) VALUES ('sess-1', 'eng-sess', 'dind', 'shell', 'creating', 'alpine:3.22', ?, ?)`, ts, ts)
	require.NoError(t, err)

	// Column defaults.
	var cleanup, metadata, expires, stopped, containerID string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT cleanup_spec_json, metadata_json, expires_at, stopped_at, container_id FROM sessions WHERE id='sess-1'`).
		Scan(&cleanup, &metadata, &expires, &stopped, &containerID))
	require.Equal(t, []string{"{}", "{}", "", "", ""}, []string{cleanup, metadata, expires, stopped, containerID})

	// Enum CHECK constraints, including the spec alias never being persisted.
	for _, stmt := range []string{
		`INSERT INTO sessions (id, engagement_id, provider, kind, status, image_ref, created_at, updated_at) VALUES ('sess-bad-p', 'eng-sess', 'container', 'shell', 'creating', 'x', ?, ?)`,
		`INSERT INTO sessions (id, engagement_id, provider, kind, status, image_ref, created_at, updated_at) VALUES ('sess-bad-k', 'eng-sess', 'dind', 'daemon', 'creating', 'x', ?, ?)`,
		`INSERT INTO sessions (id, engagement_id, provider, kind, status, image_ref, created_at, updated_at) VALUES ('sess-bad-s', 'eng-sess', 'dind', 'shell', 'zombie', 'x', ?, ?)`,
	} {
		_, err := db.ExecContext(ctx, stmt, ts, ts)
		require.Error(t, err)
	}

	_, err = db.ExecContext(ctx, `INSERT INTO session_actions (id, session_id, action, status, created_at) VALUES ('act-1', 'sess-1', 'exec', 'pending', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO session_actions (id, session_id, action, status, created_at) VALUES ('act-bad', 'sess-1', 'exec', 'zombie', ?)`, ts)
	require.Error(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO session_actions (id, session_id, action, status, created_at) VALUES ('act-orphan', 'missing', 'exec', 'pending', ?)`, ts)
	require.Error(t, err)

	// Deleting the session cascades its actions.
	_, err = db.ExecContext(ctx, `DELETE FROM sessions WHERE id='sess-1'`)
	require.NoError(t, err)
	var actions int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM session_actions`).Scan(&actions))
	require.Equal(t, 0, actions)

	// Deleting the engagement cascades sessions and actions.
	_, err = db.ExecContext(ctx, `INSERT INTO sessions (id, engagement_id, provider, kind, status, image_ref, created_at, updated_at) VALUES ('sess-2', 'eng-sess', 'qemu', 'vm', 'running', 'base.qcow2', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO session_actions (id, session_id, action, status, created_at) VALUES ('act-2', 'sess-2', 'exec', 'running', ?)`, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-sess'`)
	require.NoError(t, err)
	var sessions int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&sessions))
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM session_actions`).Scan(&actions))
	require.Equal(t, []int{0, 0}, []int{sessions, actions})
}

func TestV2SessionsMigrationUpgradeFromTopology(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 9))

	ts := formatTime(time.Date(2026, 12, 18, 19, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, client, status, created_at, updated_at) VALUES ('eng-existing', 'Existing', 'Acme', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO segments (id, engagement_id, name, zone, cidr, profile, created_at, updated_at) VALUES ('seg-existing', 'eng-existing', 'internal', 'internal', '10.50.0.0/24', 'l3', ?, ?)`, ts, ts)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	// Existing rows are preserved.
	var name, client string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name, client FROM engagements WHERE id='eng-existing'`).Scan(&name, &client))
	require.Equal(t, []string{"Existing", "Acme"}, []string{name, client})
	var segment string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT id FROM segments WHERE id='seg-existing'`).Scan(&segment))
	require.Equal(t, "seg-existing", segment)

	// The new tables are usable after the upgrade.
	require.True(t, tableExists(t, db, "sessions"))
	_, err = db.ExecContext(ctx, `INSERT INTO sessions (id, engagement_id, provider, kind, status, image_ref, created_at, updated_at) VALUES ('sess-up', 'eng-existing', 'cloud', 'cloud_runner', 'creating', '', ?, ?)`, ts, ts)
	require.NoError(t, err)
}

func TestV2SessionsMigrationDownAndReup(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	ts := formatTime(time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-down', 'Down', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO sessions (id, engagement_id, provider, kind, status, image_ref, created_at, updated_at) VALUES ('sess-down', 'eng-down', 'dind', 'shell', 'running', 'alpine:3.22', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO session_actions (id, session_id, action, status, created_at) VALUES ('act-down', 'sess-down', 'exec', 'done', ?)`, ts)
	require.NoError(t, err)

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 9))
	for _, table := range []string{"sessions", "session_actions"} {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	// The engagement row survives (only the session tables are reverted).
	var name string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM engagements WHERE id='eng-down'`).Scan(&name))
	require.Equal(t, "Down", name)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	require.True(t, tableExists(t, db, "sessions"))
	require.True(t, tableExists(t, db, "session_actions"))
	var count int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&count))
	require.Equal(t, 0, count)
	// The re-applied schema has usable defaults again.
	_, err = db.ExecContext(ctx, fmt.Sprintf(`INSERT INTO sessions (id, engagement_id, provider, kind, status, image_ref, created_at, updated_at) VALUES ('sess-reup', 'eng-down', 'dind', 'shell', 'creating', 'alpine:3.22', '%s', '%s')`, ts, ts))
	require.NoError(t, err)
}
