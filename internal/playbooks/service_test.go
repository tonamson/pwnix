package playbooks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

func newPlaybookService(t *testing.T) (*Service, *store.Store, time.Time) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "playbooks.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	fixed := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	return NewService(st, func() time.Time { return fixed }), st, fixed
}

func TestPlaybookServiceSyncAndRunTracking(t *testing.T) {
	ctx := context.Background()
	svc, st, fixed := newPlaybookService(t)

	res, err := svc.SyncCatalog(ctx)
	require.NoError(t, err)
	require.Equal(t, SyncResult{Created: 4}, res)

	res, err = svc.SyncCatalog(ctx)
	require.NoError(t, err)
	require.Equal(t, SyncResult{Unchanged: 4}, res)

	all, err := svc.List(ctx, "apt", nil)
	require.NoError(t, err)
	require.Len(t, all, 4)
	_, err = svc.List(ctx, "bogus", nil)
	require.ErrorContains(t, err, "invalid playbook profile")
	enabled := true
	allEnabled, err := svc.List(ctx, "", &enabled)
	require.NoError(t, err)
	require.Len(t, allEnabled, 4)

	pb, err := svc.GetEnabled(ctx, "ad-enumeration", "")
	require.NoError(t, err)
	require.Equal(t, "ad-enumeration", pb.Name)
	require.Equal(t, domain.PlaybookTrustDerived, pb.Trust)
	require.NotEmpty(t, pb.ContentHash)
	require.Len(t, pb.ContentHash, 64)

	got, err := svc.Get(ctx, pb.ID)
	require.NoError(t, err)
	require.Equal(t, pb.ID, got.ID)
	_, err = svc.Get(ctx, "missing")
	require.ErrorIs(t, err, ErrPlaybookNotFound)
	_, err = svc.GetEnabled(ctx, "missing", "")
	require.ErrorIs(t, err, ErrPlaybookNotFound)
	_, err = svc.GetEnabled(ctx, "ad-enumeration", "99")
	require.ErrorIs(t, err, ErrPlaybookNotFound)

	require.NoError(t, svc.SetEnabled(ctx, pb.ID, false))
	_, err = svc.GetEnabled(ctx, "ad-enumeration", "1")
	require.ErrorIs(t, err, ErrPlaybookDisabled)
	_, err = svc.GetEnabled(ctx, "ad-enumeration", "")
	require.ErrorIs(t, err, ErrPlaybookDisabled)
	require.ErrorIs(t, svc.SetEnabled(ctx, "missing", true), ErrPlaybookNotFound)

	// Sync must not re-enable an operator-disabled row and must not downgrade
	// a verified trust value.
	res, err = svc.SyncCatalog(ctx)
	require.NoError(t, err)
	require.Equal(t, SyncResult{Unchanged: 4}, res)
	disabledRow, err := svc.Get(ctx, pb.ID)
	require.NoError(t, err)
	require.False(t, disabledRow.Enabled)

	verified := disabledRow
	verified.Trust = domain.PlaybookTrustVerified
	verified.Enabled = true
	_, err = st.UpsertPlaybook(ctx, verified)
	require.NoError(t, err)
	res, err = svc.SyncCatalog(ctx)
	require.NoError(t, err)
	require.Equal(t, SyncResult{Unchanged: 4}, res)
	verified, err = svc.Get(ctx, pb.ID)
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookTrustVerified, verified.Trust)
	require.True(t, verified.Enabled)

	// A content change on a verified row drops trust back to derived until an
	// operator re-verifies the new content.
	verified.ContentHash = strings.Repeat("f", 64)
	_, err = st.UpsertPlaybook(ctx, verified)
	require.NoError(t, err)
	res, err = svc.SyncCatalog(ctx)
	require.NoError(t, err)
	require.Equal(t, SyncResult{Updated: 1, Unchanged: 3}, res)
	verified, err = svc.Get(ctx, pb.ID)
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookTrustDerived, verified.Trust)

	paramsJSON := `{"domain":"lab.rt","dc_ip":"10.10.0.5","credential_ref":"cred-1"}`
	prepared, err := svc.PrepareRun(ctx, "ad-enumeration", "", paramsJSON)
	require.NoError(t, err)
	require.Equal(t, "ad-enumeration", prepared.Playbook.Name)
	require.Len(t, prepared.Plan.AddNodes, 6)
	require.Len(t, prepared.TechniqueContext, 6)
	for _, node := range prepared.Plan.AddNodes {
		require.NotContains(t, node.Instructions, "{{")
		require.NotContains(t, node.Instructions, "}}")
	}

	_, err = svc.PrepareRun(ctx, "ad-enumeration", "", "{")
	require.ErrorContains(t, err, "invalid playbook params JSON")
	_, err = svc.PrepareRun(ctx, "ad-enumeration", "", `{"domain":"lab.rt"}`)
	require.ErrorContains(t, err, "required playbook param")
	_, err = svc.PrepareRun(ctx, "ad-enumeration", "", paramsJSON+" {}")
	require.ErrorContains(t, err, "trailing")
	_, err = svc.PrepareRun(ctx, "ad-enumeration", "1", `{"domain":"lab.rt","dc_ip":"10.10.0.5","credential_ref":"cred-1","extra":"x"}`)
	require.ErrorContains(t, err, "unknown playbook param")

	// Highest enabled version selection is deterministic and numeric.
	for _, version := range []string{"2", "10"} {
		insertVersionedPlaybook(t, st, "multi-playbook", version, fixed)
	}
	prepared, err = svc.PrepareRun(ctx, "multi-playbook", "", `{"target":"10.10.0.5"}`)
	require.NoError(t, err)
	require.Equal(t, "10", prepared.Playbook.Version)

	rows, err := svc.List(ctx, "", nil)
	require.NoError(t, err)
	var v10ID, v2ID string
	for _, row := range rows {
		if row.Name != "multi-playbook" {
			continue
		}
		if row.Version == "10" {
			v10ID = row.ID
		}
		if row.Version == "2" {
			v2ID = row.ID
		}
	}
	require.NotEmpty(t, v10ID)
	require.NotEmpty(t, v2ID)
	require.NoError(t, svc.SetEnabled(ctx, v10ID, false))
	prepared, err = svc.PrepareRun(ctx, "multi-playbook", "", `{"target":"10.10.0.5"}`)
	require.NoError(t, err)
	require.Equal(t, "2", prepared.Playbook.Version)
	require.NoError(t, svc.SetEnabled(ctx, v2ID, false))
	_, err = svc.PrepareRun(ctx, "multi-playbook", "", `{"target":"10.10.0.5"}`)
	require.ErrorIs(t, err, ErrPlaybookDisabled)

	run := domain.PlaybookRun{
		ID: "pbr-1", PlaybookID: pb.ID, RunID: "run-1", EngagementID: "eng-1",
		Status: domain.PlaybookRunPending, ParamsJSON: paramsJSON, CreatedAt: fixed, UpdatedAt: fixed,
	}
	require.NoError(t, st.CreatePlaybookRun(ctx, run))

	require.NoError(t, svc.MarkRunStatus(ctx, "pbr-1", "run-1", "running", ""))
	started, err := st.GetPlaybookRun(ctx, "pbr-1")
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookRunRunning, started.Status)
	require.Equal(t, fixed, started.StartedAt)
	require.True(t, started.EndedAt.IsZero())

	require.NoError(t, svc.MarkRunStatus(ctx, "pbr-1", "run-1", "completed", ""))
	done, err := st.GetPlaybookRun(ctx, "pbr-1")
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookRunCompleted, done.Status)
	require.Equal(t, fixed, done.EndedAt)
	require.NoError(t, svc.MarkRunStatus(ctx, "pbr-1", "run-1", "completed", ""))
	require.NoError(t, svc.MarkRunStatus(ctx, "pbr-1", "run-1", "completed", ""))
	require.ErrorIs(t, svc.MarkRunStatus(ctx, "pbr-1", "run-1", "completed", "different error"), store.ErrConflict)
	unchanged, err := st.GetPlaybookRun(ctx, "pbr-1")
	require.NoError(t, err)
	require.Equal(t, fixed, unchanged.EndedAt)
	require.Empty(t, unchanged.Error)
	require.ErrorIs(t, svc.MarkRunStatus(ctx, "pbr-1", "run-1", "failed", "late"), store.ErrConflict)
	require.ErrorIs(t, svc.MarkRunStatus(ctx, "missing", "run-1", "running", ""), store.ErrNotFound)
	require.Error(t, svc.MarkRunStatus(ctx, "pbr-1", "other-run", "running", ""))
	require.Error(t, svc.MarkRunStatus(ctx, "pbr-1", "run-1", "bogus", ""))

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "lab", Status: domain.EngagementActive,
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: fixed, UpdatedAt: fixed,
	}))
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-1", EngagementID: "eng-1", Status: domain.RunCompleted,
		ModelRoutingJSON: "{}", CreatedAt: fixed, StartedAt: fixed, EndedAt: fixed,
	}))
	require.NoError(t, st.CreatePlaybookRun(ctx, domain.PlaybookRun{
		ID: "pbr-2", PlaybookID: pb.ID, RunID: "run-1", EngagementID: "eng-1",
		Status: domain.PlaybookRunRunning, ParamsJSON: "{}", StartedAt: fixed,
		CreatedAt: fixed, UpdatedAt: fixed,
	}))
	require.NoError(t, svc.OnRunTerminal(ctx, "run-1"))
	pbr2, err := st.GetPlaybookRun(ctx, "pbr-2")
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookRunCompleted, pbr2.Status)
	require.Equal(t, fixed, pbr2.EndedAt)
	require.NoError(t, svc.OnRunTerminal(ctx, "run-1")) // idempotent

	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-2", EngagementID: "eng-1", Status: domain.RunFailed, Error: "boom",
		ModelRoutingJSON: "{}", CreatedAt: fixed, StartedAt: fixed, EndedAt: fixed,
	}))
	require.NoError(t, st.CreatePlaybookRun(ctx, domain.PlaybookRun{
		ID: "pbr-3", PlaybookID: pb.ID, RunID: "run-2", EngagementID: "eng-1",
		Status: domain.PlaybookRunRunning, ParamsJSON: "{}", StartedAt: fixed,
		CreatedAt: fixed, UpdatedAt: fixed,
	}))
	require.NoError(t, svc.OnRunTerminal(ctx, "run-2"))
	pbr3, err := st.GetPlaybookRun(ctx, "pbr-3")
	require.NoError(t, err)
	require.Equal(t, domain.PlaybookRunFailed, pbr3.Status)
	require.Equal(t, "boom", pbr3.Error)

	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: "run-3", EngagementID: "eng-1", Status: domain.RunRunning,
		ModelRoutingJSON: "{}", CreatedAt: fixed,
	}))
	require.Error(t, svc.OnRunTerminal(ctx, "run-3"))
	require.ErrorIs(t, svc.OnRunTerminal(ctx, "missing-run"), store.ErrNotFound)
}

func insertVersionedPlaybook(t *testing.T, st *store.Store, name, version string, now time.Time) {
	t.Helper()
	spec := baseSpec()
	spec.Name = name
	spec.Version = version
	data, err := MarshalSpec(spec)
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	_, err = st.UpsertPlaybook(context.Background(), domain.Playbook{
		ID: "pb-" + name + "-" + version, Name: name, Version: version,
		Profile: domain.PlaybookProfileAPT, Description: spec.Description, SpecJSON: string(data),
		License: spec.License, LicenseNote: spec.LicenseNote, Trust: domain.PlaybookTrustDerived,
		ProvenanceJSON: `{"source":"test"}`, ContentHash: hex.EncodeToString(sum[:]),
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
}

func TestTruncateUTF8(t *testing.T) {
	v := "ab€cd"
	require.Equal(t, "ab", truncate(v, 3))
	require.Equal(t, "ab€", truncate(v, 5))
	require.Equal(t, "ab€c", truncate(v, 6))
	require.Equal(t, v, truncate(v, 100))
	require.Equal(t, "", truncate(v, 0))
	out := truncate(strings.Repeat("é", 3000), 4096)
	require.LessOrEqual(t, len(out), 4096)
	require.True(t, utf8.ValidString(out))
	require.Equal(t, strings.Repeat("é", 2048), out)
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"10", "9", 1},
		{"2", "10", -1},
		{"1.2", "1.10", -1},
		{"1.0", "1", 1},
		{"1", "1", 0},
		{"1.0.0", "1.0.0", 0},
		{"v1", "v1", 0},
	}
	for _, c := range cases {
		got := compareVersions(c.a, c.b)
		if c.want < 0 {
			require.Negative(t, got, "%s vs %s", c.a, c.b)
		} else if c.want > 0 {
			require.Positive(t, got, "%s vs %s", c.a, c.b)
		} else {
			require.Zero(t, got, "%s vs %s", c.a, c.b)
		}
	}
}

func TestServiceErrorsWithoutStore(t *testing.T) {
	var svc *Service
	_, err := svc.SyncCatalog(context.Background())
	require.Error(t, err)
	_, err = svc.GetEnabled(context.Background(), "x", "")
	require.Error(t, err)
	_, err = svc.List(context.Background(), "", nil)
	require.Error(t, err)
	require.Error(t, svc.SetEnabled(context.Background(), "x", true))
	require.Error(t, svc.MarkRunStatus(context.Background(), "x", "", "running", ""))
	require.Error(t, svc.OnRunTerminal(context.Background(), "x"))
}
