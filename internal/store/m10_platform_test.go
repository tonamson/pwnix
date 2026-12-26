package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestM10MigrationUpDownUp(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 31))
	require.Equal(t, int64(31), assistantMigrationVersion(t, db))

	columns := map[string][]string{
		"assigned_platform_registry": {"id", "engagement_id", "platform", "target_mode", "provider_kind", "tenant_id", "endpoint", "allowed_hosts_json", "cluster_fingerprint", "host_key_fingerprint", "namespace_allowlist_json", "label_allowlist_json", "credential_ref", "status", "assigned_by", "authorization_note", "attributes_json", "created_at", "updated_at"},
	}
	for table, cols := range columns {
		require.True(t, tableExists(t, db, table), table)
		got := tableColumns(t, db, table)
		for _, col := range cols {
			require.True(t, got[col], "%s missing column %s", table, col)
		}
	}

	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 30))
	require.Equal(t, int64(30), assistantMigrationVersion(t, db))
	for table := range columns {
		require.False(t, tableExists(t, db, table), table)
	}
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 31))
	require.Equal(t, int64(31), assistantMigrationVersion(t, db))
}

func TestM10PlatformTargetStoreConstraints(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "m10.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-m10", Name: "M10", Client: "Assigned", ContractRef: "C-M10", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))

	tgt := domain.AssignedPlatformTarget{
		ID: "tgt-1", EngagementID: "eng-m10", Platform: "kubernetes", TargetMode: domain.TargetModeAssignedSandbox,
		Endpoint: "https://k8s.assigned.example:6443", AllowedHosts: []string{"k8s.assigned.example"},
		ClusterFingerprint: "sha256:cluster", NamespaceAllowlist: []string{"assigned"}, CredentialRef: "cred-1",
		Status: "active", AssignedBy: "operator", AuthorizationNote: "assigned sandbox",
	}
	require.NoError(t, st.CreateAssignedPlatformTarget(ctx, tgt))
	got, err := st.GetAssignedPlatformTarget(ctx, "tgt-1")
	require.NoError(t, err)
	require.Equal(t, []string{"assigned"}, got.NamespaceAllowlist)
	require.Equal(t, domain.TargetModeAssignedSandbox, got.TargetMode)

	// Second active target for same (engagement, platform) violates the partial unique index.
	dup := tgt
	dup.ID = "tgt-2"
	require.Error(t, st.CreateAssignedPlatformTarget(ctx, dup))

	// target_mode CHECK rejects lab/production.
	for _, mode := range []string{"lab", "production"} {
		bad := tgt
		bad.ID = "tgt-bad-" + mode
		bad.TargetMode = domain.TargetMode(mode)
		require.Error(t, st.CreateAssignedPlatformTarget(ctx, bad), mode)
	}
	// status CHECK rejects unknown.
	bad := tgt
	bad.ID = "tgt-bad-status"
	bad.Status = "bogus"
	require.Error(t, st.CreateAssignedPlatformTarget(ctx, bad))

	// Disabled target allows a new active row for the same platform.
	require.NoError(t, st.UpdateAssignedPlatformTargetStatus(ctx, "tgt-1", "disabled"))
	active := tgt
	active.ID = "tgt-3"
	require.NoError(t, st.CreateAssignedPlatformTarget(ctx, active))

	// FK cascade: deleting engagement removes assigned platform rows.
	_, err = st.DB().ExecContext(ctx, `DELETE FROM engagements WHERE id=?`, "eng-m10")
	require.NoError(t, err)
	targets, err := st.ListAssignedPlatformTargets(ctx, "eng-m10")
	require.NoError(t, err)
	require.Empty(t, targets)
}
