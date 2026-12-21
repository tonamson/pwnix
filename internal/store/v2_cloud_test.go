package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestCloudResourceCRUDUniqueUpsertCascadeIndexCleanupLink(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, t.TempDir()+"/rt.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 21, 5, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-cloud", Name: "Cloud", Status: domain.EngagementActive, CreatedAt: now, UpdatedAt: now,
	}))

	res, err := st.UpsertCloudResource(ctx, domain.CloudResource{
		ID: "cr-1", EngagementID: "eng-cloud", RunID: "run-1", Provider: "aws",
		Account: "123456789012", Region: "us-east-1", ResourceID: "i-123",
		ARN: "arn:aws:ec2:us-east-1:123456789012:instance/i-123", Kind: "instance",
		Name: "web", TagsJSON: `{"rt-engagement":"eng-cloud","Name":"web"}`,
		Status: domain.CloudResourceStatusCreated, FirstSeen: now, LastSeen: now,
		CreatedAt: now, UpdatedAt: now,
	})
	require.NoError(t, err)
	require.Equal(t, "cr-1", res.ID)
	require.Equal(t, domain.CloudResourceStatusCreated, res.Status)

	got, err := st.GetCloudResource(ctx, "cr-1")
	require.NoError(t, err)
	require.Equal(t, "i-123", got.ResourceID)
	require.Equal(t, `{"rt-engagement":"eng-cloud","Name":"web"}`, got.TagsJSON)

	// Unique upsert updates metadata without creating a duplicate row.
	updated, err := st.UpsertCloudResource(ctx, domain.CloudResource{
		ID: "cr-other-id", EngagementID: "eng-cloud", RunID: "run-1", Provider: "aws",
		Account: "123456789012", Region: "us-east-1", ResourceID: "i-123",
		Kind: "instance", Name: "web-renamed", TagsJSON: `{"rt-engagement":"eng-cloud"}`,
		Status: domain.CloudResourceStatusCreated, FirstSeen: now, LastSeen: now,
		CreatedAt: now, UpdatedAt: now.Add(time.Minute),
	})
	require.NoError(t, err)
	require.Equal(t, "cr-1", updated.ID)
	require.Equal(t, "web-renamed", updated.Name)
	list, err := st.ListCloudResourcesByEngagement(ctx, "eng-cloud")
	require.NoError(t, err)
	require.Len(t, list, 1)

	// Run listing and tag lookup.
	byRun, err := st.ListCloudResourcesByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, byRun, 1)
	tagged, err := st.ListResourcesByTag(ctx, "eng-cloud", "aws", "123456789012", "rt-engagement", "eng-cloud")
	require.NoError(t, err)
	require.Len(t, tagged, 1)
	untagged, err := st.ListResourcesByTag(ctx, "eng-cloud", "aws", "123456789012", "rt-engagement", "other")
	require.NoError(t, err)
	require.Empty(t, untagged)

	// Cleanup link/status updates.
	require.NoError(t, st.LinkCloudResourceCleanup(ctx, "cr-1", "cleanup-1"))
	require.NoError(t, st.UpdateCloudResourceStatus(ctx, "cr-1", domain.CloudResourceStatusDeleted))
	got, err = st.GetCloudResource(ctx, "cr-1")
	require.NoError(t, err)
	require.Equal(t, "cleanup-1", got.CleanupActionID)
	require.Equal(t, domain.CloudResourceStatusDeleted, got.Status)
	require.Error(t, st.UpdateCloudResourceStatus(ctx, "cr-1", "bogus"))
	require.ErrorIs(t, st.UpdateCloudResourceStatus(ctx, "missing", domain.CloudResourceStatusDeleted), ErrNotFound)
	require.ErrorIs(t, st.LinkCloudResourceCleanup(ctx, "missing", "cleanup-x"), ErrNotFound)

	// Indexes exist on the migrated schema.
	for _, index := range []string{"idx_cloud_resources_engagement", "idx_cloud_resources_run", "idx_cloud_resources_status"} {
		var name string
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name=?`, index).Scan(&name))
		require.Equal(t, index, name)
	}

	// Engagement delete cascades cloud_resources and cloud_account_scopes.
	require.NoError(t, st.CreateCredential(ctx, domain.Credential{
		ID: "cred-scope", EngagementID: "eng-cloud", Kind: domain.CredentialCloud,
		SecretEncrypted: []byte{1, 2}, Status: domain.CredentialStatusActive, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertCloudAccountScope(ctx, domain.CloudAccountScope{
		CredentialRef: "cred-scope", EngagementID: "eng-cloud", Provider: "aws",
		AccountID: "123456789012", RegionsJSON: `["us-east-1"]`, ReadOnly: true, CreatedAt: now, UpdatedAt: now,
	}))
	_, err = st.DB().ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-cloud'`)
	require.NoError(t, err)
	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_resources`).Scan(&count))
	require.Zero(t, count)
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM cloud_account_scopes`).Scan(&count))
	require.Zero(t, count)
}
