package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func knowledgeTrustTestItem(id, visibility string, trust domain.KnowledgeTrust, content string) domain.KnowledgeItem {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	return domain.KnowledgeItem{
		ID:             id,
		Kind:           domain.KnowledgeKindTechniqueNote,
		Title:          "kernel " + id,
		ProvenanceJSON: `{"source":"test"}`,
		LicenseNote:    "MIT",
		Trust:          trust,
		SourceRef:      "test/" + id,
		Version:        1,
		Visibility:     visibility,
		CreatedAt:      now,
		UpdatedAt:      now,
		Content:        content,
	}
}

func knowledgeTrustFTSCount(t *testing.T, st *Store, id string) int {
	t.Helper()
	var n int
	require.NoError(t, st.DB().QueryRow(`SELECT COUNT(*) FROM knowledge_items_fts
		JOIN knowledge_items k ON k.rowid = knowledge_items_fts.rowid WHERE k.id=?`, id).Scan(&n))
	return n
}

func TestKnowledgeVisibilitySearchDeleteAndTrustStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	require.NoError(t, st.CreateKnowledgeItem(ctx, knowledgeTrustTestItem(
		"k-pub", "", domain.KnowledgeTrustUntrusted, "published kerberoast marker")))
	require.NoError(t, st.CreateKnowledgeItem(ctx, knowledgeTrustTestItem(
		"k-prov", domain.KnowledgeVisibilityProvisional, domain.KnowledgeTrustDerived, "provisional kerberoast marker")))

	// Missing visibility normalizes to published; provisional rows stay out of
	// every default FTS read.
	pub, err := st.GetKnowledgeItem(ctx, "k-pub")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeVisibilityPublished, pub.Visibility)

	hits, err := st.SearchKnowledgeItemsFTS(ctx, "kerberoast", 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	require.Equal(t, "k-pub", hits[0].ID)

	hits, err = st.SearchKnowledgeItemsFTSByKind(ctx, "kerberoast", string(domain.KnowledgeKindTechniqueNote), 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	hits, err = st.SearchKnowledgeItemsFTSByKind(ctx, "kerberoast", string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Empty(t, hits)
	_, err = st.SearchKnowledgeItemsFTSByKind(ctx, "kerberoast", "not-a-kind", 10)
	require.Error(t, err)
	provisionalIDs, err := st.ListProvisionalKnowledgeItemIDsBefore(ctx, time.Now().UTC().Add(time.Hour), 10)
	require.NoError(t, err)
	require.Equal(t, []string{"k-prov"}, provisionalIDs)
	_, err = st.ListProvisionalKnowledgeItemIDsBefore(ctx, time.Time{}, 10)
	require.Error(t, err)

	// Trust promotion is monotonic and leaves the FTS row untouched.
	got, err := st.UpdateKnowledgeItemTrust(ctx, "k-pub", domain.KnowledgeTrustDerived, time.Time{})
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustDerived, got.Trust)
	require.Equal(t, 1, knowledgeTrustFTSCount(t, st, "k-pub"))
	_, err = st.UpdateKnowledgeItemTrust(ctx, "k-pub", domain.KnowledgeTrustUntrusted, time.Time{})
	require.ErrorIs(t, err, ErrConflict)
	_, err = st.UpdateKnowledgeItemTrust(ctx, "k-pub", domain.KnowledgeTrustDerived, time.Time{})
	require.ErrorIs(t, err, ErrConflict)
	_, err = st.UpdateKnowledgeItemTrust(ctx, "k-pub", "superuser", time.Time{})
	require.ErrorIs(t, err, ErrConflict)
	_, err = st.UpdateKnowledgeItemTrust(ctx, "missing", domain.KnowledgeTrustVerified, time.Time{})
	require.ErrorIs(t, err, ErrNotFound)
	got, err = st.UpdateKnowledgeItemTrust(ctx, "k-pub", domain.KnowledgeTrustVerified, time.Time{})
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, got.Trust)

	// Publish is a single transaction: one missing ID rolls back every flip.
	err = st.PublishKnowledgeItems(ctx, []string{"k-prov", "missing"})
	require.ErrorIs(t, err, ErrNotFound)
	still, err := st.GetKnowledgeItem(ctx, "k-prov")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeVisibilityProvisional, still.Visibility)

	require.NoError(t, st.PublishKnowledgeItems(ctx, []string{"k-prov", "k-prov"}))
	published, err := st.GetKnowledgeItem(ctx, "k-prov")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeVisibilityPublished, published.Visibility)
	hits, err = st.SearchKnowledgeItemsFTS(ctx, "provisional", 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)

	// Delete removes row + FTS entry atomically and is ErrNotFound afterwards.
	require.NoError(t, st.DeleteKnowledgeItem(ctx, "k-prov"))
	require.Equal(t, 0, knowledgeTrustFTSCount(t, st, "k-prov"))
	_, err = st.GetKnowledgeItem(ctx, "k-prov")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteKnowledgeItem(ctx, "k-prov"), ErrNotFound)
	require.NoError(t, st.PublishKnowledgeItems(ctx, nil))
	require.ErrorContains(t, st.PublishKnowledgeItems(ctx, []string{" "}), "id is required")
}
