package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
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

func TestKnowledgeTrustProvenanceStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateKnowledgeItem(ctx, knowledgeTrustTestItem(
		"k-prov-ai", domain.KnowledgeVisibilityPublished, domain.KnowledgeTrustDerived, "provenance marker")))

	provAI := `{"source":"nvd","verified_by":"ai_verifier","verification_id":"ver_12345678-1234-1234-1234-123456789012","verified_at":"2026-12-20T10:00:00Z"}`
	got, err := st.UpdateKnowledgeItemTrustWithProvenance(ctx, "k-prov-ai", domain.KnowledgeTrustVerified, provAI, now)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, got.Trust)
	require.Equal(t, provAI, got.ProvenanceJSON)
	require.True(t, got.UpdatedAt.Equal(now))
	require.Equal(t, 1, knowledgeTrustFTSCount(t, st, "k-prov-ai"))

	var ftsProv string
	require.NoError(t, st.DB().QueryRow(`SELECT provenance_json FROM knowledge_items_fts
		WHERE rowid=(SELECT rowid FROM knowledge_items WHERE id=?)`, "k-prov-ai").Scan(&ftsProv))
	require.Equal(t, provAI, ftsProv, "FTS provenance metadata must stay in sync with knowledge_items")

	// Monotonic rank checks, missing rows and malformed provenance fail
	// without mutating the existing row.
	_, err = st.UpdateKnowledgeItemTrustWithProvenance(ctx, "k-prov-ai", domain.KnowledgeTrustVerified, provAI, now)
	require.ErrorIs(t, err, ErrConflict)
	_, err = st.UpdateKnowledgeItemTrustWithProvenance(ctx, "k-prov-ai", domain.KnowledgeTrustDerived, provAI, now)
	require.ErrorIs(t, err, ErrConflict)
	_, err = st.UpdateKnowledgeItemTrustWithProvenance(ctx, "missing", domain.KnowledgeTrustVerified, provAI, now)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.UpdateKnowledgeItemTrustWithProvenance(ctx, "k-prov-ai", domain.KnowledgeTrustVerified, `[]`, now)
	require.Error(t, err)

	// Provenance-only repair leaves trust untouched and updates FTS metadata.
	provOperator := `{"source":"nvd","verified_by":"operator","verified_at":"2026-12-20T10:05:00Z"}`
	repaired, err := st.UpdateKnowledgeItemProvenance(ctx, "k-prov-ai", provOperator, now.Add(5*time.Minute))
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, repaired.Trust)
	require.Equal(t, provOperator, repaired.ProvenanceJSON)
	require.NoError(t, st.DB().QueryRow(`SELECT provenance_json FROM knowledge_items_fts
		WHERE rowid=(SELECT rowid FROM knowledge_items WHERE id=?)`, "k-prov-ai").Scan(&ftsProv))
	require.Equal(t, provOperator, ftsProv)
	_, err = st.UpdateKnowledgeItemProvenance(ctx, "k-prov-ai", `{not-json`, now)
	require.Error(t, err)
	_, err = st.UpdateKnowledgeItemProvenance(ctx, "missing", provOperator, now)
	require.ErrorIs(t, err, ErrNotFound)

	// The legacy UpdateKnowledgeItemTrust method remains compatible and does
	// not rewrite provenance.
	require.NoError(t, st.CreateKnowledgeItem(ctx, knowledgeTrustTestItem(
		"k-prov-legacy", domain.KnowledgeVisibilityPublished, domain.KnowledgeTrustDerived, "legacy marker")))
	legacy, err := st.UpdateKnowledgeItemTrust(ctx, "k-prov-legacy", domain.KnowledgeTrustVerified, now)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, legacy.Trust)
	require.Equal(t, `{"source":"test"}`, legacy.ProvenanceJSON)
}
