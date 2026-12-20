package attackkb

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestAttackKBVerifiedProvenanceOutputs(t *testing.T) {
	st, ctx := newAttackStore(t)
	ex := New(st)

	// Derived corpus has no verified_by provenance.
	derivedDoc, derivedIdeas := publishCorpus(t, st, "CVE-2026-8301", "d1-8301x", corpusOptions{})
	derivedSearch, err := ex.Search(ctx, SearchQuery{CVEID: "CVE-2026-8301", Limit: 5})
	require.NoError(t, err)
	require.Len(t, derivedSearch.Items, 1)
	require.Equal(t, "derived", derivedSearch.Items[0].Trust)
	require.Empty(t, derivedSearch.Items[0].VerifiedBy)
	require.Empty(t, derivedSearch.Items[0].VerifiedAt)
	require.Empty(t, derivedSearch.Items[0].Provenance.VerifiedBy)
	derivedGet, err := ex.Get(ctx, derivedDoc, false)
	require.NoError(t, err)
	require.Equal(t, "derived", derivedGet.Doc.Trust)
	require.Empty(t, derivedGet.Doc.VerifiedBy)
	require.Empty(t, derivedGet.Provenance.VerifiedBy)

	// Operator-verified corpus shows operator provenance across search/get.
	operatorDoc, operatorIdeas := publishCorpus(t, st, "CVE-2026-8302", "d1-8302x", corpusOptions{})
	const verifiedAt = "2026-12-20T10:00:00.000000000Z"
	_, err = st.DB().Exec(`UPDATE cve_distill_docs SET trust='verified', verified_by='operator', verified_at=? WHERE id=?`,
		verifiedAt, operatorDoc)
	require.NoError(t, err)
	for _, id := range operatorIdeas {
		_, err = st.DB().Exec(`UPDATE cve_attack_ideas SET trust='verified', verified_by='operator', verified_at=? WHERE id=?`,
			verifiedAt, id)
		require.NoError(t, err)
	}
	operatorSearch, err := ex.Search(ctx, SearchQuery{CVEID: "CVE-2026-8302", Limit: 5})
	require.NoError(t, err)
	require.Len(t, operatorSearch.Items, 1)
	require.Equal(t, "verified", operatorSearch.Items[0].Trust)
	require.Equal(t, "operator", operatorSearch.Items[0].VerifiedBy)
	require.Equal(t, verifiedAt, operatorSearch.Items[0].VerifiedAt)
	require.Equal(t, "operator", operatorSearch.Items[0].Provenance.VerifiedBy)
	require.Equal(t, verifiedAt, operatorSearch.Items[0].Provenance.VerifiedAt)

	operatorGetDoc, err := ex.Get(ctx, operatorDoc, false)
	require.NoError(t, err)
	require.Equal(t, "doc", operatorGetDoc.Kind)
	require.True(t, operatorGetDoc.Untrusted)
	require.True(t, operatorGetDoc.NoSecrets)
	require.Equal(t, "verified", operatorGetDoc.Doc.Trust)
	require.Equal(t, "operator", operatorGetDoc.Doc.VerifiedBy)
	require.Equal(t, verifiedAt, operatorGetDoc.Doc.VerifiedAt)
	require.Equal(t, "operator", operatorGetDoc.Doc.Provenance.VerifiedBy)
	require.Equal(t, "operator", operatorGetDoc.Ideas[0].VerifiedBy)
	require.Equal(t, "operator", operatorGetDoc.Provenance.VerifiedBy)

	operatorGetIdea, err := ex.Get(ctx, operatorIdeas[0], false)
	require.NoError(t, err)
	require.Equal(t, "idea", operatorGetIdea.Kind)
	require.True(t, operatorGetIdea.Untrusted)
	require.Equal(t, "verified", operatorGetIdea.Idea.Trust)
	require.Equal(t, "operator", operatorGetIdea.Idea.VerifiedBy)
	require.Equal(t, verifiedAt, operatorGetIdea.Idea.VerifiedAt)
	require.Equal(t, "operator", operatorGetIdea.Provenance.VerifiedBy)

	// AI-verified corpus shows ai_verifier distinctly.
	aiDoc, aiIdeas := publishCorpus(t, st, "CVE-2026-8303", "d1-8303x", corpusOptions{})
	_, err = st.DB().Exec(`UPDATE cve_distill_docs SET trust='verified', verified_by='ai_verifier', verified_at=? WHERE id=?`,
		verifiedAt, aiDoc)
	require.NoError(t, err)
	for _, id := range aiIdeas {
		_, err = st.DB().Exec(`UPDATE cve_attack_ideas SET trust='verified', verified_by='ai_verifier', verified_at=? WHERE id=?`,
			verifiedAt, id)
		require.NoError(t, err)
	}
	aiGetDoc, err := ex.Get(ctx, aiDoc, false)
	require.NoError(t, err)
	require.Equal(t, "verified", aiGetDoc.Doc.Trust)
	require.Equal(t, "ai_verifier", aiGetDoc.Doc.VerifiedBy)
	require.Equal(t, "ai_verifier", aiGetDoc.Doc.Provenance.VerifiedBy)
	require.Equal(t, "ai_verifier", aiGetDoc.Ideas[0].VerifiedBy)
	aiSearch, err := ex.Search(ctx, SearchQuery{CVEID: "CVE-2026-8303", Limit: 5})
	require.NoError(t, err)
	require.Len(t, aiSearch.Items, 1)
	require.Equal(t, "ai_verifier", aiSearch.Items[0].VerifiedBy)
	require.Equal(t, "ai_verifier", aiSearch.Items[0].Provenance.VerifiedBy)

	// Executor JSON outputs carry verified_by additively without leaking
	// evidence/verification internals.
	out, err := ex.Execute(ctx, Request{
		ToolName: ToolKnowledgeAttackSearch,
		Args:     json.RawMessage(`{"cve_id":"CVE-2026-8303","limit":5}`),
	})
	require.NoError(t, err)
	require.Contains(t, out.Output, `"verified_by":"ai_verifier"`)
	require.Contains(t, out.Output, `"verified_at":"`+verifiedAt+`"`)
	require.NotContains(t, out.Output, "verification_id")
	require.NotContains(t, out.Output, "evidence_manifest_hash")
	require.NotContains(t, out.Output, "cve_verifications")

	getOut, err := ex.Execute(ctx, Request{
		ToolName: ToolKnowledgeAttackGet,
		Args:     json.RawMessage(`{"id":"` + aiIdeas[0] + `"}`),
	})
	require.NoError(t, err)
	require.Contains(t, getOut.Output, `"verified_by":"ai_verifier"`)
	require.NotContains(t, getOut.Output, "verification_id")
	require.NotContains(t, getOut.Output, "evidence_manifest_hash")

	// Legacy verified rows with an empty verified_by column still display
	// operator provenance via EffectiveVerifiedBy.
	legacyDoc, legacyIdeas := publishCorpus(t, st, "CVE-2026-8304", "d1-8304x", corpusOptions{})
	_, err = st.DB().Exec(`UPDATE cve_distill_docs SET trust='verified', verified_by='', verified_at='' WHERE id=?`, legacyDoc)
	require.NoError(t, err)
	for _, id := range legacyIdeas {
		_, err = st.DB().Exec(`UPDATE cve_attack_ideas SET trust='verified', verified_by='', verified_at='' WHERE id=?`, id)
		require.NoError(t, err)
	}
	legacyGetDoc, err := ex.Get(ctx, legacyDoc, false)
	require.NoError(t, err)
	require.Equal(t, "verified", legacyGetDoc.Doc.Trust)
	require.Equal(t, "operator", legacyGetDoc.Doc.VerifiedBy)
	require.Equal(t, "operator", legacyGetDoc.Provenance.VerifiedBy)
	require.Equal(t, "operator", legacyGetDoc.Ideas[0].VerifiedBy)
	legacyGetIdea, err := ex.Get(ctx, legacyIdeas[0], false)
	require.NoError(t, err)
	require.Equal(t, "operator", legacyGetIdea.Idea.VerifiedBy)
	require.Equal(t, "operator", legacyGetIdea.Provenance.VerifiedBy)
	legacySearch, err := ex.Search(ctx, SearchQuery{CVEID: "CVE-2026-8304", Limit: 5})
	require.NoError(t, err)
	require.Len(t, legacySearch.Items, 1)
	require.Equal(t, "operator", legacySearch.Items[0].VerifiedBy)

	// Sanity: derived rows have no verification provenance, and the trust
	// enum itself is unchanged.
	for _, item := range derivedSearch.Items {
		require.Equal(t, string(domain.KnowledgeTrustDerived), item.Trust)
	}
	_, err = st.DB().Exec(`UPDATE cve_distill_docs SET trust='untrusted' WHERE id=?`, derivedDoc)
	require.NoError(t, err)
	_, err = ex.Get(ctx, derivedDoc, false)
	require.ErrorIs(t, err, ErrNotFound)
	_ = derivedIdeas
}
