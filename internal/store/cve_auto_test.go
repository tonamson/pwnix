package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func autoStoreTime() time.Time {
	return time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
}

func autoStoreHash(ch byte) string {
	return strings.Repeat(string(ch), 64)
}

func autoSeedArtifact(t *testing.T, st *Store, id, sha string) {
	t.Helper()
	now := autoStoreTime()
	require.NoError(t, st.CreateArtifact(context.Background(), domain.Artifact{
		ID: id, Path: "/tmp/" + id, MediaType: "text/plain", Size: 1, SHA256: sha,
		Provenance: "cve_auto:test", Trust: "untrusted", CreatedAt: now,
	}))
}

func autoValidSettings() domain.AutoVerifySettings {
	s := domain.DefaultAutoVerifySettings()
	s.Enabled = true
	s.ResearchProviderProfileID = "p-research"
	s.ResearchModel = "model-research"
	s.UpdatedBy = "tester"
	s.UpdatedAt = autoStoreTime()
	return s
}

func autoValidEvidence(cveID, id, artifactID string, expires time.Time) domain.AutoEvidence {
	now := autoStoreTime()
	return domain.AutoEvidence{
		ID:             id,
		CVEID:          cveID,
		SourceKey:      "nvd",
		URL:            "https://nvd.nist.gov/vuln/detail/" + cveID,
		URLHash:        autoStoreHash('a'),
		Title:          "NVD " + cveID,
		MediaType:      "text/plain",
		ArtifactID:     artifactID,
		RawSHA256:      autoStoreHash('b'),
		TextSHA256:     autoStoreHash('c'),
		TextBytes:      128,
		HTTPStatus:     200,
		WarningsJSON:   `[{"code":"truncated","source_key":"nvd","detail":"bounded"}]`,
		ProvenanceJSON: `{"source":"nvd"}`,
		FetchedAt:      now,
		ExpiresAt:      expires,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
}

func autoValidRun(cveID, id string) domain.ResearchRun {
	now := autoStoreTime()
	return domain.ResearchRun{
		ID:                    id,
		BatchID:               "batch_1",
		CVEID:                 cveID,
		Trigger:               domain.DistillTriggerManual,
		Status:                domain.ResearchRunQueued,
		RequestedBy:           "operator",
		ResearchPromptVersion: "cve_research_v1",
		ResearchSchemaVersion: "cve_research_v1",
		PromptSHA256:          autoStoreHash('a'),
		EvidenceManifestHash:  autoStoreHash('b'),
		EvidenceIDsJSON:       `["ev_1"]`,
		SkillHashesJSON:       `[]`,
		ClaimsJSON:            `[]`,
		WarningsJSON:          `[{"code":"rate_limited","source_key":"epss","detail":"429"}]`,
		UsageRecordIDsJSON:    `[1]`,
		TokensInput:           100,
		TokensOutput:          20,
		Attempts:              1,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
}

func autoValidVerification(cveID, id string) domain.Verification {
	now := autoStoreTime()
	return domain.Verification{
		ID:                        id,
		CVEID:                     cveID,
		ResearchRunID:             "cres_1",
		DocID:                     "kdoc_1",
		DocVersion:                1,
		DocContentHash:            autoStoreHash('a'),
		EvidenceManifestHash:      autoStoreHash('b'),
		VerifierProviderProfileID: "p-verify",
		VerifierModel:             "model-verify",
		VerifierPromptVersion:     "cve_verify_v1",
		VerifierSchemaVersion:     "cve_verify_v1",
		PromptSHA256:              autoStoreHash('c'),
		SkillHashesJSON:           `[]`,
		Independence:              domain.VerifierIndependenceDistinctModel,
		Verdict:                   domain.VerificationVerdictVerified,
		GatePassed:                true,
		GatePolicyVersion:         "cve_verify_gate_v1",
		GateConfigHash:            autoStoreHash('d'),
		GateReasonsJSON:           `[]`,
		VerdictJSON:               `{"summary":"ok"}`,
		VerifierConfidence:        0.95,
		VerifierScore:             1,
		ClaimsTotal:               1,
		ClaimsSupported:           1,
		UsageRecordIDsJSON:        `[2]`,
		TokensInput:               200,
		TokensOutput:              50,
		Attempts:                  1,
		WarningsJSON:              `[{"code":"truncated","source_key":"nvd","detail":"bounded"}]`,
		CreatedAt:                 now,
		UpdatedAt:                 now,
		CompletedAt:               now,
	}
}

func autoValidState(cveID string, stage domain.AutoVerifyStage) domain.AutoVerifyState {
	now := autoStoreTime()
	return domain.AutoVerifyState{
		CVEID:                cveID,
		Stage:                stage,
		WarningCodesJSON:     `[]`,
		WarningCount:         0,
		LastAttemptedAt:      now,
		NextRetryAt:          now,
		CreatedAt:            now,
		UpdatedAt:            now,
		DocContentHash:       autoStoreHash('a'),
		EvidenceManifestHash: autoStoreHash('b'),
	}
}

func TestCveAutoSettingsStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	got, err := st.GetAutoVerifySettings(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, got.ID)
	require.False(t, got.Enabled)
	require.True(t, got.AutoPromote)
	require.Equal(t, "cve_research_v1", got.ResearchPromptVersion)
	require.Equal(t, "cve_verify_v1", got.VerifyPromptVersion)
	require.Equal(t, 16384, got.MaxOutputTokens)
	require.Equal(t, 50, got.MaxBacklog)
	require.Equal(t, 10, got.BatchSize)
	require.Equal(t, 3, got.MaxAttempts)
	require.Equal(t, 0.85, got.MinVerifierConfidence)
	require.Equal(t, 0.85, got.MinVerifierScore)
	require.Equal(t, 0, got.MaxUnsupportedClaims)
	require.Equal(t, 0, got.MaxContradictions)
	require.Equal(t, domain.VerifierIndependencePolicyAny, got.VerifierIndependenceRequired)
	require.Equal(t, 168, got.EvidenceTTLHours)
	require.False(t, got.Paused)
	require.Equal(t, "operator", got.UpdatedBy)
	require.True(t, got.UpdatedAt.IsZero())

	settings := autoValidSettings()
	settings.VerifierProviderProfileID = "p-verify"
	settings.VerifierModel = "model-verify"
	settings.VerifierIndependenceRequired = domain.VerifierIndependencePolicyDistinctProvider
	settings.TokenBudgetPerRun = 50000
	settings.BatchSize = 4
	require.NoError(t, st.UpsertAutoVerifySettings(ctx, settings))
	got, err = st.GetAutoVerifySettings(ctx)
	require.NoError(t, err)
	require.True(t, got.Enabled)
	require.True(t, got.AutoPromote)
	require.Equal(t, "p-research", got.ResearchProviderProfileID)
	require.Equal(t, "model-research", got.ResearchModel)
	require.Equal(t, "p-verify", got.VerifierProviderProfileID)
	require.Equal(t, "model-verify", got.VerifierModel)
	require.Equal(t, domain.VerifierIndependencePolicyDistinctProvider, got.VerifierIndependenceRequired)
	require.Equal(t, 50000, got.TokenBudgetPerRun)
	require.Equal(t, 4, got.BatchSize)
	require.Equal(t, "tester", got.UpdatedBy)
	require.True(t, autoStoreTime().Equal(got.UpdatedAt))

	// Pause and last-run anchors are runtime state preserved by editable upserts.
	pauseAt := autoStoreTime().Add(time.Hour)
	require.NoError(t, st.SetAutoVerifyPaused(ctx, true, pauseAt, "pauser"))
	require.NoError(t, st.UpdateAutoVerifyLastRun(ctx, pauseAt))
	editable := *got
	editable.ResearchModel = "model-research-2"
	editable.Paused = false
	editable.LastRunAt = time.Time{}
	require.NoError(t, st.UpsertAutoVerifySettings(ctx, editable))
	got, err = st.GetAutoVerifySettings(ctx)
	require.NoError(t, err)
	require.Equal(t, "model-research-2", got.ResearchModel)
	require.True(t, got.Paused, "editable upsert must not clear paused")
	require.True(t, pauseAt.Equal(got.LastRunAt), "editable upsert must not clear last_run_at")
	require.Error(t, st.UpdateAutoVerifyLastRun(ctx, time.Time{}))

	// Upsert preserves existing pause/last-run on a fresh zero-value update.
	require.NoError(t, st.SetAutoVerifyPaused(ctx, false, pauseAt.Add(time.Minute), ""))
	got, err = st.GetAutoVerifySettings(ctx)
	require.NoError(t, err)
	require.False(t, got.Paused)
	require.Equal(t, "operator", got.UpdatedBy)

	// Invalid settings fail validation and leave the stored row intact.
	bad := autoValidSettings()
	bad.MaxOutputTokens = 1
	require.ErrorContains(t, st.UpsertAutoVerifySettings(ctx, bad), "max_output_tokens")
	bad = autoValidSettings()
	bad.VerifierIndependenceRequired = domain.VerifierIndependencePolicyDistinctProvider
	bad.VerifierModel = "model-verify"
	require.ErrorContains(t, st.UpsertAutoVerifySettings(ctx, bad), "independence")
	bad = autoValidSettings()
	bad.ResearchProviderProfileID = ""
	require.ErrorContains(t, st.UpsertAutoVerifySettings(ctx, bad), "research_provider_profile_id")
	got, err = st.GetAutoVerifySettings(ctx)
	require.NoError(t, err)
	require.Equal(t, "model-research-2", got.ResearchModel)
}

func TestCveAutoEvidenceStoreUpsertAndExpiredCleanup(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2026-2001", domain.KBStatusReady)
	seedDistillCVE(t, st, "CVE-2026-2002", domain.KBStatusReady)
	now := autoStoreTime()
	autoSeedArtifact(t, st, "art_ev_1", autoStoreHash('1'))
	autoSeedArtifact(t, st, "art_ev_2", autoStoreHash('2'))
	autoSeedArtifact(t, st, "art_exp_unshared", autoStoreHash('3'))
	autoSeedArtifact(t, st, "art_exp_shared", autoStoreHash('4'))
	autoSeedArtifact(t, st, "art_exp_kb", autoStoreHash('5'))

	ev := autoValidEvidence("CVE-2026-2001", "ev_1", "art_ev_1", now.Add(168*time.Hour))
	require.NoError(t, st.UpsertAutoEvidence(ctx, ev))
	got, err := st.GetAutoEvidenceByURLHash(ctx, "cve-2026-2001", ev.URLHash)
	require.NoError(t, err)
	require.Equal(t, ev.ID, got.ID)
	require.Equal(t, ev.CVEID, got.CVEID)
	require.Equal(t, ev.ArtifactID, got.ArtifactID)
	require.True(t, now.Equal(got.CreatedAt))
	require.True(t, now.Equal(got.FetchedAt))
	require.True(t, ev.ExpiresAt.Equal(got.ExpiresAt))
	require.Equal(t, ev.WarningsJSON, got.WarningsJSON)

	list, err := st.ListAutoEvidenceByCVE(ctx, "cve-2026-2001")
	require.NoError(t, err)
	require.Len(t, list, 1)
	empty, err := st.ListAutoEvidenceByCVE(ctx, "CVE-2026-2002")
	require.NoError(t, err)
	require.Empty(t, empty)
	_, err = st.GetAutoEvidenceByURLHash(ctx, "CVE-2026-2001", autoStoreHash('f'))
	require.ErrorIs(t, err, ErrNotFound)

	// Upsert on (cve_id, url_hash) preserves evidence ID and created_at while
	// updating content hashes, artifact, TTL, flags and structured warnings.
	updated := ev
	updated.ID = "ev_different"
	updated.Title = "updated title"
	updated.ArtifactID = "art_ev_2"
	updated.RawSHA256 = autoStoreHash('d')
	updated.TextSHA256 = autoStoreHash('e')
	updated.Truncated = true
	updated.Stale = true
	updated.WarningsJSON = `[{"code":"stale_cache_fallback","source_key":"nvd","detail":"fallback"}]`
	updated.ExpiresAt = now.Add(240 * time.Hour)
	updated.UpdatedAt = now.Add(time.Hour)
	require.NoError(t, st.UpsertAutoEvidence(ctx, updated))
	got, err = st.GetAutoEvidenceByURLHash(ctx, "CVE-2026-2001", ev.URLHash)
	require.NoError(t, err)
	require.Equal(t, "ev_1", got.ID, "upsert must preserve existing evidence ID")
	require.True(t, now.Equal(got.CreatedAt), "upsert must preserve created_at")
	require.Equal(t, "updated title", got.Title)
	require.Equal(t, "art_ev_2", got.ArtifactID)
	require.Equal(t, updated.RawSHA256, got.RawSHA256)
	require.Equal(t, updated.TextSHA256, got.TextSHA256)
	require.True(t, got.Truncated)
	require.True(t, got.Stale)
	require.Equal(t, updated.WarningsJSON, got.WarningsJSON)
	require.True(t, updated.ExpiresAt.Equal(got.ExpiresAt))
	list, err = st.ListAutoEvidenceByCVE(ctx, "CVE-2026-2001")
	require.NoError(t, err)
	require.Len(t, list, 1)
	_, err = st.GetAutoEvidenceByURLHash(ctx, "CVE-2026-2001", "bad")
	require.ErrorIs(t, err, ErrNotFound)
	require.NoError(t, st.UpsertAutoEvidence(ctx, ev)) // restore for next phase? re-upsert same pair
	require.Error(t, st.UpsertAutoEvidence(ctx, autoValidEvidence("CVE-2026-9999", "ev_bad", "art_ev_1", now)))

	// Seed expired rows. Expired rows must respect limit and remove unshared
	// artifact metadata while retaining shared metadata.
	expiredUnshared := autoValidEvidence("CVE-2026-2002", "ev_exp_1", "art_exp_unshared", now.Add(-2*time.Hour))
	expiredUnshared.FetchedAt = now.Add(-10 * time.Hour)
	require.NoError(t, st.UpsertAutoEvidence(ctx, expiredUnshared))
	expiredShared := autoValidEvidence("CVE-2026-2002", "ev_exp_2", "art_exp_shared", now.Add(-time.Hour))
	expiredShared.FetchedAt = now.Add(-9 * time.Hour)
	expiredShared.URLHash = autoStoreHash('6')
	expiredShared.URL = "https://example.com/expired-shared"
	require.NoError(t, st.UpsertAutoEvidence(ctx, expiredShared))
	freshShared := autoValidEvidence("CVE-2026-2002", "ev_fresh_shared", "art_exp_shared", now.Add(time.Hour))
	freshShared.URLHash = autoStoreHash('7')
	freshShared.URL = "https://example.com/fresh-shared"
	require.NoError(t, st.UpsertAutoEvidence(ctx, freshShared))
	expiredKB := autoValidEvidence("CVE-2026-2002", "ev_exp_kb", "art_exp_kb", now.Add(-30*time.Minute))
	expiredKB.FetchedAt = now.Add(-8 * time.Hour)
	expiredKB.URLHash = autoStoreHash('8')
	expiredKB.URL = "https://example.com/expired-kb"
	require.NoError(t, st.UpsertAutoEvidence(ctx, expiredKB))
	// Reference art_exp_kb from a KB child row so DeleteIfUnreferenced retains it.
	_, err = st.DB().ExecContext(ctx, `INSERT INTO kb_sources (id, cve_id, kind, url, artifact_id, sha256)
		VALUES ('src_kb_art','CVE-2026-2002','advisory','https://example.com/kb',?,'')`, "art_exp_kb")
	require.NoError(t, err)

	deleted, err := st.DeleteExpiredAutoEvidence(ctx, now, 1)
	require.NoError(t, err)
	require.Equal(t, 1, deleted)
	_, err = st.GetAutoEvidenceByURLHash(ctx, "CVE-2026-2002", expiredUnshared.URLHash)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetArtifact(ctx, "art_exp_unshared")
	require.ErrorIs(t, err, ErrNotFound, "unshared expired evidence artifact metadata must be purged")

	deleted, err = st.DeleteExpiredAutoEvidence(ctx, now, 10)
	require.NoError(t, err)
	require.Equal(t, 2, deleted)
	_, err = st.GetAutoEvidenceByURLHash(ctx, "CVE-2026-2002", expiredShared.URLHash)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetAutoEvidenceByURLHash(ctx, "CVE-2026-2002", expiredKB.URLHash)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetAutoEvidenceByURLHash(ctx, "CVE-2026-2002", freshShared.URLHash)
	require.NoError(t, err)
	_, err = st.GetArtifact(ctx, "art_exp_shared")
	require.NoError(t, err, "shared artifact metadata must be retained while fresh evidence references it")
	_, err = st.GetArtifact(ctx, "art_exp_kb")
	require.NoError(t, err, "artifact metadata referenced by KB source must be retained")
	deleted, err = st.DeleteExpiredAutoEvidence(ctx, now, 10)
	require.NoError(t, err)
	require.Zero(t, deleted)
	_, err = st.DeleteExpiredAutoEvidence(ctx, now, 1)
	require.NoError(t, err)
}

func TestCveAutoResearchRunStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	// Deterministic clock: runs created without an explicit CreatedAt (the
	// minimal run below) must stamp a fixed time, not real wall-clock, or the
	// "newest first" ordering assertion breaks once real time passes autoStoreTime.
	st.now = autoStoreTime
	seedDistillCVE(t, st, "CVE-2026-3001", domain.KBStatusReady)
	seedDistillCVE(t, st, "CVE-2026-3002", domain.KBStatusReady)

	run := autoValidRun("CVE-2026-3001", "cres_1")
	require.NoError(t, st.CreateResearchRun(ctx, run))
	require.ErrorIs(t, st.CreateResearchRun(ctx, run), ErrConflict)
	_, err := st.GetResearchRun(ctx, "cres_missing")
	require.ErrorIs(t, err, ErrNotFound)

	got, err := st.GetResearchRun(ctx, "cres_1")
	require.NoError(t, err)
	require.Equal(t, run.ID, got.ID)
	require.Equal(t, run.CVEID, got.CVEID)
	require.Equal(t, domain.ResearchRunQueued, got.Status)
	require.Equal(t, run.WarningsJSON, got.WarningsJSON)
	require.Equal(t, `[1]`, got.UsageRecordIDsJSON)
	require.True(t, autoStoreTime().Equal(got.CreatedAt))

	// Invalid IDs and enum values are rejected before write.
	bad := autoValidRun("CVE-2026-3001", "ver_1")
	require.Error(t, st.CreateResearchRun(ctx, bad))
	bad = autoValidRun("CVE-2026-3001", "cres_bad")
	bad.Trigger = "timer"
	require.Error(t, st.CreateResearchRun(ctx, bad))
	bad = autoValidRun("CVE-2026-3001", "cres_bad")
	bad.WarningsJSON = `[{"code":"bogus"}]`
	require.Error(t, st.CreateResearchRun(ctx, bad))
	bad = autoValidRun("CVE-2026-3001", "cres_bad")
	bad.Error = strings.Repeat("x", 2049)
	require.Error(t, st.CreateResearchRun(ctx, bad))
	bad = autoValidRun("CVE-2026-3001", "cres_bad")
	bad.TokensInput = -1
	require.Error(t, st.CreateResearchRun(ctx, bad))

	// Defaults are normalized for minimal rows.
	minimal := domain.ResearchRun{ID: "cres_minimal", CVEID: "CVE-2026-3002", Trigger: domain.DistillTriggerAuto}
	require.NoError(t, st.CreateResearchRun(ctx, minimal))
	gotMin, err := st.GetResearchRun(ctx, "cres_minimal")
	require.NoError(t, err)
	require.Equal(t, domain.ResearchRunQueued, gotMin.Status)
	require.Equal(t, "operator", gotMin.RequestedBy)
	require.Equal(t, `[]`, gotMin.SkillHashesJSON)
	require.Equal(t, `[]`, gotMin.EvidenceIDsJSON)
	require.Equal(t, `[]`, gotMin.ClaimsJSON)
	require.Equal(t, `[]`, gotMin.WarningsJSON)
	require.Equal(t, `[]`, gotMin.UsageRecordIDsJSON)
	require.False(t, gotMin.CreatedAt.IsZero())
	require.False(t, gotMin.UpdatedAt.IsZero())

	completed := autoStoreTime().Add(time.Hour)
	updatedRun := *got
	updatedRun.Status = domain.ResearchRunCompleted
	updatedRun.Attempts = 2
	updatedRun.TokensInput = 500
	updatedRun.TokensOutput = 200
	updatedRun.DocID = "kdoc_1"
	updatedRun.DocVersion = 1
	updatedRun.DocContentHash = autoStoreHash('c')
	updatedRun.StartedAt = autoStoreTime()
	updatedRun.CompletedAt = completed
	updatedRun.UpdatedAt = completed
	updatedRun.WarningsJSON = `[{"code":"truncated","source_key":"nvd","detail":"bounded"},{"code":"truncated","source_key":"www","detail":"again"}]`
	updatedRun.EvidenceIDsJSON = `["ev_1","ev_2"]`
	require.NoError(t, st.UpdateResearchRun(ctx, updatedRun))
	got, err = st.GetResearchRun(ctx, "cres_1")
	require.NoError(t, err)
	require.Equal(t, domain.ResearchRunCompleted, got.Status)
	require.Equal(t, 2, got.Attempts)
	require.Equal(t, int64(500), got.TokensInput)
	require.Equal(t, "kdoc_1", got.DocID)
	require.Equal(t, 1, got.DocVersion)
	require.Equal(t, `["ev_1","ev_2"]`, got.EvidenceIDsJSON)
	require.True(t, completed.Equal(got.CompletedAt))

	missing := autoValidRun("CVE-2026-3001", "cres_missing_update")
	require.ErrorIs(t, st.UpdateResearchRun(ctx, missing), ErrNotFound)

	// Pagination and filters.
	for i := 0; i < 3; i++ {
		r := autoValidRun("CVE-2026-3001", fmt.Sprintf("cres_batch_%d", i))
		r.BatchID = "batch_filter"
		r.CreatedAt = autoStoreTime().Add(time.Duration(i+1) * time.Minute)
		r.UpdatedAt = r.CreatedAt
		require.NoError(t, st.CreateResearchRun(ctx, r))
	}
	all, total, err := st.ListResearchRuns(ctx, "", "", "", 10, 0)
	require.NoError(t, err)
	require.Equal(t, 5, total)
	require.Len(t, all, 5)
	require.Equal(t, "cres_batch_2", all[0].ID, "newest first")
	filtered, total, err := st.ListResearchRuns(ctx, "batch_filter", "", "", 2, 0)
	require.NoError(t, err)
	require.Equal(t, 3, total)
	require.Len(t, filtered, 2)
	byCVE, total, err := st.ListResearchRuns(ctx, "", "cve-2026-3002", "", 10, 0)
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Len(t, byCVE, 1)
	byStatus, total, err := st.ListResearchRuns(ctx, "", "", "completed", 10, 0)
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Equal(t, "cres_1", byStatus[0].ID)
	_, _, err = st.ListResearchRuns(ctx, "", "", "bogus", 10, 0)
	require.Error(t, err)
	_, _, err = st.ListResearchRuns(ctx, "", "", "", 10, -1)
	require.Error(t, err)
	capped, _, err := st.ListResearchRuns(ctx, "", "", "", 0, 10001)
	require.NoError(t, err)
	require.Empty(t, capped)
}

func TestCveAutoVerificationStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2026-4001", domain.KBStatusReady)
	seedDistillCVE(t, st, "CVE-2026-4002", domain.KBStatusReady)

	v1 := autoValidVerification("CVE-2026-4001", "ver_1")
	v1.Promoted = false
	require.NoError(t, st.CreateVerification(ctx, v1))
	require.ErrorIs(t, st.CreateVerification(ctx, v1), ErrConflict)
	_, err := st.GetVerification(ctx, "ver_missing")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetLatestVerificationByCVE(ctx, "CVE-2026-4001")
	require.NoError(t, err)

	// Invalid IDs/enums/bad hashes/counts fail validation.
	bad := autoValidVerification("CVE-2026-4001", "ver_bad")
	bad.Independence = "bogus"
	require.Error(t, st.CreateVerification(ctx, bad))
	bad = autoValidVerification("CVE-2026-4001", "ver_bad")
	bad.Verdict = "maybe"
	require.Error(t, st.CreateVerification(ctx, bad))
	bad = autoValidVerification("CVE-2026-4001", "ver_bad")
	bad.DocContentHash = "bad"
	require.Error(t, st.CreateVerification(ctx, bad))
	bad = autoValidVerification("CVE-2026-4001", "ver_bad")
	bad.PromotionError = strings.Repeat("x", 2049)
	require.Error(t, st.CreateVerification(ctx, bad))
	bad = autoValidVerification("CVE-2026-4001", "ver_bad")
	bad.WarningsJSON = `[{"code":"bogus"}]`
	require.Error(t, st.CreateVerification(ctx, bad))

	got, err := st.GetVerification(ctx, "ver_1")
	require.NoError(t, err)
	require.Equal(t, v1.ID, got.ID)
	require.Equal(t, domain.VerificationVerdictVerified, got.Verdict)
	require.Equal(t, domain.VerifierIndependenceDistinctModel, got.Independence)
	require.Equal(t, v1.WarningsJSON, got.WarningsJSON)
	require.True(t, autoStoreTime().Equal(got.CreatedAt))

	// Latest tie-break uses insertion order.
	v2 := autoValidVerification("CVE-2026-4001", "ver_2")
	v2.Verdict = domain.VerificationVerdictRejected
	v2.GatePassed = false
	v2.CreatedAt = v1.CreatedAt
	v2.UpdatedAt = v1.UpdatedAt
	require.NoError(t, st.CreateVerification(ctx, v2))
	latest, err := st.GetLatestVerificationByCVE(ctx, "CVE-2026-4001")
	require.NoError(t, err)
	require.Equal(t, "ver_2", latest.ID)
	_, err = st.GetLatestVerificationByCVE(ctx, "CVE-2026-4002")
	require.ErrorIs(t, err, ErrNotFound)

	// List filters and pagination.
	v3 := autoValidVerification("CVE-2026-4002", "ver_3")
	v3.CreatedAt = autoStoreTime().Add(time.Minute)
	v3.UpdatedAt = v3.CreatedAt
	v3.CompletedAt = v3.CreatedAt
	require.NoError(t, st.CreateVerification(ctx, v3))
	list, total, err := st.ListVerifications(ctx, "", "", 10, 0)
	require.NoError(t, err)
	require.Equal(t, 3, total)
	require.Len(t, list, 3)
	require.Equal(t, "ver_3", list[0].ID)
	rejected, total, err := st.ListVerifications(ctx, "", "rejected", 10, 0)
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Len(t, rejected, 1)
	require.Equal(t, "ver_2", rejected[0].ID)
	byCVE, total, err := st.ListVerifications(ctx, "cve-2026-4002", "", 10, 0)
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Len(t, byCVE, 1)
	_, _, err = st.ListVerifications(ctx, "", "bogus", 10, 0)
	require.Error(t, err)
	_, _, err = st.ListVerifications(ctx, "", "", 10, -1)
	require.Error(t, err)

	// Mark promoted updates only promotion fields (idempotency marker).
	before, err := st.GetVerification(ctx, "ver_1")
	require.NoError(t, err)
	promotedAt := autoStoreTime().Add(2 * time.Hour)
	require.NoError(t, st.MarkVerificationPromoted(ctx, "ver_1", true, "", promotedAt))
	after, err := st.GetVerification(ctx, "ver_1")
	require.NoError(t, err)
	require.True(t, after.Promoted)
	require.Empty(t, after.PromotionError)
	require.True(t, promotedAt.Equal(after.PromotedAt))
	require.True(t, before.UpdatedAt.Equal(after.UpdatedAt), "mark promoted must not rewrite updated_at")
	require.Equal(t, before.Verdict, after.Verdict)
	require.Equal(t, before.GatePassed, after.GatePassed)
	require.Equal(t, before.GateReasonsJSON, after.GateReasonsJSON)
	require.Equal(t, before.WarningsJSON, after.WarningsJSON)
	require.Equal(t, before.TokensInput, after.TokensInput)
	require.True(t, before.PromotedAt.IsZero())

	require.NoError(t, st.MarkVerificationPromoted(ctx, "ver_2", false, "retryable promotion error", promotedAt))
	after2, err := st.GetVerification(ctx, "ver_2")
	require.NoError(t, err)
	require.False(t, after2.Promoted)
	require.Equal(t, "retryable promotion error", after2.PromotionError)
	require.True(t, after2.PromotedAt.IsZero())
	require.ErrorIs(t, st.MarkVerificationPromoted(ctx, "ver_missing", true, "", promotedAt), ErrNotFound)
	require.Error(t, st.MarkVerificationPromoted(ctx, "ver_1", true, strings.Repeat("x", 2049), promotedAt))
}

func TestCveAutoStateStoreAndCASTransitions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	seedDistillCVE(t, st, "CVE-2026-5001", domain.KBStatusReady)

	_, err := st.GetAutoVerifyState(ctx, "CVE-2026-5001")
	require.ErrorIs(t, err, ErrNotFound)

	st0 := domain.AutoVerifyState{
		CVEID:            "CVE-2026-5001",
		Stage:            domain.AutoVerifyStageIdle,
		CreatedAt:        autoStoreTime(),
		UpdatedAt:        autoStoreTime(),
		WarningCodesJSON: `[]`,
	}
	require.NoError(t, st.UpsertAutoVerifyState(ctx, st0))
	got, err := st.GetAutoVerifyState(ctx, "CVE-2026-5001")
	require.NoError(t, err)
	require.Equal(t, domain.AutoVerifyStageIdle, got.Stage)
	require.Equal(t, `[]`, got.WarningCodesJSON)
	require.Equal(t, 0, got.WarningCount)
	require.True(t, autoStoreTime().Equal(got.CreatedAt))

	// Invalid warning state and free-form detail leakage are rejected by domain validation.
	bad := st0
	bad.WarningCodesJSON = `["timeout","blocked"]`
	bad.WarningCount = 2
	require.ErrorContains(t, st.UpsertAutoVerifyState(ctx, bad), "warning_codes_json")
	bad = st0
	bad.WarningCodesJSON = `[{"code":"timeout","detail":"free form warning"}]`
	bad.WarningCount = 1
	require.ErrorContains(t, st.UpsertAutoVerifyState(ctx, bad), "warning_codes_json")
	bad = st0
	bad.WarningCodesJSON = `["timeout"]`
	bad.WarningCount = 0
	require.ErrorContains(t, st.UpsertAutoVerifyState(ctx, bad), "warning_count")
	bad = st0
	bad.WarningCodesJSON = `["bogus"]`
	bad.WarningCount = 1
	require.ErrorContains(t, st.UpsertAutoVerifyState(ctx, bad), "warning_codes_json")
	bad = st0
	bad.LastError = strings.Repeat("x", 2049)
	require.ErrorContains(t, st.UpsertAutoVerifyState(ctx, bad), "last_error")

	// Upsert updates warnings columns and preserves created_at when omitted.
	up := st0
	up.CreatedAt = time.Time{}
	up.Stage = domain.AutoVerifyStageResearchFailed
	up.Attempts = 2
	up.LastAttemptedAt = autoStoreTime().Add(time.Hour)
	up.NextRetryAt = autoStoreTime().Add(2 * time.Hour)
	up.LastError = "provider_timeout"
	up.LastResearchRunID = "cres_1"
	up.WarningCodesJSON = `["rate_limited","timeout"]`
	up.WarningCount = 3
	up.UpdatedAt = autoStoreTime().Add(time.Hour)
	require.NoError(t, st.UpsertAutoVerifyState(ctx, up))
	got, err = st.GetAutoVerifyState(ctx, "CVE-2026-5001")
	require.NoError(t, err)
	require.Equal(t, domain.AutoVerifyStageResearchFailed, got.Stage)
	require.Equal(t, 2, got.Attempts)
	require.Equal(t, "provider_timeout", got.LastError)
	require.Equal(t, "cres_1", got.LastResearchRunID)
	require.Equal(t, `["rate_limited","timeout"]`, got.WarningCodesJSON)
	require.Equal(t, 3, got.WarningCount)
	require.True(t, autoStoreTime().Equal(got.CreatedAt))
	require.False(t, got.LastAttemptedAt.IsZero())

	// CAS transition only succeeds from an expected stage; patch updates
	// warning_codes_json/warning_count and preserves created_at.
	patch := domain.AutoVerifyState{
		Attempts:          3,
		LastAttemptedAt:   autoStoreTime().Add(2 * time.Hour),
		LastResearchRunID: "cres_2",
		WarningCodesJSON:  `["blocked"]`,
		WarningCount:      1,
		LastError:         "",
		UpdatedAt:         autoStoreTime().Add(2 * time.Hour),
		DocVersion:        0,
	}
	ok, err := st.TransitionAutoVerifyState(ctx, "CVE-2026-5001",
		[]domain.AutoVerifyStage{domain.AutoVerifyStageResearchFailed}, domain.AutoVerifyStageResearchQueued, patch)
	require.NoError(t, err)
	require.True(t, ok)
	got, err = st.GetAutoVerifyState(ctx, "CVE-2026-5001")
	require.NoError(t, err)
	require.Equal(t, domain.AutoVerifyStageResearchQueued, got.Stage)
	require.Equal(t, 3, got.Attempts)
	require.Equal(t, "cres_2", got.LastResearchRunID)
	require.Empty(t, got.LastError)
	require.Equal(t, `["blocked"]`, got.WarningCodesJSON)
	require.Equal(t, 1, got.WarningCount)
	require.True(t, autoStoreTime().Equal(got.CreatedAt))
	require.True(t, autoStoreTime().Add(2*time.Hour).Equal(got.LastAttemptedAt))

	ok, err = st.TransitionAutoVerifyState(ctx, "CVE-2026-5001",
		[]domain.AutoVerifyStage{domain.AutoVerifyStageVerifyQueued}, domain.AutoVerifyStageVerifyRunning, patch)
	require.NoError(t, err)
	require.False(t, ok, "wrong from stage must not transition")
	got2, err := st.GetAutoVerifyState(ctx, "CVE-2026-5001")
	require.NoError(t, err)
	require.Equal(t, *got, *got2)

	ok, err = st.TransitionAutoVerifyState(ctx, "CVE-2026-5001",
		[]domain.AutoVerifyStage{domain.AutoVerifyStageResearchQueued}, "bogus", patch)
	require.Error(t, err)
	require.False(t, ok)
	ok, err = st.TransitionAutoVerifyState(ctx, "CVE-2026-5001",
		[]domain.AutoVerifyStage{"bogus"}, domain.AutoVerifyStageResearchQueued, patch)
	require.Error(t, err)
	require.False(t, ok)
	badPatch := patch
	badPatch.WarningCodesJSON = `[{"code":"timeout","detail":"leak"}]`
	badPatch.WarningCount = 1
	ok, err = st.TransitionAutoVerifyState(ctx, "CVE-2026-5001",
		[]domain.AutoVerifyStage{domain.AutoVerifyStageResearchQueued}, domain.AutoVerifyStageResearchRunning, badPatch)
	require.Error(t, err)
	require.False(t, ok)
	got2, err = st.GetAutoVerifyState(ctx, "CVE-2026-5001")
	require.NoError(t, err)
	require.Equal(t, *got, *got2, "failed transition must not modify state")

	ok, err = st.TransitionAutoVerifyState(ctx, "CVE-2026-5999",
		[]domain.AutoVerifyStage{domain.AutoVerifyStageIdle}, domain.AutoVerifyStageResearchQueued, patch)
	require.NoError(t, err)
	require.False(t, ok, "missing state does not transition")
}

func TestCveAutoCandidateFairKeysetExclusionsAndRotation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := autoStoreTime().Add(2 * time.Hour)

	seed := func(cveID string, status domain.KBStatus) {
		seedDistillCVE(t, st, cveID, status)
	}
	state := func(cveID string, stage domain.AutoVerifyStage, attempted time.Time, retry time.Time) {
		s := autoValidState(cveID, stage)
		s.LastAttemptedAt = attempted
		s.NextRetryAt = retry
		s.CreatedAt = autoStoreTime()
		s.UpdatedAt = autoStoreTime()
		require.NoError(t, st.UpsertAutoVerifyState(ctx, s))
	}
	t0 := autoStoreTime()

	seed("CVE-2025-0001", domain.KBStatusReady)
	seed("CVE-2025-0002", domain.KBStatusReady)
	seed("CVE-2025-0003", domain.KBStatusReady)
	seed("CVE-2025-0004", domain.KBStatusReady)
	seed("CVE-2025-0005", domain.KBStatusReady)
	seed("CVE-2025-0006", domain.KBStatusReady)
	seed("CVE-2025-0007", domain.KBStatusReady)
	seed("CVE-2025-0008", domain.KBStatusReady)
	seed("CVE-2025-0009", domain.KBStatusReady)
	seed("CVE-2025-0010", domain.KBStatusPending)
	seed("CVE-2025-0011", domain.KBStatusReady)
	seed("CVE-2025-0012", domain.KBStatusReady)
	seed("CVE-2025-0013", domain.KBStatusReady)
	seed("CVE-2025-0014", domain.KBStatusReady)
	seed("CVE-2025-0015", domain.KBStatusReady)
	seed("CVE-2025-0016", domain.KBStatusReady)

	state("CVE-2025-0001", domain.AutoVerifyStageStale, t0.Add(time.Hour), time.Time{})
	state("CVE-2025-0002", domain.AutoVerifyStageResearchFailed, t0.Add(2*time.Hour), t0)
	state("CVE-2025-0004", domain.AutoVerifyStageResearchReady, t0.Add(30*time.Minute), time.Time{})
	state("CVE-2025-0005", domain.AutoVerifyStagePromotionPending, t0.Add(3*time.Hour), now.Add(time.Hour))
	state("CVE-2025-0006", domain.AutoVerifyStageRejected, t0.Add(-time.Hour), time.Time{})
	state("CVE-2025-0008", domain.AutoVerifyStageVerifyQueued, t0.Add(4*time.Hour), time.Time{})
	state("CVE-2025-0009", domain.AutoVerifyStageResearchFailed, t0.Add(5*time.Hour), now.Add(30*time.Minute))
	state("CVE-2025-0011", domain.AutoVerifyStageNeedsReview, t0.Add(-2*time.Hour), t0)
	state("CVE-2025-0012", domain.AutoVerifyStageResearchRunning, t0.Add(6*time.Hour), time.Time{})
	state("CVE-2025-0013", domain.AutoVerifyStageVerificationPassed, t0.Add(7*time.Hour), time.Time{})
	state("CVE-2025-0014", domain.AutoVerifyStageInconclusive, t0.Add(8*time.Hour), time.Time{})
	state("CVE-2025-0015", domain.AutoVerifyStageVerifiedAI, t0.Add(9*time.Hour), time.Time{})
	state("CVE-2025-0016", domain.AutoVerifyStageStale, t0.Add(-3*time.Hour), time.Time{})
	// CVE-2025-0003 has no state row: never attempted, should come first.
	// CVE-2025-0007 has a verified doc and must be excluded.
	_, err := st.DB().ExecContext(ctx, `INSERT INTO cve_distill_docs
		(id, cve_id, status, version, trust, verified_by, updated_at, created_at)
		VALUES ('kdoc_verified_excl','CVE-2025-0007','ready',1,'verified','ai_verifier',?,?)`,
		formatTime(t0), formatTime(t0))
	require.NoError(t, err)

	// Active job excludes 0008; completed job on 0016 must not.
	runAt := formatTime(t0)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at)
		VALUES ('job_active','cve_research',?,'queued',?,?,?)`,
		[]byte(`{"cve_id":"CVE-2025-0008"}`), runAt, runAt, runAt)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at)
		VALUES ('job_done','cve_verify',?,'completed',?,?,?)`,
		[]byte(`{"cve_id":"CVE-2025-0016"}`), runAt, runAt, runAt)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at)
		VALUES ('job_other','cve_verify',?,'leased',?,?,?)`,
		[]byte(`{"cve_id":"CVE-2025-9999"}`), runAt, runAt, runAt)
	require.NoError(t, err)

	// Keyset pages in fair (COALESCE(last_attempted_at,''), cve_id) order.
	wantOrder := []string{"CVE-2025-0003", "CVE-2025-0016", "CVE-2025-0011", "CVE-2025-0004", "CVE-2025-0001", "CVE-2025-0002"}
	wantActions := []string{"research", "research", "research", "verify", "research", "research"}

	var gotOrder []string
	var gotActions []string
	cursor := domain.AutoResearchCursor{}
	for page := 0; page < 10; page++ {
		cands, next, hasMore, err := st.ListAutoResearchCandidateCVEs(ctx, now, cursor, 2)
		require.NoError(t, err)
		for _, c := range cands {
			gotOrder = append(gotOrder, c.CVEID)
			gotActions = append(gotActions, c.Action)
		}
		if len(cands) > 0 {
			require.True(t, next.Valid)
			cursor = next
		}
		if !hasMore {
			break
		}
	}
	require.Equal(t, wantOrder, gotOrder)
	require.Equal(t, wantActions, gotActions)
	gotFirst, _, _, err := st.ListAutoResearchCandidateCVEs(ctx, now, domain.AutoResearchCursor{}, 1)
	require.NoError(t, err)
	require.Len(t, gotFirst, 1)
	require.Equal(t, domain.AutoVerifyStageIdle, gotFirst[0].Stage)
	require.True(t, gotFirst[0].LastAttemptedAt.IsZero())

	// Cursor page boundaries never duplicate or skip.
	_, cur1, more1, err := st.ListAutoResearchCandidateCVEs(ctx, now, domain.AutoResearchCursor{}, 3)
	require.NoError(t, err)
	require.True(t, more1)
	page2, _, more2, err := st.ListAutoResearchCandidateCVEs(ctx, now, cur1, 3)
	require.NoError(t, err)
	require.False(t, more2)
	require.Equal(t, []string{"CVE-2025-0004", "CVE-2025-0001", "CVE-2025-0002"}, candidateIDs(page2))
	// Invalid cursor ordering after end returns no duplicates.
	empty, _, more3, err := st.ListAutoResearchCandidateCVEs(ctx, now, domain.AutoResearchCursor{LastAttemptedAt: t0.Add(50 * time.Hour), CVEID: "CVE-9999-9999", Valid: true}, 10)
	require.NoError(t, err)
	require.False(t, more3)
	require.Empty(t, empty)

	// Promotion pending becomes eligible when retry is due.
	p := autoValidState("CVE-2025-0005", domain.AutoVerifyStagePromotionPending)
	p.LastAttemptedAt = t0.Add(3 * time.Hour)
	p.NextRetryAt = t0
	p.UpdatedAt = t0
	require.NoError(t, st.UpsertAutoVerifyState(ctx, p))
	updated, _, _, err := st.ListAutoResearchCandidateCVEs(ctx, now, domain.AutoResearchCursor{LastAttemptedAt: t0.Add(2*time.Hour + 30*time.Minute), CVEID: "CVE-2025-0004", Valid: true}, 10)
	require.NoError(t, err)
	var found *domain.AutoResearchCandidate
	for i := range updated {
		if updated[i].CVEID == "CVE-2025-0005" {
			found = &updated[i]
		}
	}
	require.NotNil(t, found)
	require.Equal(t, "retry_promotion", found.Action)

	// After an attempt is recorded, least-recently-attempted rotation moves it last.
	rotation := newTestStore(t)
	for _, id := range []string{"CVE-2025-0101", "CVE-2025-0102", "CVE-2025-0103"} {
		seedDistillCVE(t, rotation, id, domain.KBStatusReady)
	}
	for i, id := range []string{"CVE-2025-0101", "CVE-2025-0102", "CVE-2025-0103"} {
		s := autoValidState(id, domain.AutoVerifyStageStale)
		s.LastAttemptedAt = t0.Add(time.Duration(i+1) * time.Hour)
		s.NextRetryAt = t0
		s.UpdatedAt = t0
		require.NoError(t, rotation.UpsertAutoVerifyState(ctx, s))
	}
	quoted := t0.Add(5 * time.Hour)
	first, _, _, err := rotation.ListAutoResearchCandidateCVEs(ctx, now, domain.AutoResearchCursor{}, 2)
	require.NoError(t, err)
	require.Equal(t, []string{"CVE-2025-0101", "CVE-2025-0102"}, candidateIDs(first))
	for _, cand := range first {
		s := autoValidState(cand.CVEID, domain.AutoVerifyStageStale)
		s.LastAttemptedAt = quoted
		s.NextRetryAt = t0
		s.UpdatedAt = quoted
		require.NoError(t, rotation.UpsertAutoVerifyState(ctx, s))
	}
	nextPage, _, _, err := rotation.ListAutoResearchCandidateCVEs(ctx, now, domain.AutoResearchCursor{}, 2)
	require.NoError(t, err)
	require.Equal(t, []string{"CVE-2025-0103", "CVE-2025-0101"}, candidateIDs(nextPage))
}

func candidateIDs(cs []domain.AutoResearchCandidate) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.CVEID)
	}
	return out
}

func TestCveAutoCandidateFairScaleOver5000(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	const total = 5005
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tx, err := st.DB().BeginTx(ctx, nil)
	require.NoError(t, err)
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO kb_cves (id, cve_id, title, status, updated_at, created_at)
		VALUES (?,?,?,?,?,?)`)
	require.NoError(t, err)
	for i := 1; i <= total; i++ {
		cveID := fmt.Sprintf("CVE-2024-%05d", i)
		// Oldest rows have the oldest updated_at so a legacy
		// updated_at DESC LIMIT 5000 query would starve them.
		updated := base.Add(time.Duration(i) * time.Second)
		_, err := stmt.ExecContext(ctx, "kb_"+cveID, cveID, "scale "+cveID, "ready", formatTime(updated), formatTime(updated))
		require.NoError(t, err)
	}
	require.NoError(t, stmt.Close())
	require.NoError(t, tx.Commit())

	now := base.Add(30 * 24 * time.Hour)
	seen := map[string]bool{}
	var order []string
	cursor := domain.AutoResearchCursor{}
	pages := 0
	for {
		cands, next, hasMore, err := st.ListAutoResearchCandidateCVEs(ctx, now, cursor, 500)
		require.NoError(t, err)
		pages++
		require.LessOrEqual(t, len(cands), 500)
		for _, c := range cands {
			require.False(t, seen[c.CVEID], "duplicate candidate %s", c.CVEID)
			seen[c.CVEID] = true
			require.Equal(t, "research", c.Action)
			require.Equal(t, domain.AutoVerifyStageIdle, c.Stage)
			order = append(order, c.CVEID)
		}
		if len(cands) > 0 {
			require.True(t, next.Valid)
			cursor = next
		}
		if !hasMore {
			break
		}
		require.Less(t, pages, 50, "pagination must terminate")
	}
	require.Equal(t, total, len(seen))
	require.Equal(t, "CVE-2024-00001", order[0], "oldest updated_at CVE must not be starved by a 5000-row window")
	require.Equal(t, "CVE-2024-05005", order[len(order)-1])
	require.Len(t, order, total)
	require.Equal(t, 11, pages)
}

func TestCveAutoCountStagesAndDistillVerifiedByFields(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	counts, err := st.CountAutoVerifyStages(ctx)
	require.NoError(t, err)
	require.Len(t, counts, len(allAutoVerifyStages()))
	for _, stage := range allAutoVerifyStages() {
		require.Zero(t, counts[stage], stage)
	}
	seedDistillCVE(t, st, "CVE-2026-6001", domain.KBStatusReady)
	seedDistillCVE(t, st, "CVE-2026-6002", domain.KBStatusReady)
	seedDistillCVE(t, st, "CVE-2026-6003", domain.KBStatusReady)
	for _, stg := range []struct {
		cve   string
		stage domain.AutoVerifyStage
	}{
		{"CVE-2026-6001", domain.AutoVerifyStageResearchReady},
		{"CVE-2026-6002", domain.AutoVerifyStageResearchReady},
		{"CVE-2026-6003", domain.AutoVerifyStageBlocked},
	} {
		s := autoValidState(stg.cve, stg.stage)
		require.NoError(t, st.UpsertAutoVerifyState(ctx, s))
	}
	counts, err = st.CountAutoVerifyStages(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, counts[domain.AutoVerifyStageResearchReady])
	require.Equal(t, 1, counts[domain.AutoVerifyStageBlocked])
	require.Equal(t, 0, counts[domain.AutoVerifyStageIdle])

	// D1 derived publish resets verified provenance fields.
	seedDistillKnowledgeItem(t, st, "ki_d1_doc", "kb_cve", "derived", "provisional")
	seedDistillKnowledgeItem(t, st, "ki_d1_idea", "technique_note", "derived", "provisional")
	doc := distillReadyDoc("CVE-2026-6001", "kdoc_d1_ver", "ki_d1_doc")
	doc.VerifiedBy = "operator"
	doc.VerifiedAt = autoStoreTime()
	idea := distillIdea(doc, "idea_d1_ver", "ki_d1_idea", "Verified reset idea", "path_traversal")
	idea.VerifiedBy = "ai_verifier"
	idea.VerifiedAt = autoStoreTime()
	require.NoError(t, st.PublishDistillDoc(ctx, doc, []domain.AttackIdea{idea}))
	got, err := st.GetDistillDocByID(ctx, "kdoc_d1_ver")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustDerived, got.Trust)
	require.Empty(t, got.VerifiedBy)
	require.True(t, got.VerifiedAt.IsZero())
	require.Equal(t, domain.VerifiedByNone, got.EffectiveVerifiedBy())
	gotIdeas, err := st.ListAttackIdeasByDoc(ctx, "kdoc_d1_ver")
	require.NoError(t, err)
	require.Len(t, gotIdeas, 1)
	require.Empty(t, gotIdeas[0].VerifiedBy)
	require.True(t, gotIdeas[0].VerifiedAt.IsZero())

	// Verified provenance round-trips on doc/ideas, and legacy verified empty
	// verified_by reports EffectiveVerifiedBy=operator.
	verifiedAt := autoStoreTime().Add(time.Hour)
	_, err = st.DB().ExecContext(ctx, `UPDATE cve_distill_docs SET trust='verified', verified_by='ai_verifier', verified_at=? WHERE id='kdoc_d1_ver'`,
		formatTime(verifiedAt))
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `UPDATE cve_attack_ideas SET trust='verified', verified_by='operator', verified_at=? WHERE id='idea_d1_ver'`,
		formatTime(verifiedAt))
	require.NoError(t, err)
	got, err = st.GetDistillDocByID(ctx, "kdoc_d1_ver")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, got.Trust)
	require.Equal(t, "ai_verifier", got.VerifiedBy)
	require.True(t, verifiedAt.Equal(got.VerifiedAt))
	require.Equal(t, domain.VerifiedByAIVerifier, got.EffectiveVerifiedBy())
	ideaGot, err := st.GetAttackIdea(ctx, "idea_d1_ver")
	require.NoError(t, err)
	require.Equal(t, "operator", ideaGot.VerifiedBy)
	require.True(t, verifiedAt.Equal(ideaGot.VerifiedAt))
	// Search scan path also carries verified fields.
	hits, err := st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "Verified reset idea", Limit: 5})
	require.NoError(t, err)
	require.NotEmpty(t, hits)
	require.Equal(t, "operator", hits[0].Idea.VerifiedBy)
	require.True(t, verifiedAt.Equal(hits[0].Idea.VerifiedAt))

	// D1 state-only update preserves verified fields.
	stateDoc := *got
	stateDoc.Status = domain.DistillStatusStale
	require.NoError(t, st.UpdateDistillDocState(ctx, stateDoc))
	got, err = st.GetDistillDocByID(ctx, "kdoc_d1_ver")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, got.Trust)
	require.Equal(t, "ai_verifier", got.VerifiedBy)
	require.True(t, verifiedAt.Equal(got.VerifiedAt))

	// Forced derived re-publish creates a new derived version and clears both.
	next := distillReadyDoc("CVE-2026-6001", "kdoc_d1_ver", "ki_d1_doc")
	next.Title = "Forced derived recompile"
	next.ContentHash = autoStoreHash('f')
	nextIdeas := []domain.AttackIdea{distillIdea(next, "idea_d1_new", "ki_d1_idea", "Fresh derived idea", "path_traversal")}
	require.NoError(t, st.PublishDistillDoc(ctx, next, nextIdeas))
	got, err = st.GetDistillDocByID(ctx, "kdoc_d1_ver")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustDerived, got.Trust)
	require.Equal(t, 2, got.Version)
	require.Empty(t, got.VerifiedBy)
	require.True(t, got.VerifiedAt.IsZero())
	gotIdeas, err = st.ListAttackIdeasByDoc(ctx, "kdoc_d1_ver")
	require.NoError(t, err)
	require.Len(t, gotIdeas, 1)
	require.Empty(t, gotIdeas[0].VerifiedBy)
	require.True(t, gotIdeas[0].VerifiedAt.IsZero())

	// Legacy verified row with empty verified_by column remains valid and maps to operator.
	seedDistillKnowledgeItem(t, st, "ki_d1_legacy", "kb_cve", "derived", "provisional")
	legacy := distillReadyDoc("CVE-2026-6002", "kdoc_d1_legacy", "ki_d1_legacy")
	require.NoError(t, st.PublishDistillDoc(ctx, legacy, nil))
	_, err = st.DB().ExecContext(ctx, `UPDATE cve_distill_docs SET trust='verified', verified_by='', verified_at='' WHERE id='kdoc_d1_legacy'`)
	require.NoError(t, err)
	legacyGot, err := st.GetDistillDocByID(ctx, "kdoc_d1_legacy")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, legacyGot.Trust)
	require.Empty(t, legacyGot.VerifiedBy)
	require.Equal(t, domain.VerifiedByOperator, legacyGot.EffectiveVerifiedBy())
	require.NoError(t, legacyGot.Validate())
}

func allAutoVerifyStages() []domain.AutoVerifyStage {
	return []domain.AutoVerifyStage{
		domain.AutoVerifyStageIdle,
		domain.AutoVerifyStageResearchQueued,
		domain.AutoVerifyStageResearchRunning,
		domain.AutoVerifyStageResearchFailed,
		domain.AutoVerifyStageResearchReady,
		domain.AutoVerifyStageVerifyQueued,
		domain.AutoVerifyStageVerifyRunning,
		domain.AutoVerifyStagePromotionPending,
		domain.AutoVerifyStageVerificationPassed,
		domain.AutoVerifyStageVerifiedAI,
		domain.AutoVerifyStageRejected,
		domain.AutoVerifyStageInconclusive,
		domain.AutoVerifyStageNeedsReview,
		domain.AutoVerifyStageBlocked,
		domain.AutoVerifyStageStale,
	}
}
