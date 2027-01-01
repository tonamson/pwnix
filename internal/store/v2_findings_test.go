package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func storeFinding(id, engagementID, runID string, status domain.FindingStatus) domain.Finding {
	return domain.Finding{
		ID: id, EngagementID: engagementID, RunID: runID, NodeID: "node-1",
		Title: "Finding " + id, Severity: domain.SeverityHigh, Status: status,
		VulnClass: "sqli", Summary: "summary", Impact: "impact", Remediation: "fix",
		Confidence: 0.9, ProvenanceAgent: "analyst", ProvenanceNode: "node-1",
	}
}

func storePOC(id, findingID, scriptArtifactID, expectedCheck string) domain.POC {
	return domain.POC{
		ID: id, FindingID: findingID, Title: "PoC " + id, Language: domain.POCLanguagePython,
		ScriptArtifactID: scriptArtifactID, Entrypoint: "poc.py",
		ExpectedCheckJSON: expectedCheck,
	}
}

func TestFindingStoreCRUDValidationAndDefaults(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)

	// Missing optional defaults normalize before validation.
	f := domain.Finding{ID: "f-1", EngagementID: engID, RunID: "run-1", Title: "SQL injection", Severity: domain.SeverityHigh}
	require.NoError(t, st.CreateFinding(ctx, f))
	got, err := st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, got.Status)
	require.Equal(t, domain.VerificationPolicyStandard, got.VerificationPolicy)
	require.Equal(t, "[]", got.CWEIDsJSON)
	require.Equal(t, "[]", got.CVEIDsJSON)
	require.Equal(t, "[]", got.AttackTechniqueIDsJSON)
	require.Equal(t, "[]", got.AffectedAssetIDsJSON)
	require.Equal(t, "{}", got.VerificationRecordJSON)
	require.Equal(t, "{}", got.MetadataJSON)
	require.False(t, got.CreatedAt.IsZero())
	require.False(t, got.UpdatedAt.IsZero())
	require.Equal(t, "run-1", got.RunID)

	// Anchor the explicit timestamps to the defaulted row's clock so ordering
	// expectations stay deterministic regardless of the wall clock.
	t0 := got.CreatedAt.UTC()

	// Explicit fields and timestamps round-trip.
	full := domain.Finding{
		ID: "f-full", EngagementID: engID, RunID: "run-1", NodeID: "node-x",
		Title: "RCE", Severity: domain.SeverityCritical, VulnClass: "deserialization",
		Status: domain.FindingStatusUnverified, CWEIDsJSON: `["CWE-502"]`,
		CVEIDsJSON: `["CVE-2026-0001"]`, AttackTechniqueIDsJSON: `["T1059"]`,
		AffectedAssetIDsJSON: `["asset-1"]`, Summary: "s", Impact: "i", Remediation: "r",
		Confidence: 0.75, ProvenanceAgent: "exploit", ProvenanceNode: "node-x",
		VerificationPolicy:     domain.VerificationPolicyResearchRepro,
		VerificationRecordJSON: `{"note":"x"}`, MetadataJSON: `{"cvss_score":9.8}`,
		CreatedAt: t0.Add(time.Minute), UpdatedAt: t0.Add(2 * time.Minute),
	}
	require.NoError(t, st.CreateFinding(ctx, full))
	gotFull, err := st.GetFinding(ctx, full.ID)
	require.NoError(t, err)
	require.Equal(t, full.Title, gotFull.Title)
	require.Equal(t, domain.SeverityCritical, gotFull.Severity)
	require.Equal(t, domain.FindingStatusUnverified, gotFull.Status)
	require.Equal(t, domain.VerificationPolicyResearchRepro, gotFull.VerificationPolicy)
	require.Equal(t, `["CWE-502"]`, gotFull.CWEIDsJSON)
	require.Equal(t, 0.75, gotFull.Confidence)
	require.True(t, gotFull.CreatedAt.Equal(t0.Add(time.Minute)))
	require.True(t, gotFull.UpdatedAt.Equal(t0.Add(2*time.Minute)))

	// Deterministic ordering by created_at then id; engagement isolation.
	earlier := domain.Finding{ID: "f-a", EngagementID: engID, Title: "A", Severity: domain.SeverityLow, CreatedAt: t0.Add(-time.Hour), UpdatedAt: t0.Add(-time.Hour)}
	require.NoError(t, st.CreateFinding(ctx, earlier))
	sameTimeB := domain.Finding{ID: "f-b", EngagementID: engID, Title: "B", Severity: domain.SeverityLow, CreatedAt: t0.Add(-time.Hour), UpdatedAt: t0.Add(-time.Hour)}
	require.NoError(t, st.CreateFinding(ctx, sameTimeB))
	byRun, err := st.ListFindingsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, byRun, 2)
	require.Equal(t, []string{"f-1", "f-full"}, []string{byRun[0].ID, byRun[1].ID})
	byEng, err := st.ListFindingsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, byEng, 4)
	require.Equal(t, []string{"f-a", "f-b", "f-1", "f-full"}, []string{byEng[0].ID, byEng[1].ID, byEng[2].ID, byEng[3].ID})
	otherList, err := st.ListFindingsByEngagement(ctx, otherEng)
	require.NoError(t, err)
	require.NotNil(t, otherList)
	require.Empty(t, otherList)

	// Missing and duplicate rows.
	_, err = st.GetFinding(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.CreateFinding(ctx, f), ErrConflict)

	// Enum, required field, JSON and confidence validation.
	for name, bad := range map[string]domain.Finding{
		"missing id":      {ID: "", EngagementID: engID, Title: "x", Severity: domain.SeverityLow},
		"missing eng":     {ID: "bad-eng", EngagementID: "", Title: "x", Severity: domain.SeverityLow},
		"missing title":   {ID: "bad-title", EngagementID: engID, Title: "  ", Severity: domain.SeverityLow},
		"bad severity":    {ID: "bad-sev", EngagementID: engID, Title: "x", Severity: "urgent"},
		"bad status":      {ID: "bad-status", EngagementID: engID, Title: "x", Severity: domain.SeverityLow, Status: "open"},
		"bad policy":      {ID: "bad-policy", EngagementID: engID, Title: "x", Severity: domain.SeverityLow, VerificationPolicy: "auto"},
		"bad cwe json":    {ID: "bad-cwe", EngagementID: engID, Title: "x", Severity: domain.SeverityLow, CWEIDsJSON: "{}"},
		"bad meta json":   {ID: "bad-meta", EngagementID: engID, Title: "x", Severity: domain.SeverityLow, MetadataJSON: "[]"},
		"bad confidence":  {ID: "bad-conf", EngagementID: engID, Title: "x", Severity: domain.SeverityLow, Confidence: 1.5},
		"negative conf":   {ID: "bad-conf2", EngagementID: engID, Title: "x", Severity: domain.SeverityLow, Confidence: -0.1},
		"control in text": {ID: "bad-ctrl", EngagementID: engID, Title: "x\x01", Severity: domain.SeverityLow},
	} {
		err := st.CreateFinding(ctx, bad)
		require.Error(t, err, name)
	}
	// Unknown FK rejected.
	err = st.CreateFinding(ctx, domain.Finding{ID: "f-orphan", EngagementID: "missing-eng", Title: "x", Severity: domain.SeverityLow})
	require.Error(t, err)

	// UpdateFindingStatus transitions; rejected is terminal.
	require.NoError(t, st.UpdateFindingStatus(ctx, f.ID, domain.FindingStatusUnverified))
	got, err = st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusUnverified, got.Status)
	require.NoError(t, st.UpdateFindingStatus(ctx, f.ID, domain.FindingStatusVerified))
	require.NoError(t, st.UpdateFindingStatus(ctx, f.ID, domain.FindingStatusRejected))
	err = st.UpdateFindingStatus(ctx, f.ID, domain.FindingStatusVerified)
	require.ErrorIs(t, err, ErrConflict)
	got, err = st.GetFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusRejected, got.Status)
	require.Error(t, st.UpdateFindingStatus(ctx, f.ID, "bogus"))
	require.ErrorIs(t, st.UpdateFindingStatus(ctx, "missing", domain.FindingStatusVerified), ErrNotFound)
	// Same rejected status is idempotent.
	require.NoError(t, st.UpdateFindingStatus(ctx, f.ID, domain.FindingStatusRejected))

	// Deleting the engagement cascades findings.
	require.NoError(t, st.DeleteEngagement(ctx, engID))
	_, err = st.GetFinding(ctx, full.ID)
	require.ErrorIs(t, err, ErrNotFound)
	rest, err := st.ListFindingsByEngagement(ctx, otherEng)
	require.NoError(t, err)
	require.Empty(t, rest)
}

func TestFindingEvidencePOCAndRunStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)
	t0 := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)

	f := storeFinding("f-1", engID, "run-1", domain.FindingStatusCandidate)
	f.CreatedAt, f.UpdatedAt = t0, t0
	require.NoError(t, st.CreateFinding(ctx, f))

	// Evidence: linked and unlinked; defaults and ordering.
	ev := domain.Evidence{
		ID: "ev-1", EngagementID: engID, RunID: "run-1", FindingID: f.ID,
		Kind: domain.EvidenceKindArtifact, Title: "capture", ArtifactID: "art-1",
		SHA256: strings.Repeat("a", 64), Citation: "https://example.test/1",
		CreatedAt: t0,
	}
	require.NoError(t, st.CreateEvidence(ctx, ev))
	evUnlinked := domain.Evidence{
		ID: "ev-0", EngagementID: engID, RunID: "run-1", Kind: domain.EvidenceKindLog,
		Title: "log", CreatedAt: t0,
	}
	require.NoError(t, st.CreateEvidence(ctx, evUnlinked))
	evWithProv := domain.Evidence{
		ID: "ev-2", EngagementID: engID, RunID: "run-1", Kind: domain.EvidenceKindTranscript,
		ProvenanceJSON: `{"source":"x"}`, CreatedAt: t0,
	}
	require.NoError(t, st.CreateEvidence(ctx, evWithProv))
	gotEv, err := st.ListEvidenceByFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Len(t, gotEv, 1)
	require.Equal(t, "ev-1", gotEv[0].ID)
	require.Equal(t, domain.EvidenceTrustUntrusted, gotEv[0].Trust)
	require.Equal(t, "{}", gotEv[0].ProvenanceJSON)
	listEv, err := st.ListEvidenceByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, listEv, 3)
	require.Equal(t, []string{"ev-0", "ev-1", "ev-2"}, []string{listEv[0].ID, listEv[1].ID, listEv[2].ID})
	require.Equal(t, "", listEv[0].FindingID)
	require.Equal(t, `{"source":"x"}`, listEv[2].ProvenanceJSON)
	require.ErrorIs(t, st.CreateEvidence(ctx, ev), ErrConflict)

	// Evidence enum/JSON/FK validation.
	for name, bad := range map[string]domain.Evidence{
		"bad kind":   {ID: "ev-bad1", EngagementID: engID, Kind: "video"},
		"bad trust":  {ID: "ev-bad2", EngagementID: engID, Kind: domain.EvidenceKindLog, Trust: "trusted"},
		"bad prov":   {ID: "ev-bad3", EngagementID: engID, Kind: domain.EvidenceKindLog, ProvenanceJSON: "[]"},
		"no eng":     {ID: "ev-bad4", Kind: domain.EvidenceKindLog},
		"no finding": {ID: "ev-bad5", EngagementID: engID, FindingID: "missing", Kind: domain.EvidenceKindArtifact},
	} {
		require.Error(t, st.CreateEvidence(ctx, bad), name)
	}

	// POCs: defaults, get/list/update, validation.
	p := storePOC("poc-1", f.ID, "script-1", `{"kind":"marker","value":"PWNED"}`)
	p.CreatedAt, p.UpdatedAt = t0, t0
	require.NoError(t, st.CreatePOC(ctx, p))
	gotP, err := st.GetPOC(ctx, p.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusDraft, gotP.Status)
	require.Equal(t, "[]", gotP.ArgsJSON)
	require.Equal(t, "{}", gotP.LastRunJSON)
	require.Equal(t, 0, len(gotP.VerificationHash))
	p2 := storePOC("poc-2", f.ID, "script-2", `{"kind":"status","value":"0"}`)
	p2.CreatedAt, p2.UpdatedAt = t0, t0
	require.NoError(t, st.CreatePOC(ctx, p2))
	pocs, err := st.ListPOCsByFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Len(t, pocs, 2)
	require.Equal(t, []string{"poc-1", "poc-2"}, []string{pocs[0].ID, pocs[1].ID})
	_, err = st.GetPOC(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	// UpdatePOC round-trips status/hash/last_run.
	gotP.Status = domain.POCStatusVerified
	gotP.VerificationHash = "hash-1"
	gotP.LastRunJSON = `{"poc_run_id":"pr-1"}`
	gotP.UpdatedAt = t0.Add(2 * time.Minute)
	require.NoError(t, st.UpdatePOC(ctx, *gotP))
	reloadedP, err := st.GetPOC(ctx, p.ID)
	require.NoError(t, err)
	require.Equal(t, domain.POCStatusVerified, reloadedP.Status)
	require.Equal(t, "hash-1", reloadedP.VerificationHash)
	require.Equal(t, `{"poc_run_id":"pr-1"}`, reloadedP.LastRunJSON)
	missingP := *gotP
	missingP.ID = "missing"
	require.ErrorIs(t, st.UpdatePOC(ctx, missingP), ErrNotFound)

	for name, bad := range map[string]domain.POC{
		"bad language":  {ID: "poc-bad1", FindingID: f.ID, Title: "x", Language: "ruby"},
		"bad status":    {ID: "poc-bad2", FindingID: f.ID, Title: "x", Language: domain.POCLanguageBash, Status: "done"},
		"bad args":      {ID: "poc-bad3", FindingID: f.ID, Title: "x", Language: domain.POCLanguageBash, ArgsJSON: "{}"},
		"bad check":     {ID: "poc-bad4", FindingID: f.ID, Title: "x", Language: domain.POCLanguageBash, ExpectedCheckJSON: "[]"},
		"missing find":  {ID: "poc-bad5", FindingID: "missing", Title: "x", Language: domain.POCLanguageBash},
		"missing title": {ID: "poc-bad6", FindingID: f.ID, Title: " ", Language: domain.POCLanguageBash},
	} {
		require.Error(t, st.CreatePOC(ctx, bad), name)
	}
	require.ErrorIs(t, st.CreatePOC(ctx, p), ErrConflict)

	// Replay runs: canonical identity computed, round-trip, list ordering.
	p1check := `{"kind":"marker","value":"PWNED"}`
	p2check := `{"kind":"status","value":"0"}`
	hash1 := pocVerificationHash(p.ID, "script-1", p1check)
	run1 := domain.POCRun{
		ID: "pr-1", POCID: p.ID, FindingID: f.ID, RunID: "run-1", InvocationID: "inv-1",
		Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass,
		StartedAt: t0, EndedAt: t0.Add(time.Second),
	}
	require.NoError(t, st.CreatePOCRun(ctx, run1))
	gotRun, err := st.GetPOCRun(ctx, run1.ID)
	require.NoError(t, err)
	require.Equal(t, hash1, gotRun.VerificationHash)
	require.True(t, gotRun.StartedAt.Equal(t0))
	require.True(t, gotRun.EndedAt.Equal(t0.Add(time.Second)))
	require.ErrorIs(t, st.CreatePOCRun(ctx, run1), ErrConflict)

	// Wrong finding for the PoC is rejected.
	badRun := run1
	badRun.ID = "pr-wrong-finding"
	badRun.FindingID = "missing"
	require.Error(t, st.CreatePOCRun(ctx, badRun))
	// Invalid modes/results/ids.
	for name, bad := range map[string]domain.POCRun{
		"bad mode":   {ID: "pr-bad1", POCID: p.ID, FindingID: f.ID, Mode: "live", Result: domain.POCRunResultPass},
		"bad result": {ID: "pr-bad2", POCID: p.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: "ok"},
		"no poc":     {ID: "pr-bad3", POCID: "missing", FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass},
		"bad times":  {ID: "pr-bad4", POCID: p.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass, StartedAt: t0.Add(time.Minute), EndedAt: t0},
	} {
		require.Error(t, st.CreatePOCRun(ctx, bad), name)
	}

	// Additional runs: lab pass/fail/error + in_scope_target pass for p1;
	// matching identity for p2. Only matching lab_replica passes count.
	extraRuns := []domain.POCRun{
		{ID: "pr-2", POCID: p.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass, StartedAt: t0.Add(2 * time.Second), EndedAt: t0.Add(3 * time.Second)},
		{ID: "pr-fail", POCID: p.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultFail, StartedAt: t0.Add(4 * time.Second)},
		{ID: "pr-err", POCID: p.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultError, StartedAt: t0.Add(6 * time.Second)},
		{ID: "pr-target", POCID: p.ID, FindingID: f.ID, Mode: domain.POCRunModeInScopeTarget, Result: domain.POCRunResultPass, StartedAt: t0.Add(8 * time.Second)},
		{ID: "pr-p2", POCID: p2.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass, StartedAt: t0.Add(10 * time.Second)},
	}
	for _, r := range extraRuns {
		require.NoError(t, st.CreatePOCRun(ctx, r))
	}
	listed, err := st.ListPOCRunByFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Len(t, listed, 6)
	require.Equal(t, "pr-1", listed[0].ID)
	require.Equal(t, "pr-2", listed[1].ID)
	require.Equal(t, "pr-p2", listed[5].ID)

	count, err := st.CountMatchingLabReplicaPasses(ctx, p.ID, "script-1", p1check)
	require.NoError(t, err)
	require.Equal(t, 2, count)
	count, err = st.CountMatchingLabReplicaPasses(ctx, p.ID, "script-1", p1check, engID)
	require.NoError(t, err)
	require.Equal(t, 2, count)
	// Wrong engagement, wrong identity or wrong script/check never count.
	for _, tc := range []struct{ poc, script, check, eng string }{
		{p.ID, "script-1", p1check, otherEng},
		{p.ID, "script-other", p1check, engID},
		{p.ID, "script-1", `{"kind":"other"}`, engID},
		{p2.ID, "script-2", p2check, engID},
	} {
		n, err := st.CountMatchingLabReplicaPasses(ctx, tc.poc, tc.script, tc.check, tc.eng)
		require.NoError(t, err)
		if tc.poc == p2.ID {
			require.Equal(t, 1, n)
		} else {
			require.Equal(t, 0, n, tc)
		}
	}
	// SQL injection strings are treated as values, never SQL.
	injected, err := st.CountMatchingLabReplicaPasses(ctx, "poc-1' OR '1'='1", "x", "y", "eng' OR '1'='1")
	require.NoError(t, err)
	require.Equal(t, 0, injected)
	injFindings, err := st.ListFindingsByRun(ctx, "run-1' OR '1'='1")
	require.NoError(t, err)
	require.Empty(t, injFindings)
	_, err = st.GetFinding(ctx, "f-1' OR '1'='1")
	require.ErrorIs(t, err, ErrNotFound)
	// Title with quote/comment characters round-trips safely.
	injTitle := domain.Finding{ID: "f-inj", EngagementID: engID, Title: `quote '); DROP TABLE findings;--`, Severity: domain.SeverityInfo}
	require.NoError(t, st.CreateFinding(ctx, injTitle))
	gotInj, err := st.GetFinding(ctx, injTitle.ID)
	require.NoError(t, err)
	require.Equal(t, injTitle.Title, gotInj.Title)
	require.True(t, tableExists(t, st.DB(), "findings"))

	// Evidence FK ON DELETE SET NULL; pocs/poc_runs ON DELETE CASCADE.
	_, err = st.DB().ExecContext(ctx, `DELETE FROM findings WHERE id=?`, f.ID)
	require.NoError(t, err)
	gotEv, err = st.ListEvidenceByFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Empty(t, gotEv)
	evAfter, err := st.ListEvidenceByRun(ctx, "run-1")
	require.NoError(t, err)
	require.NotEmpty(t, evAfter)
	for _, e := range evAfter {
		if e.ID == "ev-1" {
			require.Equal(t, "", e.FindingID, "evidence finding_id must become NULL")
		}
	}
	_, err = st.GetPOC(ctx, p.ID)
	require.ErrorIs(t, err, ErrNotFound)
	runsAfter, err := st.ListPOCRunByFinding(ctx, f.ID)
	require.NoError(t, err)
	require.Empty(t, runsAfter)

	// Deleting a PoC cascades its runs.
	f2 := storeFinding("f-2", otherEng, "", domain.FindingStatusCandidate)
	require.NoError(t, st.CreateFinding(ctx, f2))
	p3 := storePOC("poc-3", f2.ID, "script-3", `{"kind":"marker","value":"ok"}`)
	require.NoError(t, st.CreatePOC(ctx, p3))
	require.NoError(t, st.CreatePOCRun(ctx, domain.POCRun{ID: "pr-3", POCID: p3.ID, FindingID: f2.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass}))
	_, err = st.DB().ExecContext(ctx, `DELETE FROM pocs WHERE id=?`, p3.ID)
	require.NoError(t, err)
	_, err = st.GetPOCRun(ctx, "pr-3")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestV2FindingsMigrationFreshUpDefaultsAndConstraints(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))

	for _, table := range []string{"findings", "evidence", "pocs", "poc_runs"} {
		require.True(t, tableExists(t, db, table), "missing table %s", table)
	}
	findingCols := tableColumns(t, db, "findings")
	for _, col := range []string{
		"id", "engagement_id", "run_id", "node_id", "title", "severity", "vuln_class",
		"status", "cwe_ids_json", "cve_ids_json", "attack_technique_ids_json",
		"affected_asset_ids_json", "summary", "impact", "remediation", "confidence",
		"provenance_agent", "provenance_node", "verification_policy",
		"verification_record_json", "metadata_json", "created_at", "updated_at",
	} {
		require.True(t, findingCols[col], "findings missing %s", col)
	}
	evidenceCols := tableColumns(t, db, "evidence")
	for _, col := range []string{
		"id", "engagement_id", "run_id", "finding_id", "kind", "title", "artifact_id",
		"sha256", "provenance_json", "trust", "citation", "created_at",
	} {
		require.True(t, evidenceCols[col], "evidence missing %s", col)
	}
	pocCols := tableColumns(t, db, "pocs")
	for _, col := range []string{
		"id", "finding_id", "title", "language", "script_artifact_id", "readme_artifact_id",
		"entrypoint", "args_json", "expected_check_json", "status", "verification_hash",
		"last_run_json", "license_note", "created_at", "updated_at",
	} {
		require.True(t, pocCols[col], "pocs missing %s", col)
	}
	runCols := tableColumns(t, db, "poc_runs")
	for _, col := range []string{
		"id", "poc_id", "finding_id", "run_id", "invocation_id", "mode", "result",
		"evidence_id", "verification_hash", "started_at", "ended_at",
	} {
		require.True(t, runCols[col], "poc_runs missing %s", col)
	}

	ts := formatTime(time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-find', 'Find', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)
	// Raw minimal insert receives documented column defaults.
	_, err = db.ExecContext(ctx, `INSERT INTO findings (id, engagement_id, title, severity, created_at, updated_at) VALUES ('f-raw', 'eng-find', 'Raw finding', 'medium', ?, ?)`, ts, ts)
	require.NoError(t, err)
	var status, policy, runID, cwe, verificationRecord, metadata string
	var confidence float64
	require.NoError(t, db.QueryRowContext(ctx, `SELECT status, verification_policy, run_id, cwe_ids_json, verification_record_json, metadata_json, confidence FROM findings WHERE id='f-raw'`).
		Scan(&status, &policy, &runID, &cwe, &verificationRecord, &metadata, &confidence))
	require.Equal(t, []string{"candidate", "standard", "", "[]", "{}", "{}"}, []string{status, policy, runID, cwe, verificationRecord, metadata})
	require.Equal(t, float64(0), confidence)

	// CHECK constraints for findings/evidence/pocs/poc_runs.
	for _, stmt := range []string{
		`INSERT INTO findings (id, engagement_id, title, severity, created_at, updated_at) VALUES ('f-bad-sev', 'eng-find', 'x', 'urgent', ?, ?)`,
		`INSERT INTO findings (id, engagement_id, title, severity, status, created_at, updated_at) VALUES ('f-bad-st', 'eng-find', 'x', 'low', 'open', ?, ?)`,
		`INSERT INTO findings (id, engagement_id, title, severity, verification_policy, created_at, updated_at) VALUES ('f-bad-pol', 'eng-find', 'x', 'low', 'auto', ?, ?)`,
		`INSERT INTO findings (id, engagement_id, title, severity, confidence, created_at, updated_at) VALUES ('f-bad-conf', 'eng-find', 'x', 'low', 1.5, ?, ?)`,
		`INSERT INTO findings (id, engagement_id, title, severity, created_at, updated_at) VALUES ('f-orphan', 'missing-eng', 'x', 'low', ?, ?)`,
		`INSERT INTO evidence (id, engagement_id, kind, created_at) VALUES ('ev-bad-kind', 'eng-find', 'video', ?)`,
		`INSERT INTO evidence (id, engagement_id, kind, trust, created_at) VALUES ('ev-bad-trust', 'eng-find', 'log', 'trusted', ?)`,
		`INSERT INTO evidence (id, engagement_id, finding_id, kind, created_at) VALUES ('ev-bad-fk', 'eng-find', 'missing', 'log', ?)`,
		`INSERT INTO pocs (id, finding_id, title, language, created_at, updated_at) VALUES ('poc-bad-lang', 'f-raw', 'x', 'ruby', ?, ?)`,
		`INSERT INTO pocs (id, finding_id, title, language, status, created_at, updated_at) VALUES ('poc-bad-status', 'f-raw', 'x', 'python', 'done', ?, ?)`,
		`INSERT INTO pocs (id, finding_id, title, language, created_at, updated_at) VALUES ('poc-bad-fk', 'missing', 'x', 'python', ?, ?)`,
	} {
		_, err := db.ExecContext(ctx, stmt, ts, ts)
		require.Error(t, err, stmt)
	}

	// Defaults + CHECK for evidence/pocs/runs.
	_, err = db.ExecContext(ctx, `INSERT INTO evidence (id, engagement_id, finding_id, kind, created_at) VALUES ('ev-1', 'eng-find', 'f-raw', 'artifact', ?)`, ts)
	require.NoError(t, err)
	var trust, prov string
	var evFinding sql.NullString
	require.NoError(t, db.QueryRowContext(ctx, `SELECT trust, provenance_json, finding_id FROM evidence WHERE id='ev-1'`).Scan(&trust, &prov, &evFinding))
	require.Equal(t, []string{"untrusted", "{}"}, []string{trust, prov})
	require.True(t, evFinding.Valid)
	require.Equal(t, "f-raw", evFinding.String)

	_, err = db.ExecContext(ctx, `INSERT INTO pocs (id, finding_id, title, language, created_at, updated_at) VALUES ('poc-1', 'f-raw', 'PoC', 'python', ?, ?)`, ts, ts)
	require.NoError(t, err)
	var pocStatus, args, check, lastRun string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT status, args_json, expected_check_json, last_run_json FROM pocs WHERE id='poc-1'`).Scan(&pocStatus, &args, &check, &lastRun))
	require.Equal(t, []string{"draft", "[]", "{}", "{}"}, []string{pocStatus, args, check, lastRun})

	_, err = db.ExecContext(ctx, `INSERT INTO poc_runs (id, poc_id, finding_id, mode, result) VALUES ('pr-1', 'poc-1', 'f-raw', 'lab_replica', 'pass')`)
	require.NoError(t, err)
	var started, ended, vhash string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT started_at, ended_at, verification_hash FROM poc_runs WHERE id='pr-1'`).Scan(&started, &ended, &vhash))
	require.Equal(t, []string{"", "", ""}, []string{started, ended, vhash})
	for _, stmt := range []string{
		`INSERT INTO poc_runs (id, poc_id, finding_id, mode, result) VALUES ('pr-bad-mode', 'poc-1', 'f-raw', 'live', 'pass')`,
		`INSERT INTO poc_runs (id, poc_id, finding_id, mode, result) VALUES ('pr-bad-result', 'poc-1', 'f-raw', 'lab_replica', 'ok')`,
		`INSERT INTO poc_runs (id, poc_id, finding_id, mode, result) VALUES ('pr-bad-poc', 'missing', 'f-raw', 'lab_replica', 'pass')`,
		`INSERT INTO poc_runs (id, poc_id, finding_id, mode, result) VALUES ('pr-bad-finding', 'poc-1', 'missing', 'lab_replica', 'pass')`,
		`INSERT INTO poc_runs (id, poc_id, finding_id, mode, result, started_at, ended_at) VALUES ('pr-bad-times', 'poc-1', 'f-raw', 'lab_replica', 'pass', '2026-12-19T10:00:00.000000000Z', '2026-12-19T09:00:00.000000000Z')`,
	} {
		_, err := db.ExecContext(ctx, stmt)
		require.Error(t, err, stmt)
	}

	// evidence.finding_id ON DELETE SET NULL.
	_, err = db.ExecContext(ctx, `DELETE FROM findings WHERE id='f-raw'`)
	require.NoError(t, err)
	var evCount int
	var evFindingAfter sql.NullString
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE id='ev-1'`).Scan(&evCount))
	require.Equal(t, 1, evCount, "evidence survives finding deletion")
	require.NoError(t, db.QueryRowContext(ctx, `SELECT finding_id FROM evidence WHERE id='ev-1'`).Scan(&evFindingAfter))
	require.False(t, evFindingAfter.Valid, "evidence.finding_id becomes NULL")
	for _, table := range []string{"pocs", "poc_runs"} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "%s should cascade on finding delete", table)
	}

	// poc_runs cascade on POC delete; engagement delete cascades findings/evidence.
	_, err = db.ExecContext(ctx, `INSERT INTO findings (id, engagement_id, title, severity, created_at, updated_at) VALUES ('f-2', 'eng-find', 'Second', 'high', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO pocs (id, finding_id, title, language, created_at, updated_at) VALUES ('poc-2', 'f-2', 'PoC 2', 'bash', ?, ?)`, ts, ts)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO poc_runs (id, poc_id, finding_id, mode, result) VALUES ('pr-2', 'poc-2', 'f-2', 'in_scope_target', 'pass')`)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `DELETE FROM pocs WHERE id='poc-2'`)
	require.NoError(t, err)
	var runCount int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM poc_runs WHERE id='pr-2'`).Scan(&runCount))
	require.Equal(t, 0, runCount)
	_, err = db.ExecContext(ctx, `DELETE FROM engagements WHERE id='eng-find'`)
	require.NoError(t, err)
	for _, table := range []string{"findings", "evidence"} {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count))
		require.Equal(t, 0, count, "%s should cascade on engagement delete", table)
	}
}

func TestV2FindingsMigrationUpgradeDownAndReup(t *testing.T) {
	ctx := context.Background()
	db := openL3MigrationDB(t)
	require.NoError(t, goose.UpToContext(ctx, db, "migrations", 13))

	ts := formatTime(time.Date(2026, 12, 19, 11, 0, 0, 0, time.UTC))
	_, err := db.ExecContext(ctx, `INSERT INTO engagements (id, name, status, created_at, updated_at) VALUES ('eng-up', 'Upgrade', 'active', ?, ?)`, ts, ts)
	require.NoError(t, err)

	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	for _, table := range []string{"findings", "evidence", "pocs", "poc_runs"} {
		require.True(t, tableExists(t, db, table), "missing table %s after upgrade", table)
	}
	var name string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM engagements WHERE id='eng-up'`).Scan(&name))
	require.Equal(t, "Upgrade", name)
	_, err = db.ExecContext(ctx, `INSERT INTO findings (id, engagement_id, title, severity, created_at, updated_at) VALUES ('f-up', 'eng-up', 'Upgraded', 'low', ?, ?)`, ts, ts)
	require.NoError(t, err)

	// Down reverts only the findings migration.
	require.NoError(t, goose.DownToContext(ctx, db, "migrations", 13))
	for _, table := range []string{"findings", "evidence", "pocs", "poc_runs"} {
		require.False(t, tableExists(t, db, table), "table %s should be dropped", table)
	}
	require.NoError(t, db.QueryRowContext(ctx, `SELECT name FROM engagements WHERE id='eng-up'`).Scan(&name))
	require.Equal(t, "Upgrade", name)
	// Earlier V2 tables survive the rollback.
	require.True(t, tableExists(t, db, "cap_counters"))
	require.True(t, tableExists(t, db, "trajectories"))

	// Re-up restores the schema and defaults.
	require.NoError(t, goose.UpContext(ctx, db, "migrations"))
	for _, table := range []string{"findings", "evidence", "pocs", "poc_runs"} {
		require.True(t, tableExists(t, db, table), "missing table %s after re-up", table)
	}
	var count int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings`).Scan(&count))
	require.Equal(t, 0, count)
	_, err = db.ExecContext(ctx, `INSERT INTO findings (id, engagement_id, title, severity, created_at, updated_at) VALUES ('f-reup', 'eng-up', 'Reup', 'info', ?, ?)`, ts, ts)
	require.NoError(t, err)
}

func TestFindingRetestOutcomeStoreOrderAndScoping(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)
	require.NoError(t, st.CreateFinding(ctx, storeFinding("f-rt", engID, "run-1", domain.FindingStatusVerified)))
	require.NoError(t, st.CreateFinding(ctx, storeFinding("f-other", otherEng, "run-2", domain.FindingStatusVerified)))

	t0 := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	// Insert out of At order; fail, unreachable, fail is the chronological sequence.
	require.NoError(t, st.CreateFindingRetestOutcome(ctx, domain.FindingRetestOutcome{
		ID: "rt-3", FindingID: "f-rt", RunID: "run-1", EngagementID: engID, Outcome: domain.RetestOutcomeFail, At: t0.Add(3 * time.Minute)}))
	require.NoError(t, st.CreateFindingRetestOutcome(ctx, domain.FindingRetestOutcome{
		ID: "rt-1", FindingID: "f-rt", RunID: "run-1", EngagementID: engID, Outcome: domain.RetestOutcomeFail, At: t0.Add(1 * time.Minute)}))
	require.NoError(t, st.CreateFindingRetestOutcome(ctx, domain.FindingRetestOutcome{
		ID: "rt-2", FindingID: "f-rt", RunID: "run-1", EngagementID: engID, Outcome: domain.RetestOutcomeUnreachable, At: t0.Add(2 * time.Minute)}))
	// A different finding's outcome must not leak into the f-rt tail.
	require.NoError(t, st.CreateFindingRetestOutcome(ctx, domain.FindingRetestOutcome{
		ID: "rt-x", FindingID: "f-other", RunID: "run-2", EngagementID: otherEng, Outcome: domain.RetestOutcomePass, At: t0.Add(1 * time.Minute)}))

	got, err := st.ListFindingRetestOutcomesByFinding(ctx, "f-rt")
	require.NoError(t, err)
	require.Len(t, got, 3)
	require.Equal(t, []string{"rt-1", "rt-2", "rt-3"}, []string{got[0].ID, got[1].ID, got[2].ID})
	require.Equal(t, []domain.RetestOutcome{domain.RetestOutcomeFail, domain.RetestOutcomeUnreachable, domain.RetestOutcomeFail},
		[]domain.RetestOutcome{got[0].Outcome, got[1].Outcome, got[2].Outcome})
	require.Equal(t, engID, got[0].EngagementID)
	require.Equal(t, "run-1", got[0].RunID)
	require.True(t, got[0].At.Equal(t0.Add(1*time.Minute)))

	other, err := st.ListFindingRetestOutcomesByFinding(ctx, "f-other")
	require.NoError(t, err)
	require.Len(t, other, 1)
	require.Equal(t, "rt-x", other[0].ID)

	empty, err := st.ListFindingRetestOutcomesByFinding(ctx, "f-missing")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
}
