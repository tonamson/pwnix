package domain

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func validDistillDoc() DistillDoc {
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	return DistillDoc{
		ID:                          "kdoc_1",
		CVEID:                       "CVE-2025-1234",
		Status:                      DistillStatusPending,
		Version:                     1,
		SourceHash:                  strings.Repeat("a", 64),
		Model:                       "claude-sonnet-4",
		PromptVersion:               DistillPromptVersionV1,
		SchemaVersion:               DistillSchemaVersion,
		ProviderProfileID:           "p1",
		Trust:                       KnowledgeTrustDerived,
		CWEJSON:                     `["CWE-22"]`,
		CAPECJSON:                   `["CAPEC-1"]`,
		PreconditionsJSON:           `["network access"]`,
		ExploitationMethodologyJSON: `["probe the parameter"]`,
		ReferencesJSON:              `[{"url":"https://example.com/advisory","title":"Advisory"}]`,
		ProvenanceJSON:              `{"source":"test"}`,
		DocJSON:                     `{"schema_version":"1"}`,
		Confidence:                  0.8,
		CreatedAt:                   now,
		UpdatedAt:                   now,
	}
}

func validAttackIdea() AttackIdea {
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	return AttackIdea{
		ID:                     "idea_1",
		DocID:                  "kdoc_1",
		CVEID:                  "CVE-2025-1234",
		VulnClass:              "path traversal",
		Title:                  "Encoded traversal",
		PatternType:            "path_traversal",
		AppliesWhenJSON:        `["file parameter"]`,
		AppliesWhenText:        "file parameter",
		TargetCluesJSON:        `["download endpoint"]`,
		SourceCodeSignalsJSON:  `["filepath.Join"]`,
		GrepHeuristicsJSON:     `["filepath.Join("]`,
		AttackHypothesis:       "A traversal can escape the download root.",
		SuggestedProbesJSON:    `[{"tool":"http_probe","intent":"send ../","expected_signal":"root file","risk":"medium"}]`,
		ToolsJSON:              `["http_probe","nmap"]`,
		ToolsCSV:               ",http_probe,nmap,",
		ToolsText:              "http_probe\nnmap",
		CWEJSON:                `["CWE-22"]`,
		CWECSV:                 ",CWE-22,",
		CWEText:                "CWE-22",
		CAPECJSON:              `["CAPEC-1"]`,
		CAPECCSV:               ",CAPEC-1,",
		CAPECText:              "CAPEC-1",
		AttackTechniqueIDsJSON: `["T1190"]`,
		AttackTechniqueIDsCSV:  ",T1190,",
		AttackTechniquesText:   "T1190",
		Confidence:             0.7,
		Trust:                  KnowledgeTrustDerived,
		ProvenanceJSON:         `{}`,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
}

func TestDistillEnumsAndDefaults(t *testing.T) {
	for _, status := range []DistillStatus{DistillStatusPending, DistillStatusRunning,
		DistillStatusReady, DistillStatusNeedsReview, DistillStatusFailed, DistillStatusStale} {
		require.True(t, status.Valid(), status)
	}
	require.False(t, DistillStatus("bogus").Valid())
	require.True(t, DistillStatusReady.Visible())
	require.True(t, DistillStatusStale.Visible())
	require.False(t, DistillStatusFailed.Visible())

	for _, trigger := range []DistillTrigger{DistillTriggerAuto, DistillTriggerManual,
		DistillTriggerBatch, DistillTriggerRecheck} {
		require.True(t, trigger.Valid(), trigger)
	}
	require.False(t, DistillTrigger("scheduled").Valid())

	for _, status := range []DistillRunStatus{DistillRunQueued, DistillRunRunning,
		DistillRunCompleted, DistillRunFailed, DistillRunPartial} {
		require.True(t, status.Valid(), status)
	}
	require.False(t, DistillRunStatus("stuck").Valid())

	settings := DefaultDistillSettings()
	require.Equal(t, 1, settings.ID)
	require.Equal(t, DistillPromptVersionV1, settings.PromptVersion)
	require.Equal(t, DistillDefaultMaxOutput, settings.MaxOutputTokens)
	require.Equal(t, DistillDefaultMaxBacklog, settings.MaxBacklog)
	require.Equal(t, DistillDefaultBatchSize, settings.BatchSize)
	require.Equal(t, DistillDefaultAttempts, settings.MaxAttempts)
	require.NoError(t, settings.Validate())
}

func TestDistillSettingsValidate(t *testing.T) {
	valid := NormalizeDistillSettings(DistillSettings{Enabled: true, ProviderProfileID: "p1", Model: "m1"})
	require.NoError(t, valid.Validate())

	invalid := valid
	invalid.MaxOutputTokens = 10
	require.ErrorContains(t, invalid.Validate(), "max_output_tokens")
	invalid = valid
	invalid.MaxOutputTokens = 40000
	require.ErrorContains(t, invalid.Validate(), "max_output_tokens")
	invalid = valid
	invalid.TokenBudgetPerRun = -1
	require.ErrorContains(t, invalid.Validate(), "token_budget_per_run")
	invalid = valid
	invalid.MaxBacklog = 0
	require.ErrorContains(t, invalid.Validate(), "max_backlog")
	invalid = valid
	invalid.BatchSize = 51
	require.ErrorContains(t, invalid.Validate(), "batch_size")
	invalid = valid
	invalid.MaxAttempts = 6
	require.ErrorContains(t, invalid.Validate(), "max_attempts")
	invalid = valid
	invalid.PromptVersion = "distill_v9"
	require.ErrorContains(t, invalid.Validate(), "prompt_version")

	disabled := DefaultDistillSettings()
	disabled.Enabled = true
	require.ErrorContains(t, disabled.Validate(), "provider_profile_id")
	disabled.ProviderProfileID = "p1"
	require.ErrorContains(t, disabled.Validate(), "model")
}

func TestDistillDocValidate(t *testing.T) {
	doc := validDistillDoc()
	require.NoError(t, doc.Validate())

	ready := doc
	ready.Status = DistillStatusReady
	require.ErrorContains(t, ready.Validate(), "content_hash")
	ready.ContentHash = strings.Repeat("b", 64)
	require.ErrorContains(t, ready.Validate(), "knowledge_item_id")
	ready.KnowledgeItemID = "ki_1"
	require.NoError(t, ready.Validate())

	bad := doc
	bad.ID = "doc_1"
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = doc
	bad.CVEID = "cve-2025-1234"
	require.ErrorContains(t, bad.Validate(), "cve_id")
	bad = doc
	bad.Status = "unknown"
	require.ErrorContains(t, bad.Validate(), "status")
	bad = doc
	bad.Version = 0
	require.ErrorContains(t, bad.Validate(), "version")
	bad = doc
	bad.SourceHash = strings.Repeat("A", 64)
	require.ErrorContains(t, bad.Validate(), "source_hash")
	bad = doc
	bad.SchemaVersion = "2"
	require.ErrorContains(t, bad.Validate(), "schema_version")
	bad = doc
	bad.CWEJSON = `{"not":"an array"}`
	require.ErrorContains(t, bad.Validate(), "cwe_json")
	bad = doc
	bad.CWEJSON = `["CWE-22"] trailing`
	require.ErrorContains(t, bad.Validate(), "cwe_json")
	bad = doc
	bad.ReferencesJSON = `["https://example.com"]`
	require.ErrorContains(t, bad.Validate(), "references_json")
	bad = doc
	bad.ProvenanceJSON = `[]`
	require.ErrorContains(t, bad.Validate(), "provenance_json")
	bad = doc
	bad.Confidence = 1.2
	require.ErrorContains(t, bad.Validate(), "confidence")
	bad = doc
	bad.Attempts = -1
	require.ErrorContains(t, bad.Validate(), "attempts")
	bad = doc
	bad.LastRunID = "run_1"
	require.ErrorContains(t, bad.Validate(), "last_run_id")
	bad = doc
	bad.Title = strings.Repeat("x", 301)
	require.ErrorContains(t, bad.Validate(), "title")
	bad = doc
	bad.RootCause = strings.Repeat("x", 8001)
	require.ErrorContains(t, bad.Validate(), "root_cause")
	bad = doc
	bad.Title = "bad\x00title"
	require.ErrorContains(t, bad.Validate(), "control")
	bad = doc
	bad.Title = string([]byte{0xff, 0xfe})
	require.ErrorContains(t, bad.Validate(), "UTF-8")
	bad = doc
	bad.UpdatedAt = bad.CreatedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "updated_at")
	bad = doc
	bad.CompletedAt = bad.CreatedAt.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "completed_at")
}

func TestAttackIdeaValidate(t *testing.T) {
	idea := validAttackIdea()
	require.NoError(t, idea.Validate())
	require.Equal(t, KnowledgeTrustDerived, AttackIdea{}.EffectiveTrust())

	csvOnly := idea
	csvOnly.ToolsJSON = `[]`
	csvOnly.ToolsCSV = ",nmap,"
	csvOnly.ToolsText = ""
	require.ErrorContains(t, csvOnly.Validate(), "must be empty")

	bad := idea
	bad.ID = ""
	require.ErrorContains(t, bad.Validate(), "id")
	bad = idea
	bad.ID = "aid_1"
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = idea
	bad.DocID = "doc_1"
	require.ErrorContains(t, bad.Validate(), "doc_id")
	bad = idea
	bad.CVEID = "GHSA-1234"
	require.ErrorContains(t, bad.Validate(), "cve_id")
	bad = idea
	bad.Title = " "
	require.ErrorContains(t, bad.Validate(), "title")
	bad = idea
	bad.PatternType = "Path Traversal"
	require.ErrorContains(t, bad.Validate(), "pattern_type")
	bad = idea
	bad.AttackHypothesis = ""
	require.ErrorContains(t, bad.Validate(), "attack_hypothesis")
	bad = idea
	bad.ToolsCSV = ",http_probe,"
	require.ErrorContains(t, bad.Validate(), "tools_csv")
	bad = idea
	bad.ToolsJSON = `{}`
	require.ErrorContains(t, bad.Validate(), "tools_json")
	bad = idea
	bad.CWEJSON = `["CWE-22","CWE-23","CWE-24","CWE-25","CWE-26","CWE-27"]`
	bad.CWECSV = ",CWE-22,CWE-23,CWE-24,CWE-25,CWE-26,CWE-27,"
	require.ErrorContains(t, bad.Validate(), "cwe_json")
	bad = idea
	bad.SuggestedProbesJSON = `[{"tool":"http_probe","intent":"x","expected_signal":"y","risk":"critical"}]`
	require.ErrorContains(t, bad.Validate(), "risk")
	bad = idea
	bad.SuggestedProbesJSON = `[{"tool":"http_probe"}]`
	require.ErrorContains(t, bad.Validate(), "missing")
	bad = idea
	bad.AttackTechniqueIDsJSON = `["1190"]`
	bad.AttackTechniqueIDsCSV = ""
	require.ErrorContains(t, bad.Validate(), "attack_technique_ids_json")
	bad = idea
	bad.ToolsJSON = `["nmap"]`
	bad.ToolsCSV = ""
	require.ErrorContains(t, bad.Validate(), "required")
	bad = idea
	bad.CitationsJSON = `{"url":"https://example.com"}`
	require.ErrorContains(t, bad.Validate(), "citations_json")
	bad = idea
	bad.CitationsJSON = `[{"url":"https://example.com"}]`
	require.ErrorContains(t, bad.Validate(), "missing url or title")
	bad = idea
	bad.Confidence = -0.1
	require.ErrorContains(t, bad.Validate(), "confidence")
	bad = idea
	bad.UpdatedAt = bad.CreatedAt.Add(-time.Minute)
	require.ErrorContains(t, bad.Validate(), "updated_at")
}

func TestDistillRunValidate(t *testing.T) {
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	run := DistillRun{
		ID: "drun_1", Trigger: DistillTriggerManual, RequestedBy: "operator",
		Status: DistillRunQueued, CVEIDsJSON: `["CVE-2025-1234"]`,
		PromptVersion: DistillPromptVersionV1, Model: "claude-sonnet-4",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, run.Validate())
	bad := run
	bad.ID = "run_1"
	require.ErrorContains(t, bad.Validate(), "prefix")
	bad = run
	bad.Trigger = "timer"
	require.ErrorContains(t, bad.Validate(), "trigger")
	bad = run
	bad.Status = "done"
	require.ErrorContains(t, bad.Validate(), "status")
	bad = run
	bad.CVEIDsJSON = `{"cve":"CVE-2025-1234"}`
	require.ErrorContains(t, bad.Validate(), "cve_ids_json")
	bad = run
	bad.DocsCompiled = -1
	require.ErrorContains(t, bad.Validate(), "counters")
	bad = run
	bad.TokensInput = -1
	require.ErrorContains(t, bad.Validate(), "token")
	bad = run
	bad.StartedAt = now.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "started_at")
	bad = run
	bad.CompletedAt = now.Add(-time.Second)
	require.ErrorContains(t, bad.Validate(), "completed_at")
}

func TestDistillApplicability(t *testing.T) {
	require.Equal(t, "high", DistillApplicability(0.9, 1, true))
	require.Equal(t, "high", DistillApplicability(0.7, 1, false))
	require.Equal(t, "medium", DistillApplicability(0.9, 0, false))
	require.Equal(t, "medium", DistillApplicability(0.6, 1, true))
	require.Equal(t, "medium", DistillApplicability(0.5, 0, false))
	require.Equal(t, "medium", DistillApplicability(0.3, 1, false))
	require.Equal(t, "low", DistillApplicability(0.2, 0, false))
}

func TestDistillVerifiedByFieldValidation(t *testing.T) {
	doc := validDistillDoc()
	require.Empty(t, doc.VerifiedBy, "legacy zero-value verified fields remain allowed")
	require.Zero(t, doc.VerifiedAt)
	require.NoError(t, doc.Validate())

	doc.VerifiedBy = "operator"
	require.ErrorContains(t, doc.Validate(), "verified_by", "derived doc cannot carry verified_by")
	doc.Trust = KnowledgeTrustVerified
	require.NoError(t, doc.Validate())
	doc.VerifiedBy = "ai_verifier"
	require.NoError(t, doc.Validate())
	doc.VerifiedBy = "model"
	require.ErrorContains(t, doc.Validate(), "verified_by")
	doc.VerifiedBy = "ai_verifier"
	doc.VerifiedAt = time.Date(2026, 12, 20, 12, 0, 0, 0, time.FixedZone("ICT", 7*3600))
	require.ErrorContains(t, doc.Validate(), "verified_at")
	doc.VerifiedAt = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	require.NoError(t, doc.Validate())

	idea := validAttackIdea()
	require.Empty(t, idea.VerifiedBy)
	require.NoError(t, idea.Validate())
	idea.VerifiedBy = "operator"
	require.ErrorContains(t, idea.Validate(), "verified_by")
	idea.Trust = KnowledgeTrustVerified
	require.NoError(t, idea.Validate())
	idea.VerifiedBy = "root"
	require.ErrorContains(t, idea.Validate(), "verified_by")
	idea.VerifiedBy = "operator"
	idea.VerifiedAt = time.Date(2026, 12, 20, 12, 0, 0, 0, time.FixedZone("ICT", 7*3600))
	require.ErrorContains(t, idea.Validate(), "verified_at")
	idea.VerifiedAt = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	require.NoError(t, idea.Validate())
}
