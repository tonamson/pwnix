package cveauto

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/attackkb"
	"pwnix/internal/domain"
)

const (
	gateTestManifest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func gateTestCitation() agents.DistillerCitation {
	return agents.DistillerCitation{
		Title:      "Authoritative advisory",
		URL:        "https://example.test/advisory/CVE-2026-9001",
		ArtifactID: "art_gate_fixture_1",
		SHA256:     strings.Repeat("b", 64),
	}
}

func gateTestDocHash(doc domain.DistillDoc) string {
	return attackkb.ContentHashForDoc(doc)
}

func gateTestIdeaHash(doc domain.DistillDoc, idea domain.AttackIdea) string {
	return attackkb.ContentHashForIdeaWithDoc(idea, doc)
}

func newGateFixture() GateInput {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cveID := "CVE-2026-9001"
	citation := gateTestCitation()
	citationJSON, _ := json.Marshal([]agents.DistillerCitation{citation})
	refsJSON, _ := json.Marshal([]agents.DistillerReference{{
		URL: citation.URL, Title: citation.Title, ArtifactID: citation.ArtifactID, SHA256: citation.SHA256,
	}})
	evidence := domain.AutoEvidence{
		ID:             "ev_gate_fixture_1",
		CVEID:          cveID,
		SourceKey:      SourceNVD,
		URL:            citation.URL,
		URLHash:        strings.Repeat("d", 64),
		Title:          "Authoritative advisory",
		MediaType:      "application/json",
		ArtifactID:     citation.ArtifactID,
		RawSHA256:      strings.Repeat("c", 64),
		TextSHA256:     citation.SHA256,
		TextBytes:      128,
		HTTPStatus:     200,
		WarningsJSON:   "[]",
		ProvenanceJSON: "{}",
		FetchedAt:      now.Add(-time.Hour),
		ExpiresAt:      now.Add(23 * time.Hour),
		CreatedAt:      now.Add(-time.Hour),
		UpdatedAt:      now.Add(-time.Hour),
	}
	doc := domain.DistillDoc{
		ID:                "kdoc_12345678-1234-1234-1234-123456789abc",
		CVEID:             cveID,
		Status:            domain.DistillStatusReady,
		Version:           1,
		SourceHash:        gateTestManifest,
		Model:             "model-a",
		PromptVersion:     agents.CVEResearchPromptVersion,
		SchemaVersion:     domain.DistillSchemaVersion,
		ProviderProfileID: "profile-research",
		Trust:             domain.KnowledgeTrustDerived,
		LicenseNote:       "Fetched public advisory evidence",
		KnowledgeItemID:   "ki_gate_fixture_1",
		Title:             "Evidence-grounded command injection " + cveID,
		VulnClass:         "command_injection",
		RootCause:         "The request parameter reaches a shell command sink without validation.",
		AttackPrimitive:   "Unauthenticated command injection",
		DataFlow:          "HTTP parameter to request handler to shell command",
		MethodologyText:   "Identify the endpoint that forwards request parameters to a shell.",
		Detection:         "Unexpected shell process creation from the web service.",
		Remediation:       "Upgrade to the fixed release and avoid shell invocation.",
		ReferencesJSON:    string(refsJSON),
		SourcesJSON:       "[]",
		ProvenanceJSON:    "{}",
		DocJSON:           "{}",
		Confidence:        0.85,
		Attempts:          1,
		CreatedAt:         now,
		UpdatedAt:         now,
		CompletedAt:       now,
	}
	doc.ContentHash = gateTestDocHash(doc)
	idea := domain.AttackIdea{
		ID:                     "idea_12345678-1234-1234-1234-123456789abc",
		DocID:                  doc.ID,
		CVEID:                  cveID,
		VulnClass:              "command_injection",
		Title:                  "HTTP parameter to shell sink",
		PatternType:            "command_injection",
		AppliesWhenJSON:        `["a request parameter reaches a shell command"]`,
		TargetCluesJSON:        "[]",
		SourceCodeSignalsJSON:  "[]",
		GrepHeuristicsJSON:     "[]",
		AttackHypothesis:       "A target with an equivalent request-to-shell flow may be vulnerable.",
		SuggestedProbesJSON:    "[]",
		CitationsJSON:          string(citationJSON),
		ToolsJSON:              `["nmap"]`,
		CWEJSON:                `["CWE-78"]`,
		CAPECJSON:              `["CAPEC-88"]`,
		AttackTechniqueIDsJSON: `["T1190"]`,
		Confidence:             0.7,
		Trust:                  domain.KnowledgeTrustDerived,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	idea.ContentHash = gateTestIdeaHash(doc, idea)
	doc.Ideas = []domain.AttackIdea{idea}
	claims := []agents.ResearchClaim{{
		ClaimID:     "clm_root_cause",
		Target:      "root_cause",
		Statement:   "The request parameter reaches a shell command sink without validation.",
		EvidenceIDs: []string{evidence.ID},
		Citations:   []agents.DistillerCitation{citation},
		Confidence:  0.8,
	}}
	claimsJSON, _ := json.Marshal(claims)
	run := domain.ResearchRun{
		ID:                        "cres_12345678-1234-1234-1234-123456789abc",
		CVEID:                     cveID,
		Trigger:                   domain.DistillTriggerManual,
		Status:                    domain.ResearchRunCompleted,
		ResearchProviderProfileID: "profile-research",
		ResearchModel:             "model-a",
		ResearchPromptVersion:     agents.CVEResearchPromptVersion,
		ResearchSchemaVersion:     agents.CVEResearchSchemaVersion,
		PromptSHA256:              agents.CVEResearchPromptHash(),
		SkillHashesJSON:           "[]",
		EvidenceManifestHash:      gateTestManifest,
		EvidenceIDsJSON:           `["` + evidence.ID + `"]`,
		DocID:                     doc.ID,
		DocVersion:                doc.Version,
		DocContentHash:            doc.ContentHash,
		ClaimsJSON:                string(claimsJSON),
		WarningsJSON:              "[]",
		UsageRecordIDsJSON:        "[]",
		CreatedAt:                 now,
		UpdatedAt:                 now,
	}
	verification := agents.VerificationOutput{
		SchemaVersion:        agents.CVEVerifySchemaVersion,
		CVEID:                cveID,
		DocContentHash:       doc.ContentHash,
		EvidenceManifestHash: gateTestManifest,
		Verdict:              "verified",
		Confidence:           0.95,
		Claims: []agents.VerificationClaim{{
			ClaimID:     "clm_root_cause",
			Verdict:     "supported",
			Explanation: "The supplied advisory supports the claim.",
			EvidenceIDs: []string{evidence.ID},
			Citations:   []agents.DistillerCitation{citation},
			Confidence:  0.9,
		}},
		Contradictions: []string{},
		Hallucinations: []string{},
		CitationErrors: []string{},
		CatalogErrors:  []string{},
		Notes:          []string{},
	}
	return GateInput{
		CVEID:            cveID,
		Doc:              doc,
		Ideas:            []domain.AttackIdea{idea},
		ResearchRun:      run,
		Evidence:         []domain.AutoEvidence{evidence},
		ResearchClaims:   claims,
		Verification:     verification,
		Independence:     domain.VerifierIndependenceDistinctProvider,
		TechniqueCatalog: []agents.DistillerTechnique{{ID: "T1190", Name: "Exploit Public-Facing Application"}},
		ProbeTools:       []string{"nmap"},
		Config:           GateConfigFromSettings(domain.DefaultAutoVerifySettings()),
		Now:              now,
	}
}

func TestGatePassesAllSupportedThresholdsAndIndependence(t *testing.T) {
	in := newGateFixture()
	res, err := EvaluateGate(in)
	require.NoError(t, err)
	require.True(t, res.Passed)
	require.Empty(t, res.Reasons)
	require.Equal(t, []string{}, res.WarningCodes)
	require.Equal(t, 1, res.ClaimsTotal)
	require.Equal(t, 1, res.ClaimsSupported)
	require.Zero(t, res.ClaimsUnsupported)
	require.Zero(t, res.ClaimsContradicted)
	require.Zero(t, res.ClaimsUnclear)
	require.InDelta(t, 1.0, res.Score, 0.0001)
	require.InDelta(t, 0.95, res.VerifierConfidence, 0.0001)
	require.Equal(t, GateConfigHash(in.Config), res.GateConfigHash)

	// Thresholds at their exact boundary pass.
	atBoundary := newGateFixture()
	atBoundary.Verification.Confidence = 0.85
	atBoundary.Config.MinVerifierConfidence = 0.85
	atBoundary.Config.MinVerifierScore = 1.0
	res, err = EvaluateGate(atBoundary)
	require.NoError(t, err)
	require.True(t, res.Passed)

	// Any independence policy is satisfied by distinct_provider.
	for _, policy := range []domain.VerifierIndependencePolicy{
		domain.VerifierIndependencePolicyAny,
		domain.VerifierIndependencePolicyDistinctModel,
		domain.VerifierIndependencePolicyDistinctProvider,
	} {
		cfgInput := newGateFixture()
		cfgInput.Config.RequiredIndependence = policy
		res, err = EvaluateGate(cfgInput)
		require.NoError(t, err)
		require.True(t, res.Passed, "policy %s", policy)
	}

	// Auto-promote is a flow flag, not a gate failure.
	autoOff := newGateFixture()
	autoOff.Config.AutoPromote = false
	res, err = EvaluateGate(autoOff)
	require.NoError(t, err)
	require.True(t, res.Passed)
	require.Empty(t, res.Reasons)
}

func TestGateBoundaryFailures(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*GateInput)
		reasons []string
	}{
		{
			name: "confidence just below threshold",
			mutate: func(in *GateInput) {
				in.Verification.Confidence = 0.849999
			},
			reasons: []string{"verifier_confidence_below_threshold"},
		},
		{
			name: "score below threshold",
			mutate: func(in *GateInput) {
				in.Verification.Claims[0].Verdict = "unsupported"
				in.Config.MinVerifierScore = 0.9
			},
			reasons: []string{"verifier_score_below_threshold", "claim_unsupported", "unsupported_claims_exceeded"},
		},
		{
			name: "unsupported claim and count",
			mutate: func(in *GateInput) {
				in.Verification.Claims[0].Verdict = "unsupported"
			},
			reasons: []string{"claim_unsupported", "unsupported_claims_exceeded"},
		},
		{
			name: "contradicted claim and count",
			mutate: func(in *GateInput) {
				in.Verification.Claims[0].Verdict = "contradicted"
			},
			reasons: []string{"claim_contradicted", "contradictions_exceeded"},
		},
		{
			name: "unclear claim",
			mutate: func(in *GateInput) {
				in.Verification.Claims[0].Verdict = "unclear"
			},
			reasons: []string{"claim_unclear"},
		},
		{
			name: "model verdict not verified",
			mutate: func(in *GateInput) {
				in.Verification.Verdict = "rejected"
			},
			reasons: []string{"verifier_verdict_not_verified"},
		},
		{
			name: "hallucination reported",
			mutate: func(in *GateInput) {
				in.Verification.Hallucinations = []string{"invented citation"}
			},
			reasons: []string{"hallucination_reported"},
		},
		{
			name: "citation errors reported",
			mutate: func(in *GateInput) {
				in.Verification.CitationErrors = []string{"bad citation"}
			},
			reasons: []string{"citation_not_in_evidence"},
		},
		{
			name: "catalog errors reported",
			mutate: func(in *GateInput) {
				in.Verification.CatalogErrors = []string{"bad ATT&CK id"}
			},
			reasons: []string{"catalog_mismatch"},
		},
		{
			name: "contradictions array reported",
			mutate: func(in *GateInput) {
				in.Verification.Contradictions = []string{"evidence contradicts claim"}
			},
			reasons: []string{"contradictions_exceeded"},
		},
		{
			name: "verification citation mismatch",
			mutate: func(in *GateInput) {
				in.Verification.Claims[0].Citations[0].SHA256 = strings.Repeat("e", 64)
			},
			reasons: []string{"citation_not_in_evidence", "claim_unsupported"},
		},
		{
			name: "supported claim without citation",
			mutate: func(in *GateInput) {
				in.Verification.Claims[0].Citations = nil
			},
			reasons: []string{"claim_unsupported"},
		},
		{
			name: "research claim citation mismatch",
			mutate: func(in *GateInput) {
				in.ResearchClaims[0].Citations[0].URL = "https://evil.test/not-supplied"
			},
			reasons: []string{"citation_not_in_evidence"},
		},
		{
			name: "document reference not in evidence",
			mutate: func(in *GateInput) {
				in.Doc.ReferencesJSON = `[{"url":"https://evil.test/not-supplied","title":"Bad"}]`
				in.Doc.ContentHash = gateTestDocHash(in.Doc)
				in.ResearchRun.DocContentHash = in.Doc.ContentHash
				in.Verification.DocContentHash = in.Doc.ContentHash
			},
			reasons: []string{"citation_not_in_evidence"},
		},
		{
			name: "idea citation not in evidence",
			mutate: func(in *GateInput) {
				in.Ideas[0].CitationsJSON = `[{"title":"Bad","url":"https://evil.test/not-supplied","artifact_id":"art_gate_fixture_1","sha256":"` + strings.Repeat("b", 64) + `"}]`
				in.Ideas[0].ContentHash = gateTestIdeaHash(in.Doc, in.Ideas[0])
				in.Doc.Ideas = in.Ideas
				in.Doc.ContentHash = gateTestDocHash(in.Doc)
				in.ResearchRun.DocContentHash = in.Doc.ContentHash
				in.Verification.DocContentHash = in.Doc.ContentHash
			},
			reasons: []string{"citation_not_in_evidence"},
		},
		{
			name: "stale evidence",
			mutate: func(in *GateInput) {
				in.Evidence[0].Stale = true
			},
			reasons: []string{"evidence_stale"},
		},
		{
			name: "expired evidence",
			mutate: func(in *GateInput) {
				in.Evidence[0].ExpiresAt = in.Now
			},
			reasons: []string{"evidence_stale"},
		},
		{
			name: "missing evidence row",
			mutate: func(in *GateInput) {
				in.Evidence = nil
			},
			reasons: []string{"evidence_missing", "primary_source_missing"},
		},
		{
			name: "missing cited evidence id",
			mutate: func(in *GateInput) {
				in.ResearchClaims[0].EvidenceIDs = []string{"ev_missing"}
			},
			reasons: []string{"evidence_missing"},
		},
		{
			name: "invalid evidence row hashes",
			mutate: func(in *GateInput) {
				in.Evidence[0].TextSHA256 = "not-a-sha"
			},
			reasons: []string{"evidence_missing"},
		},
		{
			name: "primary source missing",
			mutate: func(in *GateInput) {
				in.Evidence[0].SourceKey = SourceGHSA
			},
			reasons: []string{"primary_source_missing"},
		},
		{
			name: "doc content hash mismatch",
			mutate: func(in *GateInput) {
				in.Doc.ContentHash = strings.Repeat("f", 64)
			},
			reasons: []string{"doc_hash_mismatch"},
		},
		{
			name: "doc not ready",
			mutate: func(in *GateInput) {
				in.Doc.Status = domain.DistillStatusNeedsReview
			},
			reasons: []string{"doc_hash_mismatch"},
		},
		{
			name: "doc already verified",
			mutate: func(in *GateInput) {
				in.Doc.Trust = domain.KnowledgeTrustVerified
				in.Doc.VerifiedBy = string(domain.VerifiedByOperator)
			},
			reasons: []string{"doc_hash_mismatch"},
		},
		{
			name: "research run version mismatch",
			mutate: func(in *GateInput) {
				in.ResearchRun.DocVersion = 2
			},
			reasons: []string{"doc_hash_mismatch"},
		},
		{
			name: "verification content hash binding mismatch",
			mutate: func(in *GateInput) {
				in.Verification.DocContentHash = strings.Repeat("1", 64)
			},
			reasons: []string{"doc_hash_mismatch"},
		},
		{
			name: "catalog mismatch",
			mutate: func(in *GateInput) {
				in.TechniqueCatalog = []agents.DistillerTechnique{}
			},
			reasons: []string{"catalog_mismatch"},
		},
		{
			name: "probe catalog mismatch",
			mutate: func(in *GateInput) {
				in.ProbeTools = []string{}
			},
			reasons: []string{"catalog_mismatch"},
		},
		{
			name: "independence policy unsatisfied",
			mutate: func(in *GateInput) {
				in.Independence = domain.VerifierIndependenceSameModelSeparateCall
				in.Config.RequiredIndependence = domain.VerifierIndependencePolicyDistinctProvider
			},
			reasons: []string{"independence_policy_unsatisfied"},
		},
		{
			name: "missing verdict for research claim",
			mutate: func(in *GateInput) {
				in.Verification.Claims = nil
			},
			reasons: []string{"claim_missing"},
		},
		{
			name: "duplicate verdict claim",
			mutate: func(in *GateInput) {
				in.Verification.Claims = append(in.Verification.Claims, in.Verification.Claims[0])
			},
			reasons: []string{"claim_duplicate"},
		},
		{
			name: "unknown verdict claim",
			mutate: func(in *GateInput) {
				extra := in.Verification.Claims[0]
				extra.ClaimID = "clm_unknown"
				in.Verification.Claims = append(in.Verification.Claims, extra)
			},
			reasons: []string{"claim_missing"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := newGateFixture()
			tc.mutate(&in)
			res, err := EvaluateGate(in)
			require.NoError(t, err)
			require.False(t, res.Passed)
			for _, reason := range tc.reasons {
				require.Contains(t, res.Reasons, reason)
			}
		})
	}
}

func TestGateScoreRoundedToFourDecimals(t *testing.T) {
	in := newGateFixture()
	baseClaim := in.ResearchClaims[0]
	baseVerdict := in.Verification.Claims[0]
	// Three claims, two supported and one unclear -> 0.6667.
	in.ResearchClaims = []agents.ResearchClaim{baseClaim, baseClaim, baseClaim}
	for i := range in.ResearchClaims {
		in.ResearchClaims[i].ClaimID = []string{"clm_claim_a", "clm_claim_b", "clm_claim_c"}[i]
	}
	in.Verification.Claims = []agents.VerificationClaim{baseVerdict, baseVerdict, baseVerdict}
	for i := range in.Verification.Claims {
		in.Verification.Claims[i].ClaimID = []string{"clm_claim_a", "clm_claim_b", "clm_claim_c"}[i]
	}
	in.Verification.Claims[2].Verdict = "unclear"
	res, err := EvaluateGate(in)
	require.NoError(t, err)
	require.False(t, res.Passed)
	require.Equal(t, 3, res.ClaimsTotal)
	require.Equal(t, 2, res.ClaimsSupported)
	require.Equal(t, 1, res.ClaimsUnclear)
	require.InDelta(t, 0.6667, res.Score, 0.00001)
}

func TestGateWarningsStructuredWithCodesOnlyInResultCodes(t *testing.T) {
	in := newGateFixture()
	in.Evidence[0].WarningsJSON = `[{"code":"source_unavailable","source_key":"epss","detail":"DETAIL_SHOULD_STAY_IN_ROW"}]`
	res, err := EvaluateGate(in)
	require.NoError(t, err)
	require.True(t, res.Passed)
	require.Len(t, res.Warnings, 1)
	require.Equal(t, domain.AutoWarningSourceUnavailable, res.Warnings[0].Code)
	require.Contains(t, res.Warnings[0].Detail, "DETAIL_SHOULD_STAY_IN_ROW")
	require.Equal(t, []string{"source_unavailable"}, res.WarningCodes)
}

func TestGateConfigHashAndInvalidInput(t *testing.T) {
	base := GateConfigFromSettings(domain.DefaultAutoVerifySettings())
	baseHash := GateConfigHash(base)
	require.True(t, isLowerHexSHA256(baseHash))

	changed := base
	changed.MinVerifierConfidence = 0.9
	require.NotEqual(t, baseHash, GateConfigHash(changed))
	changed = base
	changed.MinVerifierScore = 0.9
	require.NotEqual(t, baseHash, GateConfigHash(changed))
	changed = base
	changed.MaxUnsupportedClaims = 1
	require.NotEqual(t, baseHash, GateConfigHash(changed))
	changed = base
	changed.MaxContradictions = 1
	require.NotEqual(t, baseHash, GateConfigHash(changed))
	changed = base
	changed.RequiredIndependence = domain.VerifierIndependencePolicyDistinctProvider
	require.NotEqual(t, baseHash, GateConfigHash(changed))
	changed = base
	changed.AutoPromote = !base.AutoPromote
	require.NotEqual(t, baseHash, GateConfigHash(changed))
	require.Equal(t, baseHash, GateConfigHash(base))

	invalid := newGateFixture()
	invalid.Config.MinVerifierConfidence = 1.5
	res, err := EvaluateGate(invalid)
	require.Error(t, err)
	require.False(t, res.Passed)
	require.Contains(t, res.Reasons, "gate_config_invalid")

	invalid = newGateFixture()
	invalid.Config.RequiredIndependence = "bogus"
	res, err = EvaluateGate(invalid)
	require.Error(t, err)
	require.Contains(t, res.Reasons, "gate_config_invalid")

	invalid = newGateFixture()
	invalid.Config.MaxUnsupportedClaims = 21
	_, err = EvaluateGate(invalid)
	require.Error(t, err)

	invalid = newGateFixture()
	invalid.Doc = domain.DistillDoc{}
	_, err = EvaluateGate(invalid)
	require.Error(t, err)

	invalid = newGateFixture()
	invalid.Now = time.Time{}
	_, err = EvaluateGate(invalid)
	require.Error(t, err)
}

func TestGateContentHashAlwaysRecomputed(t *testing.T) {
	t.Run("mutually consistent stale hash with minimal snapshot", func(t *testing.T) {
		in := newGateFixture()
		stale := strings.Repeat("f", 64)
		require.NotEqual(t, in.Doc.ContentHash, stale)
		in.Doc.ContentHash = stale
		in.ResearchRun.DocContentHash = stale
		in.Verification.DocContentHash = stale
		res, err := EvaluateGate(in)
		require.NoError(t, err)
		require.False(t, res.Passed)
		require.Contains(t, res.Reasons, "doc_hash_mismatch")
	})

	t.Run("malformed snapshot with matching stored hashes", func(t *testing.T) {
		in := newGateFixture()
		in.Doc.DocJSON = "{not-json"
		res, err := EvaluateGate(in)
		require.NoError(t, err)
		require.False(t, res.Passed)
		require.Contains(t, res.Reasons, "doc_hash_mismatch")
	})

	t.Run("empty snapshot with matching stored hashes", func(t *testing.T) {
		in := newGateFixture()
		in.Doc.DocJSON = ""
		res, err := EvaluateGate(in)
		require.NoError(t, err)
		require.False(t, res.Passed)
		require.Contains(t, res.Reasons, "doc_hash_mismatch")
	})

	t.Run("mutated document metadata with matching stored hashes", func(t *testing.T) {
		in := newGateFixture()
		in.Doc.Model = "tampered-model"
		res, err := EvaluateGate(in)
		require.NoError(t, err)
		require.False(t, res.Passed)
		require.Contains(t, res.Reasons, "doc_hash_mismatch")
	})

	t.Run("mutated snapshot payload with matching stored hashes", func(t *testing.T) {
		in := newGateFixture()
		in.Doc.DocJSON = `{"schema_version":"1","cve_id":"CVE-2026-9001","title":"Tampered snapshot"}`
		res, err := EvaluateGate(in)
		require.NoError(t, err)
		require.False(t, res.Passed)
		require.Contains(t, res.Reasons, "doc_hash_mismatch")
	})
}
