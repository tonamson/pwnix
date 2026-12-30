package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/vault"
)

// canonicalPromotion is the set of canonical rows derived from one worker's
// AgentReport findings. It is persisted atomically with the worker node
// completion and case items.
type canonicalPromotion struct {
	Findings []domain.Finding
	Evidence []domain.Evidence
	POCs     []domain.POC
}

var artifactUUIDPattern = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)

// normalizeCanonicalFindingTitle lowercases and strips trailing parenthetical
// qualifiers such as "(CONFIRMED)" or "(independently reproduced ...)" so a
// verifier restating an earlier finding resolves to the same canonical finding
// and chain member instead of creating a duplicate.
func normalizeCanonicalFindingTitle(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	for {
		s = strings.TrimSpace(s)
		idx := strings.LastIndex(s, " (")
		if idx <= 0 || !strings.HasSuffix(s, ")") {
			break
		}
		s = strings.TrimSpace(s[:idx])
	}
	// Handle truncated malformed suffixes such as "(independently reprodu...".
	for _, marker := range []string{" (independently ", " (confirmed", " (verified"} {
		if idx := strings.LastIndex(s, marker); idx > 0 {
			s = strings.TrimSpace(s[:idx])
		}
	}
	return strings.Join(strings.Fields(s), " ")
}

func canonicalFindingTitleKey(raw string) string {
	key := normalizeCanonicalFindingTitle(raw)
	key = strings.Trim(key, " .:-–—")
	return key
}

func sanitizePromotionText(red *vault.Redactor, raw string, maxBytes int, singleLine bool) string {
	s := strings.ToValidUTF8(raw, "")
	if red != nil {
		s = red.RedactString(s)
	}
	if singleLine {
		s = strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == '\t' {
				return ' '
			}
			return r
		}, s)
		s = strings.Join(strings.Fields(s), " ")
	}
	var b strings.Builder
	for _, r := range s {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if maxBytes > 0 && len(out) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = strings.TrimSpace(out[:cut])
	}
	return out
}

func normalizeAgentSeverity(raw string) domain.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "info", "informational", "none":
		return domain.SeverityInfo
	case "low":
		return domain.SeverityLow
	case "medium", "moderate":
		return domain.SeverityMedium
	case "high":
		return domain.SeverityHigh
	case "critical":
		return domain.SeverityCritical
	default:
		sev := domain.Severity(strings.ToLower(strings.TrimSpace(raw)))
		if sev.Valid() {
			return sev
		}
		return domain.SeverityInfo
	}
}

func agentConfidence(raw string) float64 {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "high":
		return 0.9
	case "medium":
		return 0.7
	case "low":
		return 0.4
	default:
		return 0.5
	}
}

func inferVulnClass(raw, title string) string {
	class := sanitizePromotionText(nil, raw, 80, true)
	if class != "" {
		return class
	}
	lower := strings.ToLower(title)
	switch {
	case strings.Contains(lower, "sql injection") || strings.Contains(lower, "sqli"):
		return "sql_injection"
	case strings.Contains(lower, "cross-site scripting") || strings.Contains(lower, "xss"):
		return "xss"
	case strings.Contains(lower, "idor") || strings.Contains(lower, "bola"):
		return "idor"
	case strings.Contains(lower, "path traversal") || strings.Contains(lower, "null-byte") || strings.Contains(lower, "directory listing"):
		return "path_traversal"
	case strings.Contains(lower, "ssrf"):
		return "ssrf"
	case strings.Contains(lower, "authentication") || strings.Contains(lower, "authorization") || strings.Contains(lower, "access control"):
		return "access_control"
	case strings.Contains(lower, "misconfiguration") || strings.Contains(lower, "config"):
		return "misconfiguration"
	case strings.Contains(lower, "disclos") || strings.Contains(lower, "leak") || strings.Contains(lower, "exposes") || strings.Contains(lower, "exposed"):
		return "information_disclosure"
	default:
		return "web"
	}
}

func isNonSecurityAgentFinding(title string) bool {
	lower := strings.ToLower(strings.TrimSpace(title))
	return strings.HasPrefix(lower, "cleanup verification")
}

func agentFindingPOCOf(f agents.AgentFinding) *agents.AgentFindingPOC {
	if f.POC == nil {
		return nil
	}
	return f.POC
}

func pocEntrypointForLanguage(lang string) (domain.POCLanguage, string, string, bool) {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "python", "python3":
		return domain.POCLanguagePython, "poc.py", "text/x-python", true
	case "bash", "sh", "shell":
		return domain.POCLanguageBash, "poc.sh", "text/x-shellscript", true
	case "http", "curl":
		return domain.POCLanguageHTTP, "poc.http", "text/plain", true
	default:
		return "", "", "", false
	}
}

func expectedCheckFromAgent(ec *agents.AgentExpectedCheck) (poc.ExpectedCheck, string, error) {
	if ec == nil {
		return poc.ExpectedCheck{}, "", fmt.Errorf("expected_check is required")
	}
	check := poc.ExpectedCheck{
		Kind:        strings.ToLower(strings.TrimSpace(ec.Kind)),
		Value:       strings.TrimSpace(ec.Value),
		StatusCode:  ec.StatusCode,
		JSONPath:    strings.TrimSpace(ec.JSONPath),
		Description: strings.TrimSpace(ec.Description),
	}
	if err := poc.ValidateExpectedCheck(check); err != nil {
		return poc.ExpectedCheck{}, "", err
	}
	raw, err := json.Marshal(check)
	if err != nil {
		return poc.ExpectedCheck{}, "", err
	}
	return check, string(raw), nil
}

// prepareReportCanonical promotes worker-reported findings into canonical
// findings, evidence and draft POCs. It deduplicates against canonical rows
// already recorded for the run (normalized title, shared evidence artifact or
// explicit case-item metadata), attaches supporting run artifacts as evidence,
// and stores an optional agent-authored PoC as an untrusted script artifact and
// canonical POC row. It never marks findings verified and never executes PoCs.
func (e *Engine) prepareReportCanonical(ctx context.Context, run *domain.Run, node *domain.Node, report agents.AgentReport, items []domain.CaseItem) (canonicalPromotion, error) {
	var out canonicalPromotion
	if e == nil || e.Store == nil || run == nil || node == nil || len(report.Findings) == 0 {
		return out, nil
	}
	red := e.effectiveRedactor()
	runArtifacts, err := e.Store.ListArtifactsByRun(ctx, run.ID)
	if err != nil {
		return out, fmt.Errorf("engine: list run artifacts for finding promotion: %w", err)
	}
	artifactByID := make(map[string]domain.Artifact, len(runArtifacts))
	for _, a := range runArtifacts {
		if a.ID != "" && a.RunID == run.ID {
			artifactByID[a.ID] = a
		}
	}
	existingFindings, err := e.Store.ListFindingsByRun(ctx, run.ID)
	if err != nil {
		return out, fmt.Errorf("engine: list run findings for promotion: %w", err)
	}
	existingEvidence, err := e.Store.ListEvidenceByRun(ctx, run.ID)
	if err != nil {
		return out, fmt.Errorf("engine: list run evidence for promotion: %w", err)
	}
	byTitle := map[string]domain.Finding{}
	byID := map[string]domain.Finding{}
	hasPOC := map[string]bool{}
	evidenceArtifactByFinding := map[string]map[string]bool{}
	evidenceKey := map[string]bool{}
	addEvidenceKey := func(findingID, artifactID string) {
		key := findingID + "\x00" + artifactID
		evidenceKey[key] = true
		if artifactID == "" {
			return
		}
		if evidenceArtifactByFinding[findingID] == nil {
			evidenceArtifactByFinding[findingID] = map[string]bool{}
		}
		evidenceArtifactByFinding[findingID][artifactID] = true
	}
	for _, f := range existingFindings {
		if f.EngagementID != run.EngagementID {
			continue
		}
		byID[f.ID] = f
		if key := canonicalFindingTitleKey(f.Title); key != "" {
			if _, exists := byTitle[key]; !exists {
				byTitle[key] = f
			}
		}
		if pocs, perr := e.Store.ListPOCsByFinding(ctx, f.ID); perr == nil && len(pocs) > 0 {
			hasPOC[f.ID] = true
		}
	}
	for _, ev := range existingEvidence {
		addEvidenceKey(ev.FindingID, ev.ArtifactID)
	}

	// Find the case items that correspond to report.Findings in order.
	findingItems := make([]domain.CaseItem, 0, len(report.Findings))
	for _, it := range items {
		if it.Kind == domain.CaseFinding {
			findingItems = append(findingItems, it)
		}
	}

	timestamp := func() time.Time { return e.now().UTC() }

	for i, af := range report.Findings {
		title := sanitizePromotionText(red, af.Title, 255, true)
		if title == "" || isNonSecurityAgentFinding(title) {
			continue
		}
		var caseItem domain.CaseItem
		if i < len(findingItems) {
			caseItem = findingItems[i]
		}
		evidenceText := sanitizePromotionText(red, af.Evidence, 4000, false)
		impact := sanitizePromotionText(red, af.Impact, 4000, false)
		remediation := sanitizePromotionText(red, af.Remediation, 4000, false)
		titleKey := canonicalFindingTitleKey(title)

		artifactIDs := []string{}
		seenArtifacts := map[string]bool{}
		addArtifact := func(raw string) {
			id := strings.ToLower(strings.TrimSpace(raw))
			if id == "" || seenArtifacts[id] {
				return
			}
			if _, ok := artifactByID[id]; !ok {
				return
			}
			seenArtifacts[id] = true
			artifactIDs = append(artifactIDs, id)
		}
		for _, id := range af.ArtifactIDs {
			addArtifact(id)
		}
		for _, match := range artifactUUIDPattern.FindAllString(evidenceText, -1) {
			addArtifact(match)
		}
		sort.Strings(artifactIDs)

		var target domain.Finding
		targetExists := false
		if titleKey != "" {
			if existing, ok := byTitle[titleKey]; ok {
				target = existing
				targetExists = true
			}
		}
		if !targetExists {
			for _, artifactID := range artifactIDs {
				for fid, set := range evidenceArtifactByFinding {
					if set[artifactID] {
						if existing, ok := byID[fid]; ok {
							target = existing
							targetExists = true
							break
						}
					}
				}
				if targetExists {
					break
				}
			}
		}

		now := timestamp()
		if !targetExists {
			metadata := map[string]any{
				"case_item_id":     caseItem.ID,
				"node_id":          node.ID,
				"agent_role":       node.AgentRole,
				"source":           "agent_report",
				"evidence_excerpt": evidenceText,
				"artifact_ids":     artifactIDs,
			}
			metaJSON, merr := json.Marshal(metadata)
			if merr != nil {
				return out, merr
			}
			finding := domain.Finding{
				ID:                     uuid.NewString(),
				EngagementID:           run.EngagementID,
				RunID:                  run.ID,
				NodeID:                 node.ID,
				Title:                  title,
				Severity:               normalizeAgentSeverity(af.Severity),
				VulnClass:              inferVulnClass(af.VulnClass, title),
				Status:                 domain.FindingStatusCandidate,
				CWEIDsJSON:             "[]",
				CVEIDsJSON:             "[]",
				AttackTechniqueIDsJSON: "[]",
				AffectedAssetIDsJSON:   "[]",
				Summary:                evidenceText,
				Impact:                 impact,
				Remediation:            remediation,
				Confidence:             agentConfidence(af.Confidence),
				ProvenanceAgent:        node.AgentRole,
				ProvenanceNode:         node.ID,
				VerificationPolicy:     domain.VerificationPolicyStandard,
				VerificationRecordJSON: "{}",
				MetadataJSON:           string(metaJSON),
				CreatedAt:              now,
				UpdatedAt:              now,
			}
			if err := finding.Validate(); err != nil {
				// Skip malformed optional finding data rather than failing the
				// whole worker node; case item data is still preserved.
				continue
			}
			out.Findings = append(out.Findings, finding)
			byID[finding.ID] = finding
			if titleKey != "" {
				byTitle[titleKey] = finding
			}
			target = finding
			targetExists = true
		}

		// Persist evidence: one row per supporting artifact plus a textual
		// transcript evidence row when the finding has evidence text but no
		// resolvable run artifact.
		if len(artifactIDs) > 0 {
			for _, artifactID := range artifactIDs {
				key := target.ID + "\x00" + artifactID
				if evidenceKey[key] {
					continue
				}
				art := artifactByID[artifactID]
				prov, _ := json.Marshal(map[string]any{
					"case_item_id": caseItem.ID,
					"node_id":      node.ID,
					"agent_role":   node.AgentRole,
					"artifact_id":  artifactID,
					"source":       "agent_report",
				})
				ev := domain.Evidence{
					ID:             uuid.NewString(),
					EngagementID:   run.EngagementID,
					RunID:          run.ID,
					FindingID:      target.ID,
					Kind:           domain.EvidenceKindArtifact,
					Title:          sanitizePromotionText(red, "Supporting artifact: "+title, 255, true),
					ArtifactID:     artifactID,
					SHA256:         art.SHA256,
					ProvenanceJSON: string(prov),
					Trust:          domain.EvidenceTrustDerived,
					Citation:       evidenceText,
					CreatedAt:      now,
				}
				if err := ev.Validate(); err != nil {
					continue
				}
				out.Evidence = append(out.Evidence, ev)
				addEvidenceKey(target.ID, artifactID)
			}
		} else if evidenceText != "" {
			prov, _ := json.Marshal(map[string]any{
				"case_item_id": caseItem.ID,
				"node_id":      node.ID,
				"agent_role":   node.AgentRole,
				"source":       "agent_report",
			})
			ev := domain.Evidence{
				ID:             uuid.NewString(),
				EngagementID:   run.EngagementID,
				RunID:          run.ID,
				FindingID:      target.ID,
				Kind:           domain.EvidenceKindTranscript,
				Title:          sanitizePromotionText(red, "Agent-reported evidence: "+title, 255, true),
				ProvenanceJSON: string(prov),
				Trust:          domain.EvidenceTrustDerived,
				Citation:       evidenceText,
				CreatedAt:      now,
			}
			if err := ev.Validate(); err == nil {
				key := target.ID + "\x00" + "transcript"
				if !evidenceKey[key] {
					out.Evidence = append(out.Evidence, ev)
					evidenceKey[key] = true
					addEvidenceKey(target.ID, "")
				}
			}
		}

		// Persist an optional agent-authored PoC as an untrusted script
		// artifact plus a draft canonical POC row. No execution occurs here.
		if pocSpec := agentFindingPOCOf(af); pocSpec != nil && !hasPOC[target.ID] && e.Artifacts != nil {
			lang, entrypoint, mediaType, ok := pocEntrypointForLanguage(pocSpec.Language)
			if ok {
				if _, _, cerr := expectedCheckFromAgent(pocSpec.ExpectedCheck); cerr == nil {
					script := pocSpec.Script
					if red != nil {
						script = red.RedactString(script)
					}
					// http PoCs replay via `curl --config poc.http`, which needs
					// curl-config syntax; agents often author a shell `curl ...`
					// command, so normalize it or the replay fails to read it.
					if lang == domain.POCLanguageHTTP {
						script = normalizeHTTPPOCToCurlConfig(script)
					}
					if strings.TrimSpace(script) != "" && len(script) <= 64*1024 && !strings.ContainsRune(script, 0) {
						prov := "poc_script:" + run.ID + ":" + node.ID + ":" + caseItem.ID
						art, aerr := e.Artifacts.PutOrReuse(ctx, run.ID, prov, domain.ArtifactUntrusted, mediaType, []byte(script))
						if aerr == nil && art != nil {
							_, expectedJSON, ecErr := expectedCheckFromAgent(pocSpec.ExpectedCheck)
							if ecErr == nil {
								row := domain.POC{
									ID:                uuid.NewString(),
									FindingID:         target.ID,
									Title:             title,
									Language:          lang,
									ScriptArtifactID:  art.ID,
									Entrypoint:        entrypoint,
									ArgsJSON:          "[]",
									ExpectedCheckJSON: expectedJSON,
									Status:            domain.POCStatusDraft,
									VerificationHash:  "",
									LastRunJSON:       "{}",
									LicenseNote:       "Agent-authored PoC for authorized engagement replay",
									CreatedAt:         now,
									UpdatedAt:         now,
								}
								if err := row.Validate(); err == nil {
									out.POCs = append(out.POCs, row)
									hasPOC[target.ID] = true
								}
							}
						}
					}
				}
			}
		}
	}

	// Deduplicate evidence rows within this batch by finding+artifact.
	seenEvidence := map[string]bool{}
	filteredEvidence := out.Evidence[:0]
	for _, ev := range out.Evidence {
		key := ev.FindingID + "\x00" + ev.ArtifactID + "\x00" + ev.Title
		if seenEvidence[key] {
			continue
		}
		seenEvidence[key] = true
		filteredEvidence = append(filteredEvidence, ev)
	}
	out.Evidence = filteredEvidence
	return out, nil
}
