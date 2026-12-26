package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

type navigatorVersion struct {
	Attack    string `json:"attack"`
	Navigator string `json:"navigator"`
}

type navigatorMetadata struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type navigatorTechnique struct {
	TechniqueID string              `json:"techniqueID"`
	Score       int                 `json:"score"`
	Color       string              `json:"color"`
	Comment     string              `json:"comment"`
	Enabled     bool                `json:"enabled"`
	Metadata    []navigatorMetadata `json:"metadata"`
}

type navigatorLayer struct {
	Version          string               `json:"version"`
	Name             string               `json:"name"`
	Versions         navigatorVersion     `json:"versions"`
	Domain           string               `json:"domain"`
	Description      string               `json:"description"`
	Techniques       []navigatorTechnique `json:"techniques"`
	Gradient         map[string]any       `json:"gradient"`
	Sorting          int                  `json:"sorting"`
	HideDisabled     bool                 `json:"hideDisabled"`
	SelectTechniques bool                 `json:"selectTechniques"`
}

// BuildAttackNavigatorLayer builds a deterministic ATT&CK Navigator layer
// from grounded AttackMatrix/AttackSteps entries only.
func BuildAttackNavigatorLayer(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, errors.New("report: document is nil")
	}
	type techAccum struct {
		name       string
		tactics    []string
		steps      int
		success    bool
		stepIDs    []string
		evidence   []string
		hasOutcome bool
		score      *int
		color      string
		comment    string
	}
	acc := map[string]*techAccum{}
	add := func(id, name, tactic, outcome, stepID string, evidence []string) error {
		id = strings.ToUpper(strings.TrimSpace(id))
		if !techniquePattern.MatchString(id) {
			return fmt.Errorf("report: invalid technique id %q", id)
		}
		a := acc[id]
		if a == nil {
			a = &techAccum{}
			acc[id] = a
		}
		if a.name == "" && name != "" {
			a.name = name
		}
		if tactic != "" {
			a.tactics = append(a.tactics, tactic)
		}
		if stepID != "" {
			a.stepIDs = append(a.stepIDs, stepID)
			a.steps++
		}
		if outcome != "" {
			a.hasOutcome = true
			if strings.EqualFold(outcome, "success") {
				a.success = true
			}
		}
		a.evidence = append(a.evidence, evidence...)
		return nil
	}
	for _, s := range doc.AttackSteps {
		ev := []string{}
		for _, tok := range strings.Split(s.EvidenceRef, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				ev = append(ev, tok)
			}
		}
		if err := add(s.TechniqueID, s.TechniqueName, s.Tactic, s.Outcome, s.ID, ev); err != nil {
			return nil, err
		}
	}
	for _, tc := range doc.AttackMatrix.Techniques {
		if _, exists := acc[strings.ToUpper(tc.TechniqueID)]; exists {
			continue
		}
		tactic := ""
		if len(tc.Tactics) > 0 {
			tactic = tc.Tactics[0]
		}
		if err := add(tc.TechniqueID, tc.TechniqueName, tactic, tc.Outcome, "", tc.EvidenceIDs); err != nil {
			return nil, err
		}
		if tc.CoverageScore != nil || tc.CoverageColor != "" || tc.CoverageComment != "" {
			if a := acc[strings.ToUpper(strings.TrimSpace(tc.TechniqueID))]; a != nil {
				if tc.CoverageScore != nil {
					scoreCopy := *tc.CoverageScore
					a.score = &scoreCopy
				}
				if tc.CoverageColor != "" {
					a.color = tc.CoverageColor
				}
				if tc.CoverageComment != "" {
					a.comment = tc.CoverageComment
				}
			}
		}
	}
	ids := make([]string, 0, len(acc))
	for id := range acc {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	techniques := make([]navigatorTechnique, 0, len(ids))
	for _, id := range ids {
		a := acc[id]
		score := 50
		if a.steps > 0 && a.success {
			score = 100
		}
		if a.score != nil {
			score = *a.score
		}
		color := "#f57c00"
		if score == 100 {
			color = "#d32f2f"
		}
		if a.color != "" {
			color = a.color
		}
		tactics := stringSliceUniqueSorted(a.tactics)
		commentParts := []string{id}
		if a.name != "" {
			commentParts = append(commentParts, a.name)
		}
		if len(tactics) > 0 {
			commentParts = append(commentParts, "tactics="+strings.Join(tactics, ","))
		}
		if a.steps > 0 {
			commentParts = append(commentParts, fmt.Sprintf("steps=%d", a.steps))
		}
		if a.hasOutcome {
			if a.success {
				commentParts = append(commentParts, "outcome=success")
			} else {
				commentParts = append(commentParts, "outcome=recorded")
			}
		}
		if a.comment != "" {
			commentParts = append(commentParts, a.comment)
		}
		comment := sanitizeInline(neutralizeUntrustedText(strings.Join(commentParts, "; ")), 400)
		stepIDs := stringSliceUniqueSorted(a.stepIDs)
		evIDs := stringSliceUniqueSorted(a.evidence)
		metadata := []navigatorMetadata{{Name: "technique", Value: id}}
		if len(stepIDs) > 0 {
			metadata = append(metadata, navigatorMetadata{Name: "step_ids", Value: strings.Join(stepIDs, ",")})
		}
		if len(evIDs) > 0 {
			metadata = append(metadata, navigatorMetadata{Name: "evidence_ids", Value: strings.Join(evIDs, ",")})
		}
		techniques = append(techniques, navigatorTechnique{
			TechniqueID: id, Score: score, Color: color, Comment: comment, Enabled: true, Metadata: metadata,
		})
	}
	if techniques == nil {
		techniques = []navigatorTechnique{}
	}
	layer := navigatorLayer{
		Version:     "4.5",
		Name:        "Pwnix ATT&CK coverage - " + string(doc.Profile),
		Versions:    navigatorVersion{Attack: "16", Navigator: "4.9"},
		Domain:      "enterprise-attack",
		Description: "Deterministic grounded ATT&CK coverage generated from stored attack steps and findings.",
		Techniques:  techniques,
		Gradient:    map[string]any{"colors": "white,#f57c00,#d32f2f", "minValue": 0, "maxValue": 100},
		Sorting:     0, HideDisabled: true, SelectTechniques: true,
	}
	b, err := json.MarshalIndent(layer, "", "  ")
	if err != nil {
		return nil, errors.New("report: encode navigator layer failed")
	}
	return append(b, '\n'), nil
}

// RenderDocumentJSON renders the canonical document as deterministic indented
// JSON with a trailing newline.
func RenderDocumentJSON(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, errors.New("report: document is nil")
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, errors.New("report: encode document json failed")
	}
	return append(b, '\n'), nil
}
