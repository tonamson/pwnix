package attcoverage

import (
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/report"
)

func navigatorScoreColor(status CoverageStatus) (int, string) {
	switch status {
	case CoverageExecutable:
		return 100, "#2e7d32"
	case CoverageMapped:
		return 50, "#f9a825"
	case CoverageSkipped:
		return 10, "#9e9e9e"
	case CoverageExcluded:
		return 0, "#c62828"
	default:
		return 0, ""
	}
}

// NavigatorDocument maps a coverage report onto the additive coverage
// overrides exposed by the U4 report.Document. Unmapped techniques are omitted.
func (r CoverageReport) NavigatorDocument() (*report.Document, error) {
	doc := &report.Document{
		Version:     1,
		GeneratedAt: r.GeneratedAt,
		Profile:     domain.ReportProfile("attack_coverage"),
	}
	tactics := make([]string, 0, len(r.Tactics))
	for _, t := range r.Tactics {
		tactics = append(tactics, t.TacticID)
	}
	doc.AttackMatrix.Tactics = tactics
	for _, tech := range r.Techniques {
		if tech.Status == CoverageUnmapped {
			continue
		}
		score, color := navigatorScoreColor(tech.Status)
		if color == "" {
			continue
		}
		commentParts := []string{fmt.Sprintf("status=%s", tech.Status), fmt.Sprintf("mechanism=%s", tech.Name)}
		for _, ref := range tech.Refs {
			if ref.SourceName != "" {
				commentParts = append(commentParts, "source="+ref.SourceName)
			}
		}
		scoreCopy := score
		doc.AttackMatrix.Techniques = append(doc.AttackMatrix.Techniques, report.TechniqueCoverage{
			TechniqueID:     tech.TechniqueID,
			TechniqueName:   tech.Name,
			Tactics:         []string{tech.TacticID},
			Outcome:         string(tech.Status),
			CoverageScore:   &scoreCopy,
			CoverageColor:   color,
			CoverageComment: strings.Join(commentParts, "; "),
		})
	}
	if doc.AttackMatrix.Techniques == nil {
		doc.AttackMatrix.Techniques = []report.TechniqueCoverage{}
	}
	if doc.GeneratedAt.IsZero() {
		doc.GeneratedAt = time.Unix(0, 0).UTC()
	}
	return doc, nil
}

// NavigatorLayer calls the U4 report.BuildAttackNavigatorLayer exactly once.
func (r CoverageReport) NavigatorLayer() ([]byte, error) {
	doc, err := r.NavigatorDocument()
	if err != nil {
		return nil, err
	}
	return report.BuildAttackNavigatorLayer(doc)
}
