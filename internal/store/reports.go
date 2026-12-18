package store

import (
	"context"
	"strings"

	"rtresearch/internal/domain"
)

const reportCaseItemCols = `c.id, c.run_id, c.kind, c.trust, c.status, c.title, c.content_json,
	c.provenance_agent, c.provenance_node, c.provenance_source, c.artifact_refs_json,
	c.created_at, c.updated_at`

// ListReportCaseItems returns reporter-provenance case note candidates
// belonging to runs of the engagement (or all engagements when engagementID is
// empty), ordered by creation time and ID. The SQL filter only narrows to
// kind=note, reporter provenance (agent or source), and syntactically valid
// JSON; callers must apply report.IsReportCaseItem, which performs the
// canonical report_kind=report check across normalized JSON key spellings
// (for example Report_Kind or reportKind) and rejects non-report content.
func (s *Store) ListReportCaseItems(ctx context.Context, engagementID string) ([]domain.CaseItem, error) {
	q := `SELECT ` + reportCaseItemCols + `
		FROM case_items c JOIN runs r ON r.id = c.run_id
		WHERE c.kind = 'note'
		  AND (c.provenance_agent = 'reporter' OR c.provenance_source = 'reporter')
		  AND json_valid(c.content_json)`
	var args []any
	if id := strings.TrimSpace(engagementID); id != "" {
		q += ` AND r.engagement_id = ?`
		args = append(args, id)
	}
	q += ` ORDER BY c.created_at, c.id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CaseItem{}
	for rows.Next() {
		c, err := scanCaseItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
