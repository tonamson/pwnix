package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/store"
)

type ReportRenderHandler struct {
	Reports *report.Service
	Store   *store.Store
	Now     func() time.Time
}

type reportRenderInput struct {
	EngagementID     string `json:"engagement_id"`
	RunID            string `json:"run_id"`
	Profile          string `json:"profile"`
	Language         string `json:"language"`
	RequireNarrative bool   `json:"require_narrative"`
}

func (h *ReportRenderHandler) Handle(ctx context.Context, run domain.Run, node domain.Node) error {
	_, err := h.HandleWithOutput(ctx, run, node)
	return err
}

func (h *ReportRenderHandler) HandleWithOutput(ctx context.Context, run domain.Run, node domain.Node) (string, error) {
	if h == nil || h.Reports == nil {
		return "", errors.New("engine: report service is not configured for report_render node")
	}
	raw := strings.TrimSpace(node.InputJSON)
	if raw == "" {
		raw = "{}"
	}
	var in reportRenderInput
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return "", errors.New("engine: invalid report_render node input")
	}
	if in.EngagementID != "" && in.EngagementID != run.EngagementID {
		return "", errors.New("engine: report_render engagement_id does not match run")
	}
	if in.RunID != "" && in.RunID != run.ID {
		return "", errors.New("engine: report_render run_id does not match run")
	}
	profile := strings.TrimSpace(in.Profile)
	if profile == "" {
		profile = string(domain.DefaultReportProfile)
	}
	prof := domain.ReportProfile(profile)
	if !prof.Valid() {
		return "", errors.New("engine: report_render invalid profile")
	}
	lang := strings.TrimSpace(in.Language)
	if lang == "" {
		lang = string(domain.DefaultReportLanguage)
	}
	if lang != "en" && lang != "vi" {
		return "", errors.New("engine: report_render invalid language")
	}
	res, err := h.Reports.RenderProfileReport(ctx, report.RenderRequest{
		EngagementID: run.EngagementID, RunID: run.ID, Profile: prof, Language: lang,
		RequireNarrative: in.RequireNarrative, Persist: true,
	})
	if err != nil {
		return "", fmt.Errorf("engine: report_render failed: %w", sanitizeNodeReportError(err))
	}
	if res.ReportRun == nil {
		return "", errors.New("engine: report_render produced no report run")
	}
	out := map[string]any{
		"report_run_id":       res.ReportRun.ID,
		"profile":             string(res.ReportRun.Profile),
		"language":            string(res.ReportRun.Language),
		"input_hash":          res.InputHash,
		"summary":             res.Summary,
		"verified_findings":   res.Preview.VerifiedFindings,
		"unverified_findings": res.Preview.UnverifiedFindings,
		"narrative_status":    res.NarrativeStatus,
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", errors.New("engine: encode report_render output failed")
	}
	return string(b), nil
}

func sanitizeNodeReportError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, report.ErrNarratorUnavailable):
		return report.ErrNarratorUnavailable
	case errors.Is(err, report.ErrReportValidationFailed):
		return report.ErrReportValidationFailed
	case errors.Is(err, report.ErrRedactorRequired):
		return report.ErrRedactorRequired
	default:
		return errors.New("report render failed")
	}
}
