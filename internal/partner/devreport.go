package partner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

var (
	ErrUngroundedIssue  = errors.New("partner: dev report issue is ungrounded")
	ErrRedactorRequired = errors.New("partner: base redactor is required")
)

type DevIssue struct {
	ID                 string `json:"id"`
	Title              string `json:"title"`
	Where              string `json:"where"`
	Obtained           string `json:"obtained"`
	ObtainedEncoding   string `json:"obtained_encoding"`
	Reproduction       string `json:"reproduction"`
	Severity           string `json:"severity"`
	WhyItMatters       string `json:"why_it_matters"`
	Fix                string `json:"fix"`
	FindingID          string `json:"finding_id,omitempty"`
	EvidenceArtifactID string `json:"evidence_artifact_id,omitempty"`
	AppendixReason     string `json:"appendix_reason,omitempty"`
}

type DevReport struct {
	EngagementID      string        `json:"engagement_id"`
	RunID             string        `json:"run_id"`
	Language          string        `json:"language"`
	GeneratedAt       string        `json:"generated_at"`
	Summary           string        `json:"summary"`
	Issues            []DevIssue    `json:"issues"`
	Appendix          []DevIssue    `json:"appendix"`
	AttackPathMermaid string        `json:"attack_path_mermaid"`
	FlagManifest      FlagManifest  `json:"flag_manifest"`
	SourceSummary     SourceSummary `json:"source_summary"`
	ArtifactID        string        `json:"artifact_id,omitempty"`
	InputHash         string        `json:"input_hash"`
}

type DevReportDeps struct {
	Store        *store.Store
	Artifacts    *artifacts.Store
	Exempt       *ExemptionRegistry
	BaseRedactor func(string) string
	Now          func() time.Time
}

type DevReportRequest struct {
	EngagementID string
	RunID        string
	Language     string
}

type DevReportService struct {
	Store        *store.Store
	Artifacts    *artifacts.Store
	Exempt       *ExemptionRegistry
	BaseRedactor func(string) string
	Now          func() time.Time
}

type RenderOptions struct {
	Exempt       *ExemptionRegistry
	BaseRedactor func(string) string
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func mermaidLabel(s string) string {
	s = strings.ReplaceAll(s, `"`, "'")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > 60 {
		s = s[:60]
	}
	return strings.TrimSpace(s)
}

func BuildMermaidForIssues(issues []DevIssue) string {
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	b.WriteString("  entry[\"Entry\"] --> action[\"Partner action\"]\n")
	nodes := 0
	for i, issue := range issues {
		if nodes >= 25 {
			break
		}
		id := fmt.Sprintf("i%d", i)
		label := mermaidLabel(issue.Title)
		if label == "" {
			label = "issue"
		}
		fmt.Fprintf(&b, "  action --> %s[\"%s\"]\n", id, label)
		if issue.EvidenceArtifactID != "" || issue.FindingID != "" {
			fmt.Fprintf(&b, "  %s --> e%d[\"Evidence\"]\n", id, i)
			nodes++
		}
		nodes++
	}
	b.WriteString("  action --> impact[\"Impact\"]\n")
	return b.String()
}

func BuildDevReport(ctx context.Context, deps DevReportDeps, req DevReportRequest) (*DevReport, error) {
	if deps.Store == nil {
		return nil, errors.New("partner: dev report store is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	lang := strings.ToLower(strings.TrimSpace(req.Language))
	if lang == "" {
		lang = "en"
	}
	if lang != "en" && lang != "vi" {
		return nil, errors.New("partner: dev report language must be en|vi")
	}
	if req.EngagementID == "" {
		return nil, errors.New("partner: engagement_id is required")
	}
	now := time.Now().UTC()
	if deps.Now != nil {
		now = deps.Now().UTC()
	}
	findings, err := deps.Store.ListFindingsByEngagement(ctx, req.EngagementID)
	if err != nil {
		return nil, err
	}
	filtered := make([]domain.Finding, 0)
	for _, f := range findings {
		if req.RunID == "" || f.RunID == req.RunID {
			filtered = append(filtered, f)
		}
	}
	issues := make([]DevIssue, 0)
	for _, f := range filtered {
		issue := DevIssue{
			ID: f.ID, Title: f.Title, Where: f.MetadataJSON, Severity: string(f.Severity),
			FindingID: f.ID, Reproduction: "1. Re-run the verified PoC for " + f.ID,
			WhyItMatters: f.Impact, Fix: f.Remediation,
		}
		if strings.TrimSpace(issue.Where) == "" || strings.TrimSpace(issue.Where) == "{}" {
			issue.Where = "engagement " + req.EngagementID
		}
		if f.Status != domain.FindingStatusVerified {
			issue.AppendixReason = "not verified"
			issues = append(issues, issue)
			continue
		}
		if _, gerr := deps.Store.GetFinding(ctx, f.ID); gerr != nil {
			return nil, ErrUngroundedIssue
		}
		issue.Reproduction = "1. Verify finding " + f.ID + " and replay the PoC in the lab."
		issues = append(issues, issue)
	}
	// Flags from all operations in engagement are included as grounded issues.
	ops, _ := deps.Store.ListPartnerOperationsByEngagement(ctx, req.EngagementID)
	var flags FlagManifest
	for _, op := range ops {
		rows, _ := deps.Store.ListPartnerFlagsByOperation(ctx, op.ID)
		for _, fl := range rows {
			issue := DevIssue{
				ID: fl.ID, Title: "Captured " + fl.Format + ": " + fl.Label,
				Where: fl.Path, Obtained: fl.RawValue, ObtainedEncoding: fl.RawEncoding,
				Reproduction: "1. Review captured evidence " + fl.StorageRef,
				Severity:     "critical", WhyItMatters: "Captured secret material requires rotation.", Fix: "Rotate and revoke the captured secret.",
				EvidenceArtifactID: fl.StorageRef,
			}
			issues = append(issues, issue)
			flags.Entries = append(flags.Entries, FlagManifestEntry{
				FlagID: fl.ID, Label: fl.Label, Path: fl.Path, Filename: fl.Filename, Format: fl.Format,
				Chain: fl.Chain, KeyType: fl.KeyType, WalletAddress: fl.WalletAddress, Fingerprint: fl.Fingerprint,
				SHA256: fl.SHA256, RawValue: fl.RawValue, RawEncoding: fl.RawEncoding, SizeBytes: fl.SizeBytes,
				Captured: fl.Captured, CapturedAt: fl.CapturedAt,
			})
		}
	}
	sort.SliceStable(issues, func(i, j int) bool {
		ri, rj := severityRank(issues[i].Severity), severityRank(issues[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return issues[i].ID < issues[j].ID
	})
	main := make([]DevIssue, 0)
	appendix := make([]DevIssue, 0)
	for _, issue := range issues {
		if issue.AppendixReason != "" {
			appendix = append(appendix, issue)
		} else {
			main = append(main, issue)
		}
	}
	manifest, _ := BuildFlagManifest(flags.Entries)
	summary := fmt.Sprintf("Developer fix report for engagement %s: %d prioritized issues and %d appendix items.", req.EngagementID, len(main), len(appendix))
	report := &DevReport{
		EngagementID: req.EngagementID, RunID: req.RunID, Language: lang, GeneratedAt: now.Format(time.RFC3339),
		Summary: summary, Issues: main, Appendix: appendix, AttackPathMermaid: BuildMermaidForIssues(main),
		FlagManifest: manifest, SourceSummary: SourceSummary{Languages: []string{}},
	}
	raw, _ := json.Marshal(report)
	sum := sha256.Sum256(raw)
	report.InputHash = hex.EncodeToString(sum[:])
	if deps.Artifacts != nil {
		art, aerr := deps.Artifacts.Put(ctx, req.RunID, "partner_dev_report:"+req.EngagementID, domain.ArtifactGenerated, "application/json", raw)
		if aerr != nil {
			return nil, aerr
		}
		report.ArtifactID = art.ID
	}
	return report, nil
}

func (s *DevReportService) Generate(ctx context.Context, req DevReportRequest) (*DevReport, error) {
	if s == nil {
		return nil, errors.New("partner: dev report service is not configured")
	}
	return BuildDevReport(ctx, DevReportDeps{
		Store: s.Store, Artifacts: s.Artifacts, Exempt: s.Exempt, BaseRedactor: s.BaseRedactor, Now: s.Now,
	}, req)
}

func RenderDevReport(d DevReport, opts RenderOptions) ([]byte, error) {
	if opts.Exempt == nil || opts.BaseRedactor == nil {
		return nil, ErrRedactorRequired
	}
	redact := func(s string) string { return opts.Exempt.RedactExcept(s, opts.BaseRedactor) }
	var b strings.Builder
	b.WriteString("# Developer Fix Report\n\n")
	fmt.Fprintf(&b, "Engagement: %s\n\nRun: %s\n\nLanguage: %s\n\n", redact(d.EngagementID), redact(d.RunID), redact(d.Language))
	b.WriteString(redact(d.Summary))
	b.WriteString("\n\n## Prioritized Issues\n\n")
	b.WriteString("| ID | Severity | Title | Where | Fix |\n|---|---|---|---|---|\n")
	for _, it := range d.Issues {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", redact(it.ID), redact(it.Severity), redact(it.Title), redact(it.Where), redact(it.Fix))
	}
	b.WriteString("\n## Issue Details\n\n")
	for _, it := range d.Issues {
		fmt.Fprintf(&b, "### %s\n\n%s\n\n- Where: %s\n- Obtained: `%s` (%s)\n- Reproduction:\n%s\n- Why it matters: %s\n- Fix: %s\n\n",
			redact(it.Title), redact(it.Severity), redact(it.Where), redact(it.Obtained), redact(it.ObtainedEncoding),
			redact(it.Reproduction), redact(it.WhyItMatters), redact(it.Fix))
	}
	if len(d.Appendix) > 0 {
		b.WriteString("## Appendix\n\n")
		for _, it := range d.Appendix {
			fmt.Fprintf(&b, "- %s: %s (%s)\n", redact(it.ID), redact(it.Title), redact(it.AppendixReason))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Attack Path\n\n```mermaid\n")
	b.WriteString(redact(d.AttackPathMermaid))
	b.WriteString("```\n\n## Flag Manifest\n\n")
	b.WriteString("| Label | Format | SHA256 | Raw value | Encoding |\n|---|---|---|---|---|\n")
	for _, e := range d.FlagManifest.Entries {
		fmt.Fprintf(&b, "| %s | %s | %s | `%s` | %s |\n", redact(e.Label), redact(e.Format), redact(e.SHA256), redact(e.RawValue), redact(e.RawEncoding))
	}
	b.WriteString("\n## Source Inventory\n\n")
	fmt.Fprintf(&b, "Files: %d; Bytes: %d; Findings: %d; Manifest SHA256: %s\n", d.SourceSummary.Files, d.SourceSummary.Bytes, d.SourceSummary.Findings, redact(d.SourceSummary.ManifestSHA256))
	out := redact(b.String())
	if strings.Contains(out, "\x00") {
		return nil, errors.New("partner: rendered dev report contains NUL")
	}
	return []byte(out), nil
}
