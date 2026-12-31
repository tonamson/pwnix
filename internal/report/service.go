package report

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

var (
	ErrApprovalRequired     = poc.ErrApprovalRequired
	ErrApprovalHashMismatch = poc.ErrApprovalHashMismatch
	ErrApprovalExpired      = poc.ErrApprovalExpired
	ErrApprovalConsumed     = poc.ErrApprovalConsumed
	ErrApprovalInvalid      = poc.ErrApprovalInvalid
	ErrInvalidExportFormat  = errors.New("report: invalid export format")
	ErrArtifactsRequired    = poc.ErrArtifactsRequired
	ErrApprovalsRequired    = poc.ErrApprovalsRequired
)

type Service struct {
	Store      *store.Store
	Artifacts  *artifacts.Store
	Verify     *verify.Service
	Redactor   *vault.Redactor
	Evidence   *evidence.Service
	Approvals  *approval.Service
	Now        func() time.Time
	Narrator   NarrativeFunc
	MaxTimeout time.Duration
	// Sanitizer is an optional neutral text redaction hook applied at report
	// write/event boundaries. It is nil-safe and has no partner dependency.
	Sanitizer func(string) string
	// Exempt protects captured raw flag values for partner_redteam.
	Exempt FlagExemptor
	// PartnerSource populates Document.Partner for partner_redteam reports.
	PartnerSource PartnerSectionSource
}

var ErrFlagExemptorRequired = errors.New("report: flag exemptor is required")

func (s *Service) sanitize(v string) string {
	if s == nil || s.Sanitizer == nil {
		return v
	}
	return s.Sanitizer(v)
}

type ServiceDeps struct {
	Store         *store.Store
	Artifacts     *artifacts.Store
	Verify        *verify.Service
	Redactor      *vault.Redactor
	Evidence      *evidence.Service
	Approvals     *approval.Service
	Now           func() time.Time
	Narrator      NarrativeFunc
	MaxTimeout    time.Duration
	Sanitizer     func(string) string
	Exempt        FlagExemptor
	PartnerSource PartnerSectionSource
}

func NewService(deps ServiceDeps) (*Service, error) {
	if deps.Store == nil {
		return nil, ErrStoreRequired
	}
	if deps.Artifacts == nil {
		return nil, ErrArtifactsRequired
	}
	if deps.Verify == nil || deps.Verify.Store == nil {
		return nil, ErrVerifyRequired
	}
	if deps.Redactor == nil {
		return nil, ErrRedactorRequired
	}
	if deps.Approvals == nil || deps.Approvals.Store == nil {
		return nil, ErrApprovalsRequired
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	maxTimeout := deps.MaxTimeout
	if maxTimeout <= 0 {
		maxTimeout = 30 * time.Second
	}
	return &Service{
		Store: deps.Store, Artifacts: deps.Artifacts, Verify: deps.Verify, Redactor: deps.Redactor,
		Evidence: deps.Evidence, Approvals: deps.Approvals, Now: now, Narrator: deps.Narrator, MaxTimeout: maxTimeout,
		Sanitizer:     deps.Sanitizer,
		Exempt:        deps.Exempt,
		PartnerSource: deps.PartnerSource,
	}, nil
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) deps() Deps {
	return Deps{Store: s.Store, Artifacts: s.Artifacts, Verify: s.Verify, Redactor: s.Redactor, Evidence: s.Evidence, Now: s.Now}
}

func (s *Service) effectiveTimeout() time.Duration {
	if s != nil && s.MaxTimeout > 0 {
		return s.MaxTimeout
	}
	return 30 * time.Second
}

// withTimeout bounds one report build/render/narrator/export operation. A
// caller's earlier deadline always wins.
func (s *Service) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, s.effectiveTimeout())
}

type RenderRequest struct {
	EngagementID     string
	RunID            string
	Profile          domain.ReportProfile
	Language         string
	RequireNarrative bool
	Persist          bool
	// IncludePII explicitly disables default PII scrubbing (emails/phones).
	IncludePII bool
}

type PreviewView struct {
	ReportRunID        string   `json:"report_run_id,omitempty"`
	Profile            string   `json:"profile"`
	Language           string   `json:"language"`
	Markdown           string   `json:"markdown"`
	Headings           []string `json:"headings"`
	Blocks             []Block  `json:"blocks"`
	VerifiedFindings   int      `json:"verified_findings"`
	UnverifiedFindings int      `json:"unverified_findings"`
	Summary            string   `json:"summary"`
	InputHash          string   `json:"input_hash"`
	NarrativeStatus    string   `json:"narrative_status"`
}

type RenderResult struct {
	ReportRun        *domain.ReportRun
	Document         *Document
	Rendered         RenderedReport
	Preview          PreviewView
	Summary          string
	NarrativeStatus  string
	NarrativeDropped bool
	RepairAttempts   int
	InputHash        string
	ArtifactIDs      []string
}

type ExportRequest struct {
	ReportRunID     string
	Format          string
	Language        string
	IncludeEvidence bool
	// RedactPII is retained for approval payload/API compatibility; effective
	// behavior is default-on and opt-out via IncludePII.
	RedactPII bool
	// IncludePII explicitly disables default PII scrubbing.
	IncludePII   bool
	ApprovalID   string
	ApprovalHash string
}

type ExportResult struct {
	ReportRun domain.ReportRun
	Export    domain.ReportExport
	Data      []byte
	Manifest  ExportManifest
}

func truncatePreviewMarkdown(md string) string {
	const maxPreviewBytes = 64 * 1024
	if len(md) <= maxPreviewBytes {
		return md
	}
	cut := maxPreviewBytes
	for cut > 0 && !utf8.RuneStart(md[cut]) {
		cut--
	}
	return md[:cut]
}

func (s *Service) buildPreview(doc *Document, rr RenderedReport, lang, narrativeStatus string) PreviewView {
	verified, unverified := 0, 0
	for _, f := range doc.Findings {
		if f.AppendixReason == "" && f.VerificationStatus == "verified" {
			verified++
		} else {
			unverified++
		}
	}
	blocks := rr.Blocks
	if len(blocks) > 1000 {
		blocks = blocks[:1000]
	}
	return PreviewView{
		Profile: string(doc.Profile), Language: lang,
		Markdown: truncatePreviewMarkdown(rr.Markdown),
		Headings: append([]string{}, rr.HeadingOrder...), Blocks: append([]Block{}, blocks...),
		VerifiedFindings: verified, UnverifiedFindings: unverified,
		Summary: rr.Summary, InputHash: doc.InputHash, NarrativeStatus: narrativeStatus,
	}
}

func (s *Service) RenderProfileReport(ctx context.Context, req RenderRequest) (RenderResult, error) {
	if s == nil || s.Store == nil || s.Verify == nil || s.Redactor == nil || s.Artifacts == nil {
		return RenderResult{}, errors.New("report: service is not configured")
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	if err := reportContextError(ctx); err != nil {
		return RenderResult{}, err
	}
	profile := req.Profile
	if profile == "" {
		profile = domain.DefaultReportProfile
	}
	if !profile.Valid() {
		return RenderResult{}, errors.New("report: invalid profile")
	}
	lang := strings.TrimSpace(req.Language)
	if lang == "" {
		lang = "en"
	}
	if lang != "en" && lang != "vi" {
		return RenderResult{}, ErrInvalidLanguage
	}
	if req.RequireNarrative && s.Narrator == nil {
		return RenderResult{}, ErrNarratorUnavailable
	}
	doc, ledger, err := BuildDocument(ctx, s.deps(), BuildDocumentOptions{EngagementID: req.EngagementID, RunID: req.RunID, Profile: profile, IncludePII: req.IncludePII, Exempt: s.Exempt, PartnerSource: s.PartnerSource})
	if err != nil {
		return RenderResult{}, err
	}
	if errs := ValidateDocument(doc, ledger, s.Redactor); len(errs) > 0 {
		return RenderResult{}, fmt.Errorf("%w: document validation failed", ErrReportValidationFailed)
	}
	var narrate NarrativeFunc
	if req.RequireNarrative {
		narrate = s.Narrator
	}
	rr, status, err := RenderWithRepair(ctx, doc, lang, narrate, 2)
	if err != nil {
		return RenderResult{}, err
	}
	if errs := ValidateProfileRendered(rr, doc, ledger, s.Redactor); len(errs) > 0 {
		return RenderResult{}, fmt.Errorf("%w: profile validation failed: %v", ErrReportValidationFailed, errs)
	}
	narrativeStatus := "deterministic_only"
	switch {
	case status.Dropped:
		narrativeStatus = "dropped"
	case status.Included:
		narrativeStatus = "included"
	}
	preview := s.buildPreview(doc, rr, lang, narrativeStatus)
	result := RenderResult{
		Document: doc, Rendered: rr, Preview: preview, Summary: rr.Summary,
		NarrativeStatus: narrativeStatus, NarrativeDropped: status.Dropped,
		RepairAttempts: rr.RepairAttempts, InputHash: doc.InputHash,
	}
	if !req.Persist {
		return result, nil
	}
	docBytes, err := RenderDocumentJSON(doc)
	if err != nil {
		return RenderResult{}, err
	}
	docBytes = []byte(s.sanitize(string(docBytes)))
	if s.Redactor.RedactString(string(docBytes)) != string(docBytes) || hasSecretPattern(string(docBytes)) ||
		(!req.IncludePII && hasPIIPattern(string(docBytes))) {
		return RenderResult{}, ErrRedactionLeak
	}
	now := s.nowUTC()
	art, err := s.Artifacts.Put(ctx, req.RunID, "report_document:"+string(profile), domain.ArtifactGenerated, "application/json", docBytes)
	if err != nil {
		return RenderResult{}, fmt.Errorf("report: store document artifact: %w", err)
	}
	row := &domain.ReportRun{
		ID: uuid.NewString(), EngagementID: req.EngagementID, RunID: req.RunID,
		Profile: profile, Language: domain.ReportLanguage(lang), InputHash: doc.InputHash,
		Status: domain.ReportRunStatusRendered, ArtifactID: art.ID, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreateReportRun(ctx, *row); err != nil {
		return RenderResult{}, err
	}
	verified, unverified := preview.VerifiedFindings, preview.UnverifiedFindings
	s.appendEvent(ctx, req.RunID, "report_rendered", map[string]any{
		"report_run_id": row.ID, "engagement_id": req.EngagementID, "run_id": req.RunID,
		"profile": string(profile), "language": lang, "input_hash": doc.InputHash,
		"verified_findings": verified, "unverified_findings": unverified,
		"narrative_status": narrativeStatus,
	})
	if status.Dropped {
		s.appendEvent(ctx, req.RunID, "report_narrative_dropped", map[string]any{
			"report_run_id": row.ID, "profile": string(profile), "language": lang,
			"attempts": status.Attempts, "reason": status.Reason,
		})
	}
	preview.ReportRunID = row.ID
	result.ReportRun = row
	result.Preview = preview
	result.ArtifactIDs = []string{art.ID}
	return result, nil
}

func (s *Service) PreviewProfileReport(ctx context.Context, req RenderRequest) (RenderResult, error) {
	req.Persist = false
	return s.RenderProfileReport(ctx, req)
}

// FindingsReportHTML builds the engagement's canonical document and renders the
// clean, standalone, printable findings catalogue: a one-line-per-finding
// summary table (severity, endpoint, status, PoC) followed by per-finding
// summary, impact, reproduction, PoC reference and evidence. PoC exploit
// scripts are referenced, never embedded — they stay in the harness. This is the
// operator-facing report surfaced by the UI "Xuất PDF".
//
// It renders from the engagement rollup (BuildEngagementRollup), whose findings
// are already redacted and fail-closed validated, rather than the canonical
// BuildDocument: the rollup carries exactly the summary/impact/evidence the
// report needs, and raw exploited data stays in the harness, not the shareable
// report. runID is accepted for signature symmetry; the rollup is per-engagement.
func (s *Service) FindingsReportHTML(ctx context.Context, engagementID, runID, lang string) ([]byte, error) {
	if s == nil || s.Store == nil || s.Verify == nil || s.Redactor == nil || s.Artifacts == nil {
		return nil, errors.New("report: service is not configured")
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	if err := reportContextError(ctx); err != nil {
		return nil, err
	}
	lang = strings.TrimSpace(lang)
	if lang == "" {
		lang = "vi"
	}
	if lang != "en" && lang != "vi" {
		return nil, ErrInvalidLanguage
	}
	rollup, err := BuildEngagementRollup(ctx, s.deps(), engagementID)
	if err != nil {
		return nil, err
	}
	doc := &Document{EngagementID: rollup.EngagementID, GeneratedAt: rollup.GeneratedAt}
	for _, f := range rollup.VerifiedFindings {
		doc.Findings = append(doc.Findings, rollupFindingToDocFinding(f))
	}
	for _, f := range rollup.UnverifiedFindings {
		doc.Findings = append(doc.Findings, rollupFindingToDocFinding(f))
	}
	// Surface the real captured request/response per finding instead of bare
	// artifact labels, and fill the endpoint from the capture URL.
	for i := range doc.Findings {
		s.enrichFindingEvidence(ctx, &doc.Findings[i])
	}
	html, err := RenderFindingsHTML(doc, lang)
	if err != nil {
		return nil, err
	}
	// Belt-and-suspenders: the rollup is already redacted, so operator-vault
	// secrets must not appear here either.
	if s.Redactor.RedactString(string(html)) != string(html) {
		return nil, ErrRedactionLeak
	}
	return html, nil
}

const (
	maxEvidenceArtifactBytes       = 65536 // read enough that typical captures parse whole and pretty-print
	maxEvidenceArtifactsPerFinding = 6
	maxEvidenceBodyRunes           = 1000 // then trim the body for display (indented runs taller)
)

// endpointPathRe matches a URL path that starts with a slash then a letter, so
// "/rest/user/login" matches but "/403" in "401/403" does not.
var endpointPathRe = regexp.MustCompile(`/[A-Za-z][\w./~%-]*`)

// enrichFindingEvidence replaces artifact-label excerpts with the real captured
// content (HTTP status + body) read from the artifact store, drops provenance
// metadata rows that carry no proof, caps how many captures are shown, and fills
// the finding endpoint from the first capture URL. The case_item narrative and
// invocation/event rows pass through unchanged.
func (s *Service) enrichFindingEvidence(ctx context.Context, f *DocumentFinding) {
	if s.Artifacts == nil || len(f.Evidence) == 0 {
		return
	}
	// The title usually names the vulnerable endpoint; prefer it over incidental
	// recon-fetch URLs found in provenance.
	if len(f.AffectedAssets) == 0 {
		if ep := endpointPathRe.FindString(f.Title); ep != "" {
			f.AffectedAssets = []string{ep}
		}
	}
	out := make([]EvidenceRef, 0, len(f.Evidence))
	shown := 0
	for _, ev := range f.Evidence {
		if ev.Kind != "artifact" || ev.ArtifactID == "" {
			out = append(out, ev)
			continue
		}
		data, art, err := s.Artifacts.Read(ctx, ev.ArtifactID, maxEvidenceArtifactBytes)
		if err != nil || art == nil {
			continue // unreadable: drop the bare label rather than show empty
		}
		if len(f.AffectedAssets) == 0 {
			if ep := endpointFromProvenance(art.Provenance); ep != "" {
				f.AffectedAssets = []string{ep}
			}
		}
		if strings.Contains(art.MediaType, "provenance") {
			continue // metadata (hashes/ids), not proof
		}
		if shown >= maxEvidenceArtifactsPerFinding {
			continue
		}
		ev.Excerpt = formatCapturedContent(data)
		out = append(out, ev)
		shown++
	}
	f.Evidence = out
}

var (
	reCapStatus = regexp.MustCompile(`"status":\s*(\d{3})`)
	reCapCT     = regexp.MustCompile(`"content_type":\s*"([^"]*)"`)
	capBodyUnescape = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\/`, `/`, `\n`, "\n", `\t`, "\t", `\r`, "")
)

// formatCapturedContent renders a stored tool capture as readable proof. Wrapped
// HTTP results ({status,content_type,headers,body,...}) become
// "HTTP <status> <ct>\n<body>", scanned by string so an oversized/truncated
// capture still yields status + body and never dumps the headers blob; anything
// else is shown as-is. Body is trimmed for display.
func formatCapturedContent(data []byte) string {
	s := strings.TrimSpace(string(data))
	if m := reCapStatus.FindStringSubmatch(s); m != nil && strings.HasPrefix(s, `{"status":`) {
		head := "HTTP " + m[1]
		if ct := reCapCT.FindStringSubmatch(s); ct != nil && ct[1] != "" {
			head += " " + ct[1]
		}
		if i := strings.Index(s, `"body":"`); i >= 0 {
			body := s[i+len(`"body":"`):]
			if j := strings.LastIndex(body, `","truncated"`); j >= 0 {
				body = body[:j] // drop the trailing wrapper fields
			}
			body = strings.TrimSpace(capBodyUnescape.Replace(body))
			if body != "" {
				return head + "\n" + truncateRunes(prettyJSON(body), maxEvidenceBodyRunes)
			}
		}
		return head
	}
	return truncateRunes(prettyJSON(s), maxEvidenceBodyRunes)
}

// prettyJSON indents a JSON string with two spaces for a professional, readable
// block; non-JSON (or truncated) input is returned unchanged.
func prettyJSON(s string) string {
	var buf bytes.Buffer
	if json.Indent(&buf, []byte(s), "", "  ") == nil {
		return buf.String()
	}
	return s
}

// endpointFromProvenance pulls the request path (with query) out of a capture
// provenance string such as "http_fetch:http://host:3000/api/Feedbacks".
func endpointFromProvenance(prov string) string {
	i := strings.Index(prov, "http://")
	if i < 0 {
		i = strings.Index(prov, "https://")
	}
	if i < 0 {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(prov[i:]))
	if err != nil || u.Path == "" {
		return ""
	}
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery
	}
	return u.Path
}

// rollupFindingToDocFinding adapts a rollup Finding to the DocumentFinding the
// findings-catalogue renderer consumes. EvidenceRef and POCRef are shared types,
// so they pass through directly.
func rollupFindingToDocFinding(f Finding) DocumentFinding {
	assets := []string{}
	if a := strings.TrimSpace(f.AffectedAsset); a != "" {
		assets = []string{a}
	}
	return DocumentFinding{
		ID:                 f.ID,
		Title:              f.Title,
		Severity:           f.Severity,
		AffectedAssets:     assets,
		Summary:            f.Summary,
		Impact:             f.Impact,
		ReproductionSteps:  f.ReproductionSteps,
		Evidence:           f.Evidence,
		POC:                f.POC,
		VerificationStatus: f.VerificationStatus,
	}
}

func (s *Service) appendEvent(ctx context.Context, runID, kind string, payload map[string]any) {
	if s == nil || s.Store == nil {
		return
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	kind = s.sanitize(kind)
	payloadText := s.sanitize(string(b))
	var rid *string
	if strings.TrimSpace(runID) != "" {
		id := runID
		rid = &id
	}
	_, _ = s.Store.AppendEvent(ctx, domain.Event{
		RunID: rid, Ts: s.nowUTC(), Kind: kind, ActorType: domain.EventActorSystem,
		PayloadJSON: payloadText,
	})
}

func (s *Service) CheckFresh(ctx context.Context, reportRunID string) (bool, error) {
	if s == nil || s.Store == nil {
		return false, ErrStoreRequired
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	if err := reportContextError(ctx); err != nil {
		return false, err
	}
	row, err := s.Store.GetReportRun(ctx, reportRunID)
	if err != nil {
		return false, err
	}
	doc, _, err := BuildDocument(ctx, s.deps(), BuildDocumentOptions{
		EngagementID: row.EngagementID, RunID: row.RunID, Profile: row.Profile,
		Exempt: s.Exempt, PartnerSource: s.PartnerSource,
	})
	if err != nil {
		return false, err
	}
	return doc.InputHash == row.InputHash, nil
}

func (s *Service) loadStoredReport(ctx context.Context, row *domain.ReportRun) (RenderResult, error) {
	if strings.TrimSpace(row.ArtifactID) == "" {
		return RenderResult{}, fmt.Errorf("%w: stored document artifact missing", ErrReportValidationFailed)
	}
	data, _, err := s.Artifacts.Read(ctx, row.ArtifactID, 8<<20)
	if err != nil {
		return RenderResult{}, fmt.Errorf("%w: stored document artifact unreadable", ErrReportValidationFailed)
	}
	if s.Redactor.RedactString(string(data)) != string(data) || hasSecretPattern(string(data)) {
		return RenderResult{}, ErrRedactionLeak
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return RenderResult{}, fmt.Errorf("%w: stored document artifact invalid", ErrReportValidationFailed)
	}
	doc.Profile = row.Profile
	doc.redactor = s.Redactor
	rr, err := RenderProfile(&doc, string(row.Language))
	if err != nil {
		return RenderResult{}, err
	}
	preview := s.buildPreview(&doc, rr, string(row.Language), "deterministic_only")
	preview.ReportRunID = row.ID
	return RenderResult{
		ReportRun: row, Document: &doc, Rendered: rr, Preview: preview, Summary: rr.Summary,
		NarrativeStatus: "deterministic_only", InputHash: row.InputHash, ArtifactIDs: []string{row.ArtifactID},
	}, nil
}

// GetProfileReport loads a persisted report run and its stored canonical
// document artifact without rebuilding or writing anything, returning the
// rendered preview plus freshness status.
func (s *Service) GetProfileReport(ctx context.Context, reportRunID string) (RenderResult, bool, error) {
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Redactor == nil {
		return RenderResult{}, false, errors.New("report: service is not configured")
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	if err := reportContextError(ctx); err != nil {
		return RenderResult{}, false, err
	}
	row, err := s.Store.GetReportRun(ctx, reportRunID)
	if err != nil {
		return RenderResult{}, false, err
	}
	fresh, err := s.CheckFresh(ctx, reportRunID)
	if err != nil {
		return RenderResult{}, false, err
	}
	res, err := s.loadStoredReport(ctx, row)
	if err != nil {
		return RenderResult{}, false, err
	}
	return res, fresh, nil
}

func (s *Service) EnsureFresh(ctx context.Context, reportRunID string) (RenderResult, error) {
	if s == nil || s.Store == nil {
		return RenderResult{}, ErrStoreRequired
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	if err := reportContextError(ctx); err != nil {
		return RenderResult{}, err
	}
	row, err := s.Store.GetReportRun(ctx, reportRunID)
	if err != nil {
		return RenderResult{}, err
	}
	fresh, err := s.CheckFresh(ctx, reportRunID)
	if err != nil {
		return RenderResult{}, err
	}
	if !fresh {
		return s.RenderProfileReport(ctx, RenderRequest{
			EngagementID: row.EngagementID, RunID: row.RunID, Profile: row.Profile,
			Language: string(row.Language), RequireNarrative: false, Persist: true,
		})
	}
	return s.loadStoredReport(ctx, row)
}

func (s *Service) RequestExportApproval(ctx context.Context, req ExportApprovalRequest) (*domain.Approval, error) {
	if s == nil || s.Store == nil || s.Redactor == nil || s.Approvals == nil {
		return nil, errors.New("report: service is not configured")
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	if err := reportContextError(ctx); err != nil {
		return nil, err
	}
	row, err := s.Store.GetReportRun(ctx, req.ReportRunID)
	if err != nil {
		return nil, err
	}
	format := strings.TrimSpace(req.Format)
	if !domain.ReportFormat(format).Valid() {
		return nil, ErrInvalidExportFormat
	}
	lang := strings.TrimSpace(req.Language)
	if lang == "" {
		lang = string(row.Language)
	}
	if lang != "en" && lang != "vi" {
		return nil, ErrInvalidLanguage
	}
	payload := ExportApprovalPayload{
		Kind: string(domain.ApprovalKindReportExport), ReportRunID: row.ID,
		EngagementID: row.EngagementID, RunID: row.RunID, Profile: string(row.Profile),
		Language: lang, InputHash: row.InputHash, Format: format,
		IncludeEvidence: req.IncludeEvidence, RedactPII: effectiveRedactPII(req.IncludePII),
	}
	hash, err := ExportApprovalHash(payload)
	if err != nil {
		return nil, err
	}
	proposed, err := policy.CanonicalApprovalJSON(payload)
	if err != nil {
		return nil, err
	}
	now := s.nowUTC()
	desc := sanitizeInline(s.Redactor.RedactString("Report export: "+row.ID+" "+format), 120)
	return s.Approvals.Request(ctx, approval.RequestInput{
		EngagementID: row.EngagementID, ApprovalKind: domain.ApprovalKindReportExport,
		RunID: row.RunID, Description: desc, Risk: "medium",
		ProposedActionJSON: string(proposed), InvocationHash: hash,
		RequestedAt: now, ExpiresAt: now.Add(15 * time.Minute),
	})
}

func (s *Service) ExportReport(ctx context.Context, req ExportRequest) (ExportResult, error) {
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Verify == nil || s.Redactor == nil || s.Approvals == nil {
		return ExportResult{}, errors.New("report: service is not configured")
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	if err := reportContextError(ctx); err != nil {
		return ExportResult{}, err
	}
	redactPII := effectiveRedactPII(req.IncludePII)
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	if approvalID == "" || approvalHash == "" {
		return ExportResult{}, ErrApprovalRequired
	}
	row, err := s.Store.GetReportRun(ctx, req.ReportRunID)
	if err != nil {
		return ExportResult{}, err
	}
	format := strings.TrimSpace(req.Format)
	if !domain.ReportFormat(format).Valid() {
		return ExportResult{}, ErrInvalidExportFormat
	}
	lang := strings.TrimSpace(req.Language)
	if lang == "" {
		lang = string(row.Language)
	}
	if lang != "en" && lang != "vi" {
		return ExportResult{}, ErrInvalidLanguage
	}
	exempt := exportExemptForProfile(row.Profile, s.Exempt)
	payload := ExportApprovalPayload{
		Kind: string(domain.ApprovalKindReportExport), ReportRunID: row.ID,
		EngagementID: row.EngagementID, RunID: row.RunID, Profile: string(row.Profile),
		Language: lang, InputHash: row.InputHash, Format: format,
		IncludeEvidence: req.IncludeEvidence, RedactPII: effectiveRedactPII(req.IncludePII),
	}
	expectedHash, err := ExportApprovalHash(payload)
	if err != nil {
		return ExportResult{}, err
	}
	if subtle.ConstantTimeCompare([]byte(approvalHash), []byte(expectedHash)) != 1 {
		return ExportResult{}, ErrApprovalHashMismatch
	}
	appr, err := s.Store.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ExportResult{}, ErrApprovalInvalid
		}
		return ExportResult{}, err
	}
	if appr.ApprovalKind != domain.ApprovalKindReportExport {
		return ExportResult{}, ErrApprovalInvalid
	}
	switch appr.Status {
	case domain.ApprovalApproved:
	case domain.ApprovalExpired:
		return ExportResult{}, ErrApprovalExpired
	default:
		return ExportResult{}, ErrApprovalInvalid
	}
	now := s.nowUTC()
	if !appr.ExpiresAt.IsZero() && !appr.ExpiresAt.After(now) {
		return ExportResult{}, ErrApprovalExpired
	}
	if appr.InvocationHash == "" || subtle.ConstantTimeCompare([]byte(appr.InvocationHash), []byte(expectedHash)) != 1 {
		return ExportResult{}, ErrApprovalHashMismatch
	}
	// Build fresh document and enforce stale check before consuming approval.
	doc, ledger, err := BuildDocument(ctx, s.deps(), BuildDocumentOptions{
		EngagementID: row.EngagementID, RunID: row.RunID, Profile: row.Profile, IncludePII: req.IncludePII,
		Exempt: exempt, PartnerSource: s.PartnerSource,
	})
	if err != nil {
		return ExportResult{}, err
	}
	if doc.InputHash != row.InputHash {
		// The persisted report was rendered with the default PII scrub.
		// An operator who explicitly approved redact_pii=false may export a
		// PII-inclusive rendering of the same fresh source; freshness is
		// still verified against the redacted canonical document hash.
		if req.IncludePII {
			canonicalDoc, _, cerr := BuildDocument(ctx, s.deps(), BuildDocumentOptions{
				EngagementID: row.EngagementID, RunID: row.RunID, Profile: row.Profile,
				Exempt: exempt, PartnerSource: s.PartnerSource,
			})
			if cerr != nil {
				return ExportResult{}, cerr
			}
			if canonicalDoc.InputHash != row.InputHash {
				return ExportResult{}, ErrReportStale
			}
		} else {
			return ExportResult{}, ErrReportStale
		}
	}
	if errs := ValidateDocument(doc, ledger, s.Redactor); len(errs) > 0 {
		return ExportResult{}, fmt.Errorf("%w: document validation failed", ErrReportValidationFailed)
	}
	var data []byte
	var manifest ExportManifest
	switch format {
	case "zip":
		data, manifest, err = ExportProfileZIP(ctx, s.deps(), ProfileExportOptions{
			EngagementID: row.EngagementID, RunID: row.RunID, Profile: row.Profile,
			Language: lang, IncludeEvidence: req.IncludeEvidence, RedactPII: redactPII,
			IncludePII: req.IncludePII, Now: s.Now, Exempt: exempt, PartnerSource: s.PartnerSource,
		})
		if err != nil {
			return ExportResult{}, err
		}
	case "md":
		rr, rerr := RenderProfile(doc, lang)
		if rerr != nil {
			return ExportResult{}, rerr
		}
		if errs := ValidateProfileRendered(rr, doc, ledger, s.Redactor); len(errs) > 0 {
			return ExportResult{}, fmt.Errorf("%w: profile validation failed", ErrReportValidationFailed)
		}
		md, merr := RenderProfileMarkdown(doc, lang)
		if merr != nil {
			return ExportResult{}, merr
		}
		data, err = scrubExportOutputExempt([]byte(md), s.Redactor, redactPII, exempt)
		if err != nil {
			return ExportResult{}, err
		}
		manifest = singleFileManifest(doc, lang, "report.md", ExportKindReport, data)
	case "html":
		rr, rerr := RenderProfile(doc, lang)
		if rerr != nil {
			return ExportResult{}, rerr
		}
		if errs := ValidateProfileRendered(rr, doc, ledger, s.Redactor); len(errs) > 0 {
			return ExportResult{}, fmt.Errorf("%w: profile validation failed", ErrReportValidationFailed)
		}
		html, herr := RenderHTML(doc, rr)
		if herr != nil {
			return ExportResult{}, herr
		}
		data, err = scrubExportOutputExempt(html, s.Redactor, redactPII, exempt)
		if err != nil {
			return ExportResult{}, err
		}
		if err := validateStandaloneHTMLSafety(data); err != nil {
			return ExportResult{}, fmt.Errorf("%w: standalone html validation failed", ErrReportValidationFailed)
		}
		manifest = singleFileManifest(doc, lang, "report.html", ExportKindHTML, data)
	case "json":
		raw, jerr := RenderDocumentJSON(doc)
		if jerr != nil {
			return ExportResult{}, jerr
		}
		data, err = scrubExportOutputExempt(raw, s.Redactor, redactPII, exempt)
		if err != nil || !json.Valid(data) {
			return ExportResult{}, ErrReportValidationFailed
		}
		manifest = singleFileManifest(doc, lang, "report.json", ExportKindModel, data)
	default:
		return ExportResult{}, ErrInvalidExportFormat
	}
	if s.Sanitizer != nil && format != "zip" {
		data = []byte(s.sanitize(string(data)))
	}
	if format == "zip" {
		if err := validateExportZipWithExempt(data, manifest, s.Redactor, redactPII, exempt); err != nil {
			return ExportResult{}, err
		}
	} else {
		entryName := "report." + format
		if format == "md" {
			entryName = "report.md"
		}
		if err := validateExportEntryExempt(entryName, data, s.Redactor, redactPII, exempt); err != nil {
			return ExportResult{}, ErrRedactionLeak
		}
	}
	// Atomic single-use approval consume; no export row/artifact on failure.
	ref := "report_export:" + row.ID + ":" + format + ":" + lang
	if _, err := s.Approvals.Consume(ctx, approvalID, approvalHash, "operator", ref); err != nil {
		switch {
		case errors.Is(err, store.ErrApprovalConsumed), errors.Is(err, approval.ErrApprovalConsumed):
			return ExportResult{}, ErrApprovalConsumed
		case errors.Is(err, store.ErrApprovalExpired), errors.Is(err, approval.ErrApprovalExpired):
			return ExportResult{}, ErrApprovalExpired
		case errors.Is(err, store.ErrApprovalHashMismatch), errors.Is(err, approval.ErrApprovalHashMismatch):
			return ExportResult{}, ErrApprovalHashMismatch
		case errors.Is(err, store.ErrApprovalInvalid), errors.Is(err, approval.ErrApprovalInvalid):
			return ExportResult{}, ErrApprovalInvalid
		default:
			return ExportResult{}, err
		}
	}
	mediaType := "application/octet-stream"
	switch format {
	case "zip":
		mediaType = "application/zip"
	case "md":
		mediaType = "text/markdown"
	case "html":
		mediaType = "text/html"
	case "json":
		mediaType = "application/json"
	}
	now = s.nowUTC()
	art, err := s.Artifacts.Put(ctx, row.RunID, "report_export:"+row.ID+":"+format+":"+lang, domain.ArtifactGenerated, mediaType, data)
	if err != nil {
		return ExportResult{}, fmt.Errorf("report: store export artifact: %w", err)
	}
	exportRow := domain.ReportExport{
		ID: uuid.NewString(), ReportRunID: row.ID, Format: domain.ReportFormat(format),
		ArtifactID: art.ID, SHA256: art.SHA256, SizeBytes: int64(len(data)), CreatedAt: now,
	}
	if err := s.Store.CreateReportExport(ctx, exportRow); err != nil {
		return ExportResult{}, err
	}
	s.appendEvent(ctx, row.RunID, "report_exported", map[string]any{
		"report_run_id": row.ID, "export_id": exportRow.ID, "format": format,
		"language": lang, "size_bytes": len(data), "skipped_count": len(manifest.Skipped),
	})
	return ExportResult{ReportRun: *row, Export: exportRow, Data: data, Manifest: manifest}, nil
}

func singleFileManifest(doc *Document, lang, path, kind string, data []byte) ExportManifest {
	sum := sha256HexBytes(data)
	return ExportManifest{
		SchemaVersion: exportProfileSchemaVersion, GeneratedAt: doc.GeneratedAt,
		Kind: "profile_report", RunID: doc.RunID, EngagementID: doc.EngagementID,
		Profile: string(doc.Profile), InputHash: doc.InputHash, Language: lang,
		Files:   []ExportFile{{Path: path, SHA256: sum, Size: int64(len(data)), Kind: kind, Trust: ExportTrustGenerated, Provenance: ExportProvenanceBuild}},
		Skipped: []ExportSkipped{},
	}
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
