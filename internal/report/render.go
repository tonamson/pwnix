package report

import (
	"fmt"
	"strings"
	"time"
)

type labels struct {
	reportTitle       string
	runID             string
	engagementID      string
	status            string
	goal              string
	generatedAt       string
	engagementName    string
	client            string
	contractRef       string
	authorizedBy      string
	validFrom         string
	validTo           string
	scopeRules        string
	policySummary     string
	approvalMode      string
	passiveSources    string
	allowedPacks      string
	maxRate           string
	autoResearch      string
	cveWatch          string
	budget            string
	policyMissing     string
	notSet            string
	none              string
	verifiedFindings  string
	unverifiedFinding string
	rejectedFindings  string
	verifiedCount     string
	unverifiedCount   string
	rejectedCount     string
	actionsCount      string
	persistenceLabel  string
	executiveSummary  string
	scopeHeading      string
	reconHeading      string
	findingsHeading   string
	exploitHeading    string
	persistenceHead   string
	impactHeading     string
	graphHeading      string
	appendixHeading   string
	severity          string
	affectedAsset     string
	confidence        string
	provenance        string
	summary           string
	reproSteps        string
	evidence          string
	cveRefs           string
	techniques        string
	poc               string
	verification      string
	caseItemID        string
	artifactID        string
	invocationID      string
	pocID             string
	citationID        string
	eventSeq          string
	timestamp         string
	kind              string
	actor             string
	nodeID            string
	tool              string
	invocation        string
	statusCol         string
	summaryCol        string
	artifacts         string
	cleanup           string
	detectionGuidance string
	noVerified        string
	noExploits        string
	noImpact          string
	noRecon           string
	unverifiedTitle   string
	rejectedTitle     string
	artifactsTitle    string
	pocsTitle         string
	referencesTitle   string
	warningsTitle     string
	appendixOnlyNote  string
	notPerformedNote  string
	notPerformed      string
	noActions         string
	nonePOCs          string
	noneRefs          string
	noneArtifacts     string
	replayNote        string
	reconCVE          string
	reconVerifiedYes  string
	reconVerifiedNo   string
	reconCandidate    string
	source            string
	asset             string
	product           string
	version           string
	impact            string
	remediation       string
	detection         string
	snapshotSeq       string
	nodesCount        string
	edgesCount        string
	engagementRollup  string
	runsTitle         string
	runCol            string
	goalCol           string
	persistCol        string
	verifiedCol       string
	unverifiedCol     string
	rejectedCol       string
	actionsCol        string
	recordedActions   string
}

func labelsFor(lang string) labels {
	if lang == "vi" {
		return labels{
			reportTitle:       "Báo cáo RT Research",
			runID:             "Mã run",
			engagementID:      "Mã engagement",
			status:            "Trạng thái",
			goal:              "Mục tiêu",
			generatedAt:       "Thời điểm tạo",
			engagementName:    "Tên engagement",
			client:            "Khách hàng",
			contractRef:       "Mã hợp đồng",
			authorizedBy:      "Người ủy quyền",
			validFrom:         "Hiệu lực từ",
			validTo:           "Hiệu lực đến",
			scopeRules:        "Quy tắc phạm vi",
			policySummary:     "Tóm tắt chính sách",
			approvalMode:      "Chế độ phê duyệt",
			passiveSources:    "Nguồn thụ động",
			allowedPacks:      "Pack/công cụ được phép",
			maxRate:           "Giới hạn request/phút tối đa",
			autoResearch:      "Tự động research web",
			cveWatch:          "Theo dõi CVE",
			budget:            "Ngân sách token mặc định",
			policyMissing:     "Không có bản chụp chính sách.",
			notSet:            "không đặt",
			none:              "Không có.",
			verifiedFindings:  "Phát hiện đã xác minh",
			unverifiedFinding: "Phát hiện chưa xác minh",
			rejectedFindings:  "Phát hiện bị từ chối",
			verifiedCount:     "Phát hiện đã xác minh",
			unverifiedCount:   "Phát hiện chưa xác minh (chỉ phụ lục)",
			rejectedCount:     "Phát hiện bị từ chối (chỉ phụ lục)",
			actionsCount:      "Hành động công cụ đã ghi",
			persistenceLabel:  "Duy trì & ẩn tránh",
			executiveSummary:  "Tóm tắt điều hành",
			scopeHeading:      "Phạm vi & Ủy quyền",
			reconHeading:      "Trinh sát & Bề mặt tấn công",
			findingsHeading:   "Phát hiện",
			exploitHeading:    "Kết quả khai thác",
			persistenceHead:   "Dòng thời gian Duy trì & Ẩn tránh",
			impactHeading:     "Tác động, Khắc phục & Phát hiện",
			graphHeading:      "Ảnh chụp Đồ thị Tấn công",
			appendixHeading:   "Phụ lục",
			severity:          "Mức độ",
			affectedAsset:     "Tài sản bị ảnh hưởng",
			confidence:        "Độ tin cậy",
			provenance:        "Nguồn gốc",
			summary:           "Tóm tắt",
			reproSteps:        "Các bước tái hiện",
			evidence:          "Bằng chứng",
			cveRefs:           "Tham chiếu CVE",
			techniques:        "Kỹ thuật ATT&CK",
			poc:               "PoC",
			verification:      "Trạng thái xác minh",
			caseItemID:        "Mã case item",
			artifactID:        "Mã artifact",
			invocationID:      "Mã invocation",
			pocID:             "Mã PoC",
			citationID:        "Mã trích dẫn",
			eventSeq:          "Seq sự kiện",
			timestamp:         "Thời điểm",
			kind:              "Loại",
			actor:             "Tác nhân",
			nodeID:            "Mã node",
			tool:              "Công cụ",
			invocation:        "Invocation",
			statusCol:         "Trạng thái",
			summaryCol:        "Tóm tắt",
			artifacts:         "Artifact",
			cleanup:           "Dọn dẹp/rollback",
			detectionGuidance: "Hướng dẫn phát hiện",
			noVerified:        "Không có phát hiện đã xác minh.",
			noExploits:        "Không có lần thực thi công cụ nào được ghi.",
			noImpact:          "Không có dữ liệu tác động/khắc phục đã xác minh.",
			noRecon:           "Không có dữ liệu trinh sát được ghi.",
			unverifiedTitle:   "Phát hiện chưa xác minh",
			rejectedTitle:     "Phát hiện bị từ chối",
			artifactsTitle:    "Artifact bằng chứng",
			pocsTitle:         "Tham chiếu Proof-of-Concept",
			referencesTitle:   "Tài liệu tham khảo & trích dẫn",
			warningsTitle:     "Cảnh báo",
			appendixOnlyNote:  "Chỉ trong phụ lục — chưa xác minh, không nằm trong mục Phát hiện.",
			notPerformedNote:  "Không có hành động duy trì hoặc ẩn tránh nào được ghi nhận trong sự kiện/hồ sơ đã lưu.",
			notPerformed:      "not performed",
			noActions:         "Không có hành động duy trì/ẩn tránh nào trong sự kiện hoặc case item đã lưu.",
			nonePOCs:          "Không có tham chiếu PoC.",
			noneRefs:          "Không có tài liệu tham khảo.",
			noneArtifacts:     "Không có artifact bằng chứng.",
			replayNote:        "Nội dung PoC không bao giờ được thực thi khi tạo báo cáo; chỉ chạy lại qua poc_runner kèm phê duyệt.",
			reconCVE:          "ứng viên CVE",
			reconVerifiedYes:  "đã xác minh: có",
			reconVerifiedNo:   "đã xác minh: không",
			reconCandidate:    "ứng viên (chưa xác minh)",
			source:            "nguồn",
			asset:             "tài sản",
			product:           "sản phẩm",
			version:           "phiên bản",
			impact:            "Tác động",
			remediation:       "Khắc phục",
			detection:         "Hướng dẫn phát hiện",
			snapshotSeq:       "Seq snapshot",
			nodesCount:        "Số node",
			edgesCount:        "Số cạnh",
			engagementRollup:  "Tổng hợp engagement",
			runsTitle:         "Các run",
			runCol:            "Mã run",
			goalCol:           "Mục tiêu",
			persistCol:        "Duy trì/ẩn tránh",
			verifiedCol:       "Đã xác minh",
			unverifiedCol:     "Chưa xác minh",
			rejectedCol:       "Bị từ chối",
			actionsCol:        "Hành động",
			recordedActions:   "Hành động đã ghi",
		}
	}
	return labels{
		reportTitle:       "RT Research Report",
		runID:             "Run ID",
		engagementID:      "Engagement ID",
		status:            "Status",
		goal:              "Goal",
		generatedAt:       "Generated At",
		engagementName:    "Engagement Name",
		client:            "Client",
		contractRef:       "Contract Ref",
		authorizedBy:      "Authorized By",
		validFrom:         "Valid From",
		validTo:           "Valid To",
		scopeRules:        "Scope Rules",
		policySummary:     "Policy Summary",
		approvalMode:      "Approval Mode",
		passiveSources:    "Passive Sources",
		allowedPacks:      "Allowed Packs/Tools",
		maxRate:           "Max Requests/Min",
		autoResearch:      "Auto Web Research",
		cveWatch:          "CVE Watch",
		budget:            "Default Budget Tokens",
		policyMissing:     "No policy snapshot recorded.",
		notSet:            "not set",
		none:              "None.",
		verifiedFindings:  "Verified Findings",
		unverifiedFinding: "Unverified Findings",
		rejectedFindings:  "Rejected Findings",
		verifiedCount:     "Verified findings",
		unverifiedCount:   "Unverified findings (appendix only)",
		rejectedCount:     "Rejected findings (appendix only)",
		actionsCount:      "Recorded tool actions",
		persistenceLabel:  "Persistence & evasion",
		executiveSummary:  "Executive Summary",
		scopeHeading:      "Scope & Authorization",
		reconHeading:      "Recon & Attack Surface",
		findingsHeading:   "Findings",
		exploitHeading:    "Exploitation Results",
		persistenceHead:   "Persistence & Evasion Timeline",
		impactHeading:     "Impact, Remediation & Detection",
		graphHeading:      "Attack Graph Snapshot",
		appendixHeading:   "Appendix",
		severity:          "Severity",
		affectedAsset:     "Affected Asset",
		confidence:        "Confidence",
		provenance:        "Provenance",
		summary:           "Summary",
		reproSteps:        "Reproduction Steps",
		evidence:          "Evidence",
		cveRefs:           "CVE References",
		techniques:        "ATT&CK Techniques",
		poc:               "PoC",
		verification:      "Verification",
		caseItemID:        "Case Item ID",
		artifactID:        "Artifact ID",
		invocationID:      "Invocation ID",
		pocID:             "PoC ID",
		citationID:        "Citation ID",
		eventSeq:          "Event Seq",
		timestamp:         "Timestamp",
		kind:              "Kind",
		actor:             "Actor",
		nodeID:            "Node ID",
		tool:              "Tool",
		invocation:        "Invocation",
		statusCol:         "Status",
		summaryCol:        "Summary",
		artifacts:         "Artifacts",
		cleanup:           "Cleanup/Rollback",
		detectionGuidance: "Detection Guidance",
		noVerified:        "No verified findings.",
		noExploits:        "No tool executions recorded.",
		noImpact:          "No verified impact or remediation data.",
		noRecon:           "No recon data recorded.",
		unverifiedTitle:   "Unverified Findings",
		rejectedTitle:     "Rejected Findings",
		artifactsTitle:    "Evidence Artifacts",
		pocsTitle:         "Proof-of-Concept References",
		referencesTitle:   "References & Citations",
		warningsTitle:     "Warnings",
		appendixOnlyNote:  "Appendix only — not verified; excluded from Findings.",
		notPerformedNote:  "No persistence or evasion action is evidenced in the stored events or case items.",
		notPerformed:      "not performed",
		noActions:         "No persistence or evasion actions are evidenced in stored events or case items.",
		nonePOCs:          "No PoC references.",
		noneRefs:          "No references.",
		noneArtifacts:     "No evidence artifacts.",
		replayNote:        "PoC content is never executed during report generation; replay only through poc_runner with approval.",
		reconCVE:          "CVE candidate",
		reconVerifiedYes:  "verified: yes",
		reconVerifiedNo:   "verified: no",
		reconCandidate:    "candidate (unverified)",
		source:            "source",
		asset:             "asset",
		product:           "product",
		version:           "version",
		impact:            "Impact",
		remediation:       "Remediation",
		detection:         "Detection Guidance",
		snapshotSeq:       "Snapshot sequence",
		nodesCount:        "Nodes",
		edgesCount:        "Edges",
		engagementRollup:  "Engagement rollup",
		runsTitle:         "Runs",
		runCol:            "Run ID",
		goalCol:           "Goal",
		persistCol:        "Persistence/evasion",
		verifiedCol:       "Verified",
		unverifiedCol:     "Unverified",
		rejectedCol:       "Rejected",
		actionsCol:        "Actions",
		recordedActions:   "Recorded actions",
	}
}

// SectionHeadings returns the nine mandatory report section headings for the
// requested language ("en" or "vi"), without the leading "## ".
func SectionHeadings(lang string) []string {
	lang = strings.ToLower(strings.TrimSpace(lang))
	var h []string
	if lang == "vi" {
		h = []string{
			"Tóm tắt điều hành",
			"Phạm vi & Ủy quyền",
			"Trinh sát & Bề mặt tấn công",
			"Phát hiện",
			"Kết quả khai thác",
			"Dòng thời gian Duy trì & Ẩn tránh",
			"Tác động, Khắc phục & Phát hiện",
			"Ảnh chụp Đồ thị Tấn công",
			"Phụ lục",
		}
	} else if lang == "en" {
		h = []string{
			"Executive Summary",
			"Scope & Authorization",
			"Recon & Attack Surface",
			"Findings",
			"Exploitation Results",
			"Persistence & Evasion Timeline",
			"Impact, Remediation & Detection",
			"Attack Graph Snapshot",
			"Appendix",
		}
	}
	return h
}

func normalizeLang(lang string) (string, error) {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if lang != "en" && lang != "vi" {
		return "", fmt.Errorf("report: unsupported language %q (want en|vi)", lang)
	}
	return lang, nil
}

// neutralizeProseAutolinks breaks bare http(s):// and www. URLs inside
// escaped prose with a Markdown backslash escape so prose can never turn into
// an autolink while remaining readable text. It is applied only to untrusted
// prose output, never to generated link targets.
func neutralizeProseAutolinks(s string) string {
	lower := strings.ToLower(s)
	var b strings.Builder
	for i := 0; i < len(s); {
		switch {
		case i+7 <= len(s) && lower[i:i+7] == "http://":
			b.WriteString(s[i : i+4])
			b.WriteByte('\\')
			b.WriteString(s[i+4 : i+7])
			i += 7
		case i+8 <= len(s) && lower[i:i+8] == "https://":
			b.WriteString(s[i : i+5])
			b.WriteByte('\\')
			b.WriteString(s[i+5 : i+8])
			i += 8
		case i+4 <= len(s) && lower[i:i+4] == "www.":
			b.WriteString(s[i : i+3])
			b.WriteByte('\\')
			b.WriteString(s[i+3 : i+4])
			i += 4
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

func mdText(s string) string {
	s = sanitizeInline(s, MaxSummaryRunes)
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\\', '`', '*', '_', '[', ']', '|', '(', ')':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return neutralizeProseAutolinks(b.String())
}

func mdLong(s string, max int) string {
	s = sanitizeInline(s, max)
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\\', '`', '*', '_', '[', ']', '|', '(', ')':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return neutralizeProseAutolinks(b.String())
}

func mdCode(s string) string {
	s = sanitizeInline(s, 200)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '`' || r == '|' || r == '<' || r == '>' || r == '&' || r == '\n' || r == '\r':
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	return "`" + b.String() + "`"
}

func mdLinkTarget(raw string) (string, bool) {
	u, ok := safeHTTPURL(raw)
	if !ok {
		return "", false
	}
	repl := strings.NewReplacer("(", "%28", ")", "%29", "\\", "%5C", "<", "%3C", ">", "%3E", "\"", "%22", "'", "%27", "`", "%60")
	return repl.Replace(u), true
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format(time.RFC3339)
}

func joinCode(ids []string) string {
	if len(ids) == 0 {
		return "—"
	}
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, mdCode(id))
	}
	return strings.Join(parts, ", ")
}

type renderDoc struct {
	lang         string
	l            labels
	isRollup     bool
	generatedAt  time.Time
	runID        string
	engagementID string
	goal         string
	status       string
	runs         []RollupRunRef
	scope        ScopeSection
	recon        []ReconItem
	verified     []Finding
	unverified   []Finding
	rejected     []Finding
	exploits     []ActionRecord
	persistence  []ActionRecord
	notPerformed bool
	impact       []Finding
	graph        GraphSection
	appendix     AppendixSection
	narrative    string
	warnings     []string
}

func docFromModel(m *Model, lang string) *renderDoc {
	return &renderDoc{
		lang:         lang,
		l:            labelsFor(lang),
		generatedAt:  m.GeneratedAt,
		runID:        m.RunID,
		engagementID: m.EngagementID,
		goal:         m.Goal,
		status:       m.Status,
		scope:        m.Scope,
		recon:        m.Recon,
		verified:     m.VerifiedFindings,
		unverified:   m.UnverifiedFindings,
		rejected:     m.RejectedFindings,
		exploits:     m.Exploits,
		persistence:  m.PersistenceTimeline,
		notPerformed: m.PersistenceNotPerformed,
		impact:       m.ImpactRemediation,
		graph:        m.Graph,
		appendix:     m.Appendix,
		narrative:    m.Narrative,
		warnings:     m.Warnings,
	}
}

// RenderMarkdown renders the structured run report as deterministic Markdown
// for the requested language ("en" or "vi"). All untrusted text is escaped;
// verified findings appear only in main Findings and unverified/rejected
// findings only in the Appendix.
func RenderMarkdown(m *Model, lang string) (string, error) {
	if m == nil {
		return "", fmt.Errorf("report: model is nil")
	}
	lang, err := normalizeLang(lang)
	if err != nil {
		return "", err
	}
	return renderDocMarkdown(docFromModel(m, lang))
}

// RenderRollupMarkdown renders an engagement rollup with the same nine
// mandatory sections and language support.
func RenderRollupMarkdown(r *EngagementRollup, lang string) (string, error) {
	if r == nil {
		return "", fmt.Errorf("report: rollup is nil")
	}
	lang, err := normalizeLang(lang)
	if err != nil {
		return "", err
	}
	l := labelsFor(lang)
	doc := &renderDoc{
		lang:         lang,
		l:            l,
		isRollup:     true,
		generatedAt:  r.GeneratedAt,
		engagementID: r.EngagementID,
		goal:         l.engagementRollup,
		status:       "rollup",
		runs:         r.Runs,
		scope:        r.Scope,
		verified:     r.VerifiedFindings,
		unverified:   r.UnverifiedFindings,
		rejected:     r.RejectedFindings,
		exploits:     r.Exploits,
		persistence:  r.PersistenceTimeline,
		notPerformed: r.PersistenceNotPerformed,
		impact:       r.ImpactRemediation,
		graph:        r.Graph,
		appendix:     r.Appendix,
		warnings:     r.Warnings,
	}
	return renderDocMarkdown(doc)
}

func renderDocMarkdown(d *renderDoc) (string, error) {
	l := d.l
	headings := SectionHeadings(d.lang)
	var b strings.Builder
	write := func(s string) { b.WriteString(s) }

	write("# " + l.reportTitle + "\n\n")
	write("- " + l.engagementID + ": " + mdCode(d.engagementID) + "\n")
	if !d.isRollup {
		write("- " + l.runID + ": " + mdCode(d.runID) + "\n")
		write("- " + l.status + ": " + mdText(d.status) + "\n")
	} else {
		write("- " + l.status + ": " + mdText(d.status) + "\n")
	}
	write("- " + l.goal + ": " + mdLong(d.goal, MaxSummaryRunes) + "\n")
	write("- " + l.generatedAt + ": " + formatTS(d.generatedAt) + "\n\n")

	// 1. Executive Summary
	write("## " + headings[0] + "\n\n")
	if d.isRollup {
		write(fmt.Sprintf("- %s: %d\n", l.runsTitle, len(d.runs)))
	} else {
		write(fmt.Sprintf("- %s: %s\n", l.status, mdText(d.status)))
	}
	write(fmt.Sprintf("- %s: %d\n", l.verifiedCount, len(d.verified)))
	write(fmt.Sprintf("- %s: %d\n", l.unverifiedCount, len(d.unverified)))
	write(fmt.Sprintf("- %s: %d\n", l.rejectedCount, len(d.rejected)))
	write(fmt.Sprintf("- %s: %d\n", l.actionsCount, len(d.exploits)))
	if d.notPerformed {
		write(fmt.Sprintf("- %s: not performed\n", l.persistenceLabel))
	} else {
		write(fmt.Sprintf("- %s: %d\n", l.persistenceLabel, len(d.persistence)))
	}
	write("\n")
	if strings.TrimSpace(d.narrative) != "" {
		for _, line := range strings.Split(sanitizeMultiline(d.narrative, MaxNarrativeRunes), "\n") {
			write("> " + mdLong(line, MaxNarrativeRunes) + "\n")
		}
		write("\n")
	}
	if d.isRollup && len(d.runs) > 0 {
		write("### " + l.runsTitle + "\n\n")
		write("| " + l.runCol + " | " + l.goalCol + " | " + l.statusCol + " | " + l.verifiedCol + " | " + l.unverifiedCol + " | " + l.rejectedCol + " | " + l.actionsCol + " | " + l.persistCol + " |\n")
		write("|---|---|---|---|---|---|---|---|\n")
		for _, r := range d.runs {
			write("| " + mdCode(r.RunID) + " | " + mdText(r.Goal) + " | " + mdText(r.Status) + " | " +
				fmt.Sprintf("%d | %d | %d | %d | %d |\n", r.VerifiedFindings, r.UnverifiedFindings, r.RejectedFindings, r.Exploits, r.PersistenceEvents))
		}
		write("\n")
	}

	// 2. Scope & Authorization
	write("## " + headings[1] + "\n\n")
	write("- " + l.engagementName + ": " + mdText(d.scope.EngagementName) + "\n")
	write("- " + l.client + ": " + mdText(d.scope.Client) + "\n")
	write("- " + l.contractRef + ": " + mdText(d.scope.ContractRef) + "\n")
	write("- " + l.authorizedBy + ": " + mdText(d.scope.AuthorizedBy) + "\n")
	write("- " + l.validFrom + ": " + formatTS(d.scope.ValidFrom) + "\n")
	write("- " + l.validTo + ": " + formatTS(d.scope.ValidTo) + "\n\n")
	write("### " + l.scopeRules + "\n\n")
	if len(d.scope.ScopeRules) == 0 {
		write(l.none + "\n\n")
	} else {
		for _, r := range d.scope.ScopeRules {
			line := "- " + mdText(string(r.Type)) + ": " + mdText(r.Value)
			if r.Ports != "" {
				line += " (ports: " + mdText(r.Ports) + ")"
			}
			if r.Note != "" {
				line += " — " + mdText(r.Note)
			}
			write(line + "\n")
		}
		write("\n")
	}
	write("### " + l.policySummary + "\n\n")
	ps := d.scope.PolicySummary
	if !ps.Present {
		write(l.policyMissing + "\n\n")
	} else {
		write("- " + l.approvalMode + ": " + mdText(ps.ApprovalMode) + "\n")
		write("- " + l.passiveSources + ": " + mdText(strings.Join(ps.PassiveSourcesEnabled, ", ")) + "\n")
		write("- " + l.allowedPacks + ": " + mdText(strings.Join(ps.AllowedPacksTools, ", ")) + "\n")
		write(fmt.Sprintf("- %s: %d\n", l.maxRate, ps.MaxRatePerMin))
		write(fmt.Sprintf("- %s: %t\n", l.autoResearch, ps.AutoWebResearch))
		write(fmt.Sprintf("- %s: %t\n", l.cveWatch, ps.CVEWatchEnabled))
		write(fmt.Sprintf("- %s: %d\n\n", l.budget, ps.DefaultBudgetTokens))
	}

	// 3. Recon & Attack Surface
	write("## " + headings[2] + "\n\n")
	if len(d.recon) == 0 {
		write(l.noRecon + "\n\n")
	} else {
		for _, r := range d.recon {
			parts := []string{}
			if r.Asset != "" {
				parts = append(parts, l.asset+": "+mdText(r.Asset))
			}
			if r.Product != "" {
				parts = append(parts, l.product+": "+mdText(r.Product))
			}
			if r.Version != "" {
				parts = append(parts, l.version+": "+mdText(r.Version))
			}
			if r.CVEID != "" {
				cand := l.reconCVE + " " + mdText(r.CVEID)
				if r.Confidence != "" {
					cand += " (" + l.confidence + ": " + mdText(r.Confidence) + ")"
				}
				if r.Source != "" {
					cand += " (" + l.source + ": " + mdText(r.Source) + ")"
				}
				cand += " — " + l.reconCandidate
				parts = append(parts, cand)
			} else {
				if r.Confidence != "" {
					parts = append(parts, l.confidence+": "+mdText(r.Confidence))
				}
				if r.Source != "" {
					parts = append(parts, l.source+": "+mdText(r.Source))
				}
				if r.Verified {
					parts = append(parts, l.reconVerifiedYes)
				} else {
					parts = append(parts, l.reconVerifiedNo)
				}
			}
			if len(r.CitationIDs) > 0 {
				parts = append(parts, "citations: "+joinCode(r.CitationIDs))
			}
			line := "- " + strings.Join(parts, "; ")
			if r.Summary != "" {
				line += " — " + mdLong(r.Summary, ReconSummaryRunes)
			}
			write(line + "\n")
		}
		write("\n")
	}

	// 4. Findings (verified only)
	write("## " + headings[3] + "\n\n")
	if len(d.verified) == 0 {
		write(l.noVerified + "\n\n")
	} else {
		for _, f := range d.verified {
			writeFinding(&b, f, l, true)
		}
	}

	// 5. Exploitation Results
	write("## " + headings[4] + "\n\n")
	if len(d.exploits) == 0 {
		write(l.noExploits + "\n\n")
	} else {
		write("| " + l.eventSeq + " | " + l.timestamp + " | " + l.kind + " | " + l.tool + " | " + l.invocationID + " | " + l.statusCol + " | " + l.summaryCol + " | " + l.artifacts + " |\n")
		write("|---|---|---|---|---|---|---|---|\n")
		for _, a := range d.exploits {
			seq := "—"
			if a.EventSeq > 0 {
				seq = fmt.Sprintf("%d", a.EventSeq)
			}
			inv := "—"
			if a.InvocationID != "" {
				inv = l.invocationID + ": " + mdCode(a.InvocationID)
			}
			toolKind := mdText(a.ToolName)
			if a.Kind != "" {
				if toolKind != "" {
					toolKind += " / "
				}
				toolKind += mdText(a.Kind)
			}
			arts := joinCode(a.ArtifactIDs)
			if arts == "—" {
				arts = "—"
			} else {
				arts = strings.ReplaceAll(arts, "|", "\\|")
			}
			write("| " + seq + " | " + formatTS(a.Timestamp) + " | " + toolKind + " | " + mdText(a.ToolName) + " | " + inv + " | " + mdText(a.Status) + " | " + mdLong(a.Summary, MaxSummaryRunes) + " | " + arts + " |\n")
		}
		write("\n")
	}

	// 6. Persistence & Evasion Timeline
	write("## " + headings[5] + "\n\n")
	if d.notPerformed {
		write(l.notPerformed + "\n\n")
		write(l.notPerformedNote + "\n\n")
	} else {
		if len(d.persistence) == 0 {
			write(l.noActions + "\n\n")
		} else {
			for _, a := range d.persistence {
				line := "- "
				if a.EventSeq > 0 {
					line += l.eventSeq + ": " + fmt.Sprintf("%d", a.EventSeq) + "; "
				}
				if a.CaseItemID != "" {
					line += l.caseItemID + ": " + mdCode(a.CaseItemID) + "; "
				}
				line += l.timestamp + ": " + formatTS(a.Timestamp) + "; " + l.kind + ": " + mdText(a.Kind) + "; " + l.actor + ": " + mdText(a.Actor)
				if a.NodeID != "" {
					line += "; " + l.nodeID + ": " + mdCode(a.NodeID)
				}
				if a.ToolName != "" {
					line += "; " + l.tool + ": " + mdText(a.ToolName)
				}
				if a.InvocationID != "" {
					line += "; " + l.invocationID + ": " + mdCode(a.InvocationID)
				}
				if a.Status != "" {
					line += "; " + l.statusCol + ": " + mdText(a.Status)
				}
				line += "\n  - " + l.summaryCol + ": " + mdLong(a.Summary, MaxSummaryRunes) + "\n"
				if len(a.ATTACKTechniques) > 0 {
					line += "  - " + l.techniques + ": " + mdText(strings.Join(a.ATTACKTechniques, ", ")) + "\n"
				}
				if a.Cleanup != "" {
					line += "  - " + l.cleanup + ": " + mdLong(a.Cleanup, MaxSummaryRunes) + "\n"
				}
				if a.DetectionGuidance != "" {
					line += "  - " + l.detectionGuidance + ": " + mdLong(a.DetectionGuidance, MaxSummaryRunes) + "\n"
				}
				if len(a.ArtifactIDs) > 0 {
					line += "  - " + l.artifacts + ": " + joinCode(a.ArtifactIDs) + "\n"
				}
				write(line)
			}
			write("\n")
		}
	}

	// 7. Impact, Remediation & Detection
	write("## " + headings[6] + "\n\n")
	if len(d.impact) == 0 {
		write(l.noImpact + "\n\n")
	} else {
		for _, f := range d.impact {
			write("### " + mdText(f.Title) + "\n\n")
			write("- " + l.caseItemID + ": " + mdCode(f.ID) + "\n")
			write("- " + l.impact + ": " + mdLong(firstNonEmpty(f.Impact, "—"), MaxImpactRunes) + "\n")
			write("- " + l.remediation + ": " + mdLong(firstNonEmpty(f.Remediation, "—"), MaxImpactRunes) + "\n")
			write("- " + l.detection + ": " + mdLong(firstNonEmpty(f.DetectionGuidance, "—"), MaxSummaryRunes) + "\n")
			if len(f.CVERefs) > 0 {
				ids := make([]string, 0, len(f.CVERefs))
				for _, c := range f.CVERefs {
					if c.CVEID != "" {
						ids = append(ids, c.CVEID)
					}
				}
				if len(ids) > 0 {
					write("- " + l.cveRefs + ": " + mdText(strings.Join(ids, ", ")) + "\n")
				}
			}
			write("\n")
		}
	}
	// Detection notes from recorded actions (grounded).
	writeDetectionNotes(&b, d, l)

	// 8. Attack Graph Snapshot
	write("## " + headings[7] + "\n\n")
	write(fmt.Sprintf("- %s: %d\n", l.snapshotSeq, d.graph.SnapshotSeq))
	write(fmt.Sprintf("- %s: %d; %s: %d\n\n", l.nodesCount, len(d.graph.Nodes), l.edgesCount, len(d.graph.Edges)))
	write("```mermaid\n")
	write(strings.TrimRight(RenderGraphMMD(d.graph), "\n"))
	write("\n```\n\n")

	// 9. Appendix
	write("## " + headings[8] + "\n\n")
	write("### " + l.unverifiedTitle + "\n\n")
	if len(d.unverified) == 0 {
		write(l.none + "\n\n")
	} else {
		write(l.appendixOnlyNote + "\n\n")
		for _, f := range d.unverified {
			writeFinding(&b, f, l, false)
		}
	}
	write("### " + l.rejectedTitle + "\n\n")
	if len(d.rejected) == 0 {
		write(l.none + "\n\n")
	} else {
		for _, f := range d.rejected {
			writeFinding(&b, f, l, false)
		}
	}
	write("### " + l.artifactsTitle + "\n\n")
	if len(d.appendix.Artifacts) == 0 {
		write(l.noneArtifacts + "\n\n")
	} else {
		for _, art := range d.appendix.Artifacts {
			write("- " + l.artifactID + ": " + mdCode(art.ID) +
				"; kind: " + mdText(art.Kind) +
				"; media_type: " + mdText(art.MediaType) +
				fmt.Sprintf("; size: %d", art.Size) +
				"; sha256: " + mdText(art.SHA256) +
				"; trust: " + mdText(art.Trust) +
				"; provenance: " + mdText(art.Provenance) +
				"; created_at: " + formatTS(art.CreatedAt) + "\n")
		}
		write("\n")
	}
	write("### " + l.pocsTitle + "\n\n")
	if len(d.appendix.PoCs) == 0 {
		write(l.nonePOCs + "\n\n")
	} else {
		write(l.replayNote + "\n\n")
		for _, p := range d.appendix.PoCs {
			line := "- " + l.pocID + ": " + mdCode(p.ID)
			if p.ArtifactID != "" {
				line += "; " + l.artifactID + ": " + mdCode(p.ArtifactID)
			}
			line += "; title: " + mdText(p.Title)
			if p.Language != "" {
				line += "; language: " + mdText(p.Language)
			}
			if p.SHA256 != "" {
				line += "; sha256: " + mdText(p.SHA256)
			}
			line += "; trust: " + mdText(p.Trust)
			if p.CaseItemID != "" {
				line += "; " + l.caseItemID + ": " + mdCode(p.CaseItemID)
			}
			if p.InvocationID != "" {
				line += "; " + l.invocationID + ": " + mdCode(p.InvocationID)
			}
			line += "; replay_requirement: " + mdText(p.ReplayRequirement) + "\n"
			write(line)
		}
		write("\n")
	}
	write("### " + l.referencesTitle + "\n\n")
	if len(d.appendix.References) == 0 {
		write(l.noneRefs + "\n\n")
	} else {
		for _, c := range d.appendix.References {
			writeCitation(&b, c, l)
		}
	}
	if len(d.warnings) > 0 {
		write("### " + l.warningsTitle + "\n\n")
		for _, w := range d.warnings {
			write("- " + mdLong(w, 300) + "\n")
		}
		write("\n")
	}
	return b.String(), nil
}

func writeCitation(b *strings.Builder, c Citation, l labels) {
	write := func(s string) { b.WriteString(s) }
	write("- " + l.citationID + ": " + mdCode(c.ID) +
		"; kind: " + mdText(c.Kind))
	if c.CVEID != "" {
		write("; CVE: " + mdText(c.CVEID))
	}
	if c.Title != "" {
		write("; title: " + mdLong(c.Title, MaxTitleRunes))
	}
	if c.URL != "" {
		if target, ok := mdLinkTarget(c.URL); ok {
			write("; URL: [" + mdLong(c.Title, MaxTitleRunes) + "](" + target + ")")
		}
	}
	if !c.FetchedAt.IsZero() {
		write("; fetched_at: " + formatTS(c.FetchedAt))
	}
	if c.SHA256 != "" {
		write("; sha256: " + mdText(c.SHA256))
	}
	if c.LicenseNote != "" {
		write("; license: " + mdText(c.LicenseNote))
	}
	if c.Trust != "" {
		write("; trust: " + mdText(c.Trust))
	}
	write(" (untrusted reference)\n")
}

func writeFinding(b *strings.Builder, f Finding, l labels, main bool) {
	write := func(s string) { b.WriteString(s) }
	write("### " + mdText(f.Title) + "\n\n")
	write("- " + l.caseItemID + ": " + mdCode(f.ID) + "\n")
	if !main {
		write("- " + l.verification + ": " + mdText(f.VerificationStatus) + " — " + l.appendixOnlyNote + "\n")
	} else {
		write("- " + l.verification + ": " + mdText(f.VerificationStatus) + "\n")
	}
	if f.Severity != "" {
		write("- " + l.severity + ": " + mdText(f.Severity) + "\n")
	}
	if f.AffectedAsset != "" {
		write("- " + l.affectedAsset + ": " + mdText(f.AffectedAsset) + "\n")
	}
	if f.Confidence != "" {
		write("- " + l.confidence + ": " + mdText(f.Confidence) + "\n")
	}
	if f.ProvenanceAgent != "" || f.ProvenanceNode != "" {
		write("- " + l.provenance + ": " + mdText(f.ProvenanceAgent) + " / " + mdText(f.ProvenanceNode) + "\n")
	}
	if f.Summary != "" {
		write("- " + l.summary + ": " + mdLong(f.Summary, MaxSummaryRunes) + "\n")
	}
	if len(f.ReproductionSteps) > 0 {
		write("- " + l.reproSteps + ":\n")
		for i, step := range f.ReproductionSteps {
			write(fmt.Sprintf("  %d. %s\n", i+1, mdLong(step, MaxExcerptRunes)))
		}
	}
	if len(f.Evidence) > 0 {
		write("- " + l.evidence + ":\n")
		for _, ev := range f.Evidence {
			switch ev.Kind {
			case "artifact":
				write("  - " + l.artifactID + ": " + mdCode(firstNonEmpty(ev.ArtifactID, ev.ID)))
			case "invocation":
				write("  - " + l.invocationID + ": " + mdCode(firstNonEmpty(ev.InvocationID, ev.ID)))
			case "case_item":
				write("  - case_item: " + mdCode(ev.ID))
			case "event":
				write("  - event_seq: " + fmt.Sprintf("%d", int64Value(ev.EventSeq)))
			default:
				write("  - " + mdText(ev.Kind) + ": " + mdCode(ev.ID))
			}
			if ev.Excerpt != "" {
				write(" — " + mdLong(ev.Excerpt, MaxExcerptRunes))
			}
			write("\n")
		}
	}
	if len(f.CVERefs) > 0 {
		write("- " + l.cveRefs + ":\n")
		for _, c := range f.CVERefs {
			write("  - " + l.citationID + ": " + mdCode(c.ID))
			if c.CVEID != "" {
				write("; CVE: " + mdText(c.CVEID))
			}
			if c.Title != "" {
				write("; " + mdLong(c.Title, MaxTitleRunes))
			}
			if c.URL != "" {
				if target, ok := mdLinkTarget(c.URL); ok {
					write("; [" + mdLong(c.Title, MaxTitleRunes) + "](" + target + ")")
				}
			}
			if !c.FetchedAt.IsZero() {
				write("; fetched_at: " + formatTS(c.FetchedAt))
			}
			if c.SHA256 != "" {
				write("; sha256: " + mdText(c.SHA256))
			}
			if c.LicenseNote != "" {
				write("; license: " + mdText(c.LicenseNote))
			}
			if c.Trust != "" {
				write("; trust: " + mdText(c.Trust))
			}
			write("\n")
		}
	}
	if len(f.ATTACKTechniques) > 0 {
		write("- " + l.techniques + ": " + mdText(strings.Join(f.ATTACKTechniques, ", ")) + "\n")
	}
	if f.POC != nil {
		write("- " + l.poc + ": " + l.pocID + ": " + mdCode(f.POC.ID))
		if f.POC.ArtifactID != "" {
			write("; " + l.artifactID + ": " + mdCode(f.POC.ArtifactID))
		}
		if f.POC.InvocationID != "" {
			write("; " + l.invocationID + ": " + mdCode(f.POC.InvocationID))
		}
		if f.POC.ReplayRequirement != "" {
			write("; " + mdText(f.POC.ReplayRequirement))
		}
		write("\n")
	}
	write("\n")
}

func int64Value(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

func writeDetectionNotes(b *strings.Builder, d *renderDoc, l labels) {
	var lines []string
	for _, a := range d.exploits {
		if a.DetectionGuidance == "" && a.Cleanup == "" {
			continue
		}
		line := "- source: recorded action"
		if a.EventSeq > 0 {
			line = "- event_seq: " + fmt.Sprintf("%d", a.EventSeq)
		}
		if a.InvocationID != "" {
			line += "; " + l.invocationID + ": " + mdCode(a.InvocationID)
		}
		if a.DetectionGuidance != "" {
			line += "; " + l.detectionGuidance + ": " + mdLong(a.DetectionGuidance, MaxSummaryRunes)
		}
		if a.Cleanup != "" {
			line += "; " + l.cleanup + ": " + mdLong(a.Cleanup, MaxSummaryRunes)
		}
		lines = append(lines, line)
	}
	for _, a := range d.persistence {
		if a.DetectionGuidance == "" && a.Cleanup == "" {
			continue
		}
		line := "- source: recorded action"
		if a.EventSeq > 0 {
			line = "- event_seq: " + fmt.Sprintf("%d", a.EventSeq)
		}
		if a.CaseItemID != "" {
			line += "; " + l.caseItemID + ": " + mdCode(a.CaseItemID)
		}
		if a.InvocationID != "" {
			line += "; " + l.invocationID + ": " + mdCode(a.InvocationID)
		}
		if a.DetectionGuidance != "" {
			line += "; " + l.detectionGuidance + ": " + mdLong(a.DetectionGuidance, MaxSummaryRunes)
		}
		if a.Cleanup != "" {
			line += "; " + l.cleanup + ": " + mdLong(a.Cleanup, MaxSummaryRunes)
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return
	}
	b.WriteString("### " + l.recordedActions + "\n\n")
	for _, line := range lines {
		b.WriteString(line + "\n")
	}
	b.WriteString("\n")
}
