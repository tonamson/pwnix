package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// Structured block kinds shared by Markdown and standalone HTML renderers.
type BlockKind string

const (
	BlockHeading   BlockKind = "heading"
	BlockParagraph BlockKind = "paragraph"
	BlockList      BlockKind = "list"
	BlockCode      BlockKind = "code"
	BlockTable     BlockKind = "table"
	BlockLink      BlockKind = "link"
)

type Block struct {
	Kind     BlockKind  `json:"kind"`
	Level    int        `json:"level,omitempty"`
	Text     string     `json:"text,omitempty"`
	Items    []string   `json:"items,omitempty"`
	Rows     [][]string `json:"rows,omitempty"`
	Href     string     `json:"href,omitempty"`
	LinkText string     `json:"link_text,omitempty"`
}

type ProfileSection struct {
	ID          string   `json:"id"`
	Heading     string   `json:"heading"`
	Markdown    string   `json:"markdown"`
	Blocks      []Block  `json:"blocks"`
	GroundedIDs []string `json:"grounded_ids"`
}

type RenderedReport struct {
	Profile          domain.ReportProfile `json:"profile"`
	Language         string               `json:"language"`
	Markdown         string               `json:"markdown"`
	Sections         []ProfileSection     `json:"sections"`
	HeadingOrder     []string             `json:"heading_order"`
	Blocks           []Block              `json:"blocks"`
	Narrative        string               `json:"narrative,omitempty"`
	NarrativeDropped bool                 `json:"narrative_dropped,omitempty"`
	RepairAttempts   int                  `json:"repair_attempts,omitempty"`
	Summary          string               `json:"summary"`
}

type profileHeadingRow struct {
	EN []string
	VI []string
}

var profileHeadingsTable = map[domain.ReportProfile]profileHeadingRow{
	domain.ReportProfileBugBounty: {
		EN: []string{"Title", "Severity & CVSS", "Affected Asset", "Summary", "Steps to Reproduce", "PoC Script", "Impact", "Evidence", "Remediation", "References"},
		VI: []string{"Tiêu đề", "Mức độ & CVSS", "Tài sản bị ảnh hưởng", "Tóm tắt", "Các bước tái hiện", "Script PoC", "Tác động", "Bằng chứng", "Khắc phục", "Tài liệu tham khảo"},
	},
	domain.ReportProfileClientRedteam: {
		EN: []string{"Executive Summary", "Scope & Authorization", "Methodology", "Recon & Attack Surface", "Findings", "Exploitation Results", "Persistence & Evasion Timeline", "Impact, Remediation & Detection", "Attack Graph Snapshot", "Appendix"},
		VI: []string{"Tóm tắt điều hành", "Phạm vi & Ủy quyền", "Phương pháp luận", "Trinh sát & Bề mặt tấn công", "Phát hiện", "Kết quả khai thác", "Dòng thời gian Duy trì & Ẩn tránh", "Tác động, Khắc phục & Phát hiện", "Ảnh chụp Đồ thị Tấn công", "Phụ lục"},
	},
	domain.ReportProfileAPTAttack: {
		EN: []string{"ATT&CK Matrix Coverage", "Attack Timeline", "Persistence & Evasion", "Cleanup & Rollback Attestation", "Detection Opportunities", "Indicators", "Environment & Scope", "Appendix"},
		VI: []string{"Phạm vi bao phủ Ma trận ATT&CK", "Dòng thời gian tấn công", "Duy trì & Ẩn tránh", "Dọn dẹp & Biên bản rollback", "Cơ hội phát hiện", "Chỉ dấu", "Môi trường & Phạm vi", "Phụ lục"},
	},
	domain.ReportProfileTechnicalWriteup: {
		EN: []string{"Root Cause", "Exploitation Reasoning", "PoC Walkthrough", "Fix & Remediation", "Verification & Reproducibility", "References"},
		VI: []string{"Nguyên nhân gốc", "Suy luận khai thác", "Hướng dẫn PoC", "Khắc phục", "Xác minh & Khả năng tái hiện", "Tài liệu tham khảo"},
	},
	domain.ReportProfilePartnerRedteam: {
		EN: []string{"Executive Summary", "Partner Anonymity", "Operations", "Captured Flags", "Source Inventory", "Blue Team Scorecard", "Impact & Custody", "Appendix"},
		VI: []string{"Tóm tắt điều hành", "Ẩn danh đối tác", "Hoạt động", "Cờ đã thu thập", "Kiểm kê mã nguồn", "Bảng điểm đội xanh", "Tác động & Giám sát", "Phụ lục"},
	},
}

// ProfileHeadings returns the hardcoded profile section headings in EN or VI.
func ProfileHeadings(profile domain.ReportProfile, lang string) []string {
	row, ok := profileHeadingsTable[profile]
	if !ok {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(lang), "vi") {
		return append([]string(nil), row.VI...)
	}
	return append([]string(nil), row.EN...)
}

func normalizeProfileLang(lang string) string {
	if strings.EqualFold(strings.TrimSpace(lang), "vi") {
		return "vi"
	}
	return "en"
}

func pickLang(lang, en, vi string) string {
	if lang == "vi" {
		return vi
	}
	return en
}

func blockText(s string, multiline bool) string {
	if multiline {
		s = sanitizeMultiline(s, MaxMarkdownBytes)
	} else {
		s = sanitizeInline(s, MaxMarkdownBytes)
	}
	s = neutralizeUntrustedText(s)
	s = strings.ReplaceAll(s, "```", "'''")
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "](", "]\\(")
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ">") {
			idx := len(line) - len(trimmed)
			lines[i] = line[:idx] + "\\" + trimmed
		}
	}
	return strings.Join(lines, "\n")
}

func paraBlock(s string) Block {
	return Block{Kind: BlockParagraph, Text: blockText(s, true)}
}

func listBlock(items []string) Block {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, blockText(it, false))
	}
	return Block{Kind: BlockList, Items: out}
}

func tableBlock(rows [][]string) Block {
	out := make([][]string, 0, len(rows))
	for _, row := range rows {
		clean := make([]string, len(row))
		for i, c := range row {
			clean[i] = strings.ReplaceAll(blockText(c, false), "|", "/")
		}
		out = append(out, clean)
	}
	return Block{Kind: BlockTable, Rows: out}
}

func codeBlock(s string) Block {
	s = neutralizeUntrustedText(strings.ToValidUTF8(s, "\uFFFD"))
	s = strings.ReplaceAll(s, "```", "'''")
	return Block{Kind: BlockCode, Text: s}
}

func linkBlock(href, text string) (Block, bool) {
	u, ok := safeHTTPURL(href)
	if !ok {
		return Block{}, false
	}
	return Block{Kind: BlockLink, Href: u, LinkText: blockText(text, false)}, true
}

func uniqueSorted(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func mainFindings(doc *Document) []DocumentFinding {
	out := []DocumentFinding{}
	for _, f := range doc.Findings {
		if f.AppendixReason == "" && f.VerificationStatus == "verified" {
			out = append(out, f)
		}
	}
	return out
}

func appendixFindings(doc *Document) []DocumentFinding {
	out := []DocumentFinding{}
	for _, f := range doc.Findings {
		if f.AppendixReason != "" || f.VerificationStatus != "verified" {
			out = append(out, f)
		}
	}
	return out
}

func pocFolderBase(id string) string {
	base := sanitizeExportNamePart(id)
	if base == "" {
		base = "finding"
	}
	return base
}

// pocFolderMapping assigns one deterministic, collision-suffixed PoC folder per
// main verified finding. Rendering and ExportProfileZIP both use this mapping
// so report.md/report.html paths always match actual ZIP entries.
func pocFolderMapping(doc *Document) map[string]string {
	mapping := map[string]string{}
	if doc == nil {
		return mapping
	}
	main := mainFindings(doc)
	sort.SliceStable(main, func(i, j int) bool { return main[i].ID < main[j].ID })
	used := map[string]bool{}
	for _, f := range main {
		if f.POC == nil {
			continue
		}
		mapping[f.ID] = uniqueExportFolder(pocFolderBase(f.ID), used)
	}
	return mapping
}

func findingPOCPath(f DocumentFinding) string {
	return findingPOCPathWithFolder(f, pocFolderBase(f.ID))
}

func findingPOCPathWithFolder(f DocumentFinding, folder string) string {
	if f.POC == nil {
		return ""
	}
	entry := f.POC.Entrypoint
	if entry == "" {
		switch f.POC.Language {
		case "bash":
			entry = "poc.sh"
		case "http":
			entry = "poc.http"
		default:
			entry = "poc.py"
		}
	}
	if folder == "" {
		folder = pocFolderBase(f.ID)
	}
	entryClean := safePOCEntrypoint(entry)
	return "poc/" + folder + "/" + entryClean
}

func safePOCEntrypoint(entry string) string {
	entry = strings.TrimSpace(entry)
	entry = strings.ReplaceAll(entry, "\\", "/")
	if i := strings.LastIndex(entry, "/"); i >= 0 {
		entry = entry[i+1:]
	}
	var b strings.Builder
	for _, r := range entry {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" || out == "." || out == ".." || strings.Contains(out, "..") {
		return "poc.txt"
	}
	return out
}

func appendID(ids *[]string, vals ...string) {
	for _, v := range vals {
		if v != "" {
			*ids = append(*ids, v)
		}
	}
}

func sectionFromBlocks(id, heading string, blocks []Block, ids []string) ProfileSection {
	full := make([]Block, 0, len(blocks)+1)
	full = append(full, Block{Kind: BlockHeading, Level: 2, Text: blockText(heading, false)})
	full = append(full, blocks...)
	md, _ := renderBlocksMarkdown(full)
	return ProfileSection{ID: id, Heading: heading, Markdown: md, Blocks: full, GroundedIDs: uniqueSorted(ids)}
}

func referenceBlocks(doc *Document, lang string, ids *[]string) []Block {
	if len(doc.Appendix.References) == 0 {
		return []Block{paraBlock(pickLang(lang, "No references.", "Không có tài liệu tham khảo."))}
	}
	blocks := []Block{}
	items := []string{}
	for _, c := range doc.Appendix.References {
		appendID(ids, c.ID)
		label := c.ID
		if c.Title != "" {
			label = c.Title + " (" + c.ID + ")"
		}
		if c.URL != "" {
			label += " " + c.URL
			if lb, ok := linkBlock(c.URL, c.Title+" ("+c.ID+")"); ok {
				blocks = append(blocks, lb)
			}
		}
		if c.LicenseNote != "" {
			label += " [" + c.LicenseNote + "]"
		}
		items = append(items, label)
	}
	blocks = append([]Block{listBlock(items)}, blocks...)
	return blocks
}

func appendixBlocks(doc *Document, lang string, ids *[]string) []Block {
	blocks := []Block{}
	app := appendixFindings(doc)
	if len(app) == 0 {
		blocks = append(blocks, paraBlock(pickLang(lang, "No appendix findings.", "Không có phát hiện trong phụ lục.")))
	} else {
		items := []string{}
		for _, f := range app {
			appendID(ids, f.ID)
			reason := f.AppendixReason
			if reason == "" {
				reason = f.VerificationStatus
			}
			items = append(items, fmt.Sprintf("%s — %s — %s (%s)", f.ID, f.Title, reason, pickLang(lang, "appendix only", "chỉ phụ lục")))
		}
		blocks = append(blocks, listBlock(items))
	}
	if len(doc.Appendix.Artifacts) > 0 {
		items := []string{}
		for _, a := range doc.Appendix.Artifacts {
			appendID(ids, a.ID)
			items = append(items, fmt.Sprintf("%s — %s — %s", a.ID, a.Kind, a.Provenance))
		}
		blocks = append(blocks, listBlock(items))
	}
	if len(doc.Appendix.PoCs) > 0 {
		items := []string{}
		for _, p := range doc.Appendix.PoCs {
			appendID(ids, p.ID)
			items = append(items, fmt.Sprintf("%s — %s — %s", p.ID, p.Title, p.Language))
		}
		blocks = append(blocks, listBlock(items))
	}
	blocks = append(blocks, referenceBlocks(doc, lang, ids)...)
	return blocks
}

func persistenceSectionBlocks(doc *Document, lang string, ids *[]string) []Block {
	if doc.PersistenceNotPerformed {
		msg := pickLang(lang,
			"Persistence and evasion were not performed. No persistence or evasion action is evidenced in stored records.",
			"Duy trì và ẩn tránh: not performed (không được thực hiện). Không có hành động duy trì hoặc ẩn tránh nào trong hồ sơ đã lưu.")
		return []Block{paraBlock(msg)}
	}
	items := []string{}
	for _, a := range doc.PersistenceTimeline {
		appendID(ids, a.InvocationID, a.AttackStepID, a.SourceID)
		ts := ""
		if !a.Timestamp.IsZero() {
			ts = a.Timestamp.UTC().Format(time.RFC3339)
		}
		items = append(items, fmt.Sprintf("%s — %s — %s — %s — %s", ts, a.Kind, a.Status, a.Summary, strings.Join(a.ATTACKTechniques, ",")))
	}
	if len(items) == 0 {
		return []Block{paraBlock(pickLang(lang, "No persistence or evasion actions are evidenced.", "Không có hành động duy trì hoặc ẩn tránh nào."))}
	}
	return []Block{listBlock(items)}
}

func sectionBlocksBugBounty(doc *Document, lang string) []ProfileSection {
	headingList := ProfileHeadings(domain.ReportProfileBugBounty, lang)
	main := mainFindings(doc)
	pocFolders := pocFolderMapping(doc)
	build := func(idx int, id string, blocks []Block, ids []string) ProfileSection {
		return sectionFromBlocks(id, headingList[idx], blocks, ids)
	}
	makeFindingBlocks := func(fn func(f DocumentFinding, ids *[]string) []Block, empty string) ([]Block, []string) {
		blocks := []Block{}
		ids := []string{}
		if len(main) == 0 {
			blocks = append(blocks, paraBlock(empty))
			return blocks, ids
		}
		for _, f := range main {
			appendID(&ids, f.ID)
			for _, ev := range f.Evidence {
				appendID(&ids, ev.ID)
			}
			if f.POC != nil {
				appendID(&ids, f.POC.ID)
			}
			blocks = append(blocks, fn(f, &ids)...)
		}
		return blocks, ids
	}
	noMain := pickLang(lang, "No verified findings.", "Không có phát hiện đã xác minh.")
	sections := make([]ProfileSection, 0, len(headingList))

	blocks, ids := makeFindingBlocks(func(f DocumentFinding, ids *[]string) []Block {
		return []Block{{Kind: BlockHeading, Level: 3, Text: blockText(f.Title, false)}, paraBlock(f.ID + " — " + f.Severity + " — " + f.Category)}
	}, noMain)
	sections = append(sections, build(0, "title", blocks, ids))

	blocks, ids = makeFindingBlocks(func(f DocumentFinding, ids *[]string) []Block {
		cvss := "CVSS not recorded"
		if f.CVSSVector != "" {
			cvss = "CVSS " + f.CVSSVector
			if f.CVSSScore != nil {
				cvss += fmt.Sprintf(" (score %.1f)", *f.CVSSScore)
			}
		}
		return []Block{paraBlock(fmt.Sprintf("%s: %s; %s", f.ID, f.Severity, cvss))}
	}, noMain)
	sections = append(sections, build(1, "severity_cvss", blocks, ids))

	blocks, ids = makeFindingBlocks(func(f DocumentFinding, ids *[]string) []Block {
		if len(f.AffectedAssets) == 0 {
			return []Block{paraBlock(fmt.Sprintf("%s: %s", f.ID, pickLang(lang, "not recorded", "không ghi nhận")))}
		}
		return []Block{listBlock([]string{fmt.Sprintf("%s: %s", f.ID, strings.Join(f.AffectedAssets, ", "))})}
	}, noMain)
	sections = append(sections, build(2, "affected_asset", blocks, ids))

	blocks, ids = makeFindingBlocks(func(f DocumentFinding, ids *[]string) []Block {
		s := f.Summary
		if s == "" {
			s = pickLang(lang, "not recorded", "không ghi nhận")
		}
		return []Block{paraBlock(f.ID + ": " + s)}
	}, noMain)
	sections = append(sections, build(3, "summary", blocks, ids))

	blocks, ids = makeFindingBlocks(func(f DocumentFinding, ids *[]string) []Block {
		if len(f.ReproductionSteps) == 0 {
			return []Block{paraBlock(fmt.Sprintf("%s: %s", f.ID, pickLang(lang, "No reproduction steps recorded.", "Không có bước tái hiện nào.")))}
		}
		items := make([]string, 0, len(f.ReproductionSteps))
		for _, step := range f.ReproductionSteps {
			items = append(items, fmt.Sprintf("%s: %s", f.ID, step))
		}
		return []Block{listBlock(items)}
	}, noMain)
	sections = append(sections, build(4, "steps_to_reproduce", blocks, ids))

	blocks, ids = makeFindingBlocks(func(f DocumentFinding, ids *[]string) []Block {
		if f.POC == nil {
			return []Block{paraBlock(fmt.Sprintf("%s: %s", f.ID, pickLang(lang, "No verified PoC package recorded.", "Không có gói PoC đã xác minh.")))}
		}
		appendID(ids, f.POC.ID)
		path := findingPOCPathWithFolder(f, pocFolders[f.ID])
		text := fmt.Sprintf("%s: %s (%s) — %s", f.ID, path, f.POC.Language, pickLang(lang, "replay only through approved sandbox", "chỉ chạy lại qua sandbox đã phê duyệt"))
		return []Block{paraBlock(text)}
	}, noMain)
	sections = append(sections, build(5, "poc_script", blocks, ids))

	blocks, ids = makeFindingBlocks(func(f DocumentFinding, ids *[]string) []Block {
		s := f.Impact
		if s == "" {
			s = pickLang(lang, "not recorded", "không ghi nhận")
		}
		return []Block{paraBlock(f.ID + ": " + s)}
	}, noMain)
	sections = append(sections, build(6, "impact", blocks, ids))

	blocks, ids = makeFindingBlocks(func(f DocumentFinding, ids *[]string) []Block {
		if len(f.Evidence) == 0 {
			return []Block{paraBlock(fmt.Sprintf("%s: %s", f.ID, pickLang(lang, "No evidence references.", "Không có tham chiếu bằng chứng.")))}
		}
		items := []string{}
		for _, ev := range f.Evidence {
			appendID(ids, ev.ID, ev.ArtifactID)
			items = append(items, fmt.Sprintf("%s: %s %s %s", f.ID, ev.Kind, ev.ID, ev.Excerpt))
		}
		return []Block{listBlock(items)}
	}, noMain)
	sections = append(sections, build(7, "evidence", blocks, ids))

	blocks, ids = makeFindingBlocks(func(f DocumentFinding, ids *[]string) []Block {
		s := f.Remediation
		if s == "" {
			s = pickLang(lang, "not recorded", "không ghi nhận")
		}
		return []Block{paraBlock(f.ID + ": " + s)}
	}, noMain)
	sections = append(sections, build(8, "remediation", blocks, ids))

	refIDs := []string{}
	refBlocks := referenceBlocks(doc, lang, &refIDs)
	sections = append(sections, build(9, "references", refBlocks, refIDs))
	return sections
}

func sectionBlocksClientRedteam(doc *Document, lang string) []ProfileSection {
	h := ProfileHeadings(domain.ReportProfileClientRedteam, lang)
	sections := make([]ProfileSection, 0, len(h))
	main := mainFindings(doc)
	// Executive summary
	ids := []string{}
	exec := deterministicSummary(doc, lang)
	sections = append(sections, sectionFromBlocks("executive_summary", h[0], []Block{paraBlock(exec)}, ids))
	// Scope & Authorization
	ids = nil
	scopeRows := [][]string{
		{pickLang(lang, "Field", "Trường"), pickLang(lang, "Value", "Giá trị")},
		{pickLang(lang, "Engagement", "Engagement"), doc.Scope.EngagementName},
		{pickLang(lang, "Client", "Khách hàng"), doc.Scope.Client},
		{pickLang(lang, "Contract", "Hợp đồng"), doc.Scope.ContractRef},
		{pickLang(lang, "Authorized by", "Người ủy quyền"), doc.Scope.AuthorizedBy},
		{pickLang(lang, "Validity", "Hiệu lực"), doc.Scope.ValidFrom.UTC().Format(time.RFC3339) + " → " + doc.Scope.ValidTo.UTC().Format(time.RFC3339)},
	}
	scopeBlocks := []Block{tableBlock(scopeRows)}
	if len(doc.Scope.ScopeRules) > 0 {
		items := []string{}
		for _, r := range doc.Scope.ScopeRules {
			appendID(&ids, r.ID)
			items = append(items, fmt.Sprintf("%s %s %s", r.Type, r.Value, r.Ports))
		}
		scopeBlocks = append(scopeBlocks, listBlock(items))
	} else {
		scopeBlocks = append(scopeBlocks, paraBlock(pickLang(lang, "No scope rules recorded.", "Không có quy tắc phạm vi.")))
	}
	sections = append(sections, sectionFromBlocks("scope_authorization", h[1], scopeBlocks, ids))
	// Methodology
	ids = nil
	seeTools := map[string]bool{}
	methodItems := []string{}
	for _, a := range doc.Actions {
		appendID(&ids, a.InvocationID, a.EventSeqStr(), a.CaseItemID)
		key := a.ToolName + " / " + a.Kind
		if !seeTools[key] {
			seeTools[key] = true
			methodItems = append(methodItems, fmt.Sprintf("%s (%s) — %s", a.ToolName, a.Kind, a.Status))
		}
	}
	for _, s := range doc.AttackSteps {
		appendID(&ids, s.ID)
		key := "ATT&CK " + s.TechniqueID
		if !seeTools[key] {
			seeTools[key] = true
			methodItems = append(methodItems, fmt.Sprintf("%s — %s — %s", key, s.Tactic, s.Target))
		}
	}
	methodBlocks := []Block{}
	if len(methodItems) == 0 {
		methodBlocks = append(methodBlocks, paraBlock(pickLang(lang, "Methodology: not recorded.", "Phương pháp luận: không ghi nhận.")))
	} else {
		methodBlocks = append(methodBlocks, listBlock(methodItems))
	}
	sections = append(sections, sectionFromBlocks("methodology", h[2], methodBlocks, ids))
	// Recon & Attack Surface
	ids = nil
	reconItems := []string{}
	for _, f := range main {
		appendID(&ids, f.ID)
		for _, a := range f.AffectedAssets {
			reconItems = append(reconItems, fmt.Sprintf("%s — asset %s", f.ID, a))
		}
	}
	for _, ind := range doc.Indicators {
		appendID(&ids, ind.SourceEvidenceID)
		reconItems = append(reconItems, fmt.Sprintf("%s=%s (%s)", ind.Type, ind.Value, ind.Confidence))
	}
	reconBlocks := []Block{}
	if len(reconItems) == 0 {
		reconBlocks = append(reconBlocks, paraBlock(pickLang(lang, "Recon and attack surface: not recorded.", "Trinh sát và bề mặt tấn công: không ghi nhận.")))
	} else {
		reconBlocks = append(reconBlocks, listBlock(reconItems))
	}
	sections = append(sections, sectionFromBlocks("recon_attack_surface", h[3], reconBlocks, ids))
	// Findings
	ids = nil
	findBlocks := []Block{}
	if len(main) == 0 {
		findBlocks = append(findBlocks, paraBlock(pickLang(lang, "No verified findings.", "Không có phát hiện đã xác minh.")))
	} else {
		for _, f := range main {
			appendID(&ids, f.ID)
			for _, ev := range f.Evidence {
				appendID(&ids, ev.ID, ev.ArtifactID)
			}
			if f.POC != nil {
				appendID(&ids, f.POC.ID)
			}
			findBlocks = append(findBlocks,
				Block{Kind: BlockHeading, Level: 3, Text: blockText(f.Title, false)},
				paraBlock(fmt.Sprintf("%s — %s — %s — %s", f.ID, f.Severity, f.VerificationStatus, f.Summary)))
		}
	}
	sections = append(sections, sectionFromBlocks("findings", h[4], findBlocks, ids))
	// Exploitation Results
	ids = nil
	actionItems := []string{}
	for _, a := range doc.Actions {
		appendID(&ids, a.InvocationID, a.CaseItemID, a.EventSeqStr())
		for _, art := range a.ArtifactIDs {
			appendID(&ids, art)
		}
		actionItems = append(actionItems, fmt.Sprintf("%s %s %s %s", a.Timestamp.UTC().Format(time.RFC3339), a.ToolName, a.Status, a.Summary))
	}
	exploitBlocks := []Block{}
	if len(actionItems) == 0 {
		exploitBlocks = append(exploitBlocks, paraBlock(pickLang(lang, "No tool executions recorded.", "Không có lần thực thi công cụ nào được ghi.")))
	} else {
		exploitBlocks = append(exploitBlocks, listBlock(actionItems))
	}
	sections = append(sections, sectionFromBlocks("exploitation_results", h[5], exploitBlocks, ids))
	// Persistence
	ids = nil
	persistBlocks := persistenceSectionBlocks(doc, lang, &ids)
	sections = append(sections, sectionFromBlocks("persistence_timeline", h[6], persistBlocks, ids))
	// Impact, Remediation & Detection
	ids = nil
	impactBlocks := []Block{}
	if len(main) == 0 {
		impactBlocks = append(impactBlocks, paraBlock(pickLang(lang, "No verified impact data.", "Không có dữ liệu tác động đã xác minh.")))
	} else {
		items := []string{}
		for _, f := range main {
			appendID(&ids, f.ID)
			items = append(items, fmt.Sprintf("%s: %s | %s | %s", f.ID, f.Impact, f.Remediation, f.Detection))
		}
		impactBlocks = append(impactBlocks, listBlock(items))
	}
	sections = append(sections, sectionFromBlocks("impact_remediation_detection", h[7], impactBlocks, ids))
	// Graph
	ids = nil
	graphBlocks := []Block{codeBlock(doc.Graph.Mermaid)}
	graphItems := []string{}
	for _, n := range doc.Graph.Nodes {
		appendID(&ids, n.ID)
		graphItems = append(graphItems, fmt.Sprintf("node %s %s %s", n.ID, n.Type, n.Title))
	}
	for _, e := range doc.Graph.Edges {
		graphItems = append(graphItems, fmt.Sprintf("edge %s -> %s (%s)", e.From, e.To, e.Kind))
	}
	if len(graphItems) == 0 {
		graphBlocks = append(graphBlocks, paraBlock(pickLang(lang, "No graph snapshot recorded.", "Không có ảnh chụp đồ thị.")))
	} else {
		graphBlocks = append(graphBlocks, listBlock(graphItems))
	}
	sections = append(sections, sectionFromBlocks("attack_graph_snapshot", h[8], graphBlocks, ids))
	// Appendix
	ids = nil
	appBlocks := appendixBlocks(doc, lang, &ids)
	sections = append(sections, sectionFromBlocks("appendix", h[9], appBlocks, ids))
	return sections
}

func sectionBlocksAPT(doc *Document, lang string) []ProfileSection {
	h := ProfileHeadings(domain.ReportProfileAPTAttack, lang)
	sections := make([]ProfileSection, 0, len(h))
	main := mainFindings(doc)
	// Matrix
	ids := []string{}
	matrixBlocks := []Block{}
	if len(doc.AttackMatrix.Techniques) == 0 {
		matrixBlocks = append(matrixBlocks, paraBlock(pickLang(lang, "ATT&CK matrix coverage: not recorded.", "Phạm vi ma trận ATT&CK: không ghi nhận.")))
	} else {
		rows := [][]string{{pickLang(lang, "Technique", "Kỹ thuật"), pickLang(lang, "Tactics", "Chiến thuật"), pickLang(lang, "Steps", "Bước"), pickLang(lang, "Outcome", "Kết quả")}}
		for _, tc := range doc.AttackMatrix.Techniques {
			for _, id := range tc.EvidenceIDs {
				appendID(&ids, id)
			}
			rows = append(rows, []string{tc.TechniqueID + " " + tc.TechniqueName, strings.Join(tc.Tactics, ", "), fmt.Sprintf("%d", tc.Steps), tc.Outcome})
		}
		matrixBlocks = append(matrixBlocks, tableBlock(rows))
	}
	sections = append(sections, sectionFromBlocks("attack_matrix_coverage", h[0], matrixBlocks, ids))
	// Timeline
	ids = nil
	timelineBlocks := []Block{}
	if len(doc.AttackSteps) == 0 {
		timelineBlocks = append(timelineBlocks, paraBlock(pickLang(lang, "Attack timeline: not recorded.", "Dòng thời gian tấn công: không ghi nhận.")))
	} else {
		rows := [][]string{{"Timestamp", "Tactic", "Technique", "Target", "Outcome", "Evidence"}}
		for _, s := range doc.AttackSteps {
			appendID(&ids, s.ID)
			for _, ev := range strings.Split(s.EvidenceRef, ",") {
				appendID(&ids, strings.TrimSpace(ev))
			}
			rows = append(rows, []string{s.Timestamp.UTC().Format(time.RFC3339), s.Tactic, s.TechniqueID + " " + s.TechniqueName, s.Target, s.Outcome, s.EvidenceRef})
		}
		timelineBlocks = append(timelineBlocks, tableBlock(rows))
	}
	sections = append(sections, sectionFromBlocks("attack_timeline", h[1], timelineBlocks, ids))
	// Persistence
	ids = nil
	persistBlocks := persistenceSectionBlocks(doc, lang, &ids)
	sections = append(sections, sectionFromBlocks("persistence_evasion", h[2], persistBlocks, ids))
	// Cleanup
	ids = nil
	cleanupBlocks := []Block{}
	if len(doc.Cleanup) == 0 {
		cleanupBlocks = append(cleanupBlocks, paraBlock(pickLang(lang, "Cleanup and rollback attestation: not recorded.", "Dọn dẹp và biên bản rollback: không ghi nhận.")))
	} else {
		rows := [][]string{{"ID", "Kind", "Target", "Status", "Attestation"}}
		for _, c := range doc.Cleanup {
			appendID(&ids, c.ID, c.ResultArtifactID)
			rows = append(rows, []string{c.ID, c.Kind, c.TargetRef, c.Status, c.AttestationJSON})
		}
		cleanupBlocks = append(cleanupBlocks, tableBlock(rows))
	}
	sections = append(sections, sectionFromBlocks("cleanup_rollback", h[3], cleanupBlocks, ids))
	// Detection
	ids = nil
	detectBlocks := []Block{}
	detectItems := []string{}
	for _, f := range main {
		appendID(&ids, f.ID)
		if f.Detection != "" {
			detectItems = append(detectItems, fmt.Sprintf("%s: %s", f.ID, f.Detection))
		}
	}
	for _, a := range doc.PersistenceTimeline {
		if a.DetectionGuidance != "" {
			appendID(&ids, a.InvocationID, a.AttackStepID, a.SourceID)
			detectItems = append(detectItems, a.DetectionGuidance)
		}
	}
	if len(detectItems) == 0 {
		detectBlocks = append(detectBlocks, paraBlock(pickLang(lang, "Detection opportunities: not recorded.", "Cơ hội phát hiện: không ghi nhận.")))
	} else {
		detectBlocks = append(detectBlocks, listBlock(detectItems))
	}
	sections = append(sections, sectionFromBlocks("detection_opportunities", h[4], detectBlocks, ids))
	// Indicators
	ids = nil
	indBlocks := []Block{}
	if len(doc.Indicators) == 0 {
		indBlocks = append(indBlocks, paraBlock(pickLang(lang, "Indicators: not recorded.", "Chỉ dấu: không ghi nhận.")))
	} else {
		items := []string{}
		for _, ind := range doc.Indicators {
			appendID(&ids, ind.SourceEvidenceID)
			items = append(items, fmt.Sprintf("%s=%s (%s) source=%s", ind.Type, ind.Value, ind.Confidence, ind.SourceEvidenceID))
		}
		indBlocks = append(indBlocks, listBlock(items))
	}
	sections = append(sections, sectionFromBlocks("indicators", h[5], indBlocks, ids))
	// Environment & Scope
	ids = nil
	envItems := []string{
		pickLang(lang, "Environment: ", "Môi trường: ") + doc.Environment,
		pickLang(lang, "Engagement: ", "Engagement: ") + doc.Scope.EngagementName,
	}
	for _, r := range doc.Scope.ScopeRules {
		appendID(&ids, r.ID)
		envItems = append(envItems, fmt.Sprintf("%s %s %s", r.Type, r.Value, r.Ports))
	}
	sections = append(sections, sectionFromBlocks("environment_scope", h[6], []Block{listBlock(envItems)}, ids))
	// Appendix
	ids = nil
	appBlocks := appendixBlocks(doc, lang, &ids)
	sections = append(sections, sectionFromBlocks("appendix", h[7], appBlocks, ids))
	return sections
}

func sectionBlocksTechnical(doc *Document, lang string) []ProfileSection {
	h := ProfileHeadings(domain.ReportProfileTechnicalWriteup, lang)
	sections := make([]ProfileSection, 0, len(h))
	main := mainFindings(doc)
	pocFolders := pocFolderMapping(doc)
	noMain := pickLang(lang, "No verified findings.", "Không có phát hiện đã xác minh.")
	makePerFinding := func(fn func(DocumentFinding, *[]string) []Block) ([]Block, []string) {
		blocks := []Block{}
		ids := []string{}
		if len(main) == 0 {
			blocks = append(blocks, paraBlock(noMain))
			return blocks, ids
		}
		for _, f := range main {
			appendID(&ids, f.ID)
			blocks = append(blocks, fn(f, &ids)...)
		}
		return blocks, ids
	}
	blocks, ids := makePerFinding(func(f DocumentFinding, ids *[]string) []Block {
		s := f.RootCause
		if s == "" {
			s = pickLang(lang, "Root cause: not recorded.", "Nguyên nhân gốc: không ghi nhận.")
		}
		return []Block{paraBlock(f.ID + ": " + s)}
	})
	sections = append(sections, sectionFromBlocks("root_cause", h[0], blocks, ids))
	blocks, ids = makePerFinding(func(f DocumentFinding, ids *[]string) []Block {
		s := f.Reasoning
		if s == "" {
			s = pickLang(lang, "Exploitation reasoning: not recorded.", "Suy luận khai thác: không ghi nhận.")
		}
		return []Block{paraBlock(f.ID + ": " + s)}
	})
	sections = append(sections, sectionFromBlocks("exploitation_reasoning", h[1], blocks, ids))
	blocks, ids = makePerFinding(func(f DocumentFinding, ids *[]string) []Block {
		out := []Block{}
		if len(f.ReproductionSteps) > 0 {
			items := []string{}
			for _, st := range f.ReproductionSteps {
				items = append(items, fmt.Sprintf("%s: %s", f.ID, st))
			}
			out = append(out, listBlock(items))
		}
		if f.POC != nil {
			appendID(ids, f.POC.ID)
			out = append(out, paraBlock(fmt.Sprintf("%s: %s (%s)", f.ID, findingPOCPathWithFolder(f, pocFolders[f.ID]), f.POC.Language)))
		}
		if len(out) == 0 {
			out = append(out, paraBlock(fmt.Sprintf("%s: %s", f.ID, pickLang(lang, "No PoC walkthrough recorded.", "Không có hướng dẫn PoC."))))
		}
		return out
	})
	sections = append(sections, sectionFromBlocks("poc_walkthrough", h[2], blocks, ids))
	blocks, ids = makePerFinding(func(f DocumentFinding, ids *[]string) []Block {
		s := f.Remediation
		if s == "" {
			s = pickLang(lang, "Remediation: not recorded.", "Khắc phục: không ghi nhận.")
		}
		return []Block{paraBlock(f.ID + ": " + s)}
	})
	sections = append(sections, sectionFromBlocks("fix_remediation", h[3], blocks, ids))
	blocks, ids = makePerFinding(func(f DocumentFinding, ids *[]string) []Block {
		if f.Verification == nil {
			return []Block{paraBlock(fmt.Sprintf("%s: %s", f.ID, pickLang(lang, "Verification: not recorded.", "Xác minh: không ghi nhận.")))}
		}
		appendID(ids, f.Verification.POCID, f.Verification.POCRunID, f.Verification.EvidenceID)
		text := fmt.Sprintf("%s: status=%s policy=%s required=%d passing=%d hash=%s", f.ID, f.Verification.Status, f.Verification.VerificationPolicy, f.Verification.RequiredReplays, f.Verification.PassingLabReplays, f.Verification.VerificationHash)
		if f.Verification.POCRunID != "" {
			text += " run=" + f.Verification.POCRunID
		}
		if f.Verification.EvidenceID != "" {
			text += " evidence=" + f.Verification.EvidenceID
		}
		return []Block{paraBlock(text)}
	})
	blocks = append(blocks, paraBlock(pickLang(lang,
		"Glossary: CVSS scores severity, PoC means proof of concept, ATT&CK is the MITRE technique catalogue.",
		"Thuật ngữ: CVSS đo mức độ nghiêm trọng, PoC là bằng chứng khai thác, ATT&CK là danh mục kỹ thuật MITRE.")))
	sections = append(sections, sectionFromBlocks("verification_reproducibility", h[4], blocks, ids))
	ids = nil
	refBlocks := referenceBlocks(doc, lang, &ids)
	sections = append(sections, sectionFromBlocks("references", h[5], refBlocks, ids))
	return sections
}

func deterministicSummary(doc *Document, lang string) string {
	verified, appendix, rejected := 0, 0, 0
	for _, f := range doc.Findings {
		switch {
		case f.AppendixReason == "" && f.VerificationStatus == "verified":
			verified++
		case f.VerificationStatus == "rejected":
			rejected++
		default:
			appendix++
		}
	}
	persistence := "present"
	if doc.PersistenceNotPerformed {
		persistence = "not performed"
	}
	if lang == "vi" {
		return fmt.Sprintf("%d phát hiện đã xác minh, %d phụ lục, %d bị từ chối; %d hành động; duy trì/ẩn tránh: %s",
			verified, appendix, rejected, len(doc.Actions), persistence)
	}
	return fmt.Sprintf("%d verified, %d appendix, %d rejected findings; %d actions; persistence: %s",
		verified, appendix, rejected, len(doc.Actions), persistence)
}

func (a ActionRecord) EventSeqStr() string {
	if a.EventSeq > 0 {
		return fmt.Sprintf("event:%d", a.EventSeq)
	}
	return ""
}

func sectionBlocksPartnerRedteam(doc *Document, lang string) []ProfileSection {
	h := ProfileHeadings(domain.ReportProfilePartnerRedteam, lang)
	p := doc.Partner
	if p == nil {
		p = &PartnerSection{}
	}
	opRows := [][]string{{"ID", "Kind", "Plane", "Status"}}
	for _, op := range p.Operations {
		opRows = append(opRows, []string{op.ID, op.Kind, op.Plane, op.Status})
	}
	opBlocks := []Block{tableBlock(opRows)}
	if len(p.Operations) > 0 {
		opBlocks = append(opBlocks, paraBlock("flowchart LR\n  entry --> action --> impact --> evidence"))
	}
	flagRows := [][]string{{"Label", "Path", "Format", "Address", "Chain", "Fingerprint", "SHA256", "Raw value", "Encoding"}}
	for _, fl := range p.Flags {
		flagRows = append(flagRows, []string{fl.Label, fl.Path, fl.Format, fl.Address, fl.Chain, fl.Fingerprint, fl.SHA256, fl.RawValue, fl.RawEncoding})
	}
	appendixBlocks := []Block{paraBlock(pickLang(lang, "No appendix items.", "Không có mục phụ lục."))}
	if len(doc.Warnings) > 0 {
		appendixBlocks = []Block{listBlock(doc.Warnings)}
	}
	return []ProfileSection{
		sectionFromBlocks("executive_summary", h[0], []Block{paraBlock(pickLang(lang, "Partner red-team engagement summary with anonymized egress and custody evidence.", "Tóm tắt engagement red-team đối tác với egress ẩn danh và bằng chứng giám sát."))}, nil),
		sectionFromBlocks("partner_anonymity", h[1], []Block{paraBlock(fmt.Sprintf("status=%s leaks=%d exit_fingerprint_hash=%s", p.Anonymity.Status, p.Anonymity.Leaks, p.Anonymity.ExitFingerprintHash))}, nil),
		sectionFromBlocks("partner_operations", h[2], opBlocks, nil),
		sectionFromBlocks("partner_flags", h[3], []Block{tableBlock(flagRows)}, nil),
		sectionFromBlocks("partner_source", h[4], []Block{paraBlock(fmt.Sprintf("files=%d bytes=%d findings=%d manifest_sha256=%s languages=%s", p.Source.Files, p.Source.Bytes, p.Source.Findings, p.Source.ManifestSHA256, strings.Join(p.Source.Languages, ",")))}, nil),
		sectionFromBlocks("blue_team_scorecard", h[5], []Block{paraBlock(fmt.Sprintf("detected=%d missed=%d unknown=%d detection_rate=%.2f mttd_seconds=%d", p.Scorecard.Detected, p.Scorecard.Missed, p.Scorecard.Unknown, p.Scorecard.DetectionRate, p.Scorecard.MTTDSeconds))}, nil),
		sectionFromBlocks("partner_impact", h[6], []Block{paraBlock(fmt.Sprintf("actions=%d restored=%t attestation_hash=%s", p.Impact.Actions, p.Impact.Restored, p.Impact.AttestationHash))}, nil),
		sectionFromBlocks("partner_appendix", h[7], appendixBlocks, nil),
	}
}
