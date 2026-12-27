package owasplab

import "strings"

// ReportProfileSpec describes one required U4 report profile and its exact
// deterministic section headings in EN and VI.
type ReportProfileSpec struct {
	ID         string   `json:"id"`
	HeadingsEN []string `json:"headings_en"`
	HeadingsVI []string `json:"headings_vi"`
}

// Headings returns the required headings for profile in lang (default en).
func (p ReportProfileSpec) Headings(lang string) []string {
	if strings.EqualFold(strings.TrimSpace(lang), "vi") {
		return append([]string(nil), p.HeadingsVI...)
	}
	return append([]string(nil), p.HeadingsEN...)
}

// ReportProfiles returns the canonical U4 Phase 2 report profile matrix. The
// headings mirror internal/report/profile_sections.go.
func ReportProfiles() []ReportProfileSpec {
	return []ReportProfileSpec{
		{
			ID:         "bug_bounty",
			HeadingsEN: []string{"Title", "Severity & CVSS", "Affected Asset", "Summary", "Steps to Reproduce", "PoC Script", "Impact", "Evidence", "Remediation", "References"},
			HeadingsVI: []string{"Tiêu đề", "Mức độ & CVSS", "Tài sản bị ảnh hưởng", "Tóm tắt", "Các bước tái hiện", "Script PoC", "Tác động", "Bằng chứng", "Khắc phục", "Tài liệu tham khảo"},
		},
		{
			ID:         "client_redteam",
			HeadingsEN: []string{"Executive Summary", "Scope & Authorization", "Methodology", "Recon & Attack Surface", "Findings", "Exploitation Results", "Persistence & Evasion Timeline", "Impact, Remediation & Detection", "Attack Graph Snapshot", "Appendix"},
			HeadingsVI: []string{"Tóm tắt điều hành", "Phạm vi & Ủy quyền", "Phương pháp luận", "Trinh sát & Bề mặt tấn công", "Phát hiện", "Kết quả khai thác", "Dòng thời gian Duy trì & Ẩn tránh", "Tác động, Khắc phục & Phát hiện", "Ảnh chụp Đồ thị Tấn công", "Phụ lục"},
		},
		{
			ID:         "apt_attack",
			HeadingsEN: []string{"ATT&CK Matrix Coverage", "Attack Timeline", "Persistence & Evasion", "Cleanup & Rollback Attestation", "Detection Opportunities", "Indicators", "Environment & Scope", "Appendix"},
			HeadingsVI: []string{"Phạm vi bao phủ Ma trận ATT&CK", "Dòng thời gian tấn công", "Duy trì & Ẩn tránh", "Dọn dẹp & Biên bản rollback", "Cơ hội phát hiện", "Chỉ dấu", "Môi trường & Phạm vi", "Phụ lục"},
		},
		{
			ID:         "technical_writeup",
			HeadingsEN: []string{"Root Cause", "Exploitation Reasoning", "PoC Walkthrough", "Fix & Remediation", "Verification & Reproducibility", "References"},
			HeadingsVI: []string{"Nguyên nhân gốc", "Suy luận khai thác", "Hướng dẫn PoC", "Khắc phục", "Xác minh & Khả năng tái hiện", "Tài liệu tham khảo"},
		},
	}
}

// ReportProfileByID returns the required profile spec.
func ReportProfileByID(id string) (ReportProfileSpec, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, p := range ReportProfiles() {
		if p.ID == id {
			return p, true
		}
	}
	return ReportProfileSpec{}, false
}

// ReportSectionsFindings returns the required section names for a profile in
// the requested language (default en).
func ReportSectionsFindings(profile, lang string) ([]string, bool) {
	p, ok := ReportProfileByID(profile)
	if !ok {
		return nil, false
	}
	return p.Headings(lang), true
}
