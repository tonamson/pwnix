package domain

import "time"

// Report profile/language and U4 report run/export/PoC package domain types.
// Enums are validated by the store and by callers; no transport/UI strings live
// here.

type ReportProfile string

const (
	ReportProfileBugBounty        ReportProfile = "bug_bounty"
	ReportProfileClientRedteam    ReportProfile = "client_redteam"
	ReportProfileAPTAttack        ReportProfile = "apt_attack"
	ReportProfileTechnicalWriteup ReportProfile = "technical_writeup"
	ReportProfilePartnerRedteam   ReportProfile = "partner_redteam"
)

func (p ReportProfile) Valid() bool {
	switch p {
	case ReportProfileBugBounty, ReportProfileClientRedteam, ReportProfileAPTAttack, ReportProfileTechnicalWriteup, ReportProfilePartnerRedteam:
		return true
	}
	return false
}

// DefaultReportProfile is the default profile when callers omit one.
const DefaultReportProfile = ReportProfileBugBounty

type ReportLanguage string

const (
	ReportLanguageEN ReportLanguage = "en"
	ReportLanguageVI ReportLanguage = "vi"
)

func (l ReportLanguage) Valid() bool {
	switch l {
	case ReportLanguageEN, ReportLanguageVI:
		return true
	}
	return false
}

// DefaultReportLanguage is the default report language. Vietnamese, because the
// operator-facing prose (findings, writeups, reports) is authored in Vietnamese.
const DefaultReportLanguage = ReportLanguageVI

type ReportRunStatus string

const (
	ReportRunStatusPending  ReportRunStatus = "pending"
	ReportRunStatusRendered ReportRunStatus = "rendered"
	ReportRunStatusFailed   ReportRunStatus = "failed"
)

func (s ReportRunStatus) Valid() bool {
	switch s {
	case ReportRunStatusPending, ReportRunStatusRendered, ReportRunStatusFailed:
		return true
	}
	return false
}

type ReportFormat string

const (
	ReportFormatZip  ReportFormat = "zip"
	ReportFormatMD   ReportFormat = "md"
	ReportFormatJSON ReportFormat = "json"
	ReportFormatHTML ReportFormat = "html"
)

func (f ReportFormat) Valid() bool {
	switch f {
	case ReportFormatZip, ReportFormatMD, ReportFormatJSON, ReportFormatHTML:
		return true
	}
	return false
}

type POCPackageStatus string

const (
	POCPackageStatusDraft    POCPackageStatus = "draft"
	POCPackageStatusPackaged POCPackageStatus = "packaged"
	POCPackageStatusVerified POCPackageStatus = "verified"
	POCPackageStatusInvalid  POCPackageStatus = "invalid"
)

func (s POCPackageStatus) Valid() bool {
	switch s {
	case POCPackageStatusDraft, POCPackageStatusPackaged, POCPackageStatusVerified, POCPackageStatusInvalid:
		return true
	}
	return false
}

type ReportRun struct {
	ID           string          `json:"id"`
	EngagementID string          `json:"engagement_id"`
	RunID        string          `json:"run_id"`
	Profile      ReportProfile   `json:"profile"`
	Language     ReportLanguage  `json:"language"`
	InputHash    string          `json:"input_hash"`
	Status       ReportRunStatus `json:"status"`
	ArtifactID   string          `json:"artifact_id"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

type ReportExport struct {
	ID          string       `json:"id"`
	ReportRunID string       `json:"report_run_id"`
	Format      ReportFormat `json:"format"`
	ArtifactID  string       `json:"artifact_id"`
	SHA256      string       `json:"sha256"`
	SizeBytes   int64        `json:"size_bytes"`
	CreatedAt   time.Time    `json:"created_at"`
}

type POCPackage struct {
	ID                string           `json:"id"`
	FindingID         string           `json:"finding_id"`
	POCID             string           `json:"poc_id"`
	PackageArtifactID string           `json:"package_artifact_id"`
	ManifestSHA256    string           `json:"manifest_sha256"`
	Entrypoint        string           `json:"entrypoint"`
	Language          string           `json:"language"`
	Status            POCPackageStatus `json:"status"`
	CreatedAt         time.Time        `json:"created_at"`
	UpdatedAt         time.Time        `json:"updated_at"`
}
