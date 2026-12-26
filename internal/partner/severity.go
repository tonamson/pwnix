package partner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/tor"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

type ScanRequest struct {
	EngagementID string
	OperationID  string
	Files        []SourceFile
	Images       []ScannerImage
	Runner       ScannerRunner
	Profiles     *tor.ProfileService
}

func normalizeSeverity(raw string) Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "blocker":
		return SeverityCritical
	case "high", "error":
		return SeverityHigh
	case "medium", "moderate", "warning":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

var heuristicRules = []struct {
	name  string
	re    *regexp.Regexp
	sev   Severity
	title string
}{
	{"private_key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), SeverityCritical, "Private key material"},
	{"flag", regexp.MustCompile(`flag\{[^}\r\n]+\}`), SeverityCritical, "Captured flag literal"},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), SeverityHigh, "JWT token"},
	{"aws_key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`), SeverityCritical, "AWS access key"},
	{"env_secret", regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password)\s*=\s*\S{6,}`), SeverityHigh, "Secret in environment/config"},
	{"backdoor", regexp.MustCompile(`(?i)(eval\s*\(\s*(base64_decode|atob)\s*\(|exec\s*\(\s*\$_GET|shell_exec\s*\(|os\.system\s*\(|Runtime\.getRuntime\(\)\.exec)`), SeverityHigh, "Potential backdoor execution sink"},
}

func HeuristicFindings(files []SourceFile) []domain.SourceFinding {
	var out []domain.SourceFinding
	seen := map[string]bool{}
	now := time.Now().UTC()
	for _, f := range files {
		lines := strings.Split(string(f.Data), "\n")
		for lineNo, line := range lines {
			for _, rule := range heuristicRules {
				loc := rule.re.FindStringIndex(line)
				if loc == nil {
					continue
				}
				dedupe := f.Path + ":" + rule.name + ":" + strings.TrimSpace(line[loc[0]:loc[1]])
				if seen[dedupe] {
					continue
				}
				seen[dedupe] = true
				sum := sha256.Sum256([]byte(line))
				out = append(out, domain.SourceFinding{
					ID: uuid.NewString(), SourceAssetID: filepath.Base(f.Path), Path: f.Path,
					Line: lineNo + 1, Kind: rule.name, Severity: string(rule.sev), Title: rule.title,
					Description: rule.name, Status: domain.SourceFindingStatusNew,
					ProvenanceJSON: `{"scanner":"heuristic","sha256":"` + hex.EncodeToString(sum[:]) + `"}`,
					CreatedAt:      now, UpdatedAt: now,
				})
			}
		}
	}
	return out
}

func RunScanners(ctx context.Context, req ScanRequest) ([]domain.SourceFinding, []ScannerStatus, error) {
	findings := HeuristicFindings(req.Files)
	statuses := []ScannerStatus{}
	for _, img := range req.Images {
		if req.Runner == nil {
			statuses = append(statuses, ScannerStatus{Name: img.Name, Status: "skipped", Reason: "scanner runner not configured"})
			continue
		}
		res, err := req.Runner.Run(ctx, ScannerRequest{
			Name: img.Name, EngagementID: req.EngagementID, OperationID: req.OperationID,
			Image: img, Files: req.Files, Mode: ScannerModeOffline,
		})
		if err != nil {
			statuses = append(statuses, ScannerStatus{Name: img.Name, Status: "failed", Reason: "scanner run failed"})
			continue
		}
		statuses = append(statuses, res.Status)
		for _, f := range res.Findings {
			f.Severity = string(normalizeSeverity(f.Severity))
			findings = append(findings, f)
		}
	}
	return findings, statuses, nil
}
