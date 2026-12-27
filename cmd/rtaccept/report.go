package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"pwnix/internal/owasplab"
)

var (
	navigatorTechniqueRE = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	reportHeadingOrder   = []string{"report.md", "report.html", "report.json", "graph.json", "graph.mmd", "attack-navigator.json", "manifest.json"}
)

type renderedReport struct {
	Profile   string   `json:"profile"`
	Language  string   `json:"language"`
	Markdown  string   `json:"markdown,omitempty"`
	JSON      []byte   `json:"-"`
	HTML      []byte   `json:"-"`
	Sections  []string `json:"sections,omitempty"` // heading order
	Navigator []byte   `json:"-"`
	HasZIP    bool     `json:"has_zip,omitempty"`
	HasGraph  bool     `json:"has_graph,omitempty"`
	InputHash string   `json:"input_hash,omitempty"`
}

func validateNavigator(layer []byte) error {
	if len(layer) == 0 || len(layer) > 4<<20 {
		return errors.New("navigator layer empty or exceeds bound")
	}
	var doc struct {
		Techniques []struct {
			TechniqueID string `json:"techniqueID"`
		} `json:"techniques"`
	}
	if err := json.Unmarshal(layer, &doc); err != nil {
		return errors.New("navigator layer JSON invalid")
	}
	if doc.Techniques == nil {
		return errors.New("navigator layer missing techniques array")
	}
	if len(doc.Techniques) > 5000 {
		return errors.New("navigator layer techniques count out of bounds")
	}
	for _, t := range doc.Techniques {
		if !navigatorTechniqueRE.MatchString(strings.TrimSpace(t.TechniqueID)) {
			return fmt.Errorf("navigator layer invalid technique id %q", t.TechniqueID)
		}
	}
	return nil
}

func headingsMatch(have, want []string) (string, bool) {
	if len(have) != len(want) {
		return fmt.Sprintf("heading count=%d want=%d", len(have), len(want)), false
	}
	for i := range want {
		if strings.TrimSpace(have[i]) != strings.TrimSpace(want[i]) {
			return fmt.Sprintf("heading %d=%q want=%q", i, strings.TrimSpace(have[i]), strings.TrimSpace(want[i])), false
		}
	}
	return "", true
}

// checkRenderedReport validates profile/language identity, exact required
// headings for the language, markdown presence, JSON/HTML validity and the
// optional ATT&CK Navigator layer.
func checkRenderedReport(rr renderedReport, profile, lang string) Check {
	c := Check{Name: "report_" + profile + "_" + lang}
	if strings.ToLower(strings.TrimSpace(rr.Profile)) != strings.ToLower(strings.TrimSpace(profile)) {
		c.Status = CheckFail
		c.Detail = "rendered report profile mismatch"
		return c
	}
	if strings.ToLower(strings.TrimSpace(rr.Language)) != strings.ToLower(strings.TrimSpace(lang)) {
		c.Status = CheckFail
		c.Detail = "rendered report language mismatch"
		return c
	}
	headings, ok := owasplab.ReportSectionsFindings(profile, lang)
	if !ok {
		c.Status = CheckFail
		c.Detail = "unknown report profile"
		return c
	}
	if msg, ok := headingsMatch(rr.Sections, headings); !ok {
		c.Status = CheckFail
		c.Detail = "required report headings missing: " + msg
		return c
	}
	if strings.TrimSpace(rr.Markdown) == "" {
		c.Status = CheckFail
		c.Detail = "report markdown missing"
		return c
	}
	if len(rr.JSON) == 0 || !json.Valid(rr.JSON) {
		c.Status = CheckFail
		c.Detail = "report JSON missing or invalid"
		return c
	}
	if len(rr.HTML) == 0 {
		c.Status = CheckFail
		c.Detail = "report HTML missing"
		return c
	}
	if rr.Navigator != nil {
		if err := validateNavigator(rr.Navigator); err != nil {
			c.Status = CheckFail
			c.Detail = err.Error()
			return c
		}
	}
	c.Status = CheckPass
	c.Detail = fmt.Sprintf("profile=%s lang=%s headings=%d json=%d html=%d", profile, lang, len(headings), len(rr.JSON), len(rr.HTML))
	if rr.InputHash != "" {
		c.Detail += " input_hash=" + rr.InputHash[:min(len(rr.InputHash), 16)]
	}
	return c
}

// DoRawHeaders performs a bounded GET returning raw bytes and headers.
func (c *Client) DoRawHeaders(ctx context.Context, method, path string, headers map[string]string) ([]byte, http.Header, int, error) {
	if c == nil || c.HTTP == nil {
		return nil, nil, 0, errors.New("rtaccept: client is not configured")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, nil)
	if err != nil {
		return nil, nil, 0, errors.New("rtaccept: request creation failed")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	for k, v := range headers {
		if k == "" || strings.EqualFold(k, "Authorization") {
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, nil, 0, errors.New("rtaccept: raw request failed")
	}
	defer resp.Body.Close()
	data := make([]byte, 0, 1024)
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if len(data)+n > maxAPIResponseBytes {
				return nil, resp.Header, resp.StatusCode, errors.New("rtaccept: raw response exceeds bound")
			}
			data = append(data, buf[:n]...)
		}
		if rerr != nil {
			break
		}
	}
	return data, resp.Header, resp.StatusCode, nil
}

type reportExportApproval struct {
	ApprovalID   string `json:"approval_id"`
	ID           string `json:"id"`
	ApprovalHash string `json:"approval_hash"`
	Status       string `json:"status"`
}

func (r *Runner) requestReportExportApproval(ctx context.Context, reportRunID, format, lang string, includeEvidence bool) (string, string, error) {
	var appr reportExportApproval
	body := map[string]any{
		"approval_kind": "report_export", "report_run_id": reportRunID,
		"format": format, "include_evidence": includeEvidence, "redact_pii": true,
	}
	if lang != "" {
		body["language"] = lang
	}
	if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/approvals", body, &appr); err != nil {
		return "", "", fmt.Errorf("request approval: %s", r.Client.sanitizeError(err.Error()))
	}
	id := strings.TrimSpace(appr.ApprovalID)
	if id == "" {
		id = strings.TrimSpace(appr.ID)
	}
	if id == "" || strings.TrimSpace(appr.ApprovalHash) == "" {
		return "", "", errors.New("approval response missing id/hash")
	}
	var decided reportExportApproval
	if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/approvals/"+url.PathEscape(id)+"/approve", map[string]any{"reason": "rtaccept acceptance export"}, &decided); err != nil {
		return "", "", fmt.Errorf("approve: %s", r.Client.sanitizeError(err.Error()))
	}
	return id, strings.TrimSpace(appr.ApprovalHash), nil
}

func (r *Runner) exportReport(ctx context.Context, reportRunID, format, lang string, includeEvidence bool) ([]byte, http.Header, error) {
	apprID, apprHash, err := r.requestReportExportApproval(ctx, reportRunID, format, lang, includeEvidence)
	if err != nil {
		return nil, nil, err
	}
	q := url.Values{}
	q.Set("format", format)
	if lang != "" {
		q.Set("lang", lang)
	}
	q.Set("include_evidence", fmt.Sprintf("%t", includeEvidence))
	q.Set("redact_pii", "true")
	headers := map[string]string{"X-RT-Approval-Id": apprID, "X-RT-Approval-Hash": apprHash}
	data, hdr, status, err := r.Client.DoRawHeaders(ctx, http.MethodGet, "/api/v1/reports/"+url.PathEscape(reportRunID)+"/export?"+q.Encode(), headers)
	if err != nil {
		return nil, hdr, err
	}
	if status != http.StatusOK || len(data) == 0 {
		return nil, hdr, fmt.Errorf("export HTTP %d", status)
	}
	return data, hdr, nil
}

type reportManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Kind   string `json:"kind"`
}

type reportManifest struct {
	SchemaVersion int                  `json:"schema_version"`
	Kind          string               `json:"kind"`
	EngagementID  string               `json:"engagement_id"`
	RunID         string               `json:"run_id"`
	Profile       string               `json:"profile"`
	InputHash     string               `json:"input_hash"`
	Language      string               `json:"language"`
	Files         []reportManifestFile `json:"files"`
}

// validateReportZIP verifies the deterministic profile export package: safe
// paths, manifest hash/size agreement, required artifacts, JSON validity and
// the ATT&CK Navigator layer.
func validateReportZIP(raw []byte, profile, lang string) (reportManifest, error) {
	var m reportManifest
	if len(raw) == 0 || len(raw) > maxAPIResponseBytes {
		return m, errors.New("zip empty or exceeds bound")
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return m, errors.New("zip invalid")
	}
	if len(zr.File) == 0 || len(zr.File) > 1200 {
		return m, errors.New("zip entry count out of bounds")
	}
	files := map[string][]byte{}
	var total int64
	for _, f := range zr.File {
		name := f.Name
		if strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") {
			return m, errors.New("zip path traversal rejected")
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if f.UncompressedSize64 > 16<<20 {
			return m, errors.New("zip entry exceeds per-file bound")
		}
		rc, err := f.Open()
		if err != nil {
			return m, errors.New("zip entry open failed")
		}
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(&boundedReader{r: rc, limit: 16 << 20}); err != nil {
			rc.Close()
			return m, errors.New("zip entry read failed")
		}
		rc.Close()
		total += int64(buf.Len())
		if total > 64<<20 {
			return m, errors.New("zip total size exceeds bound")
		}
		files[name] = append([]byte(nil), buf.Bytes()...)
	}
	manifestRaw, ok := files["manifest.json"]
	if !ok {
		return m, errors.New("manifest.json missing")
	}
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		return m, errors.New("manifest.json invalid")
	}
	if m.Kind != "profile_report" || !strings.EqualFold(m.Profile, profile) || !strings.EqualFold(m.Language, lang) {
		return m, errors.New("manifest profile/language/kind mismatch")
	}
	if strings.TrimSpace(m.InputHash) == "" {
		return m, errors.New("manifest input_hash missing")
	}
	if len(m.Files) == 0 {
		return m, errors.New("manifest files empty")
	}
	seen := map[string]bool{}
	for _, want := range reportHeadingOrder {
		if _, ok := files[want]; !ok {
			return m, errors.New("required export file missing: " + want)
		}
	}
	for _, mf := range m.Files {
		if mf.Path == "" || strings.HasPrefix(mf.Path, "/") || strings.Contains(mf.Path, "..") || strings.Contains(mf.Path, "\\") {
			return m, errors.New("manifest path invalid")
		}
		data, ok := files[mf.Path]
		if !ok {
			return m, errors.New("manifest file missing from zip: " + mf.Path)
		}
		sum := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), mf.SHA256) {
			return m, errors.New("manifest hash mismatch for " + mf.Path)
		}
		if mf.Size >= 0 && int64(len(data)) != mf.Size {
			return m, errors.New("manifest size mismatch for " + mf.Path)
		}
		seen[mf.Path] = true
	}
	for _, req := range reportHeadingOrder {
		if req != "manifest.json" && !seen[req] {
			return m, errors.New("required file not in manifest: " + req)
		}
	}
	if !json.Valid(files["report.json"]) {
		return m, errors.New("report.json invalid")
	}
	if !json.Valid(files["graph.json"]) {
		return m, errors.New("graph.json invalid")
	}
	if len(files["graph.mmd"]) == 0 || len(files["report.md"]) == 0 || len(files["report.html"]) == 0 {
		return m, errors.New("report/graph content empty")
	}
	if err := validateNavigator(files["attack-navigator.json"]); err != nil {
		return m, err
	}
	return m, nil
}

// min and boundedReader helpers (Go 1.21+ has builtin min; boundedReader
// guards per-entry reads without relying on io.LimitReader silently stopping).
type boundedReader struct {
	r     interface{ Read([]byte) (int, error) }
	limit int64
	read  int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.read >= b.limit {
		return 0, errors.New("read bound exceeded")
	}
	if int64(len(p)) > b.limit-b.read {
		p = p[:b.limit-b.read]
	}
	n, err := b.r.Read(p)
	b.read += int64(n)
	return n, err
}

type createdReportResponse struct {
	ReportRun struct {
		ID           string `json:"id"`
		EngagementID string `json:"engagement_id"`
		RunID        string `json:"run_id"`
		Profile      string `json:"profile"`
		Language     string `json:"language"`
		InputHash    string `json:"input_hash"`
		Status       string `json:"status"`
	} `json:"report_run"`
	Preview struct {
		ReportRunID        string            `json:"report_run_id"`
		Profile            string            `json:"profile"`
		Language           string            `json:"language"`
		Markdown           string            `json:"markdown"`
		Headings           []string          `json:"headings"`
		Blocks             []json.RawMessage `json:"blocks"`
		VerifiedFindings   int               `json:"verified_findings"`
		UnverifiedFindings int               `json:"unverified_findings"`
		Summary            string            `json:"summary"`
		InputHash          string            `json:"input_hash"`
		NarrativeStatus    string            `json:"narrative_status"`
	} `json:"preview"`
	Summary string `json:"summary"`
}

func (r *Runner) checkReportProfileLanguage(ctx context.Context, eng EngagementEvidence, profile, lang string, includeEvidence bool) ([]string, error) {
	spec, ok := owasplab.ReportProfileByID(profile)
	if !ok {
		return nil, errors.New("unknown profile")
	}
	var created createdReportResponse
	body := map[string]any{"engagement_id": eng.EngagementID, "profile": profile, "language": lang}
	if strings.TrimSpace(eng.RunID) != "" {
		body["run_id"] = eng.RunID
	}
	if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/reports", body, &created); err != nil {
		return nil, fmt.Errorf("create report %s/%s: %s", profile, lang, r.Client.sanitizeError(err.Error()))
	}
	runID := strings.TrimSpace(created.ReportRun.ID)
	if runID == "" {
		return nil, fmt.Errorf("create report %s/%s: response missing report_run.id", profile, lang)
	}
	if strings.EqualFold(created.Preview.Profile, "") || strings.ToLower(created.Preview.Profile) != profile || strings.ToLower(created.Preview.Language) != lang {
		return nil, fmt.Errorf("create report %s/%s: preview profile/language mismatch", profile, lang)
	}
	if msg, ok := headingsMatch(created.Preview.Headings, spec.Headings(lang)); !ok {
		return nil, fmt.Errorf("create report %s/%s: required headings missing: %s", profile, lang, msg)
	}
	if strings.TrimSpace(created.Preview.Markdown) == "" {
		return nil, fmt.Errorf("create report %s/%s: preview markdown empty", profile, lang)
	}
	if strings.TrimSpace(created.Preview.InputHash) == "" {
		return nil, fmt.Errorf("create report %s/%s: input_hash missing", profile, lang)
	}
	// Freshness check via GET report.
	var detail struct {
		ReportRun struct {
			ID        string `json:"id"`
			InputHash string `json:"input_hash"`
		} `json:"report_run"`
		InputFresh      *bool  `json:"input_fresh"`
		NarrativeStatus string `json:"narrative_status"`
	}
	if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/reports/"+url.PathEscape(runID), nil, &detail); err != nil {
		return nil, fmt.Errorf("get report %s/%s: %s", profile, lang, r.Client.sanitizeError(err.Error()))
	}
	if detail.InputFresh == nil || !*detail.InputFresh {
		return nil, fmt.Errorf("report %s/%s is stale (input_fresh=false)", profile, lang)
	}
	// Full ZIP package with manifest hashes, JSON/HTML/MD, graph and navigator.
	zipData, hdr, err := r.exportReport(ctx, runID, "zip", lang, includeEvidence)
	if err != nil {
		return nil, fmt.Errorf("export zip %s/%s: %v", profile, lang, err)
	}
	if ct := strings.ToLower(hdr.Get("Content-Type")); !strings.Contains(ct, "application/zip") {
		return nil, fmt.Errorf("export zip %s/%s: content-type=%q", profile, lang, ct)
	}
	manifest, err := validateReportZIP(zipData, profile, lang)
	if err != nil {
		return nil, fmt.Errorf("zip validation %s/%s: %v", profile, lang, err)
	}
	if manifest.InputHash != "" && created.ReportRun.InputHash != "" && manifest.InputHash != created.ReportRun.InputHash {
		return nil, fmt.Errorf("zip manifests input_hash mismatch for %s/%s", profile, lang)
	}
	sum := sha256.Sum256(zipData)
	hashes := []string{"zip:" + profile + ":" + lang + ":" + hex.EncodeToString(sum[:])}
	// Direct export routes for md/json/html on this profile/lang.
	for _, format := range []string{"md", "json", "html"} {
		data, hformat, err := r.exportReport(ctx, runID, format, lang, includeEvidence)
		if err != nil {
			return nil, fmt.Errorf("export %s %s/%s: %v", format, profile, lang, err)
		}
		ct := strings.ToLower(hformat.Get("Content-Type"))
		switch format {
		case "md":
			if !strings.Contains(ct, "text/markdown") || len(bytes.TrimSpace(data)) == 0 {
				return nil, fmt.Errorf("export md %s/%s invalid", profile, lang)
			}
		case "json":
			if !strings.Contains(ct, "application/json") || !json.Valid(data) {
				return nil, fmt.Errorf("export json %s/%s invalid", profile, lang)
			}
		case "html":
			if !strings.Contains(ct, "text/html") || !strings.Contains(strings.ToLower(string(data)), "<html") {
				return nil, fmt.Errorf("export html %s/%s invalid", profile, lang)
			}
		}
	}
	return hashes, nil
}

// CheckReport drives the U4 profile report API end-to-end for every required
// profile and EN/VI: create, freshness, approved ZIP/manifest/navigator, and
// direct MD/JSON/HTML exports.
func (r *Runner) CheckReport(ctx context.Context, eng EngagementEvidence) Check {
	c := Check{Name: "report"}
	if r == nil || r.Client == nil {
		c.Status = CheckFail
		c.Detail = "api client is not configured"
		return c
	}
	if strings.TrimSpace(eng.EngagementID) == "" {
		var err error
		eng, err = r.resolveEngagement(ctx, eng)
		if err != nil {
			c.Status = CheckFail
			c.Detail = err.Error()
			return c
		}
	}
	if strings.TrimSpace(eng.RunID) != "" {
		if _, err := r.waitRunTerminal(ctx, eng.RunID); err != nil {
			c.Status = CheckFail
			c.Detail = err.Error()
			return c
		}
	}
	includeEvidence := r.IncludeTargetEvidence
	profilesChecked := 0
	hashes := []string{}
	for _, spec := range owasplab.ReportProfiles() {
		for _, lang := range []string{"en", "vi"} {
			got, err := r.checkReportProfileLanguage(ctx, eng, spec.ID, lang, includeEvidence)
			if err != nil {
				c.Status = CheckFail
				c.Detail = err.Error()
				return c
			}
			profilesChecked++
			hashes = append(hashes, got...)
		}
	}
	c.Status = CheckPass
	c.Detail = fmt.Sprintf("profile reports created/exported @ profiles=%d languages=2 (zip+md+json+html, manifest hashes, navigator validated)", profilesChecked/2)
	c.Hashes = hashes
	return c
}
