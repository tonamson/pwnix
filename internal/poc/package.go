package poc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const (
	maxPOCFileBytes   int64 = 256 * 1024
	maxPOCTotalBytes  int64 = 1 << 20
	maxPOCFiles             = 20
	previewFileBytes        = 4096
	previewTotalBytes       = 32 * 1024
)

var requirementNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

type BuildInput struct {
	EngagementID       string
	RunID              string
	FindingID          string
	POCID              string
	ExistingReadme     []byte
	ConfigPlaceholders []string
	RedactPII          bool
}

type BuildDeps struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Redactor  *vault.Redactor
	Now       func() time.Time
}

func languageSpec(lang domain.POCLanguage) (entrypoint, interpreter string, ok bool) {
	switch lang {
	case domain.POCLanguagePython:
		return "poc.py", "python3", true
	case domain.POCLanguageBash:
		return "poc.sh", "bash", true
	case domain.POCLanguageHTTP:
		return "poc.http", "curl", true
	default:
		return "", "", false
	}
}

func languageFromString(lang string) (domain.POCLanguage, bool) {
	l := domain.POCLanguage(lang)
	_, _, ok := languageSpec(l)
	return l, ok
}

func parseExpectedCheckJSON(raw string) (ExpectedCheck, error) {
	var ec ExpectedCheck
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ec); err != nil {
		return ExpectedCheck{}, fmt.Errorf("%w: %v", ErrInvalidExpectedCheck, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return ExpectedCheck{}, fmt.Errorf("%w: trailing JSON content", ErrInvalidExpectedCheck)
	}
	if err := ValidateExpectedCheck(ec); err != nil {
		return ExpectedCheck{}, err
	}
	return ec, nil
}

func isTextScript(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return false
	}
	control := 0
	for _, r := range string(data) {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			control++
		}
	}
	return control*20 <= len(data)
}

func extractRequirements(finding domain.Finding, script string) ([]string, error) {
	names := []string{}
	meta := map[string]any{}
	if strings.TrimSpace(finding.MetadataJSON) != "" {
		dec := json.NewDecoder(strings.NewReader(finding.MetadataJSON))
		dec.UseNumber()
		_ = dec.Decode(&meta)
	}
	for _, key := range []string{"poc_requirements", "requirements"} {
		raw, ok := meta[key]
		if !ok {
			continue
		}
		switch t := raw.(type) {
		case []any:
			for _, e := range t {
				if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
					names = append(names, strings.TrimSpace(s))
				}
			}
		case string:
			for _, s := range strings.Split(t, ",") {
				if strings.TrimSpace(s) != "" {
					names = append(names, strings.TrimSpace(s))
				}
			}
		}
	}
	for _, line := range strings.Split(script, "\n") {
		trim := strings.TrimSpace(line)
		for _, prefix := range []string{"# requirements:", "// requirements:", "# requires:"} {
			if strings.HasPrefix(strings.ToLower(trim), prefix) {
				rest := strings.TrimSpace(trim[len(prefix):])
				for _, s := range strings.Split(rest, ",") {
					if strings.TrimSpace(s) != "" {
						names = append(names, strings.TrimSpace(s))
					}
				}
			}
		}
	}
	out := []string{}
	seen := map[string]bool{}
	for _, n := range names {
		if !requirementNamePattern.MatchString(n) {
			return nil, fmt.Errorf("%w: invalid requirement name", ErrInvalidPackage)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

func sanitizeConfigPlaceholders(items []string, redactor *vault.Redactor) ([]byte, error) {
	lines := []string{"# Placeholder configuration template (no secrets are embedded)."}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		key := strings.ToUpper(item)
		var kb strings.Builder
		for _, r := range key {
			if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
				kb.WriteRune(r)
			} else {
				kb.WriteByte('_')
			}
		}
		k := strings.Trim(kb.String(), "_")
		if k == "" {
			continue
		}
		placeholder := item
		if !strings.HasPrefix(placeholder, "<") {
			placeholder = "<" + placeholder + ">"
		}
		lines = append(lines, k+"="+placeholder)
	}
	if len(lines) == 1 {
		return nil, nil
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

// findingPackageReplayAllowed reports whether a finding may have a PoC package
// built/validated and replayed. Candidate/unverified findings may be packaged
// so approved lab replica replay can supply the verification evidence (standard
// policy verifies via verify.Service policy; research_repro verifies only via
// the U5 ResearchVerifier gate). Rejected findings remain terminal.
func findingPackageReplayAllowed(f domain.Finding) bool {
	switch f.Status {
	case domain.FindingStatusVerified, domain.FindingStatusCandidate, domain.FindingStatusUnverified:
		return true
	default:
		return false
	}
}

// Replayable reports whether BuildPackage would accept the finding's status and
// the PoC's language. It does not check target, approval or artifacts.
func Replayable(f domain.Finding, p domain.POC) bool {
	_, _, ok := languageSpec(p.Language)
	return ok && findingPackageReplayAllowed(f)
}

// BuildPackage builds a deterministic, redacted, reproducible PoC package for
// a verified finding (or a candidate/unverified research_repro finding so the
// U5 research verification gate can replay it in a lab replica). It never
// executes script content or touches the sandbox.
func BuildPackage(ctx context.Context, deps BuildDeps, in BuildInput) (*Package, error) {
	if deps.Store == nil {
		return nil, ErrStoreRequired
	}
	if deps.Artifacts == nil {
		return nil, ErrArtifactsRequired
	}
	if deps.Redactor == nil {
		return nil, ErrRedactorRequired
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	findingID := strings.TrimSpace(in.FindingID)
	pocID := strings.TrimSpace(in.POCID)
	if findingID == "" || pocID == "" {
		return nil, fmt.Errorf("%w: finding_id and poc_id are required", ErrInvalidPackage)
	}
	finding, err := deps.Store.GetFinding(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if !findingPackageReplayAllowed(*finding) {
		return nil, ErrFindingNotVerified
	}
	if in.EngagementID != "" && finding.EngagementID != in.EngagementID {
		return nil, fmt.Errorf("%w: finding engagement mismatch", ErrInvalidPackage)
	}
	pocRow, err := deps.Store.GetPOC(ctx, pocID)
	if err != nil {
		return nil, err
	}
	if pocRow.FindingID != finding.ID {
		return nil, fmt.Errorf("%w: poc does not belong to finding", ErrInvalidPackage)
	}
	expectedEntry, interpreter, ok := languageSpec(pocRow.Language)
	if !ok {
		return nil, ErrUnsupportedLanguage
	}
	entrypoint := strings.TrimSpace(pocRow.Entrypoint)
	if entrypoint == "" {
		entrypoint = expectedEntry
	}
	if entrypoint != expectedEntry {
		return nil, fmt.Errorf("%w: entrypoint does not match language", ErrInvalidPackage)
	}
	ec, err := parseExpectedCheckJSON(pocRow.ExpectedCheckJSON)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(pocRow.ScriptArtifactID) == "" {
		return nil, fmt.Errorf("%w: script artifact is required", ErrInvalidPackage)
	}
	if pocRow.CreatedAt.IsZero() {
		return nil, fmt.Errorf("%w: poc created_at is required", ErrInvalidPackage)
	}
	scriptData, _, err := deps.Artifacts.Read(ctx, pocRow.ScriptArtifactID, maxPOCFileBytes+1)
	if err != nil {
		return nil, fmt.Errorf("%w: script artifact unreadable", ErrInvalidPackage)
	}
	if int64(len(scriptData)) > maxPOCFileBytes {
		return nil, ErrPackageTooLarge
	}
	if !isTextScript(scriptData) {
		return nil, ErrPackageBinary
	}
	warnings := []string{}
	redactionCount := 0
	redacted := deps.Redactor.RedactString(string(scriptData))
	san, err := sanitizeText([]byte(redacted), deps.Redactor, SanitizeOptions{RedactPII: true})
	if err != nil {
		return nil, err
	}
	scriptClean := san.Data
	redactionCount += san.RedactionCount
	warnings = append(warnings, san.Warnings...)
	if san.RedactionCount > 0 {
		warnings = append(warnings, "rewrote script secrets to placeholders")
	}
	// README template.
	title := strings.TrimSpace(pocRow.Title)
	if title == "" {
		title = "Proof of Concept"
	}
	titleClean := sanitizeInlineString(deps.Redactor.RedactString(title), 200)
	licenseNote := strings.TrimSpace(pocRow.LicenseNote)
	if licenseNote != "" {
		licenseNote = sanitizeInlineString(deps.Redactor.RedactString(licenseNote), 300)
	}
	explanation := ""
	if len(bytes.TrimSpace(in.ExistingReadme)) > 0 {
		exSan, err := sanitizeText(in.ExistingReadme, deps.Redactor, SanitizeOptions{RedactPII: true})
		if err != nil {
			return nil, err
		}
		redactionCount += exSan.RedactionCount
		warnings = append(warnings, exSan.Warnings...)
		explanation = string(bytes.TrimSpace(exSan.Data))
		if len(explanation) > 4000 {
			explanation = explanation[:4000]
		}
	}
	readme := buildReadme(finding.ID, pocRow.ID, titleClean, string(pocRow.Language), entrypoint, interpreter, ec, licenseNote, explanation)
	readmeSan, err := sanitizeText([]byte(readme), deps.Redactor, SanitizeOptions{RedactPII: true})
	if err != nil {
		return nil, err
	}
	redactionCount += readmeSan.RedactionCount
	warnings = append(warnings, readmeSan.Warnings...)

	files := []PackageFile{}
	addFile := func(p, role, media string, data []byte, wasRedacted bool) error {
		if int64(len(data)) > maxPOCFileBytes {
			return ErrPackageTooLarge
		}
		files = append(files, PackageFile{
			Path: p, Role: role, MediaType: media, Data: append([]byte(nil), data...),
			SHA256: sha256Hex(data), Size: int64(len(data)), Redacted: wasRedacted,
		})
		return nil
	}
	scriptRedacted := san.RedactionCount > 0 || !bytes.Equal(scriptClean, scriptData)
	if err := addFile("README.md", "readme", "text/markdown", readmeSan.Data, readmeSan.RedactionCount > 0); err != nil {
		return nil, err
	}
	scriptMedia := "text/plain"
	switch pocRow.Language {
	case domain.POCLanguagePython:
		scriptMedia = "text/x-python"
	case domain.POCLanguageBash:
		scriptMedia = "text/x-shellscript"
	case domain.POCLanguageHTTP:
		scriptMedia = "text/plain"
	}
	if err := addFile(entrypoint, "entrypoint", scriptMedia, scriptClean, scriptRedacted); err != nil {
		return nil, err
	}
	reqs, err := extractRequirements(*finding, string(scriptData))
	if err != nil {
		return nil, err
	}
	if len(reqs) > 0 {
		reqData := []byte(strings.Join(reqs, "\n") + "\n")
		if err := addFile("requirements.txt", "requirements", "text/plain", reqData, false); err != nil {
			return nil, err
		}
	}
	if len(in.ConfigPlaceholders) > 0 {
		cfgData, err := sanitizeConfigPlaceholders(in.ConfigPlaceholders, deps.Redactor)
		if err != nil {
			return nil, err
		}
		if len(cfgData) > 0 {
			cfgSan, err := sanitizeText(cfgData, deps.Redactor, SanitizeOptions{RedactPII: true})
			if err != nil {
				return nil, err
			}
			redactionCount += cfgSan.RedactionCount
			warnings = append(warnings, cfgSan.Warnings...)
			if err := addFile("config.env", "config", "text/plain", cfgSan.Data, cfgSan.RedactionCount > 0); err != nil {
				return nil, err
			}
		}
	}
	// Build manifest content files (excluding metadata.json itself).
	manifestFiles := make([]ManifestFile, 0, len(files))
	for _, pf := range files {
		manifestFiles = append(manifestFiles, ManifestFile{
			Path: pf.Path, Role: pf.Role, MediaType: pf.MediaType, SHA256: pf.SHA256, Size: pf.Size, Redacted: pf.Redacted,
		})
	}
	sort.SliceStable(manifestFiles, func(i, j int) bool { return manifestFiles[i].Path < manifestFiles[j].Path })
	manifestDigest, manifestSize := computeManifestContentDigest(manifestFiles)
	verificationHash := verify.VerificationHash(pocRow.ID, pocRow.ScriptArtifactID, pocRow.ExpectedCheckJSON)
	requiredTools := []string{interpreter}
	networkMode := "offline"
	if pocRow.Language == domain.POCLanguageHTTP {
		networkMode = "in_scope_target"
	}
	cleanup := "ephemeral container force-removed; clean state verified; no host state modified"
	manifest := Manifest{
		SchemaVersion: 1, FindingID: finding.ID, POCID: pocRow.ID, Title: titleClean,
		Language: string(pocRow.Language), Entrypoint: entrypoint, Interpreter: interpreter,
		ExpectedCheck: ec, VerificationHash: verificationHash, RequiredTools: requiredTools,
		NetworkMode: networkMode, Cleanup: cleanup, LicenseNote: licenseNote,
		Files: manifestFiles, SHA256: manifestDigest, Size: manifestSize,
		CreatedAt: pocRow.CreatedAt.UTC(),
	}
	pkg := &Package{
		SchemaVersion: 1, FindingID: finding.ID, POCID: pocRow.ID, Title: titleClean,
		Language: string(pocRow.Language), Entrypoint: entrypoint, Interpreter: interpreter,
		Files: files, Manifest: manifest, VerificationHash: verificationHash,
		Status: "packaged", Warnings: dedupeWarnings(warnings), RedactionCount: redactionCount,
		ScriptArtifactID: pocRow.ScriptArtifactID, ExpectedCheckJSON: pocRow.ExpectedCheckJSON,
	}
	metaBytes, err := PlanPackageArtifact(pkg)
	if err != nil {
		return nil, err
	}
	if int64(len(metaBytes)) > maxPOCFileBytes {
		return nil, ErrPackageTooLarge
	}
	pkg.ManifestSHA256 = sha256Hex(metaBytes)
	pkg.Files = append(pkg.Files, PackageFile{
		Path: "metadata.json", Role: "metadata", MediaType: "application/json",
		Data: metaBytes, SHA256: pkg.ManifestSHA256, Size: int64(len(metaBytes)),
	})
	sort.SliceStable(pkg.Files, func(i, j int) bool { return pkg.Files[i].Path < pkg.Files[j].Path })
	var total int64
	for _, pf := range pkg.Files {
		total += pf.Size
	}
	if total > maxPOCTotalBytes {
		return nil, ErrPackageTooLarge
	}
	return pkg, nil
}

func dedupeWarnings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, w := range in {
		w = sanitizeInlineString(w, 200)
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

func sanitizeInlineString(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	lastSpace := false
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			r = ' '
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		if r == ' ' {
			if lastSpace || b.Len() == 0 {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if max > 0 && len(runes) > max {
		out = string(runes[:max])
	}
	return out
}

// Preview returns a bounded, redacted metadata + excerpt view of a package.
func Preview(pkg *Package) PreviewView {
	view := PreviewView{}
	if pkg == nil {
		return view
	}
	view.FindingID = pkg.FindingID
	view.POCID = pkg.POCID
	view.PackageID = pkg.POCID
	view.Status = pkg.Status
	view.Language = pkg.Language
	view.Entrypoint = pkg.Entrypoint
	view.Interpreter = pkg.Interpreter
	view.ManifestSHA256 = pkg.ManifestSHA256
	view.VerificationHash = pkg.VerificationHash
	view.LicenseNote = pkg.Manifest.LicenseNote
	view.RedactionCount = pkg.RedactionCount
	view.Warnings = append([]string{}, pkg.Warnings...)
	view.Files = []PreviewFile{}
	files := append([]PackageFile(nil), pkg.Files...)
	sort.SliceStable(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	total := 0
	for _, pf := range files {
		limit := previewFileBytes
		if remaining := previewTotalBytes - total; remaining < limit {
			limit = remaining
		}
		excerpt := ""
		truncated := false
		if limit > 0 {
			data := pf.Data
			if len(data) > limit {
				cut := limit
				for cut > 0 && !utf8.RuneStart(data[cut]) {
					cut--
				}
				data = data[:cut]
				truncated = true
			}
			excerpt = string(data)
			total += len(data)
		} else {
			truncated = len(pf.Data) > 0
		}
		view.Files = append(view.Files, PreviewFile{
			Path: pf.Path, Role: pf.Role, MediaType: pf.MediaType, SHA256: pf.SHA256,
			Size: pf.Size, Redacted: pf.Redacted, Truncated: truncated, Excerpt: excerpt,
		})
	}
	return view
}

type ValidateLedger struct {
	FindingID                string
	POCID                    string
	ScriptArtifactID         string
	ExpectedCheckJSON        string
	ExpectedVerificationHash string
	FindingVerified          bool
	POCVerified              bool
	HaveFindingStatus        bool
	HavePOCStatus            bool
	// LabEngagement marks the package's engagement as a lab (environment="lab").
	// For labs the package may retain exploited credentials/PII as training data,
	// so the generic secret/PII *pattern* check is skipped. The operator-vault
	// secret check is ALWAYS enforced, lab or not. Real/production targets keep
	// the full strict check. Default false → strict, so any caller that does not
	// set it stays on the conservative path.
	LabEngagement bool
}

var filePathPattern = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

// ValidatePackage validates package structure, path safety, hashes, expected
// check, verification gating, redaction and secret/PII absence.
func ValidatePackage(pkg *Package, ledger *ValidateLedger, redactor *vault.Redactor) []error {
	errs := []error{}
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if redactor == nil {
		return []error{ErrRedactorRequired}
	}
	if pkg == nil {
		return []error{errors.New("poc: package is nil")}
	}
	if pkg.SchemaVersion != 1 {
		add("poc: unsupported package schema version")
	}
	if strings.TrimSpace(pkg.FindingID) == "" || strings.TrimSpace(pkg.POCID) == "" {
		add("poc: finding_id and poc_id are required")
	}
	if err := ValidateExpectedCheck(pkg.Manifest.ExpectedCheck); err != nil {
		add("poc: invalid expected check")
	}
	lang, ok := languageFromString(pkg.Language)
	if !ok {
		add("poc: unsupported language")
	} else {
		wantEntry, wantInterp, _ := languageSpec(lang)
		if pkg.Entrypoint != wantEntry || pkg.Interpreter != wantInterp || pkg.Manifest.Entrypoint != wantEntry || pkg.Manifest.Interpreter != wantInterp {
			add("poc: entrypoint/interpreter do not match language")
		}
	}
	if pkg.Manifest.FindingID != pkg.FindingID || pkg.Manifest.POCID != pkg.POCID || pkg.Manifest.Language != pkg.Language {
		add("poc: manifest identity mismatch")
	}
	if pkg.Manifest.CreatedAt.IsZero() {
		add("poc: manifest created_at is required")
	}
	if pkg.Manifest.NetworkMode != "offline" && pkg.Manifest.NetworkMode != "in_scope_target" {
		add("poc: invalid manifest network mode")
	}
	if strings.TrimSpace(pkg.VerificationHash) == "" || pkg.VerificationHash != pkg.Manifest.VerificationHash {
		add("poc: verification hash missing or mismatched")
	}
	// Expected-check binding is security-critical: the U1 verification hash
	// is computed from the stored expected_check_json, so the manifest copy
	// and the package's expected_check_json must both match that stored check.
	manifestEC := pkg.Manifest.ExpectedCheck
	expectedRaw := strings.TrimSpace(pkg.ExpectedCheckJSON)
	hasExpectedRaw := expectedRaw != ""
	if !hasExpectedRaw {
		add("poc: expected_check_json is required")
	} else if pkgEC, perr := parseExpectedCheckJSON(expectedRaw); perr != nil {
		add("poc: invalid expected_check_json")
	} else if pkgEC != manifestEC {
		add("poc: expected_check_json does not match manifest expected check")
	}
	scriptID := pkg.ScriptArtifactID
	if ledger != nil {
		if ledger.FindingID != "" && ledger.FindingID != pkg.FindingID {
			add("poc: finding binding mismatch")
		}
		if ledger.POCID != "" && ledger.POCID != pkg.POCID {
			add("poc: poc binding mismatch")
		}
		if ledger.ScriptArtifactID != "" {
			if scriptID != "" && scriptID != ledger.ScriptArtifactID {
				add("poc: script artifact binding mismatch")
			}
			scriptID = ledger.ScriptArtifactID
		}
		storedRaw := strings.TrimSpace(ledger.ExpectedCheckJSON)
		if storedRaw == "" {
			// When a ledger is supplied it must carry the stored expected
			// check; otherwise the manifest/package could self-certify a
			// tampered expected check while reusing a verification hash.
			add("poc: stored expected check is required")
		} else {
			if storedEC, lerr := parseExpectedCheckJSON(storedRaw); lerr != nil {
				add("poc: stored expected check is invalid")
			} else if storedEC != manifestEC {
				add("poc: manifest expected check does not match stored expected check")
			}
			if !hasExpectedRaw || expectedRaw != storedRaw {
				add("poc: expected check binding mismatch")
			}
			expectedRaw = storedRaw
		}
		if ledger.HaveFindingStatus && !ledger.FindingVerified {
			add("poc: finding is not verified")
		}
		if ledger.HavePOCStatus && !ledger.POCVerified {
			add("poc: poc is not verified")
		}
		if ledger.ExpectedVerificationHash != "" && pkg.VerificationHash != ledger.ExpectedVerificationHash {
			add("poc: verification hash mismatch")
		}
	}
	if expectedRaw == "" {
		add("poc: expected check binding is required")
	}
	if scriptID == "" {
		add("poc: script artifact id is required")
	} else if expectedRaw != "" {
		wantHash := verify.VerificationHash(pkg.POCID, scriptID, expectedRaw)
		if pkg.VerificationHash != wantHash {
			add("poc: verification hash does not match U1 formula")
		}
	}
	if len(pkg.Files) == 0 || len(pkg.Files) > maxPOCFiles {
		add("poc: invalid file count")
	}
	seenPaths := map[string]bool{}
	var metadataFile *PackageFile
	contentByPath := map[string]PackageFile{}
	var entrypointCount int
	total := int64(0)
	expectedMetadataBytes, _ := PlanPackageArtifact(pkg)
	for i := range pkg.Files {
		pf := pkg.Files[i]
		pathName := pf.Path
		if pathName == "" || len(pathName) > 200 || strings.ContainsRune(pathName, 0) || strings.Contains(pathName, "\\") ||
			strings.HasPrefix(pathName, "/") || strings.Contains(pathName, "..") || path.Clean(pathName) != pathName ||
			!filePathPattern.MatchString(pathName) {
			add("poc: unsafe package file path")
			continue
		}
		if seenPaths[pathName] {
			add("poc: duplicate package file path")
		}
		seenPaths[pathName] = true
		if int64(len(pf.Data)) != pf.Size || sha256Hex(pf.Data) != pf.SHA256 {
			add("poc: package file hash/size mismatch")
		}
		if int64(len(pf.Data)) > maxPOCFileBytes {
			add("poc: package file exceeds per-file cap")
		}
		total += int64(len(pf.Data))
		switch pf.Role {
		case "entrypoint":
			entrypointCount++
			if pf.Path != pkg.Entrypoint {
				add("poc: entrypoint path mismatch")
			}
		case "readme":
			if pf.Path != "README.md" {
				add("poc: README path mismatch")
			}
		case "metadata":
			if pf.Path != "metadata.json" {
				add("poc: metadata path mismatch")
			}
			cp := pf
			metadataFile = &cp
		case "requirements", "fixture", "config":
		default:
			add("poc: unsupported package file role")
		}
		text := string(pf.Data)
		if redactor.RedactString(text) != text {
			add("poc: package file contains vault secret")
		}
		// Lab packages may embed exploited credentials/PII as training data; only
		// the operator-vault secret check above applies to them. Real targets keep
		// the full secret/PII pattern check.
		labRetain := ledger != nil && ledger.LabEngagement
		if !labRetain && (hasPOCSecretPattern(text) || DetectResidualCredentialLeak(pf.Data, redactor, SanitizeOptions{RedactPII: true}) ||
			piiEmailPattern.MatchString(text) || piiPhonePattern.MatchString(text)) {
			add("poc: package file contains secret or PII pattern")
		}
		contentByPath[pathName] = pf
	}
	if total > maxPOCTotalBytes {
		add("poc: package exceeds total size cap")
	}
	if entrypointCount != 1 {
		add("poc: package must contain exactly one entrypoint")
	}
	if metadataFile == nil {
		add("poc: metadata.json is required")
	} else {
		if !bytes.Equal(metadataFile.Data, expectedMetadataBytes) {
			add("poc: metadata.json does not match manifest")
		}
		if pkg.ManifestSHA256 == "" || sha256Hex(metadataFile.Data) != pkg.ManifestSHA256 {
			add("poc: manifest sha256 mismatch")
		}
	}
	// Manifest files must match content files excluding metadata.json.
	manifestSeen := map[string]bool{}
	if len(pkg.Manifest.Files) != len(pkg.Files)-1 {
		add("poc: manifest file count mismatch")
	}
	for _, mf := range pkg.Manifest.Files {
		if mf.Path == "metadata.json" || manifestSeen[mf.Path] {
			add("poc: invalid manifest file entry")
			continue
		}
		manifestSeen[mf.Path] = true
		pf, ok := contentByPath[mf.Path]
		if !ok {
			add("poc: manifest lists missing file")
			continue
		}
		if mf.Role != pf.Role || mf.MediaType != pf.MediaType || mf.SHA256 != pf.SHA256 || mf.Size != pf.Size || mf.Redacted != pf.Redacted {
			add("poc: manifest file metadata mismatch")
		}
	}
	if len(pkg.Manifest.Files) == len(pkg.Files)-1 {
		for p := range contentByPath {
			if p != "metadata.json" && !manifestSeen[p] {
				add("poc: manifest omits package file")
			}
		}
	}
	manifestDigest, manifestSize := computeManifestContentDigest(pkg.Manifest.Files)
	if pkg.Manifest.SHA256 != manifestDigest || pkg.Manifest.Size != manifestSize {
		add("poc: manifest digest/size mismatch")
	}
	// README is mandatory and its content must satisfy the package contract.
	readme, readmeOK := contentByPath["README.md"]
	if !readmeOK {
		add("poc: README.md is required")
	} else if readme.Role != "readme" {
		add("poc: README.md role must be readme")
	} else {
		text := string(readme.Data)
		lower := strings.ToLower(text)
		if !strings.Contains(text, pkg.Interpreter) || !strings.Contains(lower, "prerequisites") ||
			!strings.Contains(lower, "expected") || !strings.Contains(lower, "safety") ||
			!strings.Contains(lower, "cleanup") || !strings.Contains(lower, "license") ||
			!strings.Contains(text, "<TARGET>") || !strings.Contains(text, "<TOKEN>") {
			add("poc: README is missing required sections or placeholders")
		}
		switch pkg.Manifest.ExpectedCheck.Kind {
		case "marker":
			if pkg.Manifest.ExpectedCheck.Value != "" && !strings.Contains(text, pkg.Manifest.ExpectedCheck.Value) {
				add("poc: README missing expected marker")
			}
		case "status":
			if !strings.Contains(text, pkg.Manifest.ExpectedCheck.Value) {
				add("poc: README missing expected status")
			}
		case "http_status":
			if !strings.Contains(text, strconv.Itoa(pkg.Manifest.ExpectedCheck.StatusCode)) {
				add("poc: README missing expected HTTP status")
			}
		case "json_path":
			if !strings.Contains(text, pkg.Manifest.ExpectedCheck.JSONPath) {
				add("poc: README missing expected JSON path")
			}
		}
	}
	return errs
}

func hasPOCSecretPattern(s string) bool {
	if s == "" {
		return false
	}
	red := vault.NewRedactor()
	if DetectResidualCredentialLeak([]byte(s), red, SanitizeOptions{RedactPII: false}) {
		return true
	}
	san, err := sanitizeText([]byte(s), red, SanitizeOptions{RedactPII: false})
	return err != nil || string(san.Data) != s
}
