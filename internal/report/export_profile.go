package report

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	exportProfileSchemaVersion = 2
	// MaxExportPackageFiles bounds the total files exported from all PoC
	// packages in one profile ZIP. MaxExportProfileZIPFiles bounds the total
	// non-directory entries (including manifest.json) in the ZIP.
	MaxExportPackageFiles    = 500
	MaxExportProfileZIPFiles = 1000
	ExportKindHTML           = "html"
	ExportKindNavigator      = "navigator"
	ExportKindPOCFile        = "poc"
	ExportKindEvidenceFile   = "evidence"
	exportSkipInvalid        = "invalid"
	exportSkipRedactionLeak  = "redaction_leak"
)

type ProfileExportOptions struct {
	EngagementID    string
	RunID           string
	Profile         domain.ReportProfile
	Language        string
	IncludeEvidence bool
	// RedactPII is retained for approval payload/API compatibility; effective
	// behavior is default-on and opt-out via IncludePII.
	RedactPII bool
	// IncludePII explicitly disables default PII scrubbing. Secrets/header
	// patterns are always scrubbed.
	IncludePII    bool
	Exempt        FlagExemptor
	PartnerSource PartnerSectionSource
	Now           func() time.Time
}

type ExportApprovalPayload struct {
	Kind            string `json:"kind"`
	ReportRunID     string `json:"report_run_id"`
	EngagementID    string `json:"engagement_id"`
	RunID           string `json:"run_id"`
	Profile         string `json:"profile"`
	Language        string `json:"language"`
	InputHash       string `json:"input_hash"`
	Format          string `json:"format"`
	IncludeEvidence bool   `json:"include_evidence"`
	RedactPII       bool   `json:"redact_pii"`
}

type ExportApprovalRequest struct {
	ReportRunID     string
	Format          string
	Language        string
	IncludeEvidence bool
	// RedactPII is retained for approval payload/API compatibility; effective
	// behavior is default-on and opt-out via IncludePII.
	RedactPII bool
	// IncludePII explicitly disables default PII scrubbing.
	IncludePII bool
}

func ExportApprovalHash(p ExportApprovalPayload) (string, error) {
	return policy.CanonicalApprovalHash(string(domain.ApprovalKindReportExport), p)
}

func scrubExportOutput(data []byte, redactor *vault.Redactor, redactPII bool) ([]byte, error) {
	if redactor == nil {
		return nil, ErrRedactorRequired
	}
	san, err := poc.Sanitize(data, redactor, poc.SanitizeOptions{RedactPII: redactPII})
	if err != nil {
		return nil, err
	}
	if redactor.RedactString(string(san.Data)) != string(san.Data) {
		return nil, ErrRedactionLeak
	}
	return san.Data, nil
}

func scrubExportOutputExempt(data []byte, redactor *vault.Redactor, redactPII bool, exempt FlagExemptor) ([]byte, error) {
	if exempt == nil {
		return scrubExportOutput(data, redactor, redactPII)
	}
	if redactor == nil {
		return nil, ErrRedactorRequired
	}
	san, err := poc.Sanitize(data, redactor, poc.SanitizeOptions{RedactPII: redactPII})
	if err != nil {
		return nil, err
	}
	out := []byte(exempt.RedactExcept(string(san.Data)))
	if exempt.RedactExcept(string(out)) != string(out) {
		return nil, ErrRedactionLeak
	}
	return out, nil
}

func validateExportEntryExempt(name string, data []byte, redactor *vault.Redactor, redactPII bool, exempt FlagExemptor) error {
	if exempt == nil {
		return validateExportEntry(name, data, redactor, redactPII)
	}
	if exempt.RedactExcept(string(data)) != string(data) {
		return ErrRedactionLeak
	}
	if strings.EqualFold(name, "report.html") {
		if err := validateStandaloneHTMLSafety(data); err != nil {
			return ErrRedactionLeak
		}
	}
	return nil
}

func validateNoLeak(data []byte, redactor *vault.Redactor) error {
	if redactor == nil {
		return ErrRedactorRequired
	}
	if redactor.RedactString(string(data)) != string(data) {
		return ErrRedactionLeak
	}
	return nil
}

// validateExportEntry applies the same secret/header/PII floor as the
// sanitizer to already-generated output. Calling Sanitize again must be a
// no-op; any change means a secret, Authorization/Cookie header, API key,
// password assignment or PII survived the earlier scrub.
func validateExportEntry(name string, data []byte, redactor *vault.Redactor, redactPII bool) error {
	if err := validateNoLeak(data, redactor); err != nil {
		return ErrRedactionLeak
	}
	if poc.DetectResidualCredentialLeak(data, redactor, poc.SanitizeOptions{RedactPII: redactPII}) {
		return ErrRedactionLeak
	}
	if hasSecretPattern(string(data)) {
		return ErrRedactionLeak
	}
	if redactPII && hasPIIPattern(string(data)) {
		return ErrRedactionLeak
	}
	if strings.EqualFold(name, "report.html") {
		if err := validateStandaloneHTMLSafety(data); err != nil {
			return ErrRedactionLeak
		}
	}
	return nil
}

func effectiveRedactPII(includePII bool) bool { return !includePII }

// exportExemptForProfile scopes partner flag exemptions to the partner_redteam
// report profile only. Other profiles must use the normal vault/PII redactor
// floor; applying the partner base-exemption pipeline to them can alter or
// reject otherwise valid rendered output.
func exportExemptForProfile(profile domain.ReportProfile, exempt FlagExemptor) FlagExemptor {
	if profile == domain.ReportProfilePartnerRedteam {
		return exempt
	}
	return nil
}

func checkExportProfileFileCaps(pocFiles, totalFiles int) error {
	if pocFiles < 0 || totalFiles < 0 || pocFiles > MaxExportPackageFiles || totalFiles > MaxExportProfileZIPFiles {
		return errExportTooLarge
	}
	return nil
}

func uniqueExportFolder(base string, used map[string]bool) string {
	if base == "" {
		base = "finding"
	}
	name := base
	for i := 2; ; i++ {
		if !used[name] {
			used[name] = true
			return name
		}
		suffix := fmt.Sprintf("-%d", i)
		cut := base
		if len(cut)+len(suffix) > maxExportNameLength {
			cut = strings.Trim(cut[:maxExportNameLength-len(suffix)], "_-")
		}
		name = cut + suffix
	}
}

// ExportProfileZIP builds a deterministic profile report ZIP containing the
// localized report (MD/HTML/JSON), graph, ATT&CK Navigator layer, verified PoC
// packages, optional sanitized evidence artifacts and a schema v2 manifest.
// It requires a non-nil redactor and verifier and never executes PoC content.
func ExportProfileZIP(ctx context.Context, deps Deps, opts ProfileExportOptions) ([]byte, ExportManifest, error) {
	if deps.Store == nil {
		return nil, ExportManifest{}, ErrStoreRequired
	}
	if deps.Verify == nil || deps.Verify.Store == nil {
		return nil, ExportManifest{}, ErrVerifyRequired
	}
	if deps.Redactor == nil {
		return nil, ExportManifest{}, ErrRedactorRequired
	}
	lang, err := normalizeExportLang(opts.Language)
	if err != nil {
		return nil, ExportManifest{}, err
	}
	profile := opts.Profile
	if profile == "" {
		profile = domain.DefaultReportProfile
	}
	if !profile.Valid() {
		return nil, ExportManifest{}, errors.New("report: invalid profile")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, ExportManifest{}, errExportInterrupted
	}
	if opts.Now != nil {
		deps.Now = opts.Now
	}
	redactPII := effectiveRedactPII(opts.IncludePII)
	exempt := exportExemptForProfile(profile, opts.Exempt)
	buildOpts := BuildDocumentOptions{EngagementID: opts.EngagementID, RunID: opts.RunID, Profile: profile, IncludePII: opts.IncludePII, Exempt: exempt, PartnerSource: opts.PartnerSource}
	doc, ledger, err := BuildDocument(ctx, deps, buildOpts)
	if err != nil {
		return nil, ExportManifest{}, err
	}
	if errs := ValidateDocument(doc, ledger, deps.Redactor); len(errs) > 0 {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	rr, err := RenderProfile(doc, lang)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	if errs := ValidateProfileRendered(rr, doc, ledger, deps.Redactor); len(errs) > 0 {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	// report.md
	mdRaw, err := RenderProfileMarkdown(doc, lang)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	mdData, err := scrubExportOutputExempt([]byte(mdRaw), deps.Redactor, redactPII, exempt)
	if err != nil {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	// report.html
	htmlRaw, err := RenderHTML(doc, rr)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	htmlData, err := scrubExportOutputExempt(htmlRaw, deps.Redactor, redactPII, exempt)
	if err != nil {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	if err := validateStandaloneHTMLSafety(htmlData); err != nil {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	// report.json
	jsonRaw, err := RenderDocumentJSON(doc)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	jsonData, err := scrubExportOutputExempt(jsonRaw, deps.Redactor, redactPII, exempt)
	if err != nil || !json.Valid(jsonData) {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	// graph
	graphJSONRaw, err := RenderGraphJSON(doc.Graph)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	graphJSONData, err := scrubExportOutputExempt(graphJSONRaw, deps.Redactor, redactPII, exempt)
	if err != nil || !json.Valid(graphJSONData) {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	graphMMDData, err := scrubExportOutputExempt([]byte(RenderGraphMMD(doc.Graph)), deps.Redactor, redactPII, exempt)
	if err != nil {
		return nil, ExportManifest{}, errExportValidationFailed
	}
	// ATT&CK Navigator
	navRaw, err := BuildAttackNavigatorLayer(doc)
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	navData, err := scrubExportOutputExempt(navRaw, deps.Redactor, redactPII, exempt)
	if err != nil || !json.Valid(navData) {
		return nil, ExportManifest{}, errExportRenderFailed
	}

	manifest := ExportManifest{
		SchemaVersion: exportProfileSchemaVersion,
		GeneratedAt:   doc.GeneratedAt,
		Kind:          "profile_report",
		RunID:         doc.RunID,
		EngagementID:  doc.EngagementID,
		Profile:       string(profile),
		InputHash:     doc.InputHash,
		Language:      lang,
		Files:         []ExportFile{},
		Skipped:       []ExportSkipped{},
	}
	entries := map[string]exportEntry{}
	usedPaths := map[string]bool{}
	entries["poc/"] = exportEntry{name: "poc/", dir: true}
	entries["evidence/"] = exportEntry{name: "evidence/", dir: true}
	addContent := func(path, kind, trust, provenance string, data []byte, targetEvidence bool) {
		sum := sha256.Sum256(data)
		manifest.Files = append(manifest.Files, ExportFile{
			Path: path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)),
			Kind: kind, Trust: trust, Provenance: provenance,
		})
		entries[path] = exportEntry{name: path, data: append([]byte(nil), data...), targetEvidence: targetEvidence}
		usedPaths[path] = true
	}
	addContent("report.md", ExportKindReport, ExportTrustGenerated, ExportProvenanceBuild, mdData, false)
	addContent("report.html", ExportKindHTML, ExportTrustGenerated, ExportProvenanceBuild, htmlData, false)
	addContent("report.json", ExportKindModel, ExportTrustGenerated, ExportProvenanceBuild, jsonData, false)
	addContent("graph.json", ExportKindGraphJSON, ExportTrustGenerated, ExportProvenanceBuild, graphJSONData, false)
	addContent("graph.mmd", ExportKindGraphMMD, ExportTrustGenerated, ExportProvenanceBuild, graphMMDData, false)
	addContent("attack-navigator.json", ExportKindNavigator, ExportTrustGenerated, ExportProvenanceBuild, navData, false)

	skip := func(target, reason string) {
		manifest.Skipped = append(manifest.Skipped, ExportSkipped{ArtifactID: target, Reason: reason})
	}
	// Verified PoC packages (main verified findings only). Folder names come
	// from the shared deterministic mapping used by profile rendering.
	pocFolders := pocFolderMapping(doc)
	pocFileCount := 0
	for _, f := range mainFindings(doc) {
		if f.POC == nil {
			continue
		}
		pkg, perr := poc.BuildPackage(ctx, poc.BuildDeps{
			Store: deps.Store, Artifacts: deps.Artifacts, Redactor: deps.Redactor, Now: deps.Now,
		}, poc.BuildInput{
			EngagementID: doc.EngagementID, RunID: doc.RunID,
			FindingID: f.ID, POCID: f.POC.ID, RedactPII: redactPII,
		})
		if perr != nil {
			if errors.Is(perr, poc.ErrRedactorRequired) {
				return nil, ExportManifest{}, ErrRedactorRequired
			}
			skip(f.POC.ID, exportSkipInvalid)
			continue
		}
		pLedger := &poc.ValidateLedger{
			FindingID: f.ID, POCID: f.POC.ID,
			FindingVerified: f.VerificationStatus == "verified", HaveFindingStatus: true,
		}
		if pocs, err := deps.Store.GetPOC(ctx, f.POC.ID); err == nil {
			pLedger.ScriptArtifactID = pocs.ScriptArtifactID
			pLedger.ExpectedCheckJSON = pocs.ExpectedCheckJSON
		}
		if verrs := poc.ValidatePackage(pkg, pLedger, deps.Redactor); len(verrs) > 0 {
			return nil, ExportManifest{}, errExportValidationFailed
		}
		folder := pocFolders[f.ID]
		if folder == "" {
			folder = pocFolderBase(f.ID)
		}
		for _, pf := range pkg.Files {
			if pf.Path == "" || strings.Contains(pf.Path, "..") || strings.HasPrefix(pf.Path, "/") || strings.Contains(pf.Path, "\\") {
				return nil, ExportManifest{}, errExportValidationFailed
			}
			if err := validateNoLeak(pf.Data, deps.Redactor); err != nil {
				return nil, ExportManifest{}, ErrRedactionLeak
			}
			path := "poc/" + folder + "/" + pf.Path
			if usedPaths[path] {
				return nil, ExportManifest{}, errExportValidationFailed
			}
			pocFileCount++
			if err := checkExportProfileFileCaps(pocFileCount, 0); err != nil {
				return nil, ExportManifest{}, err
			}
			addContent(path, ExportKindPOCFile, "derived", "poc_package:"+f.ID, pf.Data, false)
		}
	}
	// Evidence artifacts (sanitized, capped, deduped by ID/SHA).
	if opts.IncludeEvidence {
		evIDs := map[string]bool{}
		for _, f := range doc.Findings {
			for _, ev := range f.Evidence {
				if ev.ArtifactID != "" {
					evIDs[ev.ArtifactID] = true
				}
			}
		}
		for _, a := range doc.Appendix.Artifacts {
			if a.ID != "" {
				evIDs[a.ID] = true
			}
		}
		candidates := make([]string, 0, len(evIDs))
		for id := range evIDs {
			candidates = append(candidates, id)
		}
		sort.Strings(candidates)
		limits := defaultExportLimits()
		seenSHA := map[string]bool{}
		var totalEvidence int64
		for _, id := range candidates {
			if err := ctx.Err(); err != nil {
				return nil, ExportManifest{}, errExportInterrupted
			}
			if deps.Artifacts == nil {
				skip(id, ExportSkipUnreadable)
				continue
			}
			meta, err := deps.Store.GetArtifact(ctx, id)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					skip(id, ExportSkipMissing)
				} else {
					skip(id, ExportSkipUnreadable)
				}
				continue
			}
			// Sealed V5 evidence ciphertext artifacts are handled by the
			// authorized evidence bundle below; never package the opaque
			// ciphertext as a duplicate evidence entry.
			if meta.MediaType == evidence.SealedEvidenceMediaType {
				continue
			}
			data, rec, err := deps.Artifacts.Read(ctx, id, limits.maxArtifactBytes+1)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
					skip(id, ExportSkipMissing)
				} else {
					skip(id, ExportSkipUnreadable)
				}
				continue
			}
			if int64(len(data)) > limits.maxArtifactBytes {
				skip(id, ExportSkipTooLarge)
				continue
			}
			origSum := sha256.Sum256(data)
			origSHA := hex.EncodeToString(origSum[:])
			if !artifactIntegrityMatches(meta, origSHA, int64(len(data))) || !artifactIntegrityMatches(rec, origSHA, int64(len(data))) {
				skip(id, ExportSkipIntegrityMismatch)
				continue
			}
			if seenSHA[origSHA] {
				skip(id, ExportSkipDuplicate)
				continue
			}
			clean, err := scrubExportOutputExempt(data, deps.Redactor, redactPII, exempt)
			if err != nil {
				return nil, ExportManifest{}, ErrRedactionLeak
			}
			if totalEvidence+int64(len(clean)) > limits.maxTotalBytes {
				skip(id, ExportSkipTotalCapReached)
				continue
			}
			prov := sanitizeInline(meta.Provenance, 300)
			if red := deps.Redactor.RedactString(prov); red != prov {
				prov = sanitizeInline(red, 300)
			}
			base := buildExportBaseName(ExportKindEvidence, id, prov)
			path := uniqueExportPath("evidence/", base, usedPaths)
			addContent(path, ExportKindEvidenceFile, sanitizeExportTrust(meta.Trust), prov, clean, false)
			seenSHA[origSHA] = true
			totalEvidence += int64(len(clean))
		}
		bundle, berr := collectEvidenceBundle(ctx, deps, opts.EngagementID, opts.RunID, limits, limits.maxTotalBytes-totalEvidence)
		if berr != nil {
			return nil, ExportManifest{}, berr
		}
		bundle.appendToManifest(&manifest, entries, usedPaths, addContent, deps.Redactor)
	}
	sort.SliceStable(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	sort.SliceStable(manifest.Skipped, func(i, j int) bool {
		if manifest.Skipped[i].ArtifactID != manifest.Skipped[j].ArtifactID {
			return manifest.Skipped[i].ArtifactID < manifest.Skipped[j].ArtifactID
		}
		return manifest.Skipped[i].Reason < manifest.Skipped[j].Reason
	})
	sort.SliceStable(manifest.Evidence, func(i, j int) bool {
		if manifest.Evidence[i].Path != manifest.Evidence[j].Path {
			return manifest.Evidence[i].Path < manifest.Evidence[j].Path
		}
		return manifest.Evidence[i].CaptureID < manifest.Evidence[j].CaptureID
	})
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	manifestJSON = append(manifestJSON, '\n')
	cleanManifest, err := scrubExportOutputExempt(manifestJSON, deps.Redactor, redactPII, exempt)
	if err != nil {
		return nil, ExportManifest{}, ErrRedactionLeak
	}
	if !json.Valid(cleanManifest) {
		return nil, ExportManifest{}, errExportRenderFailed
	}
	entries["manifest.json"] = exportEntry{name: "manifest.json", data: cleanManifest}
	// Final leak scan on every generated entry (secrets, headers, PII and
	// standalone HTML safety), plus deterministic file-count caps.
	totalFiles := 0
	for name, entry := range entries {
		if entry.dir {
			continue
		}
		totalFiles++
		if entry.targetEvidence {
			if err := validateTargetEvidenceEntry(name, entry.data, deps.Redactor); err != nil {
				return nil, ExportManifest{}, err
			}
			continue
		}
		if err := validateExportEntryExempt(name, entry.data, deps.Redactor, redactPII, exempt); err != nil {
			return nil, ExportManifest{}, err
		}
	}
	if err := checkExportProfileFileCaps(pocFileCount, totalFiles); err != nil {
		return nil, ExportManifest{}, err
	}
	zipBytes, err := buildDeterministicZIP(entries, doc.GeneratedAt)
	if err != nil {
		return nil, ExportManifest{}, err
	}
	if int64(len(zipBytes)) > MaxExportZIPBytes {
		return nil, ExportManifest{}, errExportTooLarge
	}
	return zipBytes, manifest, nil
}

var _ = fmt.Sprintf
