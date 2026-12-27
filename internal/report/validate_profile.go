package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/vault"
)

var (
	allowedSeverities      = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}
	allowedAppendixReasons = map[string]bool{
		"unverified": true, "candidate": true, "rejected": true,
		"poc_not_replayed": true, "insufficient_lab_replays": true,
	}
	rawHTMLPattern      = regexp.MustCompile(`(?i)<\s*/?\s*(script|style|iframe|object|embed|img|svg|html|body)\b`)
	rawTagPattern       = regexp.MustCompile(`(?i)<\s*/?\s*[a-z][^>]*>`)
	dangerSchemePattern = regexp.MustCompile(`(?i)(javascript:|data:)`)
	eventHandlerPattern = regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`)
	cvssAnyPattern      = regexp.MustCompile(`(?i)CVSS\s*[:=]\s*[0-9]`)
)

// ValidateDocument validates the canonical document against its grounding
// ledger and redactor. It collects all errors deterministically and never
// echoes raw secret values.
func ValidateDocument(doc *Document, ledger *Ledger, redactor *vault.Redactor) []error {
	errs := []error{}
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}
	if redactor == nil {
		return []error{ErrRedactorRequired}
	}
	if doc == nil {
		return []error{errors.New("report: document is nil")}
	}
	if ledger == nil || ledger.Doc == nil {
		return []error{errors.New("report: document grounding ledger is required")}
	}
	if doc.Version != DocumentVersion {
		add("report: unsupported document version %d", doc.Version)
	}
	if !doc.Profile.Valid() {
		add("report: invalid profile %q", doc.Profile)
	}
	if doc.Environment != "lab" && doc.Environment != "production" {
		add("report: invalid environment")
	}
	if ledger.Doc.Environment != "" && doc.Environment != ledger.Doc.Environment {
		add("report: environment does not match stored engagement environment")
	}
	seenIDs := map[string]bool{}
	for i, f := range doc.Findings {
		path := fmt.Sprintf("findings[%d]", i)
		if f.ID == "" {
			add("%s: empty finding id", path)
			continue
		}
		if seenIDs[f.ID] {
			add("%s: duplicate finding id", path)
		}
		seenIDs[f.ID] = true
		stored, ok := ledger.Doc.Findings[f.ID]
		if !ok {
			add("%s: finding id is not grounded", path)
			continue
		}
		if !reflect.DeepEqual(f, stored) {
			add("%s: finding fields do not match stored ground truth", path)
		}
		if !allowedSeverities[f.Severity] {
			add("%s: invalid severity", path)
		}
		if f.AppendixReason == "" {
			if f.VerificationStatus != "verified" || !ledger.Doc.FindingVerified[f.ID] {
				add("%s: unverified finding in main sections", path)
			}
			if f.POC != nil {
				if !ledger.Doc.POCGated[f.ID] {
					add("%s: PoC reference is not gated by a verified replay", path)
				}
				// Canonical U1 findings must meet the replay gate; legacy M5
				// verified case items are gated by their stored M5 verdict and
				// have no U1 lab replay rows.
				if f.Canonical && ledger.Doc.PassingReplays[f.ID] < ledger.Doc.RequiredReplays[f.ID] {
					add("%s: PoC reference has insufficient lab replays", path)
				}
			}
			if doc.Profile == domain.ReportProfileBugBounty {
				if strings.TrimSpace(f.Title) == "" || strings.TrimSpace(f.Severity) == "" ||
					len(f.AffectedAssets) == 0 || strings.TrimSpace(f.Summary) == "" ||
					len(f.ReproductionSteps) == 0 || strings.TrimSpace(f.Impact) == "" ||
					strings.TrimSpace(f.Remediation) == "" || len(f.Evidence) == 0 {
					add("%s: bug bounty verified finding is missing required fields", path)
				}
			}
			if (f.Severity == "high" || f.Severity == "critical") &&
				(strings.TrimSpace(f.Impact) == "" || strings.TrimSpace(f.Remediation) == "") {
				add("%s: high/critical verified finding requires grounded impact and remediation", path)
			}
		} else {
			if !allowedAppendixReasons[f.AppendixReason] {
				add("%s: invalid appendix reason", path)
			}
			if f.VerificationStatus == "verified" && ledger.Doc.FindingVerified[f.ID] {
				add("%s: verified finding placed in appendix", path)
			}
		}
		if f.CVSSVector != "" {
			if !cvss31Pattern.MatchString(f.CVSSVector) {
				add("%s: invalid CVSS vector", path)
			}
			if stored.CVSSVector == "" {
				add("%s: CVSS vector added without stored vector", path)
			}
		}
		if f.CVSSScore != nil && (f.CVSSVector == "" || *f.CVSSScore < 0 || *f.CVSSScore > 10) {
			add("%s: invalid CVSS score", path)
		}
		for _, c := range f.CWEIDs {
			if !cweIDPattern.MatchString(c) {
				add("%s: invalid CWE id", path)
			}
		}
		for _, c := range f.CVEIDs {
			if !cveIDPattern.MatchString(c) || !ledger.hasCVE(c) {
				add("%s: CVE id is invalid or not grounded", path)
			}
		}
		for _, t := range f.ATTACKTechniques {
			if !techniquePattern.MatchString(t) || !groundedTechnique(t, doc, ledger) {
				add("%s: technique id is invalid or not grounded", path)
			}
		}
		for j, ev := range f.Evidence {
			if !groundedEvidenceRef(ev, stored, ledger) {
				add("%s.evidence[%d]: evidence reference is not grounded", path, j)
			}
		}
		if f.POC != nil {
			rec, ok := ledger.Doc.POCs[f.POC.ID]
			if !ok || !reflect.DeepEqual(*f.POC, rec) {
				add("%s: PoC reference is not grounded", path)
			}
		}
		if f.Verification != nil {
			if f.Verification.POCID != "" && ledger.Doc.POCs[f.Verification.POCID].ID == "" {
				add("%s: verification PoC id is not grounded", path)
			}
			if f.Verification.RequiredReplays < 1 || f.Verification.PassingLabReplays < 0 {
				add("%s: invalid verification replay counts", path)
			}
		}
	}
	// Actions grounding.
	groundedTechs := map[string]bool{}
	for _, f := range doc.Findings {
		for _, t := range f.ATTACKTechniques {
			groundedTechs[t] = true
		}
	}
	for _, s := range doc.AttackSteps {
		groundedTechs[s.TechniqueID] = true
	}
	for i, a := range doc.Actions {
		path := fmt.Sprintf("actions[%d]", i)
		grounded := false
		if a.EventSeq > 0 {
			if !ledger.hasEvent(a.EventSeq) {
				add("%s: unknown event seq", path)
			} else {
				grounded = true
			}
		}
		if a.InvocationID != "" {
			if !ledger.hasInvocation(a.InvocationID) {
				add("%s: unknown invocation id", path)
			} else {
				grounded = true
			}
		}
		if a.CaseItemID != "" {
			if !ledger.hasCaseItem(a.CaseItemID) {
				add("%s: unknown case item id", path)
			} else {
				grounded = true
			}
		}
		if a.AttackStepID != "" {
			if _, ok := ledger.Doc.AttackSteps[a.AttackStepID]; !ok {
				add("%s: unknown attack step id", path)
			} else {
				grounded = true
			}
		}
		if strings.HasPrefix(a.SourceID, "persistence:") {
			if !ledger.Doc.Persistence[strings.TrimPrefix(a.SourceID, "persistence:")] {
				add("%s: unknown persistence source", path)
			} else {
				grounded = true
			}
		}
		if !grounded && a.SourceID == "" {
			add("%s: action has no stored source", path)
		}
		for _, id := range a.ArtifactIDs {
			if !ledger.hasArtifact(id) {
				add("%s: unknown artifact id", path)
			}
		}
		for _, t := range a.ATTACKTechniques {
			if !techniquePattern.MatchString(t) || !groundedTechs[t] {
				add("%s: technique id is not grounded", path)
			}
		}
	}
	// Attack steps & matrix.
	for i, s := range doc.AttackSteps {
		path := fmt.Sprintf("attack_steps[%d]", i)
		stored, ok := ledger.Doc.AttackSteps[s.ID]
		if !ok || !reflect.DeepEqual(s, stored) {
			add("%s: attack step is not grounded", path)
		}
		if !techniquePattern.MatchString(s.TechniqueID) {
			add("%s: invalid technique id", path)
		}
		for _, id := range strings.Split(s.EvidenceRef, ",") {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if _, ok := ledger.Doc.Evidence[id]; !ok && !ledger.hasArtifact(id) {
				add("%s: evidence reference is not grounded", path)
			}
		}
	}
	for _, tc := range doc.AttackMatrix.Techniques {
		if !techniquePattern.MatchString(tc.TechniqueID) {
			add("attack_matrix: invalid technique id")
		}
	}
	// Cleanup grounding.
	for i, c := range doc.Cleanup {
		path := fmt.Sprintf("cleanup[%d]", i)
		stored, ok := ledger.Doc.Cleanup[c.ID]
		if !ok {
			add("%s: cleanup record is not grounded", path)
			continue
		}
		if !reflect.DeepEqual(c, stored) {
			add("%s: cleanup record does not match stored status/attestation", path)
		}
		if c.Status != stored.Status {
			add("%s: cleanup status tampered", path)
		}
	}
	// Indicators.
	for i, ind := range doc.Indicators {
		path := fmt.Sprintf("indicators[%d]", i)
		key := ind.Type + "\x00" + ind.Value + "\x00" + ind.SourceEvidenceID
		if !ledger.Doc.Indicators[key] {
			add("%s: indicator is not grounded", path)
		}
		if _, ok := ledger.Doc.Evidence[ind.SourceEvidenceID]; !ok {
			if _, ok2 := ledger.Doc.AttackSteps[ind.SourceEvidenceID]; !ok2 {
				add("%s: indicator source is not grounded", path)
			}
		}
	}
	if doc.PersistenceNotPerformed && len(doc.PersistenceTimeline) > 0 {
		add("persistence_not_performed conflicts with persistence timeline")
	}
	// Citations.
	v := &validator{}
	for i, c := range doc.Appendix.References {
		path := fmt.Sprintf("appendix.references[%d]", i)
		v.citation(path, c, ledger)
		if c.URL != "" {
			if u, ok := safeHTTPURL(c.URL); !ok {
				v.addf("%s: invalid citation URL", path)
			} else if !ledger.hasURL(u) && !(ledger.Doc != nil && ledger.Doc.URLs[u]) {
				v.addf("%s: citation URL is not grounded", path)
			}
		}
	}
	errs = append(errs, v.errs...)
	// Grounding hash tamper check (generated_at/warnings excluded).
	if doc.InputHash != "" {
		if h, err := doc.ComputeInputHash(); err != nil || h != doc.InputHash {
			add("report: input_hash does not match document content")
		}
	}
	// Redaction and secret/PII safety floor.
	raw, err := json.Marshal(doc)
	if err != nil {
		add("report: document cannot be serialized")
	} else {
		text := string(raw)
		if doc.exempt != nil {
			if doc.exempt.RedactExcept(text) != text {
				add("report: redaction leak detected")
			}
		} else {
			if redactor.RedactString(text) != text {
				add("report: redaction leak detected")
			}
			if hasSecretPattern(text) || poc.DetectResidualCredentialLeak(raw, redactor, poc.SanitizeOptions{RedactPII: false}) {
				add("report: secret pattern detected")
			}
		}
		if !doc.allowPII && hasPIIPattern(text) {
			add("report: PII pattern detected")
		}
		if hasRawHTML(text) {
			add("report: raw HTML or unsafe URI detected")
		}
	}
	return errs
}

func groundedTechnique(t string, doc *Document, ledger *Ledger) bool {
	for _, s := range doc.AttackSteps {
		if s.TechniqueID == t {
			return true
		}
	}
	for _, s := range ledger.Doc.AttackSteps {
		if s.TechniqueID == t {
			return true
		}
	}
	for _, f := range ledger.Doc.Findings {
		for _, ft := range f.ATTACKTechniques {
			if ft == t {
				return true
			}
		}
	}
	return false
}

func groundedEvidenceRef(ev EvidenceRef, stored DocumentFinding, ledger *Ledger) bool {
	// Canonical evidence refs carry the canonical evidence kind and ID.
	if rec, ok := ledger.Doc.Evidence[ev.ID]; ok {
		if ev.Kind != string(rec.Kind) || ev.ArtifactID != rec.ArtifactID {
			return false
		}
		if ref, ok := ledger.Doc.EvidenceRefs[ev.Kind+"\x00"+ev.ID]; ok && ref.Excerpt != ev.Excerpt {
			return false
		}
		return true
	}
	// Legacy M5 evidence refs.
	switch ev.Kind {
	case "case_item":
		return ledger.hasCaseItem(ev.ID)
	case "artifact":
		id := ev.ArtifactID
		if id == "" {
			id = ev.ID
		}
		return ledger.hasArtifact(id) && (ev.ID == "" || ledger.hasArtifact(ev.ID))
	case "invocation":
		id := ev.InvocationID
		if id == "" {
			id = ev.ID
		}
		return ledger.hasInvocation(id) && (ev.ID == "" || ledger.hasInvocation(ev.ID))
	case "event":
		if ev.EventSeq == nil {
			return false
		}
		return ledger.hasEvent(*ev.EventSeq) && ev.ID == fmt.Sprintf("%d", *ev.EventSeq)
	default:
		// Check stored finding's evidence list binding for unknown kinds.
		for _, se := range stored.Evidence {
			if se == ev {
				return true
			}
		}
		return false
	}
}

func hasSecretPattern(s string) bool {
	if s == "" {
		return false
	}
	opts := poc.SanitizeOptions{RedactPII: false}
	red := vault.NewRedactor()
	if poc.DetectResidualCredentialLeak([]byte(s), red, opts) {
		return true
	}
	// Sanitizer errors are fail-closed; do not treat benign serialization
	// normalization (for example re-encoding JSON escapes or a placeholder
	// that a second scrub trims) as a leaked secret when the residual detector
	// reports the content is clean.
	if _, err := poc.Sanitize([]byte(s), red, opts); err != nil {
		return true
	}
	// The JSON-aware residual guard can miss malformed credential fragments
	// embedded inside JSON string values (for example an unclosed multiline
	// quoted assignment). Inspect decoded JSON string leaves with the same
	// plain-text residual detector.
	return jsonLeafHasResidual(s, opts, 0, 4)
}

func hasPIIPattern(s string) bool {
	if s == "" {
		return false
	}
	opts := poc.SanitizeOptions{RedactPII: true}
	red := vault.NewRedactor()
	if poc.DetectResidualCredentialLeak([]byte(s), red, opts) {
		return true
	}
	if _, err := poc.Sanitize([]byte(s), red, opts); err != nil {
		return true
	}
	return jsonLeafHasResidual(s, opts, 0, 4)
}

func jsonLeafHasResidual(raw string, opts poc.SanitizeOptions, depth, maxDepth int) bool {
	if depth > maxDepth {
		return false
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 4<<20 {
		return false
	}
	var v any
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return false
	}
	red := vault.NewRedactor()
	budget := 4 << 20
	var walk func(any) bool
	walk = func(node any) bool {
		switch t := node.(type) {
		case string:
			budget -= len(t)
			if budget < 0 {
				return true
			}
			if t == "" {
				return false
			}
			if poc.DetectResidualCredentialLeak([]byte(t), red, opts) {
				return true
			}
			if depth < maxDepth {
				if inner := strings.TrimSpace(t); strings.HasPrefix(inner, "{") || strings.HasPrefix(inner, "[") || strings.HasPrefix(inner, "\"") {
					if jsonLeafHasResidual(inner, opts, depth+1, maxDepth) {
						return true
					}
				}
			}
		case []any:
			for _, item := range t {
				if walk(item) {
					return true
				}
			}
		case map[string]any:
			for k, item := range t {
				if k != "" && poc.DetectResidualCredentialLeak([]byte(k), red, opts) {
					return true
				}
				if walk(item) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}

func hasRawHTML(s string) bool {
	return rawHTMLPattern.MatchString(s) || rawTagPattern.MatchString(s) || eventHandlerPattern.MatchString(s) ||
		dangerSchemePattern.MatchString(s)
}

// ValidateNarrative validates LLM narrative text: plain text only, no invented
// IDs/URLs/CVEs/ATT&CK/CVSS/severity or unsafe markup/secrets.
func validateNarrativeGrounded(narrative string, doc *Document, ledger *Ledger, redactor *vault.Redactor) []error {
	errs := []error{}
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if redactor == nil {
		return []error{ErrRedactorRequired}
	}
	text := strings.TrimSpace(narrative)
	if text == "" {
		add("narrative: empty narrative")
		return errs
	}
	if utf8Len(text) > MaxNarrativeRunes {
		add("narrative: exceeds length cap")
	}
	if strings.Contains(text, "<") || strings.Contains(text, ">") || strings.Contains(text, "```") || strings.Contains(text, "#") {
		add("narrative: must be plain text without markup or headings")
	}
	if dangerSchemePattern.MatchString(text) || rawHTMLPattern.MatchString(text) {
		add("narrative: unsafe markup or URI")
	}
	if strings.Contains(text, "http://") || strings.Contains(text, "https://") || strings.Contains(text, "www.") {
		add("narrative: URLs are not allowed")
	}
	if cvePattern.MatchString(text) {
		add("narrative: CVE identifiers are not allowed")
	}
	if techniqueAnywhere.MatchString(text) {
		add("narrative: ATT&CK identifiers are not allowed")
	}
	if cweIDPattern.MatchString(text) || regexp.MustCompile(`\bCWE-\d+\b`).MatchString(text) {
		add("narrative: CWE identifiers are not allowed")
	}
	if uuidPattern.MatchString(text) {
		add("narrative: UUID identifiers are not allowed")
	}
	if cvssAnyPattern.MatchString(text) || strings.Contains(strings.ToUpper(text), "CVSS:") {
		add("narrative: CVSS score is not allowed")
	}
	if redactor.RedactString(text) != text || hasSecretPattern(text) {
		add("narrative: secret material detected")
	}
	if doc != nil && !doc.allowPII && hasPIIPattern(text) {
		add("narrative: PII detected")
	}
	// Severity words may only refer to severities present in grounded findings.
	allowedSev := map[string]bool{}
	if doc != nil {
		for _, f := range doc.Findings {
			allowedSev[strings.ToLower(f.Severity)] = true
		}
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if regexp.MustCompile(`(?i)\b`+sev+`\b`).MatchString(text) && !allowedSev[sev] {
			add("narrative: severity claim not grounded in document")
		}
	}
	return errs
}

type NarrativeRequest struct {
	EngagementID     string               `json:"engagement_id"`
	RunID            string               `json:"run_id"`
	Profile          domain.ReportProfile `json:"profile"`
	Language         string               `json:"language"`
	Digest           string               `json:"digest"`
	ValidationErrors []string             `json:"validation_errors,omitempty"`
	Attempt          int                  `json:"attempt"`
}

type NarrativeResult struct {
	Narrative string `json:"narrative"`
	Summary   string `json:"summary"`
}

type NarrativeFunc func(ctx context.Context, req NarrativeRequest) (NarrativeResult, error)

type NarrativeStatus struct {
	Requested bool   `json:"requested"`
	Included  bool   `json:"included"`
	Dropped   bool   `json:"dropped"`
	Attempts  int    `json:"attempts"`
	Reason    string `json:"reason,omitempty"`
}

func sanitizeNarrativeErrors(errs []error, redactor *vault.Redactor) []string {
	out := []string{}
	for _, err := range errs {
		if err == nil || len(out) >= 20 {
			continue
		}
		msg := sanitizeInline(err.Error(), 200)
		if redactor != nil {
			msg = redactor.RedactString(msg)
		}
		if msg != "" {
			out = append(out, msg)
		}
	}
	return out
}

// RenderWithRepair renders a profile report, optionally requesting an LLM
// narrative and validating/repairing it up to maxRepairs (capped at 2). An
// invalid or errored narrative is never published: the deterministic report
// is returned with NarrativeStatus.Dropped=true and an explicit warning.
func RenderWithRepair(ctx context.Context, doc *Document, lang string, narrate NarrativeFunc, maxRepairs int) (RenderedReport, NarrativeStatus, error) {
	if doc == nil {
		return RenderedReport{}, NarrativeStatus{}, fmt.Errorf("%w: document is nil", ErrReportValidationFailed)
	}
	if doc.redactor == nil {
		return RenderedReport{}, NarrativeStatus{}, ErrRedactorRequired
	}
	if errs := ValidateDocument(doc, doc.ground, doc.redactor); len(errs) > 0 {
		return RenderedReport{}, NarrativeStatus{}, fmt.Errorf("%w: deterministic document validation failed", ErrReportValidationFailed)
	}
	lang = normalizeProfileLang(lang)
	base, err := RenderProfile(doc, lang)
	if err != nil {
		return RenderedReport{}, NarrativeStatus{}, fmt.Errorf("%w: render failed", ErrReportValidationFailed)
	}
	if errs := ValidateProfileRendered(base, doc, doc.ground, doc.redactor); len(errs) > 0 {
		return RenderedReport{}, NarrativeStatus{}, fmt.Errorf("%w: deterministic profile validation failed: %v", ErrReportValidationFailed, errs)
	}
	if narrate == nil {
		return base, NarrativeStatus{Requested: false}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RenderedReport{}, NarrativeStatus{}, err
	}
	if maxRepairs < 0 {
		maxRepairs = 2
	}
	if maxRepairs > 2 {
		maxRepairs = 2
	}
	totalAttempts := 1 + maxRepairs
	digest, _ := doc.ComputeInputHash()
	validationErrs := []string{}
	attempts := 0
	reason := "grounding_validation_failed"
	for attempt := 1; attempt <= totalAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return RenderedReport{}, NarrativeStatus{}, err
		}
		attempts = attempt
		res, err := narrate(ctx, NarrativeRequest{
			EngagementID: doc.EngagementID, RunID: doc.RunID, Profile: doc.Profile,
			Language: lang, Digest: digest, ValidationErrors: validationErrs, Attempt: attempt,
		})
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return RenderedReport{}, NarrativeStatus{}, ctxErr
			}
			reason = "narrator_error"
			break
		}
		narrative := strings.TrimSpace(res.Narrative)
		vErrs := ValidateNarrative(narrative, doc, doc.ground, doc.redactor)
		if len(vErrs) == 0 {
			rr, rerr := renderProfileWithNarrative(doc, lang, narrative)
			if rerr == nil {
				if pErrs := ValidateProfileRendered(rr, doc, doc.ground, doc.redactor); len(pErrs) > 0 {
					vErrs = pErrs
				} else {
					rr.RepairAttempts = attempt - 1
					if strings.TrimSpace(res.Summary) != "" {
						s := sanitizeInline(doc.redactor.RedactString(res.Summary), 300)
						if s != "" {
							rr.Summary = s
						}
					}
					return rr, NarrativeStatus{Requested: true, Included: true, Attempts: attempt}, nil
				}
			} else {
				vErrs = []error{rerr}
			}
		}
		validationErrs = sanitizeNarrativeErrors(vErrs, doc.redactor)
	}
	if err := ctx.Err(); err != nil {
		return RenderedReport{}, NarrativeStatus{}, err
	}
	// Explicit deterministic fallback.
	appendDocumentWarning(doc, "narrative dropped: "+reason+"; deterministic fallback")
	base.NarrativeDropped = true
	base.RepairAttempts = attempts
	return base, NarrativeStatus{Requested: true, Dropped: true, Attempts: attempts, Reason: reason}, nil
}

func appendDocumentWarning(doc *Document, warn string) {
	if doc == nil || warn == "" {
		return
	}
	for _, w := range doc.Warnings {
		if w == warn {
			return
		}
	}
	if len(doc.Warnings) >= MaxWarnings {
		return
	}
	doc.Warnings = append(doc.Warnings, warn)
}

// ValidateProfileRendered validates the rendered profile Markdown/blocks
// against the document, grounding ledger, headings and redactor.
func ValidateProfileRendered(rr RenderedReport, doc *Document, ledger *Ledger, redactor *vault.Redactor) []error {
	errs := []error{}
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if redactor == nil {
		return []error{ErrRedactorRequired}
	}
	if doc == nil {
		return []error{errors.New("report: document is nil")}
	}
	if !rr.Profile.Valid() {
		add("report: invalid rendered profile")
	}
	lang := normalizeProfileLang(rr.Language)
	if rr.Language != "en" && rr.Language != "vi" {
		add("report: invalid rendered language")
	}
	wantHeadings := ProfileHeadings(rr.Profile, lang)
	if !reflect.DeepEqual(rr.HeadingOrder, wantHeadings) {
		add("report: rendered heading order does not match profile headings")
	}
	if len(rr.Sections) != len(wantHeadings) {
		add("report: rendered section count mismatch")
	} else {
		for i, sec := range rr.Sections {
			if sec.Heading != wantHeadings[i] {
				add("report: rendered section heading mismatch")
			}
			if len(sec.Blocks) == 0 || sec.Blocks[0].Kind != BlockHeading || sec.Blocks[0].Text != wantHeadings[i] {
				add("report: section %d missing heading block", i)
			}
		}
	}
	if len(rr.Markdown) > MaxMarkdownBytes {
		add("report: rendered markdown exceeds size cap")
	}
	// Top-level markdown headings must be exactly the profile headings in order.
	mdHeadings := []string{}
	for _, line := range strings.Split(rr.Markdown, "\n") {
		if strings.HasPrefix(line, "## ") {
			mdHeadings = append(mdHeadings, strings.TrimPrefix(line, "## "))
		}
	}
	if !reflect.DeepEqual(mdHeadings, wantHeadings) {
		add("report: rendered markdown headings are missing, duplicated or reordered")
	}
	// Blocks validation.
	for i, b := range rr.Blocks {
		path := fmt.Sprintf("blocks[%d]", i)
		switch b.Kind {
		case BlockHeading:
			if b.Level < 2 || b.Level > 4 || strings.TrimSpace(b.Text) == "" {
				add("%s: invalid heading block", path)
			}
		case BlockParagraph:
			if b.Text == "" {
				add("%s: empty paragraph block", path)
			}
		case BlockList:
			if len(b.Items) == 0 {
				add("%s: empty list block", path)
			}
		case BlockCode:
			if strings.Contains(b.Text, "```") {
				add("%s: code block contains closing fence", path)
			}
		case BlockTable:
			if len(b.Rows) == 0 {
				add("%s: empty table block", path)
			}
		case BlockLink:
			u, ok := safeHTTPURL(b.Href)
			if !ok {
				add("%s: block link has unsafe or non-http(s) href", path)
			} else if ledger != nil && ledger.Doc != nil &&
				!ledger.hasURL(u) && !ledger.Doc.URLs[u] {
				add("%s: block link is not grounded in stored citations", path)
			}
		default:
			add("%s: unknown block kind", path)
		}
		if hasRawHTML(b.Text) || (b.Kind == BlockLink && dangerSchemePattern.MatchString(b.Href)) {
			add("%s: raw HTML or unsafe URI in block", path)
		}
		for _, item := range b.Items {
			if hasRawHTML(item) {
				add("%s: raw HTML or unsafe URI in list item", path)
			}
		}
		for _, row := range b.Rows {
			for _, cell := range row {
				if hasRawHTML(cell) {
					add("%s: raw HTML or unsafe URI in table cell", path)
				}
			}
		}
	}
	// Markdown safety & redaction.
	if hasRawHTML(rr.Markdown) {
		add("report: rendered markdown contains raw HTML or unsafe URI")
	}
	blocksJSON, _ := json.Marshal(rr.Blocks)
	if doc.exempt != nil {
		if doc.exempt.RedactExcept(rr.Markdown) != rr.Markdown ||
			doc.exempt.RedactExcept(string(blocksJSON)) != string(blocksJSON) {
			add("report: rendered output redaction leak detected")
		}
	} else {
		if redactor.RedactString(rr.Markdown) != rr.Markdown ||
			redactor.RedactString(string(blocksJSON)) != string(blocksJSON) {
			add("report: rendered output redaction leak detected")
		}
		if hasSecretPattern(rr.Markdown) || hasSecretPattern(string(blocksJSON)) {
			add("report: rendered output contains a secret pattern")
		}
	}
	if !doc.allowPII && (hasPIIPattern(rr.Markdown) || hasPIIPattern(string(blocksJSON))) {
		add("report: rendered output contains PII")
	}
	if rr.Narrative != "" {
		if nerrs := ValidateNarrative(rr.Narrative, doc, ledger, redactor); len(nerrs) > 0 {
			add("report: narrative failed validation")
		}
		if redactor.RedactString(rr.Narrative) != rr.Narrative {
			add("report: narrative redaction leak detected")
		}
	}
	// Persistence phrase & APT environment grounding.
	if doc.PersistenceNotPerformed {
		for i, sec := range rr.Sections {
			if i >= len(wantHeadings) {
				break
			}
			if rr.Profile == domain.ReportProfileClientRedteam && i == 6 ||
				rr.Profile == domain.ReportProfileAPTAttack && i == 2 {
				if !strings.Contains(sec.Markdown, "not performed") && !strings.Contains(sec.Markdown, "Not performed") {
					add("report: persistence section must state not performed")
				}
				blockPhrase := false
				for _, b := range sec.Blocks {
					texts := []string{b.Text, b.LinkText}
					texts = append(texts, b.Items...)
					for _, row := range b.Rows {
						texts = append(texts, row...)
					}
					for _, t := range texts {
						if strings.Contains(t, "not performed") || strings.Contains(t, "Not performed") {
							blockPhrase = true
						}
					}
				}
				if !blockPhrase {
					add("report: persistence section blocks must state not performed")
				}
			}
		}
	}
	// The rendered Markdown must be exactly what the structured blocks render
	// to; tampering either representation is rejected.
	var renderedFromBlocks strings.Builder
	for _, sec := range rr.Sections {
		secMD, err := renderBlocksMarkdown(sec.Blocks)
		if err != nil {
			add("report: rendered section blocks cannot be rendered")
			continue
		}
		renderedFromBlocks.WriteString(secMD)
	}
	wantMD := strings.TrimRight(renderedFromBlocks.String(), "\n") + "\n"
	if rr.Markdown != wantMD {
		add("report: rendered markdown does not match structured blocks")
	}
	if rr.Profile == domain.ReportProfileAPTAttack {
		if doc.Environment != "lab" && doc.Environment != "production" {
			add("report: invalid environment")
		}
		if len(rr.Sections) > 6 {
			envMD := rr.Sections[6].Markdown
			if !strings.Contains(envMD, doc.Environment) {
				add("report: APT environment does not match stored engagement environment")
			}
		}
	}
	// Verify main findings do not appear in sections that must be appendix
	// only when an appendix section exists; unverified IDs may never appear in
	// any non-appendix section.
	appendixIdx := -1
	for i, h := range wantHeadings {
		if h == "Appendix" || h == "Phụ lục" {
			appendixIdx = i
		}
	}
	if appendixIdx >= 0 {
		for _, f := range doc.Findings {
			if f.AppendixReason == "" {
				continue
			}
			for i, sec := range rr.Sections {
				if i == appendixIdx {
					continue
				}
				if strings.Contains(sec.Markdown, f.ID) {
					add("report: appendix-only finding rendered in main section")
				}
			}
		}
	}
	return errs
}
