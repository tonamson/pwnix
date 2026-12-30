package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// Deps are the dependencies for building grounded reports. Verify and
// Redactor are required for the U4 canonical/profile report paths and remain
// optional for legacy M5 builders/exporters. Evidence is optional and enables
// authorized target-evidence raw entries in ZIP exports (ATEC).
type Deps struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Verify    *verify.Service
	Redactor  *vault.Redactor
	Evidence  *evidence.Service
	Now       func() time.Time
	Exempt    FlagExemptor
}

const maxReportEvents = 5000

var (
	cvePattern        = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)
	techniquePattern  = regexp.MustCompile(`(?i)^T\d{4}(?:\.\d{3})?$`)
	techniqueAnywhere = regexp.MustCompile(`(?i)\bT\d{4}(?:\.\d{3})?\b`)
)

func (d Deps) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

// truncateRunes caps a string to max runes including the ellipsis suffix.
func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8Len(s) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	runes := []rune(s)
	return string(runes[:max-1]) + "…"
}

func utf8Len(s string) int {
	n := 0
	for range s {
		n++
	}
	return n
}

// sanitizeInline strips control/format characters, collapses all whitespace
// (including newlines) to single spaces, normalizes UTF-8 and caps runes.
func sanitizeInline(s string, max int) string {
	if max <= 0 {
		return ""
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	lastSpace := false
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' || r == '\v' || r == '\f' {
			r = ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			continue
		}
		if r == ' ' {
			if lastSpace || b.Len() == 0 {
				continue
			}
			lastSpace = true
			b.WriteRune(r)
			continue
		}
		lastSpace = false
		b.WriteRune(r)
	}
	return truncateRunes(strings.TrimSpace(b.String()), max)
}

func sanitizeMultiline(s string, max int) string {
	if max <= 0 {
		return ""
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	for _, r := range s {
		if r == '\r' {
			continue
		}
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return truncateRunes(strings.TrimSpace(b.String()), max)
}

func safeHTTPURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > MaxURLRunes {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			return "", false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	u.Scheme = scheme
	return u.String(), true
}

func parseJSONMap(s string) map[string]any {
	s = strings.TrimSpace(s)
	if s == "" || s[0] != '{' {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil
	}
	return m
}

// IsReportCaseItem reports whether a case item is a previously generated
// report note: a case note with reporter provenance and the report_kind
// content marker. Report items are never interpreted as findings, recon
// observations, persistence evidence or PoC references when a report is
// rebuilt from stored run data, but ordinary notes/observations that merely
// contain a report_kind field are still treated as evidence.
func IsReportCaseItem(item domain.CaseItem) bool {
	if item.Kind != domain.CaseNote {
		return false
	}
	if item.ProvenanceAgent != "reporter" && item.ProvenanceSource != "reporter" {
		return false
	}
	return mapString(parseJSONMap(item.ContentJSON), "report_kind") == "report"
}

func normalizedKeys(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		key := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(k, "_", ""), "-", ""))
		if _, exists := out[key]; !exists {
			out[key] = v
		}
	}
	return out
}

func mapString(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	nk := normalizedKeys(m)
	for _, k := range keys {
		v, ok := nk[strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(k, "_", ""), "-", ""))]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case string:
			if strings.TrimSpace(t) != "" {
				return t
			}
		case float64:
			if t != 0 {
				return strconv.FormatFloat(t, 'f', -1, 64)
			}
		case bool:
			if t {
				return "true"
			}
		case json.Number:
			return t.String()
		}
	}
	return ""
}

func mapAny(m map[string]any, keys ...string) (any, bool) {
	if m == nil {
		return nil, false
	}
	nk := normalizedKeys(m)
	for _, k := range keys {
		v, ok := nk[strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(k, "_", ""), "-", ""))]
		if ok && v != nil {
			return v, true
		}
	}
	return nil, false
}

func mapStringList(m map[string]any, keys ...string) []string {
	if m == nil {
		return nil
	}
	out := []string{}
	for _, k := range keys {
		v, ok := mapAny(m, k)
		if !ok {
			continue
		}
		switch t := v.(type) {
		case string:
			if strings.TrimSpace(t) != "" {
				out = append(out, strings.TrimSpace(t))
			}
		case []any:
			for _, e := range t {
				if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
		case []string:
			for _, s := range t {
				if strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
		}
	}
	return out
}

func mapBoolTrue(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if v, ok := mapAny(m, k); ok {
			if b, isBool := v.(bool); isBool && b {
				return true
			}
		}
	}
	return false
}

func nonMeaningfulMarkerString(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none", "false", "no", "n/a", "na", "not performed", "not_performed", "notperformed", "null", "0", "off":
		return true
	}
	return false
}

// markerValue reports whether a persistence/evasion marker value is meaningful
// and returns its textual summary when it has one.
func markerValue(v any) (bool, string) {
	switch t := v.(type) {
	case string:
		if nonMeaningfulMarkerString(t) {
			return false, ""
		}
		return true, strings.TrimSpace(t)
	case bool:
		return t, ""
	case float64:
		return t != 0, ""
	case json.Number:
		return t.String() != "" && t.String() != "0", ""
	case []any:
		for _, e := range t {
			if ok, text := markerValue(e); ok {
				return true, text
			}
		}
		return false, ""
	case []string:
		for _, e := range t {
			if ok, text := markerValue(e); ok {
				return true, text
			}
		}
		return false, ""
	case map[string]any:
		return len(t) > 0, ""
	default:
		return false, ""
	}
}

// persistenceMarkerValue inspects explicit persistence/evasion keys. present
// is true when any such key exists (even with a negative/empty value) so an
// explicit negative value can veto a kind-based marker.
func persistenceMarkerValue(m map[string]any) (present, meaningful bool, text string) {
	nk := normalizedKeys(m)
	for _, key := range []string{"persistence", "evasion"} {
		v, ok := nk[key]
		if !ok {
			continue
		}
		present = true
		if okVal, txt := markerValue(v); okVal {
			if !meaningful {
				text = txt
			}
			meaningful = true
		}
	}
	return present, meaningful, text
}

func extractCVEs(s string) []string {
	matches := cvePattern.FindAllString(s, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		m = strings.ToUpper(m)
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

func extractTechniques(m map[string]any) []string {
	raw := mapStringList(m, "attack_techniques", "mitre_techniques", "techniques", "attack_technique", "mitre_tech", "mitre_technique", "technique")
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if techniquePattern.MatchString(item) {
			t := strings.ToUpper(item)
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
			continue
		}
		for _, found := range techniqueAnywhere.FindAllString(item, -1) {
			t := strings.ToUpper(found)
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	sort.Strings(out)
	if len(out) > MaxTechniques {
		out = out[:MaxTechniques]
	}
	return out
}

// loadRunEvents loads up to max events in ascending seq order using bounded
// pagination. It returns truncated=true when more events exist.
func loadRunEvents(ctx context.Context, st *store.Store, runID string, max int) ([]domain.Event, bool, error) {
	out := []domain.Event{}
	after := int64(0)
	for len(out) < max {
		limit := 1000
		if remaining := max - len(out); remaining < limit {
			limit = remaining
		}
		batch, err := st.ListEvents(ctx, &runID, after, limit)
		if err != nil {
			return nil, false, err
		}
		if len(batch) == 0 {
			return out, false, nil
		}
		out = append(out, batch...)
		after = batch[len(batch)-1].Seq
		if len(batch) < limit {
			return out, false, nil
		}
	}
	more, err := st.ListEvents(ctx, &runID, after, 1)
	if err != nil {
		return nil, false, err
	}
	return out, len(more) > 0, nil
}

func loadAllRunEvents(ctx context.Context, st *store.Store, runID string) ([]domain.Event, bool, error) {
	return loadRunEvents(ctx, st, runID, MaxLedgerEvents)
}

func caseArtifactIDs(item domain.CaseItem, content map[string]any) []string {
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !strings.ContainsAny(s, "\x00\r\n\t ") {
			seen[s] = true
		}
	}
	raw := strings.TrimSpace(item.ArtifactRefsJSON)
	if raw != "" && raw != "[]" {
		var strs []string
		if err := json.Unmarshal([]byte(raw), &strs); err == nil {
			for _, s := range strs {
				add(s)
			}
		} else {
			var objs []map[string]any
			if err := json.Unmarshal([]byte(raw), &objs); err == nil {
				for _, obj := range objs {
					add(mapString(obj, "id", "artifact_id"))
				}
			} else {
				var generic []any
				if err := json.Unmarshal([]byte(raw), &generic); err == nil {
					for _, e := range generic {
						if s, ok := e.(string); ok {
							add(s)
						} else if obj, ok := e.(map[string]any); ok {
							add(mapString(obj, "id", "artifact_id"))
						}
					}
				}
			}
		}
	}
	for _, k := range []string{"artifact_id", "artifact_ids", "artifact_refs", "evidence_artifact_ids", "evidence_artifact_id", "poc_artifact_id", "poc_artifact_ids", "proof_artifact_id", "exploit_artifact_id"} {
		if v, ok := mapAny(content, k); ok {
			switch t := v.(type) {
			case string:
				add(t)
			case []any:
				for _, e := range t {
					if s, ok := e.(string); ok {
						add(s)
					} else if obj, ok := e.(map[string]any); ok {
						add(mapString(obj, "id", "artifact_id"))
					}
				}
			case map[string]any:
				add(mapString(t, "id", "artifact_id"))
			}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func caseInvocationIDs(item domain.CaseItem, content map[string]any) []string {
	seen := map[string]bool{}
	for _, k := range []string{"invocation_id", "invocation_ids", "tool_invocation_id", "tool_invocation_ids"} {
		if v, ok := mapAny(content, k); ok {
			switch t := v.(type) {
			case string:
				if strings.TrimSpace(t) != "" {
					seen[strings.TrimSpace(t)] = true
				}
			case []any:
				for _, e := range t {
					if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
						seen[strings.TrimSpace(s)] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func caseEventSeqs(content map[string]any) []int64 {
	seen := map[int64]bool{}
	var add func(any)
	add = func(v any) {
		switch t := v.(type) {
		case float64:
			if t > 0 && t == float64(int64(t)) {
				seen[int64(t)] = true
			}
		case string:
			if n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64); err == nil && n > 0 {
				seen[n] = true
			}
		case []any:
			for _, e := range t {
				add(e)
			}
		}
	}
	for _, k := range []string{"event_seq", "event_seqs"} {
		if v, ok := mapAny(content, k); ok {
			add(v)
		}
	}
	out := make([]int64, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func caseVerified(item domain.CaseItem) bool {
	return item.Status == domain.CaseStatusVerified || item.Trust == domain.CaseTrustVerified
}

func buildCVECitations(ctx context.Context, st *store.Store, cve string) ([]Citation, error) {
	entry, err := st.GetKBEntry(ctx, cve)
	if errors.Is(err, store.ErrNotFound) {
		return []Citation{{ID: "cve:" + cve, Kind: "cve", Title: cve, CVEID: cve, Trust: "untrusted"}}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Citation{}
	for _, src := range entry.Sources {
		u, ok := safeHTTPURL(src.URL)
		if !ok {
			continue
		}
		title := sanitizeInline(src.Title, MaxTitleRunes)
		if title == "" {
			title = cve
		}
		trust := sanitizeInline(src.Trust, 40)
		if trust == "" {
			trust = "untrusted"
		}
		out = append(out, Citation{
			ID:          "kb:" + cve + ":" + sanitizeInline(src.ID, 120),
			Kind:        "kb_source",
			Title:       title,
			URL:         u,
			CVEID:       cve,
			FetchedAt:   src.FetchedAt,
			SHA256:      sanitizeInline(src.SHA256, 128),
			LicenseNote: sanitizeInline(src.LicenseNote, MaxShortRunes),
			Trust:       trust,
		})
	}
	for _, poc := range entry.POCs {
		raw := poc.FileURL
		if strings.TrimSpace(raw) == "" {
			raw = poc.RepoURL
		}
		u, ok := safeHTTPURL(raw)
		if !ok {
			continue
		}
		title := sanitizeInline(poc.Summary, MaxTitleRunes)
		if title == "" {
			title = cve + " PoC"
		}
		out = append(out, Citation{
			ID:          "kb_poc:" + cve + ":" + sanitizeInline(poc.ID, 120),
			Kind:        "kb_poc",
			Title:       title,
			URL:         u,
			CVEID:       cve,
			FetchedAt:   poc.CreatedAt,
			SHA256:      sanitizeInline(poc.SHA256, 128),
			LicenseNote: sanitizeInline(poc.LicenseNote, MaxShortRunes),
			Trust:       "untrusted",
		})
	}
	if len(out) == 0 {
		title := sanitizeInline(entry.CVE.Title, MaxTitleRunes)
		if title == "" {
			title = cve
		}
		out = append(out, Citation{
			ID:        "cve:" + cve,
			Kind:      "cve",
			Title:     title,
			CVEID:     cve,
			FetchedAt: entry.CVE.LastCheckedAt,
			Trust:     "untrusted",
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func citationIDsForCVE(cve string, cveCits map[string][]Citation) []string {
	cits := cveCits[cve]
	ids := make([]string, 0, len(cits))
	for _, c := range cits {
		ids = append(ids, c.ID)
	}
	sort.Strings(ids)
	return ids
}

func citationCopiesForCVE(cve string, cveCits map[string][]Citation) []Citation {
	cits := cveCits[cve]
	out := append([]Citation(nil), cits...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func citationsForCVEs(cves []string, cveCits map[string][]Citation) []Citation {
	seen := map[string]bool{}
	out := []Citation{}
	for _, cve := range cves {
		for _, c := range citationCopiesForCVE(cve, cveCits) {
			if !seen[c.ID] {
				seen[c.ID] = true
				out = append(out, c)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CVEID != out[j].CVEID {
			return out[i].CVEID < out[j].CVEID
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func guessLanguage(mediaType, provenance, title string) string {
	all := strings.ToLower(mediaType + " " + provenance + " " + title)
	switch {
	case strings.Contains(all, "python"), strings.Contains(all, ".py"):
		return "python"
	case strings.Contains(all, "javascript"), strings.Contains(all, "node"), strings.Contains(all, ".js"):
		return "javascript"
	case strings.Contains(all, "shell"), strings.Contains(all, "bash"), strings.Contains(all, "sh "), strings.Contains(all, ".sh"):
		return "shell"
	case strings.Contains(all, "ruby"), strings.Contains(all, ".rb"):
		return "ruby"
	case strings.Contains(all, "go "), strings.Contains(all, "golang"), strings.Contains(all, ".go"):
		return "go"
	case strings.Contains(all, "php"):
		return "php"
	case strings.Contains(all, "yaml"), strings.Contains(all, "yml"):
		return "yaml"
	case strings.Contains(all, "json"):
		return "json"
	default:
		return "text"
	}
}

type builder struct {
	deps            Deps
	ctx             context.Context
	run             *domain.Run
	engagement      *domain.Engagement
	now             time.Time
	warnings        []string
	warnSeen        map[string]bool
	arts            map[string]domain.Artifact
	artList         []domain.Artifact
	invocations     []domain.ToolInvocation
	invByID         map[string]domain.ToolInvocation
	invByNode       map[string][]domain.ToolInvocation
	events          []domain.Event
	eventSeq        map[int64]bool
	eventsTruncated bool
	items           []domain.CaseItem
	cveCits         map[string][]Citation
	pocsByItem      map[string][]POCRef
	pocArtIDs       map[string]bool
}

func (b *builder) warn(msg string) {
	if b.warnSeen == nil {
		b.warnSeen = map[string]bool{}
	}
	if !b.warnSeen[msg] {
		b.warnSeen[msg] = true
		b.warnings = append(b.warnings, msg)
	}
}

func BuildRunReport(ctx context.Context, deps Deps, runID string) (*Model, error) {
	if deps.Store == nil {
		return nil, errors.New("report: store is required")
	}
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil, errors.New("report: run id is required")
	}
	run, err := deps.Store.GetRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: load run %q: %w", runID, err)
	}
	eng, err := deps.Store.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("report: load engagement %q: %w", run.EngagementID, err)
	}
	b := &builder{
		deps:       deps,
		ctx:        ctx,
		run:        run,
		engagement: eng,
		now:        deps.now(),
		warnSeen:   map[string]bool{},
		invByID:    map[string]domain.ToolInvocation{},
		invByNode:  map[string][]domain.ToolInvocation{},
		eventSeq:   map[int64]bool{},
		cveCits:    map[string][]Citation{},
		pocsByItem: map[string][]POCRef{},
		pocArtIDs:  map[string]bool{},
	}

	scope, err := b.buildScope()
	if err != nil {
		return nil, err
	}

	events, truncated, err := loadRunEvents(ctx, deps.Store, runID, maxReportEvents)
	if err != nil {
		return nil, fmt.Errorf("report: list events: %w", err)
	}
	b.events = events
	b.eventsTruncated = truncated
	if truncated {
		b.warn(fmt.Sprintf("events truncated at %d records", maxReportEvents))
	}
	for _, ev := range events {
		b.eventSeq[ev.Seq] = true
	}

	items, err := deps.Store.ListCaseItemsByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: list case items: %w", err)
	}
	b.items = items

	invs, err := deps.Store.ListToolInvocationsByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: list tool invocations: %w", err)
	}
	b.invocations = invs
	for _, inv := range invs {
		b.invByID[inv.ID] = inv
		b.invByNode[inv.NodeID] = append(b.invByNode[inv.NodeID], inv)
	}

	arts, err := deps.Store.ListArtifactsByRun(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("report: list artifacts: %w", err)
	}
	b.artList = arts
	b.arts = make(map[string]domain.Artifact, len(arts))
	for _, a := range arts {
		b.arts[a.ID] = a
	}

	// Collect all CVEs referenced in case item content, then ground citations
	// in stored KB entries (or a CVE-only citation when no KB entry exists).
	cveSet := map[string]bool{}
	for _, item := range items {
		if IsReportCaseItem(item) {
			continue
		}
		for _, cve := range extractCVEs(item.ContentJSON) {
			cveSet[cve] = true
		}
	}
	allCVEs := make([]string, 0, len(cveSet))
	for cve := range cveSet {
		allCVEs = append(allCVEs, cve)
	}
	sort.Strings(allCVEs)
	for _, cve := range allCVEs {
		cits, err := buildCVECitations(ctx, deps.Store, cve)
		if err != nil {
			return nil, fmt.Errorf("report: load KB citations for %s: %w", cve, err)
		}
		b.cveCits[cve] = cits
	}

	verified, unverified, rejected := b.buildFindings()
	recon := b.buildRecon(allCVEs)
	exploits := b.buildExploits()
	persistence := b.buildPersistence()
	appendix := b.buildAppendix(verified, unverified, rejected)
	graph := b.buildGraph()

	if len(appendix.References) > MaxCitations {
		appendix.References = appendix.References[:MaxCitations]
		b.warn(fmt.Sprintf("citations truncated at %d records", MaxCitations))
	}
	keptCitations := map[string]bool{}
	for _, c := range appendix.References {
		keptCitations[c.ID] = true
	}
	filterFindingCitations := func(list []Finding) {
		for i := range list {
			filtered := list[i].CVERefs[:0]
			for _, c := range list[i].CVERefs {
				if keptCitations[c.ID] {
					filtered = append(filtered, c)
				}
			}
			list[i].CVERefs = filtered
		}
	}
	filterFindingCitations(verified)
	filterFindingCitations(unverified)
	filterFindingCitations(rejected)
	for i := range recon {
		filtered := recon[i].CitationIDs[:0]
		for _, id := range recon[i].CitationIDs {
			if keptCitations[id] {
				filtered = append(filtered, id)
			}
		}
		recon[i].CitationIDs = filtered
	}

	impact := append([]Finding(nil), verified...)
	if len(verified) == 0 {
		impact = []Finding{}
	}

	m := &Model{
		Version:                 ModelVersion,
		GeneratedAt:             b.now,
		RunID:                   run.ID,
		EngagementID:            run.EngagementID,
		Goal:                    sanitizeInline(run.Goal, MaxSummaryRunes),
		Status:                  sanitizeInline(string(run.Status), 60),
		Scope:                   scope,
		Recon:                   recon,
		VerifiedFindings:        verified,
		UnverifiedFindings:      unverified,
		RejectedFindings:        rejected,
		Exploits:                exploits,
		PersistenceTimeline:     persistence,
		PersistenceNotPerformed: len(persistence) == 0,
		ImpactRemediation:       impact,
		Graph:                   graph,
		Appendix:                appendix,
		Warnings:                b.warnings,
	}
	if m.Warnings == nil {
		m.Warnings = []string{}
	}
	return m, nil
}

func (b *builder) buildScope() (ScopeSection, error) {
	rules, err := b.deps.Store.ListScopeRules(b.ctx, b.engagement.ID)
	if err != nil {
		return ScopeSection{}, fmt.Errorf("report: list scope rules: %w", err)
	}
	cleanRules := make([]domain.ScopeRule, 0, len(rules))
	for _, r := range rules {
		cleanRules = append(cleanRules, domain.ScopeRule{
			ID:           sanitizeInline(r.ID, 120),
			EngagementID: sanitizeInline(r.EngagementID, 120),
			Type:         domain.ScopeRuleType(sanitizeInline(string(r.Type), 40)),
			Value:        sanitizeInline(r.Value, 500),
			Ports:        sanitizeInline(r.Ports, 120),
			Note:         sanitizeInline(r.Note, MaxShortRunes),
			CreatedAt:    r.CreatedAt,
		})
	}
	sort.SliceStable(cleanRules, func(i, j int) bool {
		if cleanRules[i].Type != cleanRules[j].Type {
			return cleanRules[i].Type < cleanRules[j].Type
		}
		if cleanRules[i].Value != cleanRules[j].Value {
			return cleanRules[i].Value < cleanRules[j].Value
		}
		return cleanRules[i].ID < cleanRules[j].ID
	})
	if len(cleanRules) > MaxScopeRules {
		cleanRules = cleanRules[:MaxScopeRules]
		b.warn(fmt.Sprintf("scope rules truncated at %d", MaxScopeRules))
	}
	policy := PolicySummary{
		ApprovalMode:          "risk_based",
		PassiveSourcesEnabled: []string{},
		AllowedPacksTools:     []string{},
	}
	p, err := b.deps.Store.GetEngagementPolicy(b.ctx, b.engagement.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return ScopeSection{}, fmt.Errorf("report: load engagement policy: %w", err)
	}
	if err == nil && p != nil {
		policy.Present = true
		policy.ApprovalMode = sanitizeInline(string(p.ApprovalMode), 60)
		for _, s := range p.PassiveSourcesEnabled {
			if v := sanitizeInline(s, MaxShortRunes); v != "" {
				policy.PassiveSourcesEnabled = append(policy.PassiveSourcesEnabled, v)
			}
		}
		if len(policy.PassiveSourcesEnabled) > MaxPolicyListEntries {
			policy.PassiveSourcesEnabled = policy.PassiveSourcesEnabled[:MaxPolicyListEntries]
			b.warn(fmt.Sprintf("policy passive sources truncated at %d", MaxPolicyListEntries))
		}
		for _, s := range p.AllowedPacksTools {
			if v := sanitizeInline(s, MaxShortRunes); v != "" {
				policy.AllowedPacksTools = append(policy.AllowedPacksTools, v)
			}
		}
		if len(policy.AllowedPacksTools) > MaxPolicyListEntries {
			policy.AllowedPacksTools = policy.AllowedPacksTools[:MaxPolicyListEntries]
			b.warn(fmt.Sprintf("policy allowed packs/tools truncated at %d", MaxPolicyListEntries))
		}
		policy.MaxRatePerMin = p.MaxRatePerMin
		policy.AutoWebResearch = p.AutoWebResearch
		policy.CVEWatchEnabled = p.CVEWatchEnabled
		policy.DefaultBudgetTokens = p.DefaultBudgetTokens
	}
	return ScopeSection{
		EngagementName: sanitizeInline(b.engagement.Name, MaxTitleRunes),
		Client:         sanitizeInline(b.engagement.Client, MaxTitleRunes),
		ContractRef:    sanitizeInline(b.engagement.ContractRef, MaxTitleRunes),
		AuthorizedBy:   sanitizeInline(b.engagement.AuthorizedBy, MaxTitleRunes),
		ValidFrom:      b.engagement.ValidFrom,
		ValidTo:        b.engagement.ValidTo,
		ScopeRules:     cleanRules,
		PolicySummary:  policy,
	}, nil
}

func (b *builder) pocRefsForItem(item domain.CaseItem, content map[string]any) []POCRef {
	refs := []POCRef{}
	artIDs := caseArtifactIDs(item, content)
	// Explicit PoC artifact references from content.
	explicit := map[string]bool{}
	for _, k := range []string{"poc_artifact_id", "poc_artifact_ids", "poc_id", "poc", "proof_artifact_id", "exploit_artifact_id"} {
		if v, ok := mapAny(content, k); ok {
			switch t := v.(type) {
			case string:
				if _, exists := b.arts[t]; exists {
					explicit[t] = true
				}
			case []any:
				for _, e := range t {
					if s, ok := e.(string); ok {
						if _, exists := b.arts[s]; exists {
							explicit[s] = true
						}
					}
				}
			}
		}
	}
	// Linked poc_runner invocations for this case item's node.
	linkedInvs := []domain.ToolInvocation{}
	for _, inv := range b.invByNode[item.ProvenanceNode] {
		if inv.ToolName == "poc_runner" {
			linkedInvs = append(linkedInvs, inv)
		}
	}
	for _, candidate := range caseInvocationIDs(item, content) {
		if inv, ok := b.invByID[candidate]; ok && inv.ToolName == "poc_runner" {
			linkedInvs = append(linkedInvs, inv)
		}
	}
	sort.SliceStable(linkedInvs, func(i, j int) bool { return linkedInvs[i].ID < linkedInvs[j].ID })
	linkedInvForArt := func(artID string) string {
		for _, inv := range linkedInvs {
			if inv.StdoutArtifactID == artID || inv.StderrArtifactID == artID {
				return inv.ID
			}
		}
		if len(linkedInvs) == 1 && linkedInvs[0].StdoutArtifactID == "" && linkedInvs[0].StderrArtifactID == "" {
			return linkedInvs[0].ID
		}
		return ""
	}
	selected := map[string]bool{}
	for id := range explicit {
		selected[id] = true
	}
	for _, id := range artIDs {
		art, ok := b.arts[id]
		if !ok {
			continue
		}
		lower := strings.ToLower(art.Provenance + " " + art.MediaType)
		if strings.Contains(lower, "poc") || linkedInvForArt(id) != "" {
			selected[id] = true
		}
	}
	for _, inv := range linkedInvs {
		if inv.StdoutArtifactID != "" {
			if _, ok := b.arts[inv.StdoutArtifactID]; ok {
				selected[inv.StdoutArtifactID] = true
			}
		}
		if inv.StderrArtifactID != "" {
			if _, ok := b.arts[inv.StderrArtifactID]; ok {
				selected[inv.StderrArtifactID] = true
			}
		}
	}
	ids := make([]string, 0, len(selected))
	for id := range selected {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	representedInvs := map[string]bool{}
	for _, artID := range ids {
		art := b.arts[artID]
		lang := guessLanguage(art.MediaType, art.Provenance, "")
		invID := linkedInvForArt(artID)
		if invID != "" {
			representedInvs[invID] = true
		}
		b.pocArtIDs[artID] = true
		refs = append(refs, POCRef{
			ID:                art.ID,
			ArtifactID:        art.ID,
			Title:             sanitizeInline("PoC artifact: "+firstNonEmpty(art.Provenance, art.MediaType, art.ID), MaxTitleRunes),
			Language:          lang,
			SHA256:            sanitizeInline(art.SHA256, 128),
			Trust:             sanitizeInline(art.Trust, 40),
			ReplayRequirement: ReplayRequirement,
			CaseItemID:        item.ID,
			InvocationID:      invID,
		})
	}
	for _, inv := range linkedInvs {
		if representedInvs[inv.ID] {
			continue
		}
		if inv.Status != domain.InvocationDone && inv.Status != domain.InvocationFailed && inv.Status != domain.InvocationInterrupted {
			continue
		}
		artID := ""
		sha := ""
		trust := "untrusted"
		lang := "text"
		title := "poc_runner invocation"
		if inv.StdoutArtifactID != "" {
			if art, ok := b.arts[inv.StdoutArtifactID]; ok {
				artID = art.ID
				sha = sanitizeInline(art.SHA256, 128)
				trust = sanitizeInline(art.Trust, 40)
				lang = guessLanguage(art.MediaType, art.Provenance, "")
				b.pocArtIDs[artID] = true
			}
		}
		ref := POCRef{
			ID:                "poc-inv:" + inv.ID,
			ArtifactID:        artID,
			Title:             sanitizeInline(title+" ("+inv.ToolName+")", MaxTitleRunes),
			Language:          lang,
			SHA256:            sha,
			Trust:             trust,
			ReplayRequirement: ReplayRequirement,
			CaseItemID:        item.ID,
			InvocationID:      inv.ID,
		}
		refs = append(refs, ref)
	}
	return refs
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// reportSeverityRank orders severities high→low for triage ranking; unknown
// severities sort last.
func reportSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info", "informational":
		return 1
	}
	return 0
}

// reportConfidenceRank maps a confidence label or 0..1 number to a comparable
// rank for ranking within a severity tier.
func reportConfidenceRank(conf string) float64 {
	c := strings.ToLower(strings.TrimSpace(conf))
	switch c {
	case "high", "confirmed", "certain":
		return 1.0
	case "medium", "moderate":
		return 0.6
	case "low", "tentative":
		return 0.3
	case "":
		return 0.0
	}
	if v, err := strconv.ParseFloat(c, 64); err == nil {
		return v
	}
	return 0.0
}

// dedupKeyForFinding builds the triage key (vuln class + affected asset). An
// empty key (neither known) disables dedup for that finding so unrelated
// unknowns are never merged.
func dedupKeyForFinding(content map[string]any, asset string) string {
	class := strings.ToLower(strings.TrimSpace(mapString(content, "vuln_class", "class", "category")))
	a := strings.ToLower(strings.TrimSpace(asset))
	if class == "" && a == "" {
		return ""
	}
	return class + "\x00" + a
}

// rankDedupFindings collapses duplicate findings (same non-empty key) keeping
// the strongest of each group with a DuplicateCount, then orders the survivors
// by severity, then confidence, preserving input order as the final tiebreak.
func rankDedupFindings(list []Finding, keyByID map[string]string) []Finding {
	better := func(a, b Finding) bool {
		// verified beats unverified beats rejected.
		va, vb := verificationRank(a.VerificationStatus), verificationRank(b.VerificationStatus)
		if va != vb {
			return va > vb
		}
		if ra, rb := reportSeverityRank(a.Severity), reportSeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		return reportConfidenceRank(a.Confidence) > reportConfidenceRank(b.Confidence)
	}
	kept := make([]Finding, 0, len(list))
	keptIdx := map[string]int{} // key → index into kept
	dupCount := map[string]int{}
	for _, f := range list {
		key := keyByID[f.ID]
		if key == "" {
			kept = append(kept, f)
			continue
		}
		if idx, ok := keptIdx[key]; ok {
			dupCount[key]++
			if better(f, kept[idx]) {
				f.DuplicateCount = dupCount[key]
				kept[idx] = f
			} else {
				kept[idx].DuplicateCount = dupCount[key]
			}
			continue
		}
		keptIdx[key] = len(kept)
		kept = append(kept, f)
	}
	sort.SliceStable(kept, func(i, j int) bool {
		if ri, rj := reportSeverityRank(kept[i].Severity), reportSeverityRank(kept[j].Severity); ri != rj {
			return ri > rj
		}
		return reportConfidenceRank(kept[i].Confidence) > reportConfidenceRank(kept[j].Confidence)
	})
	return kept
}

// verificationRank orders verification states for duplicate selection.
func verificationRank(s string) int {
	switch s {
	case "verified":
		return 3
	case "unverified":
		return 2
	case "rejected":
		return 1
	}
	return 0
}

func (b *builder) buildFindings() (verified, unverified, rejected []Finding) {
	verified, unverified, rejected = []Finding{}, []Finding{}, []Finding{}
	keyByID := map[string]string{}
	for _, item := range b.items {
		if item.Kind != domain.CaseFinding {
			continue
		}
		content := parseJSONMap(item.ContentJSON)
		cves := extractCVEs(item.ContentJSON)
		contentEvidence := sanitizeInline(mapString(content, "evidence"), MaxSummaryRunes)
		f := Finding{
			ID:                sanitizeInline(item.ID, 120),
			RunID:             b.run.ID,
			Title:             sanitizeInline(firstNonEmpty(item.Title, mapString(content, "title")), MaxTitleRunes),
			Severity:          sanitizeInline(firstNonEmpty(mapString(content, "severity"), "unknown"), MaxShortRunes),
			AffectedAsset:     sanitizeInline(mapString(content, "affected_asset", "asset", "target", "host", "url"), MaxShortRunes),
			Summary:           sanitizeInline(firstNonEmpty(mapString(content, "summary", "description", "text", "evidence"), item.Title), MaxSummaryRunes),
			ReproductionSteps: []string{},
			Evidence:          []EvidenceRef{},
			Impact:            sanitizeInline(mapString(content, "impact"), MaxImpactRunes),
			Remediation:       sanitizeInline(mapString(content, "remediation"), MaxImpactRunes),
			DetectionGuidance: sanitizeInline(mapString(content, "detection_guidance", "detection"), MaxSummaryRunes),
			CVERefs:           citationsForCVEs(cves, b.cveCits),
			ATTACKTechniques:  extractTechniques(content),
			Confidence:        sanitizeInline(mapString(content, "confidence", "match_confidence"), MaxShortRunes),
			ProvenanceAgent:   sanitizeInline(item.ProvenanceAgent, 80),
			ProvenanceNode:    sanitizeInline(item.ProvenanceNode, 120),
		}
		if f.Title == "" {
			f.Title = "Finding"
		}
		if len(f.CVERefs) > MaxCitations {
			f.CVERefs = f.CVERefs[:MaxCitations]
		}
		steps := mapStringList(content, "reproduction_steps", "steps", "repro_steps")
		for _, step := range steps {
			v := sanitizeInline(step, MaxExcerptRunes)
			if v != "" {
				f.ReproductionSteps = append(f.ReproductionSteps, v)
			}
			if len(f.ReproductionSteps) >= MaxStepsPerFinding {
				break
			}
		}

		evidence := []EvidenceRef{}
		evSeen := map[string]bool{}
		addEv := func(e EvidenceRef) {
			key := e.Kind + "\x00" + e.ID + "\x00" + e.ArtifactID + "\x00" + e.InvocationID
			if e.EventSeq != nil {
				key += "\x00" + strconv.FormatInt(*e.EventSeq, 10)
			}
			if evSeen[key] || len(evidence) >= MaxEvidencePerFinding {
				return
			}
			evSeen[key] = true
			evidence = append(evidence, e)
		}
		addEv(EvidenceRef{Kind: "case_item", ID: f.ID, Excerpt: truncateRunes(firstNonEmpty(contentEvidence, f.Summary), MaxExcerptRunes)})
		for _, artID := range caseArtifactIDs(item, content) {
			art, ok := b.arts[artID]
			if !ok {
				continue
			}
			addEv(EvidenceRef{
				Kind:       "artifact",
				ID:         art.ID,
				ArtifactID: art.ID,
				Excerpt:    sanitizeInline(firstNonEmpty(art.Provenance, art.MediaType), MaxExcerptRunes),
			})
		}
		for _, invID := range caseInvocationIDs(item, content) {
			inv, ok := b.invByID[invID]
			if !ok {
				continue
			}
			addEv(EvidenceRef{
				Kind:         "invocation",
				ID:           inv.ID,
				InvocationID: inv.ID,
				Excerpt:      sanitizeInline(inv.ToolName+" "+string(inv.Status), MaxExcerptRunes),
			})
		}
		for _, seq := range caseEventSeqs(content) {
			if !b.eventSeq[seq] {
				if b.eventsTruncated {
					b.warn(fmt.Sprintf("case item event_seq values beyond the %d-event report cap were not grounded", maxReportEvents))
				}
				continue
			}
			s := seq
			addEv(EvidenceRef{
				Kind:     "event",
				ID:       strconv.FormatInt(seq, 10),
				EventSeq: &s,
				Excerpt:  "event seq " + strconv.FormatInt(seq, 10),
			})
		}
		f.Evidence = evidence

		pocs := b.pocRefsForItem(item, content)
		if len(pocs) > 0 {
			p := pocs[0]
			f.POC = &p
		}
		b.pocsByItem[item.ID] = pocs
		keyByID[f.ID] = dedupKeyForFinding(content, f.AffectedAsset)

		if item.Status == domain.CaseStatusRejected {
			f.VerificationStatus = "rejected"
			if len(rejected) < MaxFindingsPerBucket {
				rejected = append(rejected, f)
			} else {
				b.warn(fmt.Sprintf("rejected findings truncated at %d", MaxFindingsPerBucket))
			}
		} else if caseVerified(item) {
			f.VerificationStatus = "verified"
			if len(verified) < MaxFindingsPerBucket {
				verified = append(verified, f)
			} else {
				b.warn(fmt.Sprintf("verified findings truncated at %d", MaxFindingsPerBucket))
			}
		} else {
			f.VerificationStatus = "unverified"
			if len(unverified) < MaxFindingsPerBucket {
				unverified = append(unverified, f)
			} else {
				b.warn(fmt.Sprintf("unverified findings truncated at %d", MaxFindingsPerBucket))
			}
		}
	}
	// Triage: collapse same-class/same-asset duplicates and rank by severity
	// then confidence within each bucket (buckets already order verified first).
	verified = rankDedupFindings(verified, keyByID)
	unverified = rankDedupFindings(unverified, keyByID)
	rejected = rankDedupFindings(rejected, keyByID)
	return verified, unverified, rejected
}

func (b *builder) buildRecon(allCVEs []string) []ReconItem {
	out := []ReconItem{}
	seenTech := map[string]bool{}
	seenCVE := map[string]bool{}
	truncated := false
	add := func(item ReconItem) {
		if len(out) >= MaxReconItems {
			truncated = true
			return
		}
		out = append(out, item)
	}
	for _, item := range b.items {
		if item.Kind == domain.CaseFinding || item.Kind == domain.CaseQuestion || IsReportCaseItem(item) {
			continue
		}
		content := parseJSONMap(item.ContentJSON)
		text := sanitizeInline(firstNonEmpty(mapString(content, "summary", "description", "text", "observation"), item.Title), ReconSummaryRunes)
		asset := sanitizeInline(mapString(content, "asset", "host", "target", "url", "affected_asset"), MaxShortRunes)
		product := sanitizeInline(mapString(content, "product", "technology", "tech", "name"), MaxShortRunes)
		version := sanitizeInline(mapString(content, "version"), MaxShortRunes)
		confidence := sanitizeInline(mapString(content, "confidence", "match_confidence"), MaxShortRunes)
		source := sanitizeInline(firstNonEmpty(item.ProvenanceSource, "case_item"), 120)
		verified := caseVerified(item)
		cves := extractCVEs(item.ContentJSON)

		obsTechCount := 0
		if raw, ok := mapAny(content, "observed_tech"); ok {
			if arr, ok := raw.([]any); ok {
				for _, e := range arr {
					obj, ok := e.(map[string]any)
					if !ok {
						continue
					}
					name := sanitizeInline(mapString(obj, "name", "product"), MaxShortRunes)
					vendor := sanitizeInline(mapString(obj, "vendor"), MaxShortRunes)
					ver := sanitizeInline(mapString(obj, "version"), MaxShortRunes)
					if name == "" && ver == "" {
						continue
					}
					key := strings.ToLower(asset + "|" + name + "|" + ver)
					if seenTech[key] {
						continue
					}
					seenTech[key] = true
					obsTechCount++
					prod := name
					if vendor != "" && !strings.Contains(strings.ToLower(name), strings.ToLower(vendor)) {
						prod = vendor + " " + name
					}
					add(ReconItem{
						Asset:       asset,
						Product:     prod,
						Version:     ver,
						Confidence:  confidence,
						Source:      "observed_tech:" + source,
						Verified:    verified,
						CitationIDs: []string{},
						Summary:     text,
					})
				}
			}
		}
		if len(cves) > 0 {
			for _, cve := range cves {
				if seenCVE[cve] && obsTechCount > 0 {
					continue
				}
				seenCVE[cve] = true
				add(ReconItem{
					Asset:       asset,
					Product:     product,
					Version:     version,
					CVEID:       cve,
					Confidence:  firstNonEmpty(confidence, "candidate"),
					Source:      "cve_candidate:" + source,
					Verified:    false,
					CitationIDs: citationIDsForCVE(cve, b.cveCits),
					Summary:     text,
				})
			}
			continue
		}
		if obsTechCount > 0 {
			continue
		}
		add(ReconItem{
			Asset:       asset,
			Product:     product,
			Version:     version,
			Confidence:  confidence,
			Source:      source,
			Verified:    verified,
			CitationIDs: []string{},
			Summary:     text,
		})
	}

	// Observed tech from node_done events when not already captured in a case
	// item.
	for _, ev := range b.events {
		if ev.Kind != "node_done" {
			continue
		}
		payload := parseJSONMap(ev.PayloadJSON)
		raw, ok := mapAny(payload, "observed_tech")
		if !ok {
			continue
		}
		arr, ok := raw.([]any)
		if !ok {
			continue
		}
		for _, e := range arr {
			obj, ok := e.(map[string]any)
			if !ok {
				continue
			}
			name := sanitizeInline(mapString(obj, "name", "product"), MaxShortRunes)
			vendor := sanitizeInline(mapString(obj, "vendor"), MaxShortRunes)
			ver := sanitizeInline(mapString(obj, "version"), MaxShortRunes)
			if name == "" && ver == "" {
				continue
			}
			key := "|" + strings.ToLower(name) + "|" + strings.ToLower(ver)
			if seenTech[key] {
				continue
			}
			seenTech[key] = true
			prod := name
			if vendor != "" && !strings.Contains(strings.ToLower(name), strings.ToLower(vendor)) {
				prod = vendor + " " + name
			}
			add(ReconItem{
				Asset:       "",
				Product:     prod,
				Version:     ver,
				Confidence:  "",
				Source:      "observed_tech_event",
				Verified:    false,
				CitationIDs: []string{},
				Summary:     sanitizeInline(mapString(payload, "summary"), ReconSummaryRunes),
			})
		}
	}

	// Ensure every CVE found anywhere in case content is represented as a
	// clearly labeled, unverified candidate (never auto-verified).
	for _, cve := range allCVEs {
		if seenCVE[cve] {
			continue
		}
		seenCVE[cve] = true
		add(ReconItem{
			CVEID:       cve,
			Confidence:  "candidate",
			Source:      "case_content",
			Verified:    false,
			CitationIDs: citationIDsForCVE(cve, b.cveCits),
			Summary:     "CVE candidate referenced in case content",
		})
	}
	if truncated {
		b.warn(fmt.Sprintf("recon items truncated at %d", MaxReconItems))
	}
	return out
}

func (b *builder) buildExploits() []ActionRecord {
	invResultSeq := map[string]int64{}
	for _, ev := range b.events {
		if ev.Kind != "tool_result" && !strings.Contains(ev.Kind, "tool") {
			continue
		}
		payload := parseJSONMap(ev.PayloadJSON)
		invID := mapString(payload, "invocation_id")
		if invID != "" {
			if _, ok := invResultSeq[invID]; !ok {
				invResultSeq[invID] = ev.Seq
			}
		}
	}
	out := []ActionRecord{}
	for _, inv := range b.invocations {
		switch inv.Status {
		case domain.InvocationDone, domain.InvocationFailed, domain.InvocationInterrupted:
		default:
			continue
		}
		ts := inv.UpdatedAt
		if ts.IsZero() {
			ts = inv.CreatedAt
		}
		arts := []string{}
		if inv.StdoutArtifactID != "" {
			if _, ok := b.arts[inv.StdoutArtifactID]; ok {
				arts = append(arts, inv.StdoutArtifactID)
			}
		}
		if inv.StderrArtifactID != "" && inv.StderrArtifactID != inv.StdoutArtifactID {
			if _, ok := b.arts[inv.StderrArtifactID]; ok {
				arts = append(arts, inv.StderrArtifactID)
			}
		}
		tool := sanitizeInline(inv.ToolName, MaxShortRunes)
		summary := fmt.Sprintf("tool %s status %s exit_code %d", tool, sanitizeInline(string(inv.Status), 40), inv.ExitCode)
		toolSeq := invResultSeq[inv.ID]
		out = append(out, ActionRecord{
			RunID:             b.run.ID,
			EventSeq:          toolSeq,
			Timestamp:         ts,
			Kind:              "tool_invocation",
			Actor:             "tool",
			NodeID:            sanitizeInline(inv.NodeID, 120),
			ToolName:          tool,
			InvocationID:      inv.ID,
			Status:            sanitizeInline(string(inv.Status), 40),
			Summary:           sanitizeInline(summary, ToolSummaryRunes),
			ArtifactIDs:       arts,
			ATTACKTechniques:  []string{},
			Cleanup:           "",
			DetectionGuidance: "",
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Timestamp.Equal(out[j].Timestamp) {
			return out[i].Timestamp.Before(out[j].Timestamp)
		}
		if out[i].InvocationID != out[j].InvocationID {
			return out[i].InvocationID < out[j].InvocationID
		}
		return out[i].EventSeq < out[j].EventSeq
	})
	if len(out) > MaxActionRecords {
		out = out[:MaxActionRecords]
		b.warn(fmt.Sprintf("exploit actions truncated at %d", MaxActionRecords))
	}
	return out
}

// persistenceMarkerFromMap recognizes only an explicit, meaningful
// persistence/evasion marker (or an event kind containing persistence/evasion
// with no explicit negative marker). ATT&CK technique tags, cleanup and
// detection guidance alone never constitute a persistence record; they only
// enrich one that has already been recognized.
func persistenceMarkerFromMap(m map[string]any, kind string) (ok bool, summary string, techniques []string, cleanup, detection string) {
	present, meaningful, markerText := persistenceMarkerValue(m)
	if present {
		ok = meaningful
	} else {
		ok = kindMarker(kind)
	}
	if !ok {
		return false, "", nil, "", ""
	}
	summary = mapString(m, "summary", "description", "action", "text", "note", "message")
	if markerText != "" {
		summary = firstNonEmpty(markerText, summary)
	}
	if summary == "" {
		summary = kind
	}
	techniques = extractTechniques(m)
	cleanup = sanitizeInline(mapString(m, "cleanup", "rollback"), PersistenceSummaryRuns)
	detection = sanitizeInline(mapString(m, "detection_guidance", "detection"), PersistenceSummaryRuns)
	summary = sanitizeInline(summary, PersistenceSummaryRuns)
	if summary == "" {
		summary = sanitizeInline(kind, 120)
	}
	return true, summary, techniques, cleanup, detection
}

func kindMarker(kind string) bool {
	k := strings.ToLower(kind)
	for _, token := range []string{"persistence", "evasion"} {
		if strings.Contains(k, token) {
			return true
		}
	}
	return false
}

func isReportAuditEventKind(kind string) bool {
	switch kind {
	case "report_created", "report_rebuilt", "report_narrative_discarded":
		return true
	}
	return false
}

func (b *builder) buildPersistence() []ActionRecord {
	out := []ActionRecord{}
	for _, ev := range b.events {
		if isReportAuditEventKind(ev.Kind) {
			continue
		}
		payload := parseJSONMap(ev.PayloadJSON)
		ok, summary, techniques, cleanup, detection := persistenceMarkerFromMap(payload, ev.Kind)
		if !ok {
			continue
		}
		invID := mapString(payload, "invocation_id")
		if _, exists := b.invByID[invID]; !exists {
			invID = ""
		}
		arts := []string{}
		for _, id := range mapStringList(payload, "artifact_ids") {
			if _, exists := b.arts[id]; exists {
				arts = append(arts, id)
			}
		}
		out = append(out, ActionRecord{
			RunID:             b.run.ID,
			EventSeq:          ev.Seq,
			Timestamp:         ev.Ts,
			Kind:              sanitizeInline(ev.Kind, 120),
			Actor:             sanitizeInline(ev.ActorType, 60),
			NodeID:            sanitizeInline(ev.NodeID, 120),
			ToolName:          sanitizeInline(mapString(payload, "tool_name"), MaxShortRunes),
			InvocationID:      invID,
			Status:            sanitizeInline(mapString(payload, "status"), 60),
			Summary:           summary,
			ArtifactIDs:       arts,
			ATTACKTechniques:  techniques,
			Cleanup:           cleanup,
			DetectionGuidance: detection,
		})
	}
	for _, item := range b.items {
		if IsReportCaseItem(item) {
			continue
		}
		content := parseJSONMap(item.ContentJSON)
		ok, summary, techniques, cleanup, detection := persistenceMarkerFromMap(content, string(item.Kind))
		if !ok {
			continue
		}
		out = append(out, ActionRecord{
			RunID:             b.run.ID,
			CaseItemID:        item.ID,
			Timestamp:         item.CreatedAt,
			Kind:              "case_item",
			Actor:             sanitizeInline(item.ProvenanceAgent, 60),
			NodeID:            sanitizeInline(item.ProvenanceNode, 120),
			Status:            sanitizeInline(string(item.Status), 40),
			Summary:           summary,
			ArtifactIDs:       []string{},
			ATTACKTechniques:  techniques,
			Cleanup:           cleanup,
			DetectionGuidance: detection,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Timestamp.Equal(out[j].Timestamp) {
			return out[i].Timestamp.Before(out[j].Timestamp)
		}
		if out[i].EventSeq != out[j].EventSeq {
			return out[i].EventSeq < out[j].EventSeq
		}
		return out[i].CaseItemID < out[j].CaseItemID
	})
	if len(out) > MaxPersistenceRecords {
		out = out[:MaxPersistenceRecords]
		b.warn(fmt.Sprintf("persistence timeline truncated at %d", MaxPersistenceRecords))
	}
	return out
}

func artifactKind(a domain.Artifact, pocIDs, toolOutIDs map[string]bool) string {
	if pocIDs[a.ID] {
		return "poc"
	}
	if toolOutIDs[a.ID] {
		return "tool_output"
	}
	lower := strings.ToLower(a.Provenance + " " + a.MediaType)
	switch {
	case strings.Contains(lower, "poc"):
		return "poc"
	case strings.Contains(lower, "tool"):
		return "tool_output"
	case strings.Contains(lower, "json"):
		return "data"
	default:
		return "artifact"
	}
}

func artifactCitation(id, provenance, sha256, trust string, createdAt time.Time) (Citation, bool) {
	u, ok := safeHTTPURL(provenance)
	if !ok {
		return Citation{}, false
	}
	return Citation{
		ID:        "artifact:" + id,
		Kind:      "artifact",
		Title:     sanitizeInline("Artifact provenance "+id, MaxTitleRunes),
		URL:       u,
		FetchedAt: createdAt,
		SHA256:    sha256,
		Trust:     trust,
	}, true
}

// collectPOCRefs gathers every grounded PoC reference for the builder run,
// restricted to explicitly referenced PoC artifacts and poc_runner
// invocations. It is shared by report generation and ledger construction so
// both derive identical POC metadata.
func (b *builder) collectPOCRefs() map[string]POCRef {
	pocByID := map[string]POCRef{}
	for _, item := range b.items {
		if IsReportCaseItem(item) {
			continue
		}
		content := parseJSONMap(item.ContentJSON)
		pocs := b.pocRefsForItem(item, content)
		b.pocsByItem[item.ID] = pocs
		for _, p := range pocs {
			if _, exists := pocByID[p.ID]; !exists {
				pocByID[p.ID] = p
			}
			if p.ArtifactID != "" {
				if _, ok := b.arts[p.ArtifactID]; ok {
					b.pocArtIDs[p.ArtifactID] = true
				}
			}
		}
	}
	// Include any remaining executed poc_runner invocation linked to no case
	// item (grounded by the invocation itself).
	for _, inv := range b.invocations {
		if inv.ToolName != "poc_runner" {
			continue
		}
		if inv.Status != domain.InvocationDone && inv.Status != domain.InvocationFailed && inv.Status != domain.InvocationInterrupted {
			continue
		}
		id := "poc-inv:" + inv.ID
		exists := false
		for _, p := range pocByID {
			if p.InvocationID == inv.ID || p.ID == id {
				exists = true
				break
			}
		}
		if exists {
			continue
		}
		artID := ""
		sha := ""
		trust := "untrusted"
		lang := "text"
		if inv.StdoutArtifactID != "" {
			if art, ok := b.arts[inv.StdoutArtifactID]; ok {
				artID = art.ID
				sha = sanitizeInline(art.SHA256, 128)
				trust = sanitizeInline(art.Trust, 40)
				lang = guessLanguage(art.MediaType, art.Provenance, "")
				b.pocArtIDs[art.ID] = true
			}
		}
		pocByID[id] = POCRef{
			ID:                id,
			ArtifactID:        artID,
			Title:             "poc_runner invocation",
			Language:          lang,
			SHA256:            sha,
			Trust:             trust,
			ReplayRequirement: ReplayRequirement,
			InvocationID:      inv.ID,
		}
	}
	return pocByID
}

func (b *builder) buildAppendix(verified, unverified, rejected []Finding) AppendixSection {
	referenced := map[string]bool{}
	for _, item := range b.items {
		if IsReportCaseItem(item) {
			continue
		}
		content := parseJSONMap(item.ContentJSON)
		for _, id := range caseArtifactIDs(item, content) {
			if _, ok := b.arts[id]; ok {
				referenced[id] = true
			}
		}
	}
	toolOut := map[string]bool{}
	for _, inv := range b.invocations {
		for _, id := range []string{inv.StdoutArtifactID, inv.StderrArtifactID} {
			if id != "" {
				if _, ok := b.arts[id]; ok {
					referenced[id] = true
					toolOut[id] = true
				}
			}
		}
	}
	// Collect POCs referenced by any case item (findings and observations).
	pocByID := b.collectPOCRefs()
	for _, p := range pocByID {
		if p.ArtifactID != "" {
			if _, ok := b.arts[p.ArtifactID]; ok {
				referenced[p.ArtifactID] = true
				b.pocArtIDs[p.ArtifactID] = true
			}
		}
	}
	if len(pocByID) > MaxPOCs {
		b.warn(fmt.Sprintf("PoC references truncated at %d", MaxPOCs))
	}
	pocIDs := make([]string, 0, len(pocByID))
	for id := range pocByID {
		pocIDs = append(pocIDs, id)
	}
	sort.Strings(pocIDs)
	pocs := make([]POCRef, 0, len(pocIDs))
	for _, id := range pocIDs {
		if len(pocs) >= MaxPOCs {
			break
		}
		pocs = append(pocs, pocByID[id])
	}

	artIDs := make([]string, 0, len(referenced))
	for id := range referenced {
		artIDs = append(artIDs, id)
	}
	sort.Strings(artIDs)
	if len(artIDs) > MaxArtifacts {
		artIDs = artIDs[:MaxArtifacts]
		b.warn(fmt.Sprintf("artifacts truncated at %d", MaxArtifacts))
	}
	artifacts := make([]ArtifactRef, 0, len(artIDs))
	for _, id := range artIDs {
		art, ok := b.arts[id]
		if !ok {
			continue
		}
		artifacts = append(artifacts, ArtifactRef{
			ID:         art.ID,
			Kind:       artifactKind(art, b.pocArtIDs, toolOut),
			MediaType:  sanitizeInline(art.MediaType, 120),
			SHA256:     sanitizeInline(art.SHA256, 128),
			Size:       art.Size,
			Trust:      sanitizeInline(art.Trust, 40),
			Provenance: sanitizeInline(art.Provenance, 300),
			CreatedAt:  art.CreatedAt,
		})
	}

	// References: all KB/CVE citations for CVEs found in case content, plus
	// artifact provenance URLs when they are valid http/https URLs.
	refByID := map[string]Citation{}
	addRef := func(c Citation) {
		if c.ID == "" {
			return
		}
		if c.URL != "" {
			u, ok := safeHTTPURL(c.URL)
			if !ok {
				return
			}
			c.URL = u
		}
		if _, exists := refByID[c.ID]; !exists {
			refByID[c.ID] = c
		}
	}
	cveIDs := make([]string, 0, len(b.cveCits))
	for cve := range b.cveCits {
		cveIDs = append(cveIDs, cve)
	}
	sort.Strings(cveIDs)
	for _, cve := range cveIDs {
		for _, c := range b.cveCits[cve] {
			addRef(c)
		}
	}
	for _, art := range artifacts {
		if c, ok := artifactCitation(art.ID, art.Provenance, art.SHA256, art.Trust, art.CreatedAt); ok {
			addRef(c)
		}
	}
	ids := make([]string, 0, len(refByID))
	for id := range refByID {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, c := refByID[ids[i]], refByID[ids[j]]
		if a.CVEID != c.CVEID {
			return a.CVEID < c.CVEID
		}
		return a.ID < c.ID
	})
	refs := make([]Citation, 0, len(ids))
	for _, id := range ids {
		refs = append(refs, refByID[id])
	}
	return AppendixSection{Artifacts: artifacts, PoCs: pocs, References: refs}
}

func parseSnapshotNodes(raw string) ([]GraphNode, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false
	}
	var arr []map[string]any
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return nil, false
	}
	out := make([]GraphNode, 0, len(arr))
	for _, obj := range arr {
		out = append(out, GraphNode{
			ID:        mapString(obj, "id", "node_id"),
			Type:      mapString(obj, "type", "node_type"),
			AgentRole: mapString(obj, "agent_role", "role"),
			Status:    mapString(obj, "status"),
			Title:     mapString(obj, "title"),
		})
	}
	return out, true
}

func parseSnapshotEdges(raw string) ([]GraphEdge, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false
	}
	var arr []map[string]any
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return nil, false
	}
	out := make([]GraphEdge, 0, len(arr))
	for _, obj := range arr {
		out = append(out, GraphEdge{
			From: mapString(obj, "from", "from_node", "fromnode"),
			To:   mapString(obj, "to", "to_node", "tonode"),
			Kind: mapString(obj, "kind", "type", "edge_kind"),
		})
	}
	return out, true
}

type graphSourceStatus int

const (
	graphSourceOK graphSourceStatus = iota
	graphSourceSnapshotInvalid
	graphSourceSnapshotLoadErr
)

// loadGraphSource loads the raw graph input for a run using the same
// snapshot/fallback precedence as report generation.
func loadGraphSource(ctx context.Context, st *store.Store, runID string) (nodes []GraphNode, edges []GraphEdge, seq int, status graphSourceStatus) {
	nodes = []GraphNode{}
	edges = []GraphEdge{}
	usedSnapshot := false
	snap, err := st.GetLatestGraphSnapshot(ctx, runID)
	if err == nil && snap != nil {
		sn, okN := parseSnapshotNodes(snap.NodesJSON)
		se, okE := parseSnapshotEdges(snap.EdgesJSON)
		if okN && okE {
			nodes = sn
			edges = se
			seq = snap.Seq
			usedSnapshot = true
		} else {
			status = graphSourceSnapshotInvalid
		}
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		status = graphSourceSnapshotLoadErr
	}
	if !usedSnapshot {
		storeNodes, err := st.ListNodesByRun(ctx, runID)
		if err == nil {
			for _, n := range storeNodes {
				nodes = append(nodes, GraphNode{
					ID:        n.ID,
					Type:      string(n.Type),
					AgentRole: n.AgentRole,
					Status:    string(n.Status),
					Title:     n.Title,
				})
			}
		}
		storeEdges, err := st.ListNodeEdgesByRun(ctx, runID)
		if err == nil {
			for _, e := range storeEdges {
				edges = append(edges, GraphEdge{From: e.FromNode, To: e.ToNode, Kind: e.Kind})
			}
		}
	}
	return nodes, edges, seq, status
}

func (b *builder) buildGraph() GraphSection {
	nodes, edges, seq, status := loadGraphSource(b.ctx, b.deps.Store, b.run.ID)
	switch status {
	case graphSourceSnapshotInvalid:
		b.warn("graph snapshot metadata was invalid; rebuilt clean graph from run nodes")
	case graphSourceSnapshotLoadErr:
		b.warn("graph snapshot could not be loaded; rebuilt clean graph from run nodes")
	}
	clean := cleanGraphSection(nodes, edges, seq)
	if len(clean.Nodes) > MaxGraphNodes {
		clean.Nodes = clean.Nodes[:MaxGraphNodes]
		b.warn(fmt.Sprintf("graph nodes truncated at %d", MaxGraphNodes))
	}
	if len(clean.Edges) > MaxGraphEdges {
		clean.Edges = clean.Edges[:MaxGraphEdges]
		b.warn(fmt.Sprintf("graph edges truncated at %d", MaxGraphEdges))
	}
	// Re-clean after truncation to drop dangling edges and regenerate Mermaid.
	return cleanGraphSection(clean.Nodes, clean.Edges, seq)
}

// BuildEngagementRollup aggregates all runs of an engagement deterministically.
func BuildEngagementRollup(ctx context.Context, deps Deps, engagementID string) (*EngagementRollup, error) {
	if deps.Store == nil {
		return nil, errors.New("report: store is required")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, errors.New("report: engagement id is required")
	}
	eng, err := deps.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("report: load engagement %q: %w", engagementID, err)
	}
	runs, err := deps.Store.ListRunsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("report: list runs for engagement: %w", err)
	}
	scopeBuilder := &builder{deps: deps, ctx: ctx, engagement: eng, now: deps.now(), warnSeen: map[string]bool{}}
	scope, err := scopeBuilder.buildScope()
	if err != nil {
		return nil, err
	}

	rollup := &EngagementRollup{
		Version:                 ModelVersion,
		GeneratedAt:             deps.now(),
		EngagementID:            engagementID,
		Scope:                   scope,
		Runs:                    []RollupRunRef{},
		VerifiedFindings:        []Finding{},
		UnverifiedFindings:      []Finding{},
		RejectedFindings:        []Finding{},
		Exploits:                []ActionRecord{},
		PersistenceTimeline:     []ActionRecord{},
		PersistenceNotPerformed: true,
		ImpactRemediation:       []Finding{},
		Graph: GraphSection{
			Nodes:   []GraphNode{},
			Edges:   []GraphEdge{},
			Mermaid: RenderGraphMMD(GraphSection{Nodes: []GraphNode{}, Edges: []GraphEdge{}}),
		},
		Appendix: AppendixSection{Artifacts: []ArtifactRef{}, PoCs: []POCRef{}, References: []Citation{}},
		Warnings: []string{},
	}

	warnSet := map[string]bool{}
	warn := func(msg string) {
		if !warnSet[msg] {
			warnSet[msg] = true
			rollup.Warnings = append(rollup.Warnings, msg)
		}
	}
	if len(runs) > MaxRollupRuns {
		runs = runs[len(runs)-MaxRollupRuns:]
		warn(fmt.Sprintf("runs truncated at %d", MaxRollupRuns))
	}

	models := make([]*Model, 0, len(runs))
	for _, r := range runs {
		m, err := BuildRunReport(ctx, deps, r.ID)
		if err != nil {
			return nil, fmt.Errorf("report: rollup run %q: %w", r.ID, err)
		}
		models = append(models, m)
		rollup.Runs = append(rollup.Runs, RollupRunRef{
			RunID:              m.RunID,
			Goal:               m.Goal,
			Status:             m.Status,
			GeneratedAt:        m.GeneratedAt,
			VerifiedFindings:   len(m.VerifiedFindings),
			UnverifiedFindings: len(m.UnverifiedFindings),
			RejectedFindings:   len(m.RejectedFindings),
			Exploits:           len(m.Exploits),
			PersistenceEvents:  len(m.PersistenceTimeline),
		})
		for _, w := range m.Warnings {
			warn(m.RunID + ": " + w)
		}
	}

	rollup.VerifiedFindings = mergeFindings(models, "verified findings", func(m *Model) []Finding { return m.VerifiedFindings }, warn)
	rollup.UnverifiedFindings = mergeFindings(models, "unverified findings", func(m *Model) []Finding { return m.UnverifiedFindings }, warn)
	rollup.RejectedFindings = mergeFindings(models, "rejected findings", func(m *Model) []Finding { return m.RejectedFindings }, warn)
	rollup.ImpactRemediation = append([]Finding(nil), rollup.VerifiedFindings...)
	if len(rollup.VerifiedFindings) == 0 {
		rollup.ImpactRemediation = []Finding{}
	}

	// Exploits and persistence timelines unioned across runs.
	artSeen := map[string]ArtifactRef{}
	pocSeen := map[string]POCRef{}
	refSeen := map[string]Citation{}
	techSeen := map[string]GraphNode{}
	for i, m := range models {
		runID := runs[i].ID
		for _, a := range m.Exploits {
			a.RunID = runID
			rollup.Exploits = append(rollup.Exploits, a)
		}
		for _, p := range m.PersistenceTimeline {
			p.RunID = runID
			rollup.PersistenceTimeline = append(rollup.PersistenceTimeline, p)
		}
		for _, art := range m.Appendix.Artifacts {
			if _, ok := artSeen[art.ID]; !ok {
				artSeen[art.ID] = art
			}
		}
		for _, p := range m.Appendix.PoCs {
			if _, ok := pocSeen[p.ID]; !ok {
				pocSeen[p.ID] = p
			}
		}
		for _, c := range m.Appendix.References {
			if _, ok := refSeen[c.ID]; !ok {
				refSeen[c.ID] = c
			}
		}
		for _, f := range append(append(append([]Finding{}, m.VerifiedFindings...), m.UnverifiedFindings...), m.RejectedFindings...) {
			for _, c := range f.CVERefs {
				if c.ID != "" {
					if _, ok := refSeen[c.ID]; !ok {
						refSeen[c.ID] = c
					}
				}
			}
		}
		// Prefix graph node IDs per run to keep the rollup graph collision-free.
		idMap := map[string]string{}
		for _, n := range m.Graph.Nodes {
			newID := "run_" + sanitizeInline(runID, 64) + "_" + n.ID
			idMap[n.ID] = newID
			node := n
			node.ID = newID
			techSeen[newID] = node
		}
		for _, e := range m.Graph.Edges {
			from, okF := idMap[e.From]
			to, okT := idMap[e.To]
			if !okF || !okT {
				continue
			}
			rollup.Graph.Edges = append(rollup.Graph.Edges, GraphEdge{From: from, To: to, Kind: e.Kind})
		}
	}
	if len(rollup.Exploits) > MaxActionRecords {
		rollup.Exploits = rollup.Exploits[:MaxActionRecords]
		warn(fmt.Sprintf("exploit actions truncated at %d", MaxActionRecords))
	}
	sort.SliceStable(rollup.Exploits, func(i, j int) bool {
		if !rollup.Exploits[i].Timestamp.Equal(rollup.Exploits[j].Timestamp) {
			return rollup.Exploits[i].Timestamp.Before(rollup.Exploits[j].Timestamp)
		}
		if rollup.Exploits[i].RunID != rollup.Exploits[j].RunID {
			return rollup.Exploits[i].RunID < rollup.Exploits[j].RunID
		}
		if rollup.Exploits[i].InvocationID != rollup.Exploits[j].InvocationID {
			return rollup.Exploits[i].InvocationID < rollup.Exploits[j].InvocationID
		}
		return rollup.Exploits[i].EventSeq < rollup.Exploits[j].EventSeq
	})
	if len(rollup.PersistenceTimeline) > MaxPersistenceRecords {
		rollup.PersistenceTimeline = rollup.PersistenceTimeline[:MaxPersistenceRecords]
		warn(fmt.Sprintf("persistence timeline truncated at %d", MaxPersistenceRecords))
	}
	sort.SliceStable(rollup.PersistenceTimeline, func(i, j int) bool {
		a, c := rollup.PersistenceTimeline[i], rollup.PersistenceTimeline[j]
		if !a.Timestamp.Equal(c.Timestamp) {
			return a.Timestamp.Before(c.Timestamp)
		}
		if a.RunID != c.RunID {
			return a.RunID < c.RunID
		}
		if a.EventSeq != c.EventSeq {
			return a.EventSeq < c.EventSeq
		}
		return a.CaseItemID < c.CaseItemID
	})
	rollup.PersistenceNotPerformed = len(rollup.PersistenceTimeline) == 0

	// Appendix aggregation with caps and deterministic ordering.
	artIDs := make([]string, 0, len(artSeen))
	for id := range artSeen {
		artIDs = append(artIDs, id)
	}
	sort.Strings(artIDs)
	if len(artIDs) > MaxArtifacts {
		artIDs = artIDs[:MaxArtifacts]
		warn(fmt.Sprintf("artifacts truncated at %d", MaxArtifacts))
	}
	for _, id := range artIDs {
		rollup.Appendix.Artifacts = append(rollup.Appendix.Artifacts, artSeen[id])
	}
	pocIDs := make([]string, 0, len(pocSeen))
	for id := range pocSeen {
		pocIDs = append(pocIDs, id)
	}
	sort.Strings(pocIDs)
	if len(pocIDs) > MaxPOCs {
		pocIDs = pocIDs[:MaxPOCs]
		warn(fmt.Sprintf("PoC references truncated at %d", MaxPOCs))
	}
	for _, id := range pocIDs {
		rollup.Appendix.PoCs = append(rollup.Appendix.PoCs, pocSeen[id])
	}
	refIDs := make([]string, 0, len(refSeen))
	for id := range refSeen {
		refIDs = append(refIDs, id)
	}
	sort.Slice(refIDs, func(i, j int) bool {
		a, c := refSeen[refIDs[i]], refSeen[refIDs[j]]
		if a.CVEID != c.CVEID {
			return a.CVEID < c.CVEID
		}
		return a.ID < c.ID
	})
	if len(refIDs) > MaxCitations {
		refIDs = refIDs[:MaxCitations]
		warn(fmt.Sprintf("citations truncated at %d", MaxCitations))
	}
	kept := map[string]bool{}
	for _, id := range refIDs {
		kept[id] = true
		rollup.Appendix.References = append(rollup.Appendix.References, refSeen[id])
	}
	filterFindingCits := func(list []Finding) {
		for i := range list {
			filtered := list[i].CVERefs[:0]
			for _, c := range list[i].CVERefs {
				if kept[c.ID] {
					filtered = append(filtered, c)
				}
			}
			list[i].CVERefs = filtered
		}
	}
	filterFindingCits(rollup.VerifiedFindings)
	filterFindingCits(rollup.UnverifiedFindings)
	filterFindingCits(rollup.RejectedFindings)
	rollup.ImpactRemediation = append(rollup.ImpactRemediation[:0], rollup.VerifiedFindings...)
	if len(rollup.VerifiedFindings) == 0 {
		rollup.ImpactRemediation = []Finding{}
	}

	// Graph aggregation.
	nodes := make([]GraphNode, 0, len(techSeen))
	for _, n := range techSeen {
		nodes = append(nodes, n)
	}
	clean := cleanGraphSection(nodes, rollup.Graph.Edges, 0)
	if len(clean.Nodes) > MaxGraphNodes {
		clean.Nodes = clean.Nodes[:MaxGraphNodes]
		warn(fmt.Sprintf("graph nodes truncated at %d", MaxGraphNodes))
	}
	if len(clean.Edges) > MaxGraphEdges {
		clean.Edges = clean.Edges[:MaxGraphEdges]
		warn(fmt.Sprintf("graph edges truncated at %d", MaxGraphEdges))
	}
	rollup.Graph = cleanGraphSection(clean.Nodes, clean.Edges, 0)
	rollup.Warnings = capWarnings(append(rollup.Warnings, scopeBuilder.warnings...), MaxWarnings)
	return rollup, nil
}

// capWarnings deterministically dedupes and caps report warnings, replacing
// any overflow with a truncation warning.
func capWarnings(list []string, max int) []string {
	if max <= 0 {
		return []string{}
	}
	unique := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, w := range list {
		w = sanitizeInline(w, 300)
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		unique = append(unique, w)
	}
	if len(unique) <= max {
		return unique
	}
	trunc := fmt.Sprintf("warnings truncated at %d", max)
	if seen[trunc] {
		return append([]string{}, unique[:max]...)
	}
	out := append([]string{}, unique[:max-1]...)
	return append(out, trunc)
}

// mergeFindings aggregates findings across runs deterministically. Findings
// are sorted into a canonical order before pairwise symmetric merge matching
// so reordering inputs produces identical output. Two findings merge when:
//   - they share a non-empty CVE reference;
//   - they share the same non-empty normalized affected asset and the same
//     non-generic normalized title; or
//   - they share an artifact reference and also share a non-generic title or
//     a non-empty affected asset.
//
// Generic titles (for example "Finding" or empty) and a single shared
// artifact never merge findings on their own.
func mergeFindings(models []*Model, bucket string, get func(*Model) []Finding, warn func(string)) []Finding {
	all := []Finding{}
	for _, m := range models {
		for _, f := range get(m) {
			f = cloneFinding(f)
			if f.RunID == "" {
				f.RunID = m.RunID
			}
			all = append(all, f)
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return findingBefore(all[i], all[j]) })
	n := len(all)
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		if ra < rb {
			parent[rb] = ra
		} else {
			parent[ra] = rb
		}
	}
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			if findingsMatch(all[i], all[j]) {
				union(i, j)
			}
		}
	}
	rootOrder := []int{}
	groups := map[int][]int{}
	for i := 0; i < n; i++ {
		r := find(i)
		if _, ok := groups[r]; !ok {
			rootOrder = append(rootOrder, r)
		}
		groups[r] = append(groups[r], i)
	}
	out := []Finding{}
	for _, r := range rootOrder {
		members := groups[r]
		merged := cloneFinding(all[members[0]])
		for _, idx := range members[1:] {
			mergeFindingInto(&merged, all[idx])
		}
		out = append(out, merged)
	}
	if len(out) > MaxFindingsPerBucket {
		out = out[:MaxFindingsPerBucket]
		if warn != nil {
			warn(fmt.Sprintf("%s truncated at %d", bucket, MaxFindingsPerBucket))
		}
	}
	return out
}

func findingBefore(a, b Finding) bool {
	if a.RunID != b.RunID {
		return a.RunID < b.RunID
	}
	if a.ID != b.ID {
		return a.ID < b.ID
	}
	if a.Title != b.Title {
		return a.Title < b.Title
	}
	if a.AffectedAsset != b.AffectedAsset {
		return a.AffectedAsset < b.AffectedAsset
	}
	if a.Severity != b.Severity {
		return a.Severity < b.Severity
	}
	if a.Summary != b.Summary {
		return a.Summary < b.Summary
	}
	return false
}

func cloneFinding(f Finding) Finding {
	out := f
	out.ReproductionSteps = append([]string(nil), f.ReproductionSteps...)
	out.Evidence = append([]EvidenceRef(nil), f.Evidence...)
	out.CVERefs = append([]Citation(nil), f.CVERefs...)
	out.ATTACKTechniques = append([]string(nil), f.ATTACKTechniques...)
	out.RelatedRunIDs = append([]string(nil), f.RelatedRunIDs...)
	if f.POC != nil {
		p := *f.POC
		out.POC = &p
	}
	return out
}

func normTitle(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func normAsset(s string) string {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	return strings.TrimRight(s, "/")
}

func genericFindingTitle(t string) bool {
	switch strings.TrimSpace(t) {
	case "", "finding", "findings", "issue", "issues", "vulnerability", "vulnerabilities",
		"bug", "bugs", "untitled", "unknown", "n/a":
		return true
	}
	return false
}

func findingCVEs(f Finding) map[string]bool {
	out := map[string]bool{}
	for _, c := range f.CVERefs {
		if strings.TrimSpace(c.CVEID) != "" {
			out[strings.ToUpper(strings.TrimSpace(c.CVEID))] = true
		}
	}
	return out
}

func findingArtifacts(f Finding) map[string]bool {
	out := map[string]bool{}
	if f.POC != nil {
		if f.POC.ArtifactID != "" {
			out["a:"+f.POC.ArtifactID] = true
		}
		if f.POC.SHA256 != "" {
			out["s:"+f.POC.SHA256] = true
		}
	}
	for _, ev := range f.Evidence {
		if ev.ArtifactID != "" {
			out["a:"+ev.ArtifactID] = true
		}
	}
	return out
}

func stringSetIntersects(a, b map[string]bool) bool {
	for k := range a {
		if b[k] {
			return true
		}
	}
	return false
}

func findingsMatch(a, b Finding) bool {
	if stringSetIntersects(findingCVEs(a), findingCVEs(b)) {
		return true
	}
	aTitle, bTitle := normTitle(a.Title), normTitle(b.Title)
	sameTitle := aTitle != "" && !genericFindingTitle(aTitle) && aTitle == bTitle
	aAsset, bAsset := normAsset(a.AffectedAsset), normAsset(b.AffectedAsset)
	sameAsset := aAsset != "" && aAsset == bAsset
	if sameTitle && sameAsset {
		return true
	}
	if stringSetIntersects(findingArtifacts(a), findingArtifacts(b)) && (sameTitle || sameAsset) {
		return true
	}
	return false
}

func addRelatedRunID(dst *Finding, runID string) {
	if runID == "" || runID == dst.RunID {
		return
	}
	for _, r := range dst.RelatedRunIDs {
		if r == runID {
			return
		}
	}
	dst.RelatedRunIDs = append(dst.RelatedRunIDs, runID)
	sort.Strings(dst.RelatedRunIDs)
}

func mergeFindingInto(dst *Finding, src Finding) {
	contributed := false
	if dst.Title == "" {
		dst.Title = src.Title
	}
	if dst.Severity == "" || strings.EqualFold(dst.Severity, "unknown") {
		if src.Severity != "" && !strings.EqualFold(src.Severity, "unknown") {
			dst.Severity = src.Severity
		}
	}
	if dst.AffectedAsset == "" {
		dst.AffectedAsset = src.AffectedAsset
	}
	if dst.Confidence == "" {
		dst.Confidence = src.Confidence
	}
	if dst.ProvenanceAgent == "" {
		dst.ProvenanceAgent = src.ProvenanceAgent
	}
	if dst.ProvenanceNode == "" {
		dst.ProvenanceNode = src.ProvenanceNode
	}
	if dst.Summary == "" {
		dst.Summary = src.Summary
	}
	if dst.Impact == "" {
		dst.Impact = src.Impact
	}
	if dst.Remediation == "" {
		dst.Remediation = src.Remediation
	}
	if dst.DetectionGuidance == "" {
		dst.DetectionGuidance = src.DetectionGuidance
	}
	for _, step := range src.ReproductionSteps {
		if len(dst.ReproductionSteps) >= MaxStepsPerFinding {
			break
		}
		dup := false
		for _, s := range dst.ReproductionSteps {
			if s == step {
				dup = true
				break
			}
		}
		if !dup {
			dst.ReproductionSteps = append(dst.ReproductionSteps, step)
		}
	}
	for _, ev := range src.Evidence {
		if len(dst.Evidence) >= MaxEvidencePerFinding {
			break
		}
		dup := false
		for _, e := range dst.Evidence {
			if e.Kind == ev.Kind && e.ID == ev.ID && e.ArtifactID == ev.ArtifactID && e.InvocationID == ev.InvocationID {
				dup = true
				break
			}
		}
		if !dup {
			dst.Evidence = append(dst.Evidence, ev)
			contributed = true
		}
	}
	cveSeen := map[string]bool{}
	for _, c := range dst.CVERefs {
		cveSeen[c.ID] = true
	}
	for _, c := range src.CVERefs {
		if !cveSeen[c.ID] && len(dst.CVERefs) < MaxCitations {
			cveSeen[c.ID] = true
			dst.CVERefs = append(dst.CVERefs, c)
		}
	}
	sort.SliceStable(dst.CVERefs, func(i, j int) bool { return dst.CVERefs[i].ID < dst.CVERefs[j].ID })
	techSeen := map[string]bool{}
	for _, t := range dst.ATTACKTechniques {
		techSeen[t] = true
	}
	for _, t := range src.ATTACKTechniques {
		if !techSeen[t] && len(dst.ATTACKTechniques) < MaxTechniques {
			techSeen[t] = true
			dst.ATTACKTechniques = append(dst.ATTACKTechniques, t)
		}
	}
	sort.Strings(dst.ATTACKTechniques)
	if dst.POC == nil && src.POC != nil {
		p := *src.POC
		dst.POC = &p
		contributed = true
	}
	// Only record source runs that actually contributed copied evidence or a
	// PoC; a merge whose evidence was dropped at MaxEvidencePerFinding has no
	// related-run contribution to ground.
	if contributed {
		addRelatedRunID(dst, src.RunID)
		for _, r := range src.RelatedRunIDs {
			addRelatedRunID(dst, r)
		}
	}
}
