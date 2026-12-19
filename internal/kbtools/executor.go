package kbtools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/inteltools"
	"rtresearch/internal/kb"
)

// Request is one validated KB tool invocation dispatched by the engine.
type Request struct {
	ToolName     string
	EngagementID string
	Args         json.RawMessage
}

// Result is the serialized JSON result of a KB tool call plus any artifact ids
// produced (KB reads produce no new artifacts, so ArtifactIDs is normally nil).
type Result struct {
	Output      string
	ArtifactIDs []string
}

// Executor runs local KB tools. The engine calls it instead of the sandbox tool
// runner whenever the tool name is a KB tool.
type Executor interface {
	IsInternalTool(name string) bool
	Execute(ctx context.Context, req Request) (Result, error)
}

// KBService is the subset of *kb.Service used by the KB tools.
type KBService interface {
	Search(ctx context.Context, q kb.SearchQuery) (kb.SearchResult, error)
	Get(ctx context.Context, cveID string) (kb.Entry, error)
	POCGet(ctx context.Context, pocID string) (kb.POCResult, error)
	TechLookup(ctx context.Context, technologies []kb.TechSpec) (kb.TechLookupResult, error)
	Recent(ctx context.Context, q kb.RecentQuery) (kb.RecentResult, error)
	Related(ctx context.Context, cveID string, limit int) (kb.RelatedResult, error)
}

// KnowledgeSearcher is the subset of the U7 knowledge lake used by
// kb_search kind=knowledge. Implementations must return published rows only.
type KnowledgeSearcher interface {
	SearchByKind(ctx context.Context, query, kind string, limit int) ([]domain.KnowledgeItem, error)
}

// Default is the production KB tool executor. It delegates queries to the local
// KB service, never touches the network/sandbox, redacts secrets from
// output/errors and caps output size.
type Default struct {
	KB             KBService
	Knowledge      KnowledgeSearcher
	Redactor       intel.Redactor
	MaxOutputBytes int
	ExtraSecrets   []string
}

var _ Executor = (*Default)(nil)

// Option configures a Default executor.
type Option func(*Default)

// WithRedactor installs an optional redaction hook for output/errors.
func WithRedactor(r intel.Redactor) Option {
	return func(d *Default) { d.Redactor = r }
}

// WithMaxOutputBytes overrides the output cap (default 64 KiB).
func WithMaxOutputBytes(n int) Option {
	return func(d *Default) {
		if n > 0 {
			d.MaxOutputBytes = n
		}
	}
}

// WithExtraSecrets adds caller-known secret strings to redact.
func WithExtraSecrets(secrets ...string) Option {
	return func(d *Default) { d.ExtraSecrets = append(d.ExtraSecrets, secrets...) }
}

// New builds the production KB tool executor wrapping the KB service.
func New(service KBService, opts ...Option) *Default {
	d := &Default{KB: service, MaxOutputBytes: MaxOutputBytes}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d
}

// SetKnowledge installs the optional U7 knowledge lake searcher used by
// kb_search kind=knowledge. A nil searcher keeps kind=knowledge structured
// unavailable without affecting kind=cve.
func (d *Default) SetKnowledge(k KnowledgeSearcher) {
	if d != nil {
		d.Knowledge = k
	}
}

type knowledgeCitation struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	Title     string `json:"title"`
	SourceRef string `json:"source_ref"`
	Trust     string `json:"trust"`
	URL       string `json:"url,omitempty"`
}

type knowledgeHit struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Title     string            `json:"title"`
	Trust     string            `json:"trust"`
	SourceRef string            `json:"source_ref"`
	Version   int               `json:"version"`
	UpdatedAt string            `json:"updated_at"`
	Citation  knowledgeCitation `json:"citation"`
}

type knowledgeSearchOutput struct {
	Items         []knowledgeHit `json:"items"`
	Total         int            `json:"total"`
	Limit         int            `json:"limit"`
	Untrusted     bool           `json:"untrusted"`
	Trust         string         `json:"trust"`
	NoSecrets     bool           `json:"no_secrets"`
	FreshnessNote string         `json:"freshness_note"`
}

// knowledgeSearchKinds is the fixed lake kind order searched by
// kb_search kind=knowledge. SearchByKind already filters provisional rows.
var knowledgeSearchKinds = []domain.KnowledgeKind{
	domain.KnowledgeKindKBCVE,
	domain.KnowledgeKindTechniqueNote,
	domain.KnowledgeKindWriteup,
	domain.KnowledgeKindReportExample,
	domain.KnowledgeKindSourceDoc,
	domain.KnowledgeKindIntelSnapshot,
	domain.KnowledgeKindPlaybook,
	domain.KnowledgeKindKBTTP,
	domain.KnowledgeKindOperatorNote,
}

func (d *Default) searchKnowledge(ctx context.Context, args kbSearchArgs) (Result, error) {
	if strings.TrimSpace(args.Query) == "" {
		return Result{}, errors.New("kbtools: invalid arguments: query is required with kind=knowledge")
	}
	if args.Filters != nil {
		return Result{}, errors.New("kbtools: invalid arguments: filters are not supported with kind=knowledge")
	}
	if strings.TrimSpace(args.Sort) != "" {
		return Result{}, errors.New("kbtools: invalid arguments: sort is not supported with kind=knowledge")
	}
	if args.Offset != 0 {
		return Result{}, errors.New("kbtools: invalid arguments: offset is not supported with kind=knowledge")
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 20 {
		limit = 20
	}
	if d == nil || d.Knowledge == nil {
		return Result{Output: `{"status":"knowledge_unavailable","code":"knowledge_unavailable","tool":"kb_search","message":"knowledge lake is not configured","untrusted":true,"no_secrets":true}`}, nil
	}
	items := make([]knowledgeHit, 0, limit)
	seen := map[string]bool{}
	total := 0
	for _, kind := range knowledgeSearchKinds {
		hits, err := d.Knowledge.SearchByKind(ctx, args.Query, string(kind), limit)
		if err != nil {
			return Result{}, d.sanitizeErr(err)
		}
		for _, item := range hits {
			if item.ID == "" || seen[item.ID] {
				continue
			}
			if item.Visibility != "" && item.Visibility != domain.KnowledgeVisibilityPublished {
				continue
			}
			seen[item.ID] = true
			total++
			if len(items) >= limit {
				continue
			}
			hit := knowledgeHit{
				ID:        item.ID,
				Kind:      string(item.Kind),
				Title:     item.Title,
				Trust:     string(item.Trust.Effective()),
				SourceRef: item.SourceRef,
				Version:   item.Version,
				UpdatedAt: item.UpdatedAt.UTC().Format(time.RFC3339Nano),
				Citation: knowledgeCitation{
					Type:      "knowledge_item",
					ID:        item.ID,
					Title:     item.Title,
					SourceRef: item.SourceRef,
					Trust:     string(item.Trust.Effective()),
					URL:       knowledgeProvenanceURL(item.ProvenanceJSON),
				},
			}
			items = append(items, hit)
		}
	}
	out := knowledgeSearchOutput{
		Items:         items,
		Total:         total,
		Limit:         limit,
		Untrusted:     true,
		Trust:         "derived",
		NoSecrets:     true,
		FreshnessNote: "Knowledge lake results are untrusted reference data; verify before acting.",
	}
	for _, hit := range items {
		if hit.Trust == "untrusted" {
			out.Trust = "untrusted"
			break
		}
	}
	output, err := d.encodeOutput(out)
	if err != nil {
		return Result{}, fmt.Errorf("kbtools: encode %s result: %w", ToolKBSearch, err)
	}
	return Result{Output: output}, nil
}

// knowledgeProvenanceURL returns only a valid http(s) URL stored in
// provenance_json. It never fabricates a citation URL.
func knowledgeProvenanceURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		return ""
	}
	for _, key := range []string{"url", "source_url", "reference_url"} {
		value, ok := fields[key].(string)
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		u, err := url.Parse(value)
		if err != nil || u.Host == "" {
			continue
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			continue
		}
		return value
	}
	return ""
}

// IsInternalTool reports whether name is a built-in KB tool.
func (d *Default) IsInternalTool(name string) bool {
	return IsTool(name)
}

// IsKBInternalTool reports whether name is a built-in KB tool.
func (d *Default) IsKBInternalTool(name string) bool {
	return IsTool(name)
}

func (d *Default) maxOutputBytes() int {
	if d != nil && d.MaxOutputBytes > 0 {
		return d.MaxOutputBytes
	}
	return MaxOutputBytes
}

func (d *Default) redact(text string) string {
	if d != nil {
		return redactString(text, d.Redactor, d.ExtraSecrets)
	}
	return RedactText(text)
}

type searchFilters struct {
	CVEID      string  `json:"cve_id"`
	Product    string  `json:"product"`
	Vendor     string  `json:"vendor"`
	CPE        string  `json:"cpe"`
	CVSSMin    float64 `json:"cvss_min"`
	EPSSMin    float64 `json:"epss_min"`
	KEV        bool    `json:"kev"`
	HasPOC     bool    `json:"has_poc"`
	HasWriteup bool    `json:"has_writeup"`
	VulnClass  string  `json:"vuln_class"`
	SinceDays  int     `json:"since_days"`
	Until      string  `json:"until"`
}

type kbSearchArgs struct {
	Query   string         `json:"query"`
	Kind    string         `json:"kind"`
	Filters *searchFilters `json:"filters"`
	Sort    string         `json:"sort"`
	Limit   int            `json:"limit"`
	Offset  int            `json:"offset"`
}

type kbGetArgs struct {
	CVEID string `json:"cve_id"`
}

type kbPOCGetArgs struct {
	POCID string `json:"poc_id"`
}

type kbTechSpecArg struct {
	Name    string `json:"name"`
	Vendor  string `json:"vendor"`
	Version string `json:"version"`
}

type kbTechLookupArgs struct {
	Technologies []kbTechSpecArg `json:"technologies"`
}

type kbRecentArgs struct {
	SinceDays  int    `json:"since_days"`
	Severity   string `json:"severity"`
	Product    string `json:"product"`
	Vendor     string `json:"vendor"`
	HasPOC     bool   `json:"has_poc"`
	HasWriteup bool   `json:"has_writeup"`
	Limit      int    `json:"limit"`
}

type kbRelatedArgs struct {
	CVEID string `json:"cve_id"`
	Limit int    `json:"limit"`
}

// Execute validates and dispatches one KB tool call. Service errors are
// returned as sanitized errors; the engine converts them into structured tool
// failures without failing the run. No network or sandbox call is ever made.
func (d *Default) Execute(ctx context.Context, req Request) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	canonical, err := ValidateArgs(req.ToolName, req.Args)
	if err != nil {
		return Result{}, fmt.Errorf("kbtools: invalid arguments: %w", err)
	}
	if req.ToolName != ToolKBSearch && (d == nil || d.KB == nil) {
		return Result{}, errors.New("kbtools: kb service is not configured")
	}
	var outcome any
	switch req.ToolName {
	case ToolKBSearch:
		var args kbSearchArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("kbtools: invalid arguments: %w", err)
		}
		// Parse kind before the KB guard so kind=knowledge does not require a
		// configured CVE KB service (and nil Knowledge stays structured).
		kind := strings.ToLower(strings.TrimSpace(args.Kind))
		if kind == "" {
			kind = "cve"
		}
		if kind == "knowledge" {
			return d.searchKnowledge(ctx, args)
		}
		if d == nil || d.KB == nil {
			return Result{}, errors.New("kbtools: kb service is not configured")
		}
		q := kb.SearchQuery{
			Query:  args.Query,
			Sort:   args.Sort,
			Limit:  args.Limit,
			Offset: args.Offset,
		}
		if args.Filters != nil {
			f := args.Filters
			q.CVEID = f.CVEID
			q.Product = f.Product
			q.Vendor = f.Vendor
			q.CPE = f.CPE
			q.CVSSMin = f.CVSSMin
			q.EPSSMin = f.EPSSMin
			q.KEV = f.KEV
			q.HasPOC = f.HasPOC
			q.HasWriteup = f.HasWriteup
			q.VulnClass = f.VulnClass
			q.SinceDays = f.SinceDays
			if strings.TrimSpace(f.Until) != "" {
				until, uerr := parseUntil(f.Until)
				if uerr != nil {
					return Result{}, fmt.Errorf("kbtools: invalid arguments: %w", uerr)
				}
				q.Until = until
			}
		}
		res, serr := d.KB.Search(ctx, q)
		if serr != nil {
			return Result{}, d.sanitizeErr(serr)
		}
		outcome = res
	case ToolKBGet:
		var args kbGetArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("kbtools: invalid arguments: %w", err)
		}
		res, serr := d.KB.Get(ctx, args.CVEID)
		if serr != nil {
			return Result{}, d.sanitizeErr(serr)
		}
		outcome = res
	case ToolKBPOCGet:
		var args kbPOCGetArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("kbtools: invalid arguments: %w", err)
		}
		res, serr := d.KB.POCGet(ctx, args.POCID)
		if serr != nil {
			return Result{}, d.sanitizeErr(serr)
		}
		outcome = res
	case ToolKBTechLookup:
		var args kbTechLookupArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("kbtools: invalid arguments: %w", err)
		}
		techs := make([]kb.TechSpec, 0, len(args.Technologies))
		for _, t := range args.Technologies {
			techs = append(techs, kb.TechSpec{Name: t.Name, Vendor: t.Vendor, Version: t.Version})
		}
		res, serr := d.KB.TechLookup(ctx, techs)
		if serr != nil {
			return Result{}, d.sanitizeErr(serr)
		}
		outcome = res
	case ToolKBRecent:
		var args kbRecentArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("kbtools: invalid arguments: %w", err)
		}
		res, serr := d.KB.Recent(ctx, kb.RecentQuery{
			SinceDays:  args.SinceDays,
			Severity:   args.Severity,
			Product:    args.Product,
			Vendor:     args.Vendor,
			HasPOC:     args.HasPOC,
			HasWriteup: args.HasWriteup,
			Limit:      args.Limit,
		})
		if serr != nil {
			return Result{}, d.sanitizeErr(serr)
		}
		outcome = res
	case ToolKBRelated:
		var args kbRelatedArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("kbtools: invalid arguments: %w", err)
		}
		res, serr := d.KB.Related(ctx, args.CVEID, args.Limit)
		if serr != nil {
			return Result{}, d.sanitizeErr(serr)
		}
		outcome = res
	default:
		return Result{}, fmt.Errorf("kbtools: unknown kb tool %q", req.ToolName)
	}
	output, err := d.encodeOutput(outcome)
	if err != nil {
		return Result{}, fmt.Errorf("kbtools: encode %s result: %w", req.ToolName, err)
	}
	return Result{Output: output}, nil
}

func parseUntil(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", time.RFC3339[:10]} {
		t, err := time.Parse(layout, raw)
		if err != nil {
			continue
		}
		if layout == "2006-01-02" {
			t = t.Add(24*time.Hour - time.Nanosecond)
		}
		u := t.UTC()
		return &u, nil
	}
	return nil, fmt.Errorf("until %q must be YYYY-MM-DD or RFC3339", raw)
}

func (d *Default) sanitizeErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	msg := d.redact(err.Error())
	if msg == "" {
		msg = "kbtools: kb tool failed"
	}
	return errors.New(msg)
}

func (d *Default) encodeOutput(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return "", err
	}
	redacted, err := json.Marshal(d.redactAny(generic))
	if err != nil {
		return "", err
	}
	return inteltools.RedactAndCap(string(redacted), d.maxOutputBytes()), nil
}

func (d *Default) redactAny(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = d.redactAny(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = d.redactAny(val)
		}
		return out
	case string:
		if d != nil {
			return redactString(x, d.Redactor, d.ExtraSecrets)
		}
		return RedactText(x)
	default:
		return v
	}
}
