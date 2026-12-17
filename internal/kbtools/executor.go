package kbtools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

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

// Default is the production KB tool executor. It delegates queries to the local
// KB service, never touches the network/sandbox, redacts secrets from
// output/errors and caps output size.
type Default struct {
	KB             KBService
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
	if d == nil || d.KB == nil {
		return Result{}, errors.New("kbtools: kb service is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	canonical, err := ValidateArgs(req.ToolName, req.Args)
	if err != nil {
		return Result{}, fmt.Errorf("kbtools: invalid arguments: %w", err)
	}
	var outcome any
	switch req.ToolName {
	case ToolKBSearch:
		var args kbSearchArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("kbtools: invalid arguments: %w", err)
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
