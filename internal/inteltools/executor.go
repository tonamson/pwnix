package inteltools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"rtresearch/internal/intel"
)

const defaultMaxOutputBytes = 64 * 1024

// Request is one validated internal tool invocation dispatched by the engine.
type Request struct {
	ToolName     string
	EngagementID string
	Args         json.RawMessage
}

// Result is the serialized JSON result of an internal tool call plus any
// artifact ids produced (for example the raw web_fetch content artifact).
type Result struct {
	Output      string
	ArtifactIDs []string
}

// Executor runs internal intel/web-research tools. The engine calls it instead
// of the sandbox tool runner whenever the tool name is an internal tool.
type Executor interface {
	IsInternalTool(name string) bool
	Execute(ctx context.Context, req Request) (Result, error)
}

// IntelService is the subset of *intel.Service used by internal tools.
type IntelService interface {
	TechToCVE(ctx context.Context, req intel.TechRequest) (intel.TechResult, error)
	CVESearch(ctx context.Context, req intel.SearchRequest) (intel.SearchResult, error)
	CVEFresh(ctx context.Context, req intel.FreshRequest) (intel.FreshResult, error)
	CVEEnrich(ctx context.Context, cveIDs []string) (intel.EnrichResult, error)
	AdvisorySearch(ctx context.Context, req intel.AdvisoryRequest) (intel.AdvisoryResult, error)
}

// WebResearchService is the subset of *intel.WebResearchService used by the
// internal web_search/web_fetch tools.
type WebResearchService interface {
	WebSearch(ctx context.Context, input intel.SearchInput) (intel.SearchOutput, error)
	WebFetch(ctx context.Context, input intel.FetchInput) (intel.FetchOutput, error)
}

// Default is the production internal tool executor. It delegates queries to
// the cached intel service and web research service, redacts secrets from
// output/errors and caps output size.
type Default struct {
	Intel          IntelService
	Web            WebResearchService
	Redactor       intel.Redactor
	Now            func() time.Time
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

// WithNow overrides the clock (tests).
func WithNow(now func() time.Time) Option {
	return func(d *Default) {
		if now != nil {
			d.Now = now
		}
	}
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

// NewInternalTools builds the production internal tool executor wrapping the
// intel service and web research service. The engagement id for web tools is
// always injected by the engine from the run; tool args cannot override it.
func NewInternalTools(intelSvc *intel.Service, webSvc *intel.WebResearchService, opts ...Option) *Default {
	d := &Default{
		MaxOutputBytes: defaultMaxOutputBytes,
	}
	if intelSvc != nil {
		d.Intel = intelSvc
	}
	if webSvc != nil {
		d.Web = webSvc
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d
}

// IsInternalTool reports whether name is a built-in internal tool.
func (d *Default) IsInternalTool(name string) bool {
	return IsInternalTool(name)
}

func (d *Default) maxOutputBytes() int {
	if d != nil && d.MaxOutputBytes > 0 {
		return d.MaxOutputBytes
	}
	return defaultMaxOutputBytes
}

func (d *Default) redact(text string) string {
	if d != nil {
		return redactString(text, d.Redactor, d.ExtraSecrets)
	}
	return RedactText(text)
}

type enrichArgs struct {
	CVEIDs []string `json:"cve_ids"`
}

type webSearchArgs struct {
	Query       string `json:"query"`
	RecencyDays int    `json:"recency_days,omitempty"`
	MaxResults  int    `json:"max_results,omitempty"`
}

type webFetchArgs struct {
	URL string `json:"url"`
}

// Execute validates and dispatches one internal tool call. Service errors are
// returned as sanitized errors; the engine converts them into structured tool
// failures without failing the run.
func (d *Default) Execute(ctx context.Context, req Request) (Result, error) {
	if d == nil {
		return Result{}, errors.New("inteltools: executor is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	canonical, err := ValidateArgs(req.ToolName, req.Args)
	if err != nil {
		return Result{}, fmt.Errorf("inteltools: invalid arguments: %w", err)
	}
	var (
		outcome    any
		artifactID string
	)
	switch req.ToolName {
	case ToolTechToCVE:
		if d.Intel == nil {
			return Result{}, errors.New("inteltools: intel service is not configured")
		}
		var args intel.TechRequest
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("inteltools: invalid arguments: %w", err)
		}
		res, err := d.Intel.TechToCVE(ctx, args)
		if err != nil {
			return Result{}, d.sanitizeErr(err)
		}
		outcome = res
	case ToolCVESearch:
		if d.Intel == nil {
			return Result{}, errors.New("inteltools: intel service is not configured")
		}
		var args intel.SearchRequest
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("inteltools: invalid arguments: %w", err)
		}
		res, err := d.Intel.CVESearch(ctx, args)
		if err != nil {
			return Result{}, d.sanitizeErr(err)
		}
		outcome = res
	case ToolCVEFresh:
		if d.Intel == nil {
			return Result{}, errors.New("inteltools: intel service is not configured")
		}
		var args intel.FreshRequest
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("inteltools: invalid arguments: %w", err)
		}
		res, err := d.Intel.CVEFresh(ctx, args)
		if err != nil {
			return Result{}, d.sanitizeErr(err)
		}
		outcome = res
	case ToolCVEEnrich:
		if d.Intel == nil {
			return Result{}, errors.New("inteltools: intel service is not configured")
		}
		var args enrichArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("inteltools: invalid arguments: %w", err)
		}
		res, err := d.Intel.CVEEnrich(ctx, args.CVEIDs)
		if err != nil {
			return Result{}, d.sanitizeErr(err)
		}
		outcome = res
	case ToolAdvisorySearch:
		if d.Intel == nil {
			return Result{}, errors.New("inteltools: intel service is not configured")
		}
		var args intel.AdvisoryRequest
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("inteltools: invalid arguments: %w", err)
		}
		res, err := d.Intel.AdvisorySearch(ctx, args)
		if err != nil {
			return Result{}, d.sanitizeErr(err)
		}
		outcome = res
	case ToolWebSearch:
		if d.Web == nil {
			return Result{}, errors.New("inteltools: web research service is not configured")
		}
		var args webSearchArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("inteltools: invalid arguments: %w", err)
		}
		res, err := d.Web.WebSearch(ctx, intel.SearchInput{
			EngagementID: req.EngagementID,
			Query:        args.Query,
			RecencyDays:  args.RecencyDays,
			MaxResults:   args.MaxResults,
		})
		if err != nil {
			return Result{}, d.sanitizeErr(err)
		}
		outcome = res
	case ToolWebFetch:
		if d.Web == nil {
			return Result{}, errors.New("inteltools: web research service is not configured")
		}
		var args webFetchArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, fmt.Errorf("inteltools: invalid arguments: %w", err)
		}
		if req.EngagementID == "" {
			return Result{}, errors.New("inteltools: engagement_id is required")
		}
		res, err := d.Web.WebFetch(ctx, intel.FetchInput{
			EngagementID: req.EngagementID,
			URL:          args.URL,
		})
		if err != nil {
			return Result{}, d.sanitizeErr(err)
		}
		outcome = res
		artifactID = res.ArtifactID
	default:
		return Result{}, fmt.Errorf("inteltools: unknown internal tool %q", req.ToolName)
	}

	output, err := d.encodeOutput(outcome)
	if err != nil {
		return Result{}, fmt.Errorf("inteltools: encode %s result: %w", req.ToolName, err)
	}
	result := Result{Output: output}
	if artifactID != "" {
		result.ArtifactIDs = []string{artifactID}
	}
	return result, nil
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
		msg = "inteltools: internal tool failed"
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
	out := string(redacted)
	if max := d.maxOutputBytes(); max > 0 && len(out) > max {
		if max > 3 {
			out = out[:max-3]
		} else {
			out = out[:max]
		}
		out += "..."
	}
	return out, nil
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
