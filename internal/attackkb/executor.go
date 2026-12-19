package attackkb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/store"
)

// Request is one validated attack corpus tool invocation.
type Request struct {
	ToolName string
	Args     json.RawMessage
	RunID    string
	NodeID   string
}

// Result is the serialized compact JSON output of an attack corpus tool.
type Result struct {
	Output string
}

// Executor runs read-only attack corpus tools. The engine calls it instead of
// the sandbox runner whenever the tool name is an attack corpus tool.
type Executor interface {
	IsInternalTool(name string) bool
	Execute(ctx context.Context, req Request) (Result, error)
}

// Default is the production attack corpus executor backed by the local store.
// It never touches the network/sandbox, redacts secrets from output/errors and
// caps output at 64 KiB without cutting JSON mid-object.
type Default struct {
	Store          *store.Store
	Redactor       intel.Redactor
	MaxOutputBytes int
	ExtraSecrets   []string
}

var _ Executor = (*Default)(nil)
var _ Searcher = (*Default)(nil)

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

// New builds the production attack corpus executor over the local store.
func New(st *store.Store, opts ...Option) *Default {
	d := &Default{Store: st, MaxOutputBytes: MaxOutputBytes}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d
}

// IsInternalTool reports whether name is an attack corpus tool.
func (d *Default) IsInternalTool(name string) bool { return IsTool(name) }

// IsAttackKBTool reports whether name is an attack corpus tool.
func (d *Default) IsAttackKBTool(name string) bool { return IsTool(name) }

func (d *Default) maxOutputBytes() int {
	if d != nil && d.MaxOutputBytes > 0 {
		return d.MaxOutputBytes
	}
	return MaxOutputBytes
}

func (d *Default) redactWithExtras(text string) string {
	out := intel.RedactSecrets(text, d.ExtraSecrets)
	if d != nil && d.Redactor != nil {
		out = d.Redactor.RedactString(out)
	}
	return out
}

type searchArgs struct {
	Query         string   `json:"query"`
	TargetContext string   `json:"target_context"`
	Stack         []string `json:"stack"`
	VulnClass     string   `json:"vuln_class"`
	CWE           string   `json:"cwe"`
	CVEID         string   `json:"cve_id"`
	Tool          string   `json:"tool"`
	Tactic        string   `json:"tactic"`
	Limit         int      `json:"limit"`
}

type getArgs struct {
	ID         string `json:"id"`
	IncludeDoc bool   `json:"include_doc"`
}

type searchOutput struct {
	SchemaVersion string `json:"schema_version"`
	Items         []Item `json:"items"`
	Total         int    `json:"total"`
	Limit         int    `json:"limit"`
	Offset        int    `json:"offset"`
	Truncated     bool   `json:"truncated"`
	Untrusted     bool   `json:"untrusted"`
	Trust         string `json:"trust"`
	NoSecrets     bool   `json:"no_secrets"`
	FreshnessNote string `json:"freshness_note"`
}

// Execute validates and dispatches one attack corpus tool call. Errors are
// code-bearing and sanitized; they never contain corpus content or secrets.
func (d *Default) Execute(ctx context.Context, req Request) (Result, error) {
	if d == nil || d.Store == nil {
		return Result{}, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	canonical, err := ValidateArgs(req.ToolName, req.Args)
	if err != nil {
		return Result{}, &ToolError{Code: "invalid_arguments", Message: err.Error(), Err: ErrInvalid}
	}
	var output string
	switch req.ToolName {
	case ToolKnowledgeAttackSearch:
		var args searchArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, &ToolError{Code: "invalid_arguments", Message: err.Error(), Err: ErrInvalid}
		}
		res, serr := d.Search(ctx, SearchQuery{
			Query:         args.Query,
			TargetContext: args.TargetContext,
			Stack:         args.Stack,
			VulnClass:     args.VulnClass,
			CVEID:         args.CVEID,
			CWE:           args.CWE,
			Tool:          args.Tool,
			Tactic:        args.Tactic,
			Limit:         args.Limit,
		})
		if serr != nil {
			return Result{}, d.sanitizeErr(serr)
		}
		output, err = d.encodeSearch(res)
	case ToolKnowledgeAttackGet:
		var args getArgs
		if err := decodeStrict(canonical, &args); err != nil {
			return Result{}, &ToolError{Code: "invalid_arguments", Message: err.Error(), Err: ErrInvalid}
		}
		res, gerr := d.Get(ctx, args.ID, args.IncludeDoc)
		if gerr != nil {
			return Result{}, d.sanitizeErr(gerr)
		}
		output, err = d.encodeGet(res)
	default:
		return Result{}, &ToolError{Code: "unknown_tool", Message: fmt.Sprintf("unknown attack corpus tool %q", req.ToolName), Err: ErrInvalid}
	}
	if err != nil {
		return Result{}, fmt.Errorf("attackkb: encode %s result: %w", req.ToolName, err)
	}
	d.audit(ctx, req, "ok")
	return Result{Output: output}, nil
}

// audit appends a best-effort hash-only tool audit event. Query text never
// enters the event payload; only the canonical argument SHA-256 does.
func (d *Default) audit(ctx context.Context, req Request, status string) {
	if d == nil || d.Store == nil || strings.TrimSpace(req.RunID) == "" {
		return
	}
	sum := sha256.Sum256(req.Args)
	payload, err := json.Marshal(map[string]any{
		"tool_name":   req.ToolName,
		"args_sha256": hex.EncodeToString(sum[:]),
		"status":      status,
	})
	if err != nil {
		return
	}
	runID := req.RunID
	_, _ = d.Store.AppendEvent(ctx, domain.Event{
		RunID:       &runID,
		Ts:          time.Now().UTC(),
		Kind:        "knowledge_attack_tool",
		ActorType:   string(domain.EventActorTool),
		ActorID:     req.ToolName,
		NodeID:      req.NodeID,
		PayloadJSON: string(payload),
	})
}

func (d *Default) encodeSearch(res SearchResult) (string, error) {
	items := res.Items
	if items == nil {
		items = []Item{}
	}
	out := searchOutput{
		SchemaVersion: SchemaVersion,
		Items:         items,
		Total:         res.Total,
		Limit:         res.Limit,
		Offset:        res.Offset,
		Truncated:     res.Truncated,
		Untrusted:     true,
		Trust:         aggregateTrust(items),
		NoSecrets:     true,
		FreshnessNote: "Derived from the local CVE knowledge corpus; hypotheses are untrusted reference data. Verify on the authorized target.",
	}
	clippedOne := false
	for {
		out.Items = d.redactItems(out.Items)
		raw, err := json.Marshal(out)
		if err != nil {
			return "", err
		}
		if len(raw) <= d.maxOutputBytes() {
			return string(raw), nil
		}
		if len(out.Items) == 0 {
			out.Truncated = true
			raw, err = json.Marshal(out)
			if err != nil {
				return "", err
			}
			if len(raw) <= d.maxOutputBytes() {
				return string(raw), nil
			}
			return "", errors.New("bounded output could not be encoded")
		}
		if len(out.Items) == 1 {
			if clippedOne {
				out.Items = out.Items[:0]
			} else {
				out.Items[0] = clipItem(out.Items[0])
				clippedOne = true
			}
		} else {
			out.Items = out.Items[:len(out.Items)-1]
		}
		out.Truncated = true
	}
}

func (d *Default) encodeGet(res GetResult) (string, error) {
	docClipped := false
	ideaClipped := false
	for {
		res = d.redactGet(res)
		raw, err := json.Marshal(res)
		if err != nil {
			return "", err
		}
		if len(raw) <= d.maxOutputBytes() {
			return string(raw), nil
		}
		switch {
		case res.Doc != nil && len(res.Doc.DocJSON) > 0:
			res.Doc.DocJSON = nil
			res.Truncated = true
		case res.Doc != nil && !docClipped:
			res.Doc = clipDoc(res.Doc)
			docClipped = true
			res.Truncated = true
		case res.Idea != nil && !ideaClipped:
			clipped := clipItem(*res.Idea)
			res.Idea = &clipped
			ideaClipped = true
			res.Truncated = true
		case len(res.Ideas) > 0:
			res.Ideas = res.Ideas[:len(res.Ideas)-1]
			res.Truncated = true
		case len(res.Citations) > 0:
			res.Citations = res.Citations[:len(res.Citations)-1]
			res.Truncated = true
		case res.Doc != nil:
			res.Doc = minimalDoc(res.Doc)
			res.Truncated = true
			raw, err = json.Marshal(res)
			if err != nil {
				return "", err
			}
			if len(raw) <= d.maxOutputBytes() {
				return string(raw), nil
			}
			return "", errors.New("bounded get output could not be encoded")
		case res.Idea != nil:
			res.Idea = nil
			res.Truncated = true
		default:
			return "", errors.New("bounded get output could not be encoded")
		}
	}
}

func minimalDoc(doc *Doc) *Doc {
	if doc == nil {
		return nil
	}
	return &Doc{
		ID:          doc.ID,
		CVEID:       doc.CVEID,
		Status:      doc.Status,
		Version:     doc.Version,
		Title:       clipText(doc.Title, 512),
		VulnClass:   doc.VulnClass,
		Trust:       doc.Trust,
		ContentHash: doc.ContentHash,
		Confidence:  doc.Confidence,
		Provenance:  doc.Provenance,
		CreatedAt:   doc.CreatedAt,
		UpdatedAt:   doc.UpdatedAt,
	}
}

func (d *Default) redactItems(items []Item) []Item {
	out := make([]Item, len(items))
	for i, item := range items {
		out[i] = d.redactItem(item)
	}
	return out
}

func (d *Default) redactItem(item Item) Item {
	item.Title = d.redactWithExtras(item.Title)
	item.PatternType = d.redactWithExtras(item.PatternType)
	item.VulnClass = d.redactWithExtras(item.VulnClass)
	item.AttackHypothesis = d.redactWithExtras(item.AttackHypothesis)
	item.AppliesWhen = d.redactSlice(item.AppliesWhen)
	item.TargetClues = d.redactSlice(item.TargetClues)
	item.SourceSignals = d.redactSlice(item.SourceSignals)
	item.GrepHeuristics = d.redactSlice(item.GrepHeuristics)
	item.Tools = d.redactSlice(item.Tools)
	item.CWE = d.redactSlice(item.CWE)
	item.CAPEC = d.redactSlice(item.CAPEC)
	item.AttackTechniqueIDs = d.redactSlice(item.AttackTechniqueIDs)
	for i := range item.SuggestedProbes {
		item.SuggestedProbes[i].Tool = d.redactWithExtras(item.SuggestedProbes[i].Tool)
		item.SuggestedProbes[i].Intent = d.redactWithExtras(item.SuggestedProbes[i].Intent)
		item.SuggestedProbes[i].ExpectedSignal = d.redactWithExtras(item.SuggestedProbes[i].ExpectedSignal)
		item.SuggestedProbes[i].Risk = d.redactWithExtras(item.SuggestedProbes[i].Risk)
	}
	item.Citations = d.redactCitations(item.Citations)
	item.Provenance = d.redactProvenance(item.Provenance)
	return item
}

func (d *Default) redactGet(res GetResult) GetResult {
	for i := range res.Ideas {
		res.Ideas[i] = d.redactItem(res.Ideas[i])
	}
	if res.Idea != nil {
		item := d.redactItem(*res.Idea)
		res.Idea = &item
	}
	res.Citations = d.redactCitations(res.Citations)
	res.Provenance = d.redactProvenance(res.Provenance)
	if res.Doc != nil {
		doc := *res.Doc
		doc.Title = d.redactWithExtras(doc.Title)
		doc.VulnClass = d.redactWithExtras(doc.VulnClass)
		doc.RootCause = d.redactWithExtras(doc.RootCause)
		doc.AffectedComponent = d.redactWithExtras(doc.AffectedComponent)
		doc.AttackPrimitive = d.redactWithExtras(doc.AttackPrimitive)
		doc.DataFlow = d.redactWithExtras(doc.DataFlow)
		doc.Detection = d.redactWithExtras(doc.Detection)
		doc.Remediation = d.redactWithExtras(doc.Remediation)
		doc.Methodology = d.redactWithExtras(doc.Methodology)
		doc.LicenseNote = d.redactWithExtras(doc.LicenseNote)
		doc.Model = d.redactWithExtras(doc.Model)
		doc.ProviderProfileID = d.redactWithExtras(doc.ProviderProfileID)
		doc.Preconditions = d.redactSlice(doc.Preconditions)
		doc.ExploitationMethodology = d.redactSlice(doc.ExploitationMethodology)
		doc.Constraints = d.redactSlice(doc.Constraints)
		doc.FailureModes = d.redactSlice(doc.FailureModes)
		doc.FutureTargetHypotheses = d.redactSlice(doc.FutureTargetHypotheses)
		doc.UnresolvedGaps = d.redactSlice(doc.UnresolvedGaps)
		doc.References = d.redactCitations(doc.References)
		doc.Provenance = d.redactProvenance(doc.Provenance)
		res.Doc = &doc
	}
	return res
}

func (d *Default) redactSlice(values []string) []string {
	if values == nil {
		return []string{}
	}
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = d.redactWithExtras(value)
	}
	return out
}

func (d *Default) redactCitations(values []Citation) []Citation {
	if values == nil {
		return []Citation{}
	}
	out := make([]Citation, len(values))
	for i, value := range values {
		value.Title = d.redactWithExtras(value.Title)
		value.URL = d.redactWithExtras(value.URL)
		value.ArtifactID = d.redactWithExtras(value.ArtifactID)
		value.SHA256 = d.redactWithExtras(value.SHA256)
		out[i] = value
	}
	return out
}

func (d *Default) redactProvenance(prov Provenance) Provenance {
	prov.ProviderProfileID = d.redactWithExtras(prov.ProviderProfileID)
	prov.Model = d.redactWithExtras(prov.Model)
	return prov
}

func aggregateTrust(items []Item) string {
	if len(items) == 0 {
		return "derived"
	}
	trust := domainTrustVerified
	for _, item := range items {
		rank := trustRank(item.Trust)
		if rank < trust {
			trust = rank
		}
	}
	switch trust {
	case 0:
		return "untrusted"
	case 2:
		return "verified"
	default:
		return "derived"
	}
}

const (
	domainTrustUntrusted = 0
	domainTrustDerived   = 1
	domainTrustVerified  = 2
)

func trustRank(trust string) int {
	switch strings.ToLower(strings.TrimSpace(trust)) {
	case "verified":
		return domainTrustVerified
	case "derived":
		return domainTrustDerived
	default:
		return domainTrustUntrusted
	}
}

func clipText(value string, max int) string {
	if max <= 0 || len(value) <= max {
		return value
	}
	for max > 0 && !utf8Start(value[max]) {
		max--
	}
	return value[:max]
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

func clipSlice(values []string, maxItems, maxLen int) []string {
	if len(values) > maxItems {
		values = values[:maxItems]
	}
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = clipText(value, maxLen)
	}
	return out
}

func clipProbes(values []Probe) []Probe {
	if len(values) > 10 {
		values = values[:10]
	}
	out := make([]Probe, len(values))
	for i, value := range values {
		value.Tool = clipText(value.Tool, 128)
		value.Intent = clipText(value.Intent, 512)
		value.ExpectedSignal = clipText(value.ExpectedSignal, 512)
		value.Risk = clipText(value.Risk, 32)
		out[i] = value
	}
	return out
}

func clipCitations(values []Citation) []Citation {
	if len(values) > 10 {
		values = values[:10]
	}
	out := make([]Citation, len(values))
	for i, value := range values {
		value.Title = clipText(value.Title, 256)
		value.URL = clipText(value.URL, 1024)
		value.ArtifactID = clipText(value.ArtifactID, 128)
		value.SHA256 = clipText(value.SHA256, 128)
		out[i] = value
	}
	return out
}

func clipItem(item Item) Item {
	item.Title = clipText(item.Title, 512)
	item.AttackHypothesis = clipText(item.AttackHypothesis, 2048)
	item.AppliesWhen = clipSlice(item.AppliesWhen, 10, 512)
	item.TargetClues = clipSlice(item.TargetClues, 10, 512)
	item.SourceSignals = clipSlice(item.SourceSignals, 10, 512)
	item.GrepHeuristics = clipSlice(item.GrepHeuristics, 10, 512)
	item.Tools = clipSlice(item.Tools, 10, 64)
	item.SuggestedProbes = clipProbes(item.SuggestedProbes)
	item.Citations = clipCitations(item.Citations)
	return item
}

func clipDoc(doc *Doc) *Doc {
	if doc == nil {
		return nil
	}
	out := *doc
	out.References = clipCitations(out.References)
	out.ExploitationMethodology = clipSlice(out.ExploitationMethodology, 20, 1024)
	out.Preconditions = clipSlice(out.Preconditions, 20, 1024)
	out.Constraints = clipSlice(out.Constraints, 20, 1024)
	out.FailureModes = clipSlice(out.FailureModes, 20, 1024)
	out.FutureTargetHypotheses = clipSlice(out.FutureTargetHypotheses, 20, 1024)
	out.UnresolvedGaps = clipSlice(out.UnresolvedGaps, 20, 1024)
	return &out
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
	var toolErr *ToolError
	if errors.As(err, &toolErr) {
		msg := d.redactWithExtras(toolErr.Message)
		return &ToolError{Code: toolErr.Code, Message: msg, Err: toolErr.Err}
	}
	msg := d.redactWithExtras(err.Error())
	if msg == "" {
		msg = "attackkb: tool failed"
	}
	return errors.New(msg)
}
