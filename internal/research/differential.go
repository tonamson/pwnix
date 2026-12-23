package research

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/ratelimit"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	maxDifferentialBodyBytes = 1 << 20
	maxAccountLabelRunes     = 128
)

// RequestSpec is one side (baseline or test) of a differential comparison.
type RequestSpec struct {
	Method        string            `json:"method"`
	URL           string            `json:"url"`
	Headers       map[string]string `json:"headers,omitempty"`
	Body          []byte            `json:"body,omitempty"`
	CredentialRef string            `json:"credential_ref,omitempty"`
	AccountLabel  string            `json:"account_label,omitempty"`
}

// CompareSpec controls deterministic comparison semantics.
type CompareSpec struct {
	Status        bool     `json:"status,omitempty"`
	Headers       []string `json:"headers,omitempty"`
	BodyNormalize string   `json:"body_normalize,omitempty"`
	Hash          bool     `json:"hash,omitempty"`
}

// DifferentialApproval is one research_action approval credential for a
// required differential action class. ActionClass is optional; credentials are
// matched to required classes by their canonical approval hash.
type DifferentialApproval struct {
	ActionClass  string `json:"action_class,omitempty"`
	ApprovalID   string `json:"approval_id"`
	ApprovalHash string `json:"approval_hash"`
}

// DifferentialRequest is the input to DifferentialService.Compare.
type DifferentialRequest struct {
	EngagementID   string                 `json:"engagement_id"`
	RunID          string                 `json:"run_id"`
	NodeID         string                 `json:"node_id,omitempty"`
	ExperimentID   string                 `json:"experiment_id"`
	Baseline       RequestSpec            `json:"baseline"`
	Test           RequestSpec            `json:"test"`
	Compare        CompareSpec            `json:"compare"`
	Environment    string                 `json:"environment,omitempty"`
	ApprovalID     string                 `json:"approval_id,omitempty"`
	ApprovalHash   string                 `json:"approval_hash,omitempty"`
	Approvals      []DifferentialApproval `json:"approvals,omitempty"`
	NonDestructive bool                   `json:"non_destructive,omitempty"`
	// ExperimentApprovalRef is an internal engine field naming the API-consumed
	// approval ref for the parent experiment row. It is never decoded from
	// external JSON.
	ExperimentApprovalRef string `json:"-"`
	// ConsumedApprovals carries API/StartExperiment-consumed approvals for the
	// engine worker path. They are validated against the approved setup hash
	// and never consumed again.
	ConsumedApprovals []DifferentialApproval `json:"-"`
}

// DifferentialResult is the deterministic diff summary plus evidence links.
type DifferentialResult struct {
	Same               bool     `json:"same"`
	StatusDiff         bool     `json:"statusDiff"`
	LengthDiff         bool     `json:"lengthDiff"`
	StructureDiff      bool     `json:"structureDiff"`
	HashEqual          bool     `json:"hashEqual"`
	Findings           []string `json:"findings"`
	EvidenceArtifactID string   `json:"evidence_artifact_id,omitempty"`
	EvidenceID         string   `json:"evidence_id,omitempty"`
	BaselineArtifactID string   `json:"baseline_artifact_id,omitempty"`
	TestArtifactID     string   `json:"test_artifact_id,omitempty"`
	BaselineStatus     int      `json:"baseline_status,omitempty"`
	TestStatus         int      `json:"test_status,omitempty"`
	BaselineLength     int      `json:"baseline_length,omitempty"`
	TestLength         int      `json:"test_length,omitempty"`
	BaselineHash       string   `json:"baseline_hash,omitempty"`
	TestHash           string   `json:"test_hash,omitempty"`
}

// DifferentialService executes guarded differential comparisons and persists
// redacted artifacts, evidence, case links, caps, approvals, and sanitized
// events.
type DifferentialService struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Redactor  *vault.Redactor
	Client    DifferentialClient
	Approvals *ResearchApprovals
	Caps      *Caps
	Now       func() time.Time
	// Matcher is an optional precompiled scope matcher; when nil the service
	// compiles the engagement's stored scope rules fail-closed.
	Matcher *scope.Matcher
}

func (s *DifferentialService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *DifferentialService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func cloneRequestSpec(spec RequestSpec) RequestSpec {
	out := spec
	out.Body = append([]byte(nil), spec.Body...)
	if spec.Headers != nil {
		out.Headers = make(map[string]string, len(spec.Headers))
		for k, v := range spec.Headers {
			out.Headers[k] = v
		}
	}
	return out
}

// VariantAxes defines the role/tenant/version/state axes used by
// BuildVariantSpecs.
type VariantAxes struct {
	Roles    []string `json:"roles,omitempty"`
	Tenants  []string `json:"tenants,omitempty"`
	Versions []string `json:"versions,omitempty"`
	States   []string `json:"states,omitempty"`
}

// VariantSpec is one deterministic differential variant request.
type VariantSpec struct {
	Label   string      `json:"label"`
	Role    string      `json:"role,omitempty"`
	Tenant  string      `json:"tenant,omitempty"`
	Version string      `json:"version,omitempty"`
	State   string      `json:"state,omitempty"`
	Request RequestSpec `json:"request"`
}

func uniqueSortedNonEmpty(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// BuildVariantSpecs deterministically expands a base request across sorted
// role/tenant/version/state axes. The base request is deep-copied for every
// variant so callers can safely mutate returned specs.
func BuildVariantSpecs(base RequestSpec, axes VariantAxes) []VariantSpec {
	roles := uniqueSortedNonEmpty(axes.Roles)
	tenants := uniqueSortedNonEmpty(axes.Tenants)
	versions := uniqueSortedNonEmpty(axes.Versions)
	states := uniqueSortedNonEmpty(axes.States)
	if len(roles) == 0 && len(tenants) == 0 && len(versions) == 0 && len(states) == 0 {
		return []VariantSpec{{Label: "base", Request: cloneRequestSpec(base)}}
	}
	if len(roles) == 0 {
		roles = []string{""}
	}
	if len(tenants) == 0 {
		tenants = []string{""}
	}
	if len(versions) == 0 {
		versions = []string{""}
	}
	if len(states) == 0 {
		states = []string{""}
	}
	out := make([]VariantSpec, 0, len(roles)*len(tenants)*len(versions)*len(states))
	for _, role := range roles {
		for _, tenant := range tenants {
			for _, version := range versions {
				for _, state := range states {
					req := cloneRequestSpec(base)
					if role != "" && tenant != "" {
						req.AccountLabel = role + "@" + tenant
					} else if role != "" {
						req.AccountLabel = role
					} else if tenant != "" {
						req.AccountLabel = tenant
					}
					out = append(out, VariantSpec{
						Label: fmt.Sprintf("role=%s;tenant=%s;version=%s;state=%s", role, tenant, version, state),
						Role:  role, Tenant: tenant, Version: version, State: state,
						Request: req,
					})
				}
			}
		}
	}
	return out
}

type differentialRequestBinding struct {
	Method        string            `json:"method"`
	URL           string            `json:"url"`
	HeaderHashes  map[string]string `json:"header_hashes,omitempty"`
	BodySHA256    string            `json:"body_sha256"`
	CredentialRef string            `json:"credential_ref,omitempty"`
	AccountLabel  string            `json:"account_label,omitempty"`
}

type differentialApprovalPayload struct {
	ExperimentID   string                     `json:"experiment_id"`
	HypothesisID   string                     `json:"hypothesis_id"`
	Environment    string                     `json:"environment"`
	NonDestructive bool                       `json:"non_destructive"`
	Baseline       differentialRequestBinding `json:"baseline"`
	Test           differentialRequestBinding `json:"test"`
	Compare        CompareSpec                `json:"compare"`
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func bindingForRequest(spec RequestSpec) differentialRequestBinding {
	b := differentialRequestBinding{
		Method:        strings.ToUpper(strings.TrimSpace(spec.Method)),
		URL:           strings.TrimSpace(spec.URL),
		BodySHA256:    sha256HexBytes(spec.Body),
		CredentialRef: strings.TrimSpace(spec.CredentialRef),
		AccountLabel:  strings.TrimSpace(spec.AccountLabel),
	}
	if len(spec.Headers) > 0 {
		b.HeaderHashes = make(map[string]string, len(spec.Headers))
		for k, v := range spec.Headers {
			b.HeaderHashes[k] = sha256HexBytes([]byte(v))
		}
	}
	return b
}

func (s *DifferentialService) scopeMatcher(ctx context.Context, engagementID string) (*scope.Matcher, error) {
	if s != nil && s.Matcher != nil {
		return s.Matcher, nil
	}
	// Never borrow a scope matcher from the client: the matcher must be
	// compiled for the request engagement so an A-scoped client cannot be
	// reused to authorize B.
	if s == nil || s.Store == nil {
		return nil, fmt.Errorf("%w: scope store is not configured", ErrScopeDenied)
	}
	rules, err := s.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("%w: no scope rules for engagement", ErrScopeDenied)
	}
	matcher, err := scope.Compile(rules)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid engagement scope rules", ErrScopeDenied)
	}
	return matcher, nil
}

func normalizeDifferentialSpec(spec RequestSpec) (RequestSpec, bool, error) {
	out := cloneRequestSpec(spec)
	out.Method = strings.ToUpper(strings.TrimSpace(spec.Method))
	switch out.Method {
	case "GET", "HEAD", "POST":
	case "PUT", "PATCH", "DELETE":
	default:
		return RequestSpec{}, false, ErrDifferentialMethodDenied
	}
	if strings.TrimSpace(out.URL) == "" {
		return RequestSpec{}, false, fmt.Errorf("%w: request URL is required", ErrScopeDenied)
	}
	if err := validateDifferentialHeaders(out.Headers); err != nil {
		return RequestSpec{}, false, err
	}
	if len(out.Body) > maxDifferentialBodyBytes {
		return RequestSpec{}, false, ErrDifferentialRequestTooLarge
	}
	out.CredentialRef = strings.TrimSpace(out.CredentialRef)
	if out.CredentialRef != "" {
		if len(out.CredentialRef) > 128 || !utf8.ValidString(out.CredentialRef) || hasControlRune(out.CredentialRef) {
			return RequestSpec{}, false, fmt.Errorf("%w: invalid credential_ref", ErrScopeOrPolicyDenied)
		}
	}
	out.AccountLabel = strings.TrimSpace(out.AccountLabel)
	if len([]rune(out.AccountLabel)) > maxAccountLabelRunes || !utf8.ValidString(out.AccountLabel) || hasControlRune(out.AccountLabel) {
		return RequestSpec{}, false, fmt.Errorf("%w: invalid account label", ErrScopeOrPolicyDenied)
	}
	destructive := out.Method == "PUT" || out.Method == "PATCH" || out.Method == "DELETE"
	return out, destructive, nil
}

func normalizeCompareSpec(spec CompareSpec) (CompareSpec, error) {
	if !spec.Status && len(spec.Headers) == 0 && strings.TrimSpace(spec.BodyNormalize) == "" && !spec.Hash {
		spec.Status = true
		spec.BodyNormalize = "hash"
		spec.Hash = true
	}
	spec.BodyNormalize = strings.ToLower(strings.TrimSpace(spec.BodyNormalize))
	if spec.BodyNormalize == "" {
		spec.BodyNormalize = "hash"
	}
	switch spec.BodyNormalize {
	case "json", "text", "hash":
	default:
		return CompareSpec{}, fmt.Errorf("research: unsupported compare body_normalize %q", spec.BodyNormalize)
	}
	headers := make([]string, 0, len(spec.Headers))
	seen := map[string]bool{}
	for _, h := range spec.Headers {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		key := strings.ToLower(h)
		if seen[key] {
			continue
		}
		seen[key] = true
		headers = append(headers, h)
	}
	sort.SliceStable(headers, func(i, j int) bool { return strings.ToLower(headers[i]) < strings.ToLower(headers[j]) })
	spec.Headers = headers
	return spec, nil
}

func sanitizeResponseForStore(resp HTTPResponse, redactor *vault.Redactor) HTTPResponse {
	out := resp
	if len(resp.Body) > maxDifferentialBodyBytes {
		out.Body = append([]byte(nil), resp.Body[:maxDifferentialBodyBytes]...)
		out.Truncated = true
	} else {
		out.Body = append([]byte(nil), resp.Body...)
	}
	if redactor != nil {
		out.Body = redactor.RedactBytes(out.Body)
	}
	out.Headers = map[string]string{}
	for k, v := range resp.Headers {
		if isForbiddenDifferentialHeader(k) || strings.EqualFold(k, "set-cookie") {
			continue
		}
		if redactor != nil {
			v = redactor.RedactString(v)
		}
		out.Headers[k] = v
	}
	return out
}

func responseMediaType(headers map[string]string) string {
	for k, v := range headers {
		if strings.EqualFold(k, "Content-Type") {
			v = strings.TrimSpace(v)
			if v != "" && len(v) <= 128 && !hasControlRune(v) {
				return v
			}
		}
	}
	return "application/octet-stream"
}

func jsonStructureSignature(v any) string {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteString("map{")
		for _, k := range keys {
			b.WriteString(k)
			b.WriteByte(':')
			b.WriteString(jsonStructureSignature(t[k]))
			b.WriteByte(',')
		}
		b.WriteByte('}')
		return b.String()
	case []any:
		var b strings.Builder
		fmt.Fprintf(&b, "array[%d]{", len(t))
		for _, item := range t {
			b.WriteString(jsonStructureSignature(item))
			b.WriteByte(',')
		}
		b.WriteByte('}')
		return b.String()
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "bool"
	case nil:
		return "null"
	default:
		return fmt.Sprintf("%T", v)
	}
}

func normalizedBodyForCompare(body []byte, normalize string) []byte {
	switch normalize {
	case "json":
		var v any
		if err := json.Unmarshal(body, &v); err == nil {
			if raw, err := json.Marshal(v); err == nil {
				return raw
			}
		}
		return body
	case "text":
		s := strings.ReplaceAll(string(body), "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
		return []byte(strings.TrimSpace(s))
	default:
		return body
	}
}

type differentialDiffSummary struct {
	Same          bool     `json:"same"`
	StatusDiff    bool     `json:"statusDiff"`
	LengthDiff    bool     `json:"lengthDiff"`
	StructureDiff bool     `json:"structureDiff"`
	HashEqual     bool     `json:"hashEqual"`
	Findings      []string `json:"findings"`
	BaselineHash  string   `json:"baseline_hash"`
	TestHash      string   `json:"test_hash"`
}

func compareDifferentialResponses(baseline, test HTTPResponse, spec CompareSpec) differentialDiffSummary {
	summary := differentialDiffSummary{Findings: []string{}}
	summary.StatusDiff = baseline.Status != test.Status
	summary.LengthDiff = len(baseline.Body) != len(test.Body)
	if spec.Status && summary.StatusDiff {
		summary.Findings = append(summary.Findings, "status_diff")
	}
	if spec.BodyNormalize == "json" {
		var bv, tv any
		berr := json.Unmarshal(baseline.Body, &bv)
		terr := json.Unmarshal(test.Body, &tv)
		if berr == nil && terr == nil {
			summary.StructureDiff = jsonStructureSignature(bv) != jsonStructureSignature(tv)
		} else {
			summary.StructureDiff = string(baseline.Body) != string(test.Body)
		}
		if summary.LengthDiff {
			summary.Findings = append(summary.Findings, "length_diff")
		}
		if summary.StructureDiff {
			summary.Findings = append(summary.Findings, "structure_diff")
		}
	} else {
		if summary.LengthDiff {
			summary.Findings = append(summary.Findings, "length_diff")
		}
	}
	baseNorm := normalizedBodyForCompare(baseline.Body, spec.BodyNormalize)
	testNorm := normalizedBodyForCompare(test.Body, spec.BodyNormalize)
	summary.BaselineHash = sha256HexBytes(baseNorm)
	summary.TestHash = sha256HexBytes(testNorm)
	summary.HashEqual = summary.BaselineHash == summary.TestHash
	if !summary.HashEqual {
		summary.Findings = append(summary.Findings, "hash_diff")
	}
	for _, header := range spec.Headers {
		baseVal, baseOK := lookupHeader(baseline.Headers, header)
		testVal, testOK := lookupHeader(test.Headers, header)
		if baseOK != testOK || baseVal != testVal {
			summary.Findings = append(summary.Findings, "header_diff:"+strings.ToLower(header))
		}
	}
	sort.SliceStable(summary.Findings, func(i, j int) bool {
		// Keep canonical order for the core body/status findings; header diffs
		// are sorted lexicographically after them.
		rank := func(s string) int {
			switch s {
			case "status_diff":
				return 1
			case "length_diff":
				return 2
			case "structure_diff":
				return 3
			case "hash_diff":
				return 4
			default:
				return 5
			}
		}
		ri, rj := rank(summary.Findings[i]), rank(summary.Findings[j])
		if ri != rj {
			return ri < rj
		}
		return summary.Findings[i] < summary.Findings[j]
	})
	summary.Same = len(summary.Findings) == 0
	return summary
}

func lookupHeader(headers map[string]string, name string) (string, bool) {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

func appendDifferentialEvent(ctx context.Context, st *store.Store, now time.Time, kind, engagementID, runID, nodeID string, payload any) error {
	if st == nil {
		return errors.New("research: differential store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	actorID := strings.TrimSpace(engagementID)
	if actorID == "" {
		actorID = "research"
	}
	var runPtr *string
	if run := strings.TrimSpace(runID); run != "" {
		runPtr = &run
	}
	_, err = st.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: now, Kind: kind, ActorType: domain.EventActorSystem,
		ActorID: actorID, NodeID: nodeID, PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("research: append %s event: %w", kind, err)
	}
	return nil
}

type differentialComparedEventPayload struct {
	EngagementID       string   `json:"engagement_id"`
	RunID              string   `json:"run_id"`
	NodeID             string   `json:"node_id,omitempty"`
	ExperimentID       string   `json:"experiment_id"`
	HypothesisID       string   `json:"hypothesis_id"`
	Same               bool     `json:"same"`
	StatusDiff         bool     `json:"status_diff"`
	LengthDiff         bool     `json:"length_diff"`
	StructureDiff      bool     `json:"structure_diff"`
	HashEqual          bool     `json:"hash_equal"`
	FindingsCount      int      `json:"findings_count"`
	BaselineArtifactID string   `json:"baseline_artifact_id,omitempty"`
	TestArtifactID     string   `json:"test_artifact_id,omitempty"`
	EvidenceID         string   `json:"evidence_id,omitempty"`
	EvidenceArtifactID string   `json:"evidence_artifact_id,omitempty"`
	Findings           []string `json:"findings,omitempty"`
}

func (s *DifferentialService) ensureCaseItem(ctx context.Context, item domain.CaseItem) error {
	if _, err := s.Store.GetCaseItem(ctx, item.ID); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err := s.Store.CreateCaseItem(ctx, item); err != nil && !errors.Is(err, store.ErrConflict) {
		return err
	}
	return nil
}

func (s *DifferentialService) ensureCaseLink(ctx context.Context, from, to string, kind domain.CaseLinkKind, now time.Time) error {
	links, err := s.Store.ListCaseLinks(ctx, from)
	if err == nil {
		for _, l := range links {
			if l.FromCaseID == from && l.ToCaseID == to && l.Kind == kind {
				return nil
			}
		}
	}
	link := domain.CaseLink{ID: "link_" + uuid.NewString(), FromCaseID: from, ToCaseID: to, Kind: kind, CreatedAt: now}
	if err := s.Store.CreateCaseLink(ctx, link); err != nil && !errors.Is(err, store.ErrConflict) {
		return err
	}
	return nil
}

func rateReasonFromError(err error) (string, bool) {
	var ptr *ratelimit.LimitError
	if errors.As(err, &ptr) && ptr != nil {
		return ptr.Reason, true
	}
	var val ratelimit.LimitError
	if errors.As(err, &val) {
		return val.Reason, true
	}
	return "", false
}

func (s *DifferentialService) appendRateEvent(ctx context.Context, req DifferentialRequest, host string, port int, reason string) error {
	payload := differentialRateLimitedPayload{
		EngagementID: strings.TrimSpace(req.EngagementID), RunID: strings.TrimSpace(req.RunID),
		Host: sanitizeResearchEventLabel(host, 255), Port: port,
		Reason: sanitizeResearchEventLabel(reason, 64),
	}
	return appendDifferentialEvent(ctx, s.Store, s.nowUTC(), "research_rate_limited", req.EngagementID, req.RunID, req.NodeID, payload)
}

func (s *DifferentialService) ensurePendingApproval(ctx context.Context, actionReq ResearchActionRequest, expectedHash string) (*domain.Approval, error) {
	pendingList, err := s.Store.ListApprovals(ctx, domain.ApprovalPending, actionReq.EngagementID)
	if err == nil {
		now := s.nowUTC()
		for i := range pendingList {
			a := pendingList[i]
			if a.ApprovalKind != domain.ApprovalKindResearchAction || a.InvocationHash != expectedHash {
				continue
			}
			if a.EngagementID != "" && a.EngagementID != strings.TrimSpace(actionReq.EngagementID) {
				continue
			}
			if !a.ExpiresAt.IsZero() && !a.ExpiresAt.After(now) {
				continue
			}
			return &a, nil
		}
	}
	return s.Approvals.Request(ctx, actionReq)
}

func marshalSetupCompareDoc(env string, baseline, test RequestSpec, compare CompareSpec, nonDestructive, destructive bool) string {
	type doc struct {
		Environment    string      `json:"environment"`
		Baseline       RequestSpec `json:"baseline"`
		Test           RequestSpec `json:"test"`
		Compare        CompareSpec `json:"compare"`
		NonDestructive bool        `json:"non_destructive"`
		Destructive    bool        `json:"destructive"`
	}
	b, _ := json.Marshal(doc{
		Environment: env, Baseline: baseline, Test: test,
		Compare: compare, NonDestructive: nonDestructive, Destructive: destructive,
	})
	return string(b)
}

func validateExperimentSetupMatchesCompareRequest(exp domain.Experiment, requestedEnv string, baseline, test RequestSpec, compare CompareSpec, nonDestructive, destructive bool) error {
	doc, err := ParseExperimentSetupDocument(exp.SetupJSON)
	if err != nil {
		return err
	}
	docEnv := strings.ToLower(strings.TrimSpace(doc.Environment))
	if docEnv == "" {
		docEnv = string(domain.EnvironmentLab)
	}
	if docEnv != requestedEnv {
		return fmt.Errorf("%w: experiment setup environment does not match request", store.ErrApprovalHashMismatch)
	}
	if strings.TrimSpace(doc.HypothesisID) != "" && strings.TrimSpace(doc.HypothesisID) != strings.TrimSpace(exp.HypothesisID) {
		return fmt.Errorf("%w: experiment setup hypothesis does not match experiment row", store.ErrApprovalHashMismatch)
	}
	setupBaseline, setupDestructive, err := normalizeDifferentialSpec(doc.Baseline)
	if err != nil {
		return err
	}
	setupTest, setupTestDestructive, err := normalizeDifferentialSpec(doc.Test)
	if err != nil {
		return err
	}
	setupCompare, err := normalizeCompareSpec(doc.Compare)
	if err != nil {
		return err
	}
	setupDestructive = setupDestructive || setupTestDestructive
	if setupDestructive != destructive || setupDestructive != doc.Destructive {
		return fmt.Errorf("%w: experiment setup destructive flag does not match request", store.ErrApprovalHashMismatch)
	}
	if doc.NonDestructive != nonDestructive {
		return fmt.Errorf("%w: experiment setup non_destructive does not match request", store.ErrApprovalHashMismatch)
	}
	want := marshalSetupCompareDoc(requestedEnv, baseline, test, compare, nonDestructive, destructive)
	got := marshalSetupCompareDoc(requestedEnv, setupBaseline, setupTest, setupCompare, doc.NonDestructive, setupDestructive)
	if want != got {
		return fmt.Errorf("%w: experiment setup request binding mismatch", store.ErrApprovalHashMismatch)
	}
	return nil
}

// ValidateExperimentSetupMatchesRequest exposes the setup binding validation
// to control-plane tool adapters so a persisted experiment cannot be driven
// with a mismatched setup document before any cap reservation or side effect.
func ValidateExperimentSetupMatchesRequest(exp domain.Experiment, requestedEnv string, baseline, test RequestSpec, compare CompareSpec, nonDestructive, destructive bool) error {
	return validateExperimentSetupMatchesCompareRequest(exp, requestedEnv, baseline, test, compare, nonDestructive, destructive)
}

// Compare runs the guarded baseline/test requests after scope, policy,
// approval, and cap enforcement, then persists redacted response artifacts,
// a deterministic diff summary artifact/evidence, case links, and sanitized
// events.
func (s *DifferentialService) Compare(ctx context.Context, req DifferentialRequest) (*DifferentialResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, errors.New("research: differential store is not configured")
	}
	if s.Artifacts == nil {
		return nil, errors.New("research: differential artifacts store is not configured")
	}
	if s.Client == nil {
		return nil, errors.New("research: differential client is not configured")
	}
	if s.Approvals == nil {
		return nil, errors.New("research: differential approvals wrapper is not configured")
	}
	if s.Caps == nil {
		return nil, errors.New("research: differential caps tracker is not configured")
	}
	engID := strings.TrimSpace(req.EngagementID)
	runID := strings.TrimSpace(req.RunID)
	nodeID := strings.TrimSpace(req.NodeID)
	experimentID := strings.TrimSpace(req.ExperimentID)
	if err := validateHypothesisID("engagement id", engID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("run id", runID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("node id", nodeID, false); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("experiment id", experimentID, true); err != nil {
		return nil, err
	}
	if scoped, ok := s.Client.(interface{ DifferentialEngagementID() string }); ok {
		if strings.TrimSpace(scoped.DifferentialEngagementID()) != engID {
			return nil, fmt.Errorf("%w: differential client belongs to another engagement", ErrScopeDenied)
		}
	}
	now := s.nowUTC()
	eng, err := loadHypothesisEngagement(ctx, s.Store, engID, now)
	if err != nil {
		return nil, err
	}
	if _, err := loadHypothesisRun(ctx, s.Store, engID, runID); err != nil {
		return nil, err
	}
	exp, err := getExperimentByID(ctx, s.Store, experimentID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: experiment not found", ErrScopeDenied)
		}
		return nil, err
	}
	if exp == nil {
		return nil, fmt.Errorf("%w: experiment not found", ErrScopeDenied)
	}
	if exp.RunID != runID {
		return nil, fmt.Errorf("%w: experiment does not belong to run", ErrScopeDenied)
	}
	hyp, err := getHypothesisCaseItem(ctx, s.Store, engID, exp.HypothesisID)
	if err != nil {
		return nil, err
	}
	if hyp == nil {
		return nil, fmt.Errorf("%w: hypothesis not found", ErrScopeDenied)
	}
	engEnv := string(eng.Environment.Effective())
	requestedEnv := strings.ToLower(strings.TrimSpace(req.Environment))
	if requestedEnv == "" {
		requestedEnv = engEnv
	}
	if requestedEnv != string(domain.EnvironmentLab) && requestedEnv != string(domain.EnvironmentProduction) {
		return nil, fmt.Errorf("research: unsupported differential environment %q", req.Environment)
	}
	if requestedEnv != engEnv {
		return nil, fmt.Errorf("%w: differential environment %q does not match engagement environment %q", ErrScopeOrPolicyDenied, requestedEnv, engEnv)
	}

	baseline, baselineDestructive, err := normalizeDifferentialSpec(req.Baseline)
	if err != nil {
		return nil, err
	}
	testSpec, testDestructive, err := normalizeDifferentialSpec(req.Test)
	if err != nil {
		return nil, err
	}
	destructive := baselineDestructive || testDestructive
	if destructive && req.NonDestructive {
		return nil, fmt.Errorf("%w: destructive method contradicts non_destructive request", ErrScopeOrPolicyDenied)
	}
	compareSpec, err := normalizeCompareSpec(req.Compare)
	if err != nil {
		return nil, err
	}
	matcher, err := s.scopeMatcher(ctx, engID)
	if err != nil {
		return nil, err
	}
	baselineTarget, err := validateDifferentialTargetScope(matcher, baseline.URL)
	if err != nil {
		return nil, err
	}
	testTarget, err := validateDifferentialTargetScope(matcher, testSpec.URL)
	if err != nil {
		return nil, err
	}

	payload := differentialApprovalPayload{
		ExperimentID: experimentID, HypothesisID: exp.HypothesisID, Environment: requestedEnv,
		NonDestructive: req.NonDestructive,
		Baseline:       bindingForRequest(baseline), Test: bindingForRequest(testSpec),
		Compare: compareSpec,
	}
	hosts := map[string]bool{}
	hosts[strings.ToLower(baselineTarget.Host)] = true
	hosts[strings.ToLower(testTarget.Host)] = true
	accounts := map[string]bool{}
	if baseline.AccountLabel != "" {
		accounts[baseline.AccountLabel] = true
	}
	if testSpec.AccountLabel != "" {
		accounts[testSpec.AccountLabel] = true
	}
	blastRadius, err := policy.CanonicalApprovalJSON(map[string]any{
		"actions": 1, "hosts": len(hosts), "accounts": len(accounts),
	})
	if err != nil {
		return nil, err
	}

	// Policy evaluation: deny always wins; destructive and production live
	// target verification require explicit step-up approvals.
	decision, err := s.Approvals.Evaluate(ctx, engID, "experiment_run", "medium", baselineTarget.Host)
	if err != nil {
		return nil, err
	}
	if decision.Decision != policy.DecisionAutoAllow && decision.Decision != policy.DecisionStepUp {
		return nil, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, decision.Reason)
	}
	destructiveStepUp := false
	if destructive {
		dDecision, err := s.Approvals.evaluateAuxiliaryHighRisk(ctx, engID, "destructive", baselineTarget.Host)
		if err != nil {
			return nil, err
		}
		if dDecision.Decision == policy.DecisionDeny {
			return nil, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, dDecision.Reason)
		}
		if dDecision.Decision == policy.DecisionStepUp {
			destructiveStepUp = true
		}
	}
	liveStepUp := false
	if requestedEnv == string(domain.EnvironmentProduction) {
		lDecision, err := s.Approvals.Evaluate(ctx, engID, "live_verification", "high", baselineTarget.Host)
		if err != nil {
			return nil, err
		}
		if lDecision.Decision == policy.DecisionDeny {
			return nil, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, lDecision.Reason)
		}
		if lDecision.Decision == policy.DecisionStepUp {
			liveStepUp = true
		}
	}

	toolPreapproved := hasToolInvocationApproval(ctx, s.Store, engID, runID, nodeID)
	if !toolPreapproved && hasInvalidEngineApprovalMarker(ctx) {
		return nil, fmt.Errorf("%w: forged or stale engine approval marker", store.ErrApprovalInvalid)
	}
	preapproved := strings.TrimSpace(req.ExperimentApprovalRef) != "" || len(req.ConsumedApprovals) > 0
	approvalRef := strings.TrimSpace(req.ExperimentApprovalRef)
	if toolPreapproved || preapproved {
		if preapproved && !toolPreapproved && approvalRef == "" {
			return nil, fmt.Errorf("%w: experiment approval_ref is required for consumed approvals", store.ErrApprovalInvalid)
		}
		// Setup binding is validated even when the outer tool invocation was
		// approved, so a mismatched experiment setup can never reach the client.
		if err := validateExperimentSetupMatchesCompareRequest(*exp, requestedEnv, baseline, testSpec, compareSpec, req.NonDestructive, destructive); err != nil {
			return nil, err
		}
	}

	type requiredApproval struct {
		class string
		req   ResearchActionRequest
		hash  string
	}
	type providedApproval struct {
		class string
		id    string
		hash  string
	}
	needs := make([]requiredApproval, 0, 3)
	matched := make(map[int]providedApproval, 3)
	if !toolPreapproved || destructiveStepUp || liveStepUp {
		addNeed := func(class, risk string) error {
			var actionReq ResearchActionRequest
			var err error
			if preapproved {
				actionReq, err = ExperimentApprovalRequestForSetupClass(engID, exp.RunID, exp.NodeID, exp.HypothesisID, exp.SetupJSON, requestedEnv, class)
			} else {
				actionReq = ResearchActionRequest{
					EngagementID: engID, RunID: runID, NodeID: nodeID,
					ActionClass: class, Risk: risk,
					Description: "Differential experiment " + class,
					Payload:     payload, BlastRadiusJSON: string(blastRadius),
					CleanupPlanJSON: `{"cleanup":"no_persistent_state"}`,
				}
			}
			if err != nil {
				return err
			}
			_, hash, _, err := buildResearchActionBinding(actionReq)
			if err != nil {
				return err
			}
			needs = append(needs, requiredApproval{class: class, req: actionReq, hash: hash})
			return nil
		}
		if !toolPreapproved && decision.Decision == policy.DecisionStepUp {
			if err := addNeed("experiment_run", "medium"); err != nil {
				return nil, err
			}
		}
		if destructive && (!toolPreapproved || destructiveStepUp) {
			if err := addNeed("destructive", "high"); err != nil {
				return nil, err
			}
		}
		if requestedEnv == string(domain.EnvironmentProduction) && (!toolPreapproved || liveStepUp) {
			if err := addNeed("live_verification", "high"); err != nil {
				return nil, err
			}
		}

		provided := make([]providedApproval, 0, len(req.Approvals)+1)
		if preapproved {
			provided = append(provided, make([]providedApproval, 0, len(req.ConsumedApprovals))...)
			for _, ap := range req.ConsumedApprovals {
				id := strings.TrimSpace(ap.ApprovalID)
				hash := strings.TrimSpace(ap.ApprovalHash)
				if id == "" || hash == "" {
					return nil, fmt.Errorf("%w: approval_id and approval_hash must be provided together", store.ErrApprovalInvalid)
				}
				provided = append(provided, providedApproval{class: strings.ToLower(strings.TrimSpace(ap.ActionClass)), id: id, hash: hash})
			}
		} else {
			if strings.TrimSpace(req.ApprovalID) != "" || strings.TrimSpace(req.ApprovalHash) != "" {
				id := strings.TrimSpace(req.ApprovalID)
				hash := strings.TrimSpace(req.ApprovalHash)
				if id == "" || hash == "" {
					return nil, fmt.Errorf("%w: approval_id and approval_hash must be provided together", store.ErrApprovalInvalid)
				}
				provided = append(provided, providedApproval{id: id, hash: hash})
			}
			for _, ap := range req.Approvals {
				id := strings.TrimSpace(ap.ApprovalID)
				hash := strings.TrimSpace(ap.ApprovalHash)
				if id == "" || hash == "" {
					return nil, fmt.Errorf("%w: approval_id and approval_hash must be provided together", store.ErrApprovalInvalid)
				}
				provided = append(provided, providedApproval{class: strings.ToLower(strings.TrimSpace(ap.ActionClass)), id: id, hash: hash})
			}
		}
		matched = make(map[int]providedApproval, len(needs))
		if len(provided) > 0 && len(needs) == 0 {
			return nil, fmt.Errorf("%w: approval is not required for this differential action", store.ErrApprovalInvalid)
		}
		for _, cred := range provided {
			idx := -1
			for i := range needs {
				if subtle.ConstantTimeCompare([]byte(cred.hash), []byte(needs[i].hash)) == 1 {
					idx = i
					break
				}
			}
			if idx < 0 {
				return nil, fmt.Errorf("%w: approval hash does not match any required differential action", store.ErrApprovalHashMismatch)
			}
			if cred.class != "" && cred.class != needs[idx].class {
				return nil, fmt.Errorf("%w: approval action class mismatch", store.ErrApprovalHashMismatch)
			}
			if _, dup := matched[idx]; dup {
				return nil, fmt.Errorf("%w: duplicate approval for class %s", store.ErrApprovalInvalid, needs[idx].class)
			}
			matched[idx] = cred
		}
		if preapproved {
			for i := range needs {
				cred, ok := matched[i]
				if !ok {
					return nil, fmt.Errorf("%w: missing consumed experiment approval for class %s", store.ErrApprovalInvalid, needs[i].class)
				}
				if _, err := ValidateConsumedActionApproval(ctx, s.Store, needs[i].req, cred.id, cred.hash, approvalRef); err != nil {
					return nil, err
				}
			}
		} else {
			// Validate every supplied approval before creating pending rows or
			// consuming anything.
			for i, cred := range matched {
				if err := s.Approvals.Validate(ctx, needs[i].req, cred.id, cred.hash); err != nil {
					return nil, err
				}
			}
			missing := make([]int, 0, len(needs))
			for i := range needs {
				if _, ok := matched[i]; !ok {
					missing = append(missing, i)
				}
			}
			if len(missing) > 0 {
				requiredClasses := make([]string, 0, len(missing))
				requiredApprovals := make([]RequiredApproval, 0, len(missing))
				for _, idx := range missing {
					pending, err := s.ensurePendingApproval(ctx, needs[idx].req, needs[idx].hash)
					if err != nil {
						return nil, err
					}
					requiredClasses = append(requiredClasses, needs[idx].class)
					requiredApprovals = append(requiredApprovals, RequiredApproval{
						ActionClass: needs[idx].class, ApprovalID: pending.ID, ApprovalHash: pending.InvocationHash,
					})
				}
				return nil, &StepUpRequiredError{
					ApprovalID: requiredApprovals[0].ApprovalID, ApprovalHash: requiredApprovals[0].ApprovalHash,
					RequiredClasses: requiredClasses, RequiredApprovals: requiredApprovals,
				}
			}
		}
	}

	// Cap preflight fails closed before approvals/requests.
	if err := s.Caps.Check(ctx, engID, runID); err != nil {
		return nil, err
	}
	consumedCaps := map[string]int{}
	releaseConsumedCaps := func() {
		if len(consumedCaps) == 0 {
			return
		}
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		for metric, delta := range consumedCaps {
			_ = s.Store.ReleaseCapCounter(releaseCtx, engID, runID, metric, delta, s.nowUTC())
		}
	}
	if !capsAlreadyReserved(ctx, runID, nodeID, domain.CapMetricActions) {
		if err := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricActions, 1); err != nil {
			return nil, err
		}
		consumedCaps[domain.CapMetricActions] = 1
	}
	if !capsAlreadyReserved(ctx, runID, nodeID, domain.CapMetricHosts) {
		if err := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricHosts, len(hosts)); err != nil {
			releaseConsumedCaps()
			return nil, err
		}
		consumedCaps[domain.CapMetricHosts] = len(hosts)
	}
	if !capsAlreadyReserved(ctx, runID, nodeID, domain.CapMetricAccounts) && len(accounts) > 0 {
		if err := s.Caps.Consume(ctx, engID, runID, nodeID, domain.CapMetricAccounts, len(accounts)); err != nil {
			releaseConsumedCaps()
			return nil, err
		}
		consumedCaps[domain.CapMetricAccounts] = len(accounts)
	}
	destructiveApproved := false
	if toolPreapproved {
		destructiveApproved = destructive && !destructiveStepUp
	} else if preapproved {
		for i := range needs {
			if needs[i].class == "destructive" {
				destructiveApproved = true
			}
		}
	} else {
		for i := range needs {
			cred := matched[i]
			if _, err := s.Approvals.RequireOrConsume(ctx, needs[i].req, cred.id, cred.hash, "operator",
				"differential:"+experimentID+":"+needs[i].class); err != nil {
				releaseConsumedCaps()
				return nil, err
			}
			if needs[i].class == "destructive" {
				destructiveApproved = true
			}
		}
	}

	makeClientReq := func(spec RequestSpec, destructiveMethod bool) HTTPRequest {
		return HTTPRequest{
			Method: spec.Method, URL: spec.URL, Headers: cloneRequestSpec(spec).Headers,
			Body: append([]byte(nil), spec.Body...), CredentialRef: spec.CredentialRef,
			DestructiveApproved: destructiveMethod && destructiveApproved, RunID: runID,
		}
	}
	baselineResp, err := s.Client.Do(ctx, makeClientReq(baseline, baselineDestructive))
	if err != nil {
		if reason, ok := rateReasonFromError(err); ok {
			if _, guarded := s.Client.(*GuardedDifferentialClient); !guarded {
				_ = s.appendRateEvent(ctx, req, baselineTarget.Host, baselineTarget.Port, reason)
			}
		}
		return nil, err
	}
	testResp, err := s.Client.Do(ctx, makeClientReq(testSpec, testDestructive))
	if err != nil {
		if reason, ok := rateReasonFromError(err); ok {
			if _, guarded := s.Client.(*GuardedDifferentialClient); !guarded {
				_ = s.appendRateEvent(ctx, req, testTarget.Host, testTarget.Port, reason)
			}
		}
		return nil, err
	}

	redactor := s.redactor()
	baselineResp = sanitizeResponseForStore(baselineResp, redactor)
	testResp = sanitizeResponseForStore(testResp, redactor)
	baselineArt, err := s.Artifacts.PutOrReuse(ctx, runID, "research_differential:baseline:"+experimentID,
		domain.ArtifactUntrusted, responseMediaType(baselineResp.Headers), baselineResp.Body)
	if err != nil {
		return nil, fmt.Errorf("research: store baseline response artifact: %w", err)
	}
	testArt, err := s.Artifacts.PutOrReuse(ctx, runID, "research_differential:test:"+experimentID,
		domain.ArtifactUntrusted, responseMediaType(testResp.Headers), testResp.Body)
	if err != nil {
		return nil, fmt.Errorf("research: store test response artifact: %w", err)
	}

	summary := compareDifferentialResponses(baselineResp, testResp, compareSpec)
	summaryDoc := struct {
		Same               bool     `json:"same"`
		StatusDiff         bool     `json:"statusDiff"`
		LengthDiff         bool     `json:"lengthDiff"`
		StructureDiff      bool     `json:"structureDiff"`
		HashEqual          bool     `json:"hashEqual"`
		Findings           []string `json:"findings"`
		BaselineStatus     int      `json:"baselineStatus"`
		TestStatus         int      `json:"testStatus"`
		BaselineLength     int      `json:"baselineLength"`
		TestLength         int      `json:"testLength"`
		BaselineHash       string   `json:"baselineHash"`
		TestHash           string   `json:"testHash"`
		BaselineArtifactID string   `json:"baselineArtifactId"`
		TestArtifactID     string   `json:"testArtifactId"`
		ExperimentID       string   `json:"experimentId"`
	}{
		Same: summary.Same, StatusDiff: summary.StatusDiff, LengthDiff: summary.LengthDiff,
		StructureDiff: summary.StructureDiff, HashEqual: summary.HashEqual, Findings: summary.Findings,
		BaselineStatus: baselineResp.Status, TestStatus: testResp.Status,
		BaselineLength: len(baselineResp.Body), TestLength: len(testResp.Body),
		BaselineHash: summary.BaselineHash, TestHash: summary.TestHash,
		BaselineArtifactID: baselineArt.ID, TestArtifactID: testArt.ID, ExperimentID: experimentID,
	}
	summaryBytes, err := json.Marshal(summaryDoc)
	if err != nil {
		return nil, err
	}
	summaryArt, err := s.Artifacts.PutOrReuse(ctx, runID, "research_differential:summary:"+experimentID,
		domain.ArtifactGenerated, "application/json", summaryBytes)
	if err != nil {
		return nil, fmt.Errorf("research: store differential summary artifact: %w", err)
	}
	evidenceID := "ev_" + sha256HexBytes([]byte("differential-evidence:" + experimentID + ":" + summaryArt.SHA256))[:48]
	provJSON, err := json.Marshal(map[string]any{
		"experiment_id": experimentID, "hypothesis_id": exp.HypothesisID,
		"baseline_artifact_id": baselineArt.ID, "test_artifact_id": testArt.ID,
		"same": summary.Same, "status_diff": summary.StatusDiff, "length_diff": summary.LengthDiff,
		"structure_diff": summary.StructureDiff, "hash_equal": summary.HashEqual,
	})
	if err != nil {
		return nil, err
	}
	ev := domain.Evidence{
		ID: evidenceID, EngagementID: engID, RunID: runID,
		Kind: domain.EvidenceKindArtifact, Title: truncateRunes("Differential comparison evidence: "+experimentID, 240),
		ArtifactID: summaryArt.ID, SHA256: summaryArt.SHA256, ProvenanceJSON: string(provJSON),
		Trust: domain.EvidenceTrustDerived, Citation: "differential:" + experimentID, CreatedAt: now,
	}
	if err := s.Store.CreateEvidence(ctx, ev); err != nil && !errors.Is(err, store.ErrConflict) {
		return nil, fmt.Errorf("research: create differential evidence: %w", err)
	}
	// Ensure case item endpoints exist for evidence_for links.
	if err := s.ensureCaseItem(ctx, domain.CaseItem{
		ID: experimentID, RunID: runID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: truncateRunes("Experiment "+experimentID, 240),
		ContentJSON:     `{"experiment_id":"` + experimentID + `","hypothesis_id":"` + exp.HypothesisID + `"}`,
		ProvenanceAgent: "research:differential", ProvenanceNode: nodeID,
		ProvenanceSource: "experiment:" + exp.HypothesisID, ArtifactRefsJSON: "[]",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		return nil, err
	}
	evContent, _ := json.Marshal(map[string]any{"evidence_id": evidenceID, "experiment_id": experimentID})
	if err := s.ensureCaseItem(ctx, domain.CaseItem{
		ID: evidenceID, RunID: runID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: truncateRunes("Differential evidence "+evidenceID, 240),
		ContentJSON: string(evContent), ProvenanceAgent: "research:differential",
		ProvenanceNode: nodeID, ProvenanceSource: "evidence:" + evidenceID,
		ArtifactRefsJSON: mustJSONStringArray([]string{summaryArt.ID}),
		CreatedAt:        now, UpdatedAt: now,
	}); err != nil {
		return nil, err
	}
	if err := s.ensureCaseLink(ctx, evidenceID, exp.HypothesisID, domain.CaseLinkEvidenceFor, now); err != nil {
		return nil, err
	}
	if err := s.ensureCaseLink(ctx, evidenceID, experimentID, domain.CaseLinkEvidenceFor, now); err != nil {
		return nil, err
	}
	eventPayload := differentialComparedEventPayload{
		EngagementID: engID, RunID: runID, NodeID: nodeID,
		ExperimentID: experimentID, HypothesisID: exp.HypothesisID,
		Same: summary.Same, StatusDiff: summary.StatusDiff, LengthDiff: summary.LengthDiff,
		StructureDiff: summary.StructureDiff, HashEqual: summary.HashEqual,
		FindingsCount:      len(summary.Findings),
		BaselineArtifactID: baselineArt.ID, TestArtifactID: testArt.ID,
		EvidenceID: evidenceID, EvidenceArtifactID: summaryArt.ID,
		Findings: summary.Findings,
	}
	if err := appendDifferentialEvent(ctx, s.Store, now, "research_differential_compared", engID, runID, nodeID, eventPayload); err != nil {
		return nil, err
	}
	return &DifferentialResult{
		Same: summary.Same, StatusDiff: summary.StatusDiff, LengthDiff: summary.LengthDiff,
		StructureDiff: summary.StructureDiff, HashEqual: summary.HashEqual, Findings: summary.Findings,
		EvidenceArtifactID: summaryArt.ID, EvidenceID: evidenceID,
		BaselineArtifactID: baselineArt.ID, TestArtifactID: testArt.ID,
		BaselineStatus: baselineResp.Status, TestStatus: testResp.Status,
		BaselineLength: len(baselineResp.Body), TestLength: len(testResp.Body),
		BaselineHash: summary.BaselineHash, TestHash: summary.TestHash,
	}, nil
}
