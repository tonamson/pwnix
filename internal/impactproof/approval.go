package impactproof

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/store"
)

// Task 8 sentinels. All are errors.Is-compatible.
var (
	ErrImpactConfirmationRequired = errors.New("impactproof: crypto_impact_confirmation_required")
	ErrToolApprovalRequired       = errors.New("impactproof: crypto_tool_approval_required")
	ErrApprovalMismatch           = errors.New("impactproof: crypto_approval_mismatch")
	ErrApprovalHashMismatch       = approval.ErrApprovalHashMismatch
	ErrApprovalInvalid            = approval.ErrApprovalInvalid
	ErrApprovalExpired            = approval.ErrApprovalExpired
	ErrApprovalConsumed           = approval.ErrApprovalConsumed
	ErrDestinationNotRegistered   = errors.New("impactproof: crypto_destination_not_registered")
	ErrDestinationMismatch        = errors.New("impactproof: crypto_destination_mismatch")
	ErrThirdPartyWallet           = errors.New("impactproof: crypto_third_party_wallet")
	ErrFromMismatch               = errors.New("impactproof: crypto_from_mismatch")
	ErrFindingRequired            = errors.New("impactproof: crypto_finding_required")
	ErrScopeDenied                = errors.New("impactproof: scope_denied")
	ErrCapsExceeded               = errors.New("impactproof: crypto_caps_exceeded")
	ErrProofNotApproved           = errors.New("impactproof: crypto_proof_not_approved")
	ErrCustodyInvalid             = errors.New("impactproof: crypto_custody_invalid")
	ErrCustodyExemptionRequired   = errors.New("impactproof: crypto_custody_exemption_required")
	ErrProofMismatch              = errors.New("impactproof: crypto_proof_mismatch")
	ErrPolicyDenied               = errors.New("impactproof: crypto_policy_denied")
)

// ApprovalBinding binds the proof-level finalization request to the canonical
// intent/plan hashes and the referenced single-use approvals.
type ApprovalBinding struct {
	IntentHash       string
	PlanHash         string
	ImpactApprovalID string
	ImpactHash       string
	ToolApprovalID   string
	ToolHash         string
	Mainnet          bool
}

// ApprovalRequestResult returns the pending approvals created by
// RequestApprovals. Hashes are server-computed canonical approval hashes.
type ApprovalRequestResult struct {
	ProofRunID       string    `json:"proof_run_id"`
	EngagementID     string    `json:"engagement_id"`
	PlanID           string    `json:"plan_id"`
	IntentHash       string    `json:"intent_hash"`
	PlanHash         string    `json:"plan_hash"`
	Chain            string    `json:"chain"`
	Network          string    `json:"network"`
	Mainnet          bool      `json:"mainnet"`
	ImpactApprovalID string    `json:"impact_approval_id,omitempty"`
	ImpactHash       string    `json:"impact_hash,omitempty"`
	ToolApprovalID   string    `json:"tool_approval_id"`
	ToolHash         string    `json:"tool_hash"`
	Pending          bool      `json:"pending"`
	ExpiresAt        time.Time `json:"expires_at"`
}

// ApprovalConsumer is the atomic single-use approval consumer contract
// implemented by approval.Service. Tests may wrap/replace it to inject a
// failing second consume for two-key partial-consumption coverage.
type ApprovalConsumer interface {
	Consume(ctx context.Context, id, approvalHash, actorKind, ref string) (*domain.Approval, error)
}

const (
	// DefaultCryptoApprovalTTL is the default transfer approval expiry (15m).
	DefaultCryptoApprovalTTL = 15 * time.Minute
	// MaxCryptoApprovalTTL is the configured maximum transfer approval expiry.
	MaxCryptoApprovalTTL = 60 * time.Minute
)

// Service is the Task 8 operator approval/live-gate/execution/custody
// orchestration service. It never decides approvals (owner decides via
// approval.Service), never faithfully trusts client-supplied approval hashes,
// and never exposes an LLM/Supervisor approval surface.
type Service struct {
	Store     *store.Store
	Executor  *Executor
	Approvals *approval.Service
	Evidence  *evidence.Service
	Scope     *scope.Matcher

	Now   func() time.Time
	NewID func() string
	Actor string

	// KeyProvider supplies ephemeral signing key material for Preview/Execute.
	// It is required only for signing and must never persist key material.
	KeyProvider func(ctx context.Context, proof domain.CryptoProofRun, plan SweepPlan) (KeyMaterial, error)
	// ApprovalConsumer optionally overrides Approvals.Consume for tests.
	ApprovalConsumer ApprovalConsumer
	// ApprovalTTL defaults to 15m and must not exceed 60m.
	ApprovalTTL time.Duration
	// RPCCallsForProof optionally supplies a runtime-observed RPC call count
	// for cap evaluation. When nil, the count is read from
	// proof.CapabilityJSON["rpc_calls"] (or rpc_call_count), defaulting to 0.
	RPCCallsForProof func(ctx context.Context, proof domain.CryptoProofRun) (int, error)

	// PartnerFlags is the M11 PartnerFlagSource adapter. CreateFromPartnerFlag
	// requires a non-nil source and validates assigned operation/flag metadata
	// plus raw-capture hash binding before creating V5 findings/proofs.
	PartnerFlags PartnerFlagSource
	// PartnerDestinationID optionally selects the operator-registered custody
	// destination bound by CreateFromPartnerFlag. When empty the adapter binds
	// the unique active registered destination for the chain, failing closed on
	// zero or multiple destinations.
	PartnerDestinationID string
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	if s != nil && s.Executor != nil && s.Executor.Now != nil {
		return s.Executor.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) actor() string {
	if s != nil && strings.TrimSpace(s.Actor) != "" {
		return strings.TrimSpace(s.Actor)
	}
	return "crypto_operator"
}

func (s *Service) evidenceService() *evidence.Service {
	if s == nil {
		return nil
	}
	if s.Executor != nil && s.Executor.Evidence != nil {
		return s.Executor.Evidence
	}
	return s.Evidence
}

func (s *Service) requireStore() (*store.Store, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("impactproof: service store is not configured")
	}
	return s.Store, nil
}

func (s *Service) requireApprovalService() (*approval.Service, error) {
	if s == nil || (s.Approvals == nil && s.ApprovalConsumer == nil) {
		return nil, errors.New("impactproof: approval service is not configured")
	}
	return s.Approvals, nil
}

func (s *Service) consumer() (ApprovalConsumer, error) {
	if s == nil {
		return nil, errors.New("impactproof: service is not configured")
	}
	if s.ApprovalConsumer != nil {
		return s.ApprovalConsumer, nil
	}
	if s.Approvals == nil || s.Approvals.Store == nil {
		return nil, errors.New("impactproof: approval service is not configured")
	}
	return s.Approvals, nil
}

func (s *Service) approvalTTL() (time.Duration, error) {
	ttl := DefaultCryptoApprovalTTL
	if s != nil && s.ApprovalTTL != 0 {
		ttl = s.ApprovalTTL
	}
	if ttl < 0 || ttl > MaxCryptoApprovalTTL {
		return 0, fmt.Errorf("impactproof: approval ttl %s must be positive and <= %s", ttl, MaxCryptoApprovalTTL)
	}
	return ttl, nil
}

func (s *Service) loaderExecutor() *Executor {
	if s != nil && s.Executor != nil {
		return s.Executor
	}
	return &Executor{Store: s.Store, Evidence: s.Evidence, Now: s.Now}
}

func (s *Service) appendEvent(ctx context.Context, kind string, proof *domain.CryptoProofRun, payload map[string]any) error {
	if s == nil || s.Store == nil {
		return errors.New("impactproof: service store is not configured")
	}
	if payload == nil {
		payload = map[string]any{}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("impactproof: encode event payload: %w", err)
	}
	if ev := s.evidenceService(); ev != nil {
		if ev.Registry != nil {
			data = []byte(ev.Registry.RedactAll(string(data), nil))
		} else if ev.Redactor != nil {
			data = []byte(ev.Redactor.RedactString(string(data)))
		}
	}
	var runPtr *string
	if proof != nil && strings.TrimSpace(proof.RunID) != "" {
		runID := proof.RunID
		runPtr = &runID
	}
	ev := domain.Event{
		Kind:        kind,
		ActorType:   domain.EventActorOperator,
		ActorID:     s.actor(),
		PayloadJSON: string(data),
		RunID:       runPtr,
		Ts:          s.nowUTC(),
	}
	if proof != nil {
		ev.NodeID = proof.NodeID
	}
	if _, err := s.Store.AppendEvent(ctx, ev); err != nil {
		return fmt.Errorf("impactproof: append %s event: %w", kind, err)
	}
	return nil
}

func (s *Service) markProofBlocked(ctx context.Context, proofID, reason string, now time.Time) error {
	proof, err := s.Store.GetCryptoProofRun(ctx, proofID)
	if err != nil {
		return err
	}
	proof.Status = domain.ProofBlocked
	proof.SkipReason = sanitizeReason(reason)
	proof.UpdatedAt = now
	return mapStoreConflict(s.Store.UpdateCryptoProofRun(ctx, *proof))
}

type proofContext struct {
	proof      *domain.CryptoProofRun
	engagement domain.Engagement
	cfg        *domain.CryptoProofConfig
	caps       policy.CryptoCaps
	plan       *domain.CryptoSweepPlan
	doc        planDocument
	items      []domain.CryptoSweepPlanItem
	sweepPlan  SweepPlan
}

func (s *Service) loadProofContext(ctx context.Context, proofID string) (*proofContext, error) {
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(proofID) == "" {
		return nil, fmt.Errorf("%w: proof id is required", ErrIntentMismatch)
	}
	proof, err := st.GetCryptoProofRun(ctx, proofID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: proof run %q not found", ErrProofMismatch, proofID)
		}
		return nil, err
	}
	eng, err := st.GetEngagement(ctx, proof.EngagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: engagement %q not found", ErrScopeDenied, proof.EngagementID)
		}
		return nil, err
	}
	if strings.TrimSpace(proof.IntentHash) == "" || strings.TrimSpace(proof.PlanHash) == "" {
		return nil, fmt.Errorf("%w: proof run has no canonical intent/plan hashes", ErrIntentMismatch)
	}
	plans, err := st.ListCryptoSweepPlansByProofRun(ctx, proof.ID)
	if err != nil {
		return nil, err
	}
	var planRow *domain.CryptoSweepPlan
	for i := len(plans) - 1; i >= 0; i-- {
		if plans[i].IntentHash == proof.IntentHash && plans[i].PlanHash == proof.PlanHash {
			p := plans[i]
			planRow = &p
			break
		}
	}
	if planRow == nil {
		return nil, fmt.Errorf("%w: proof run intent/plan hashes do not match a persisted plan", ErrIntentMismatch)
	}
	loader := s.loaderExecutor()
	plan, doc, items, sweepPlan, err := loader.loadPlanDocument(ctx, planRow.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: plan %q not found", ErrIntentMismatch, planRow.ID)
		}
		return nil, err
	}
	if plan.ProofRunID != proof.ID || plan.EngagementID != proof.EngagementID ||
		plan.Chain != proof.Chain || plan.Network != proof.Network {
		return nil, fmt.Errorf("%w: plan metadata does not match proof run", ErrIntentMismatch)
	}
	if doc.Intent.ProofRunID != proof.ID || doc.Intent.EngagementID != proof.EngagementID ||
		doc.Intent.Chain != Chain(proof.Chain) || doc.Intent.Network != Network(proof.Network) {
		return nil, fmt.Errorf("%w: intent metadata does not match proof run", ErrIntentMismatch)
	}
	if proof.PlanHash != plan.PlanHash || proof.IntentHash != plan.IntentHash {
		return nil, fmt.Errorf("%w: proof hashes do not match plan", ErrIntentMismatch)
	}
	if strings.TrimSpace(proof.DestinationAddress) != "" &&
		!addressEqual(Chain(plan.Chain), proof.DestinationAddress, doc.Intent.ToAddress) {
		return nil, fmt.Errorf("%w: %w: proof destination address changed", ErrIntentMismatch, ErrDestinationMismatch)
	}
	if strings.TrimSpace(proof.WalletAddress) != "" &&
		!addressEqual(Chain(plan.Chain), proof.WalletAddress, doc.Intent.FromAddress) {
		return nil, fmt.Errorf("%w: %w: proof wallet address changed", ErrIntentMismatch, ErrFromMismatch)
	}
	var cfg *domain.CryptoProofConfig
	cfgRow, err := st.GetCryptoProofConfig(ctx, proof.EngagementID)
	if err == nil {
		cfg = cfgRow
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	caps := policy.DefaultCryptoCaps()
	if cfg != nil {
		caps, err = policy.EffectiveCryptoCaps(*cfg)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCapsExceeded, err)
		}
	}
	return &proofContext{
		proof: proof, engagement: *eng, cfg: cfg, caps: caps,
		plan: plan, doc: doc, items: items, sweepPlan: sweepPlan,
	}, nil
}

func bindingHashMismatch(reason string) error {
	return fmt.Errorf("%w: %w: %s", ErrApprovalMismatch, ErrIntentMismatch, reason)
}

func validateApprovalBinding(pc *proofContext, binding ApprovalBinding) (bool, error) {
	mainnet := pc.proof.Network == domain.NetworkMainnet
	if strings.TrimSpace(binding.IntentHash) == "" || binding.IntentHash != pc.proof.IntentHash ||
		binding.IntentHash != pc.plan.IntentHash {
		return mainnet, bindingHashMismatch("binding intent hash does not match proof plan")
	}
	planHash := strings.TrimSpace(binding.PlanHash)
	if planHash == "" {
		// The server uses the persisted plan hash; a client cannot widen by
		// omitting it.
		planHash = pc.proof.PlanHash
	}
	if planHash != pc.proof.PlanHash || planHash != pc.plan.PlanHash {
		return mainnet, bindingHashMismatch("binding plan hash does not match proof plan")
	}
	if binding.Mainnet && !mainnet {
		return mainnet, bindingHashMismatch("binding claims mainnet for a non-mainnet proof")
	}
	return mainnet, nil
}

var nonNetworkFileExts = map[string]bool{
	".json": true, ".go": true, ".txt": true, ".pem": true, ".env": true,
	".yaml": true, ".yml": true, ".xml": true, ".properties": true,
	".conf": true, ".cfg": true, ".ini": true, ".db": true, ".sqlite": true,
	".sql": true, ".zip": true, ".tar": true, ".gz": true, ".apk": true,
	".ipa": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true,
	".tsx": true, ".html": true, ".css": true, ".so": true, ".dll": true,
	".dylib": true, ".bin": true, ".dat": true, ".key": true, ".keystore": true,
	".log": true, ".md": true, ".sh": true, ".py": true, ".rb": true,
	".java": true, ".class": true, ".dex": true, ".plist": true, ".p12": true,
	".pfx": true, ".cer": true, ".crt": true, ".der": true, ".wif": true,
	".backup": true, ".bak": true, ".tmp": true, ".lock": true, ".sum": true,
	".mod": true, ".proto": true,
}

func validScopeHostLabels(host string) bool {
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.Contains(lower, ".") {
		return false
	}
	if nonNetworkFileExts[strings.ToLower(path.Ext(lower))] {
		return false
	}
	labels := strings.Split(lower, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, r := range label {
			ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
			if !ok || (r == '-' && (i == 0 || i == len(label)-1)) {
				return false
			}
		}
	}
	return true
}

func validNetworkHostPart(raw string) bool {
	t := strings.TrimSpace(raw)
	if t == "" || strings.ContainsAny(t, " \t\r\n") {
		return false
	}
	if h, p, err := net.SplitHostPort(t); err == nil {
		host := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(h), "]"), "[")
		if host == "" {
			return false
		}
		pn, perr := strconv.Atoi(p)
		if perr != nil || pn < 1 || pn > 65535 {
			return false
		}
		return net.ParseIP(host) != nil || validScopeHostLabels(host)
	}
	stripped := strings.TrimPrefix(strings.TrimSuffix(t, "]"), "[")
	if net.ParseIP(stripped) != nil {
		return true
	}
	if strings.Contains(t, ":") {
		return false
	}
	return validScopeHostLabels(t)
}

func looksLikeHostWithNumericPort(raw string) bool {
	i := strings.LastIndex(raw, ":")
	if i <= 0 || i == len(raw)-1 {
		return false
	}
	port := raw[i+1:]
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	host := raw[:i]
	stripped := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return net.ParseIP(stripped) != nil || validScopeHostLabels(host)
}

// isNetworkTargetLike classifies whether a candidate value is a network
// target (URL/IP/CIDR/domain/host:port, including scheme-less host/path,
// host?query and host#fragment forms) that must be scope-authorized, as
// opposed to a scanner/lab artifact ref or file path that is not a scope
// target.
func isNetworkTargetLike(raw string) bool {
	t := strings.TrimSpace(raw)
	if t == "" {
		return false
	}
	lower := strings.ToLower(t)
	if strings.Contains(lower, "://") {
		return true
	}
	if _, _, err := net.ParseCIDR(t); err == nil {
		return true
	}
	if sep := strings.IndexAny(t, "/\\?#"); sep >= 0 {
		if sep == 0 {
			return false
		}
		hostPart := t[:sep]
		if validNetworkHostPart(hostPart) || looksLikeHostWithNumericPort(hostPart) {
			return true
		}
		// Preserve known artifact refs such as source:path, app_artifact:path
		// and file paths: the host portion before /?# is not a valid host.
		return false
	}
	stripped := strings.TrimPrefix(strings.TrimSuffix(t, "]"), "[")
	if net.ParseIP(stripped) != nil {
		return true
	}
	if strings.Contains(t, ":") {
		if looksLikeHostWithNumericPort(t) {
			return true
		}
		h, p, err := net.SplitHostPort(t)
		if err != nil || strings.TrimSpace(h) == "" {
			return false
		}
		pn, perr := strconv.Atoi(p)
		if perr != nil || pn < 1 || pn > 65535 {
			return false
		}
		host := strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		return net.ParseIP(host) != nil || validScopeHostLabels(host)
	}
	return validScopeHostLabels(t)
}

func normalizeScopeCandidateHost(raw string) string {
	host := scopeTargetHost(raw)
	if host == "" {
		return ""
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip := net.ParseIP(strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")); ip != nil {
		return ip.String()
	}
	return host
}

type scopeCandidate struct {
	Source string
	Value  string
	Host   string
}

func provenanceNetworkValues(raw string) []struct{ Key, Value string } {
	var out []struct{ Key, Value string }
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return out
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return out
	}
	for _, key := range []string{"target", "url", "host", "domain", "source_url", "source_host"} {
		if value, ok := obj[key].(string); ok && strings.TrimSpace(value) != "" {
			out = append(out, struct{ Key, Value string }{Key: key, Value: strings.TrimSpace(value)})
		}
	}
	return out
}

func collectEvidenceScopeCandidates(finding *domain.CryptoWalletFinding, cap *domain.EvidenceCapture) []scopeCandidate {
	var out []scopeCandidate
	seen := map[string]bool{}
	add := func(source, value string, forceNetwork bool) {
		value = strings.TrimSpace(value)
		if value == "" || len(value) > 2048 {
			return
		}
		if !forceNetwork && !isNetworkTargetLike(value) {
			return
		}
		key := source + "\x00" + value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, scopeCandidate{
			Source: source, Value: value, Host: normalizeScopeCandidateHost(value),
		})
	}
	if finding != nil {
		add("finding.source_ref", finding.SourceRef, false)
		for _, item := range provenanceNetworkValues(finding.ProvenanceJSON) {
			add("finding.provenance."+item.Key, item.Value, true)
		}
	}
	if cap != nil {
		add("capture.source_ref", cap.SourceRef, false)
		for _, item := range provenanceNetworkValues(cap.ProvenanceJSON) {
			add("capture.provenance."+item.Key, item.Value, true)
		}
	}
	return out
}

func matchScopeTarget(m *scope.Matcher, raw string) bool {
	if m == nil {
		return false
	}
	target := strings.TrimSpace(raw)
	if target == "" {
		return false
	}
	if strings.Contains(target, "://") {
		return m.CheckURL(target).Allowed
	}
	if strings.ContainsAny(target, "/?#") {
		return m.CheckURL("https://"+target).Allowed || m.CheckURL("http://"+target).Allowed
	}
	host := target
	port := 443
	explicitPort := false
	if h, p, err := net.SplitHostPort(target); err == nil {
		pn, perr := strconv.Atoi(p)
		if perr != nil || pn < 1 || pn > 65535 {
			return false
		}
		host = h
		port = pn
		explicitPort = true
	} else if strings.Contains(target, ":") {
		// Bracketed IPv6 literal without a port is not a host:port pair.
		stripped := strings.TrimPrefix(strings.TrimSuffix(target, "]"), "[")
		if net.ParseIP(stripped) == nil {
			return false
		}
		host = stripped
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if explicitPort {
		return m.CheckHost(host, port).Allowed
	}
	if m.CheckHost(host, 443).Allowed {
		return true
	}
	if m.CheckHost(host, 80).Allowed {
		return true
	}
	return false
}

func scopeTargetHost(raw string) string {
	target := strings.TrimSpace(raw)
	if target == "" {
		return ""
	}
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil {
			return u.Hostname()
		}
	}
	if strings.ContainsAny(target, "/?#") {
		if u, err := url.Parse("https://" + target); err == nil {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(target); err == nil {
		return strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	}
	return strings.TrimPrefix(strings.TrimSuffix(target, "]"), "[")
}

func firstScopeRulePort(raw string) string {
	for _, part := range strings.Split(raw, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if n, err := strconv.Atoi(token); err == nil && n > 0 && n <= 65535 {
			return token
		}
	}
	return ""
}

func scopeRuleProbeTarget(rule domain.ScopeRule) (string, bool) {
	port := firstScopeRulePort(rule.Ports)
	withPort := func(host string) string {
		if port != "" {
			return net.JoinHostPort(strings.TrimPrefix(strings.TrimSuffix(host, "]"), "["), port)
		}
		return host
	}
	switch rule.Type {
	case domain.ScopeDomain:
		value := strings.TrimSpace(rule.Value)
		if value == "" {
			return "", false
		}
		return withPort(value), true
	case domain.ScopeWildcard:
		value := strings.ToLower(strings.TrimSpace(rule.Value))
		suffix := strings.TrimPrefix(value, "*.")
		if suffix == "" || suffix == value {
			return "", false
		}
		return withPort("scope-probe." + suffix), true
	case domain.ScopeURL:
		u, err := url.Parse(strings.TrimSpace(rule.Value))
		if err != nil || u.Scheme == "" || u.Hostname() == "" {
			return "", false
		}
		if port != "" {
			u.Host = net.JoinHostPort(u.Hostname(), port)
		}
		return u.String(), true
	case domain.ScopeIP:
		value := strings.TrimSpace(rule.Value)
		if net.ParseIP(value) == nil {
			return "", false
		}
		return withPort(value), true
	case domain.ScopeCIDR:
		_, network, err := net.ParseCIDR(strings.TrimSpace(rule.Value))
		if err != nil || network == nil || network.IP == nil {
			return "", false
		}
		return withPort(network.IP.String()), true
	default:
		return "", false
	}
}

// validateScopeForProof binds the proof's evidence-backed finding/capture and
// source to the engagement scope matcher. All network target-like candidates
// (finding/capture source refs, explicit provenance target/url/host/domain,
// and network-like proof.SourceRef) must be consistent and in-scope. Non-network
// scanner/lab artifact refs/file paths are not scope targets; for artifact/lab
// proofs scope is authorized via the engagement's compiled valid allow rules
// and same-engagement bound finding/evidence provenance. Proof.SourceRef can
// never introduce or override a network scope target. Injected Service.Scope
// is honored; unrelated/empty/contradictory scope fails closed.
func (s *Service) validateScopeForProof(ctx context.Context, pc *proofContext, finding *domain.CryptoWalletFinding, cap *domain.EvidenceCapture) (string, error) {
	st, err := s.requireStore()
	if err != nil {
		return "", err
	}
	rules, err := st.ListScopeRules(ctx, pc.proof.EngagementID)
	if err != nil {
		return "", fmt.Errorf("%w: load scope rules: %v", ErrScopeDenied, err)
	}
	var compiled *scope.Matcher
	if len(rules) > 0 {
		compiled, err = scope.Compile(rules)
		if err != nil {
			return "", fmt.Errorf("%w: invalid scope rules", ErrScopeDenied)
		}
	}
	matcher := compiled
	if s.Scope != nil {
		matcher = s.Scope
	}
	if matcher == nil {
		return "", fmt.Errorf("%w: engagement requires approved scope rules or an injected matcher", ErrScopeDenied)
	}
	if finding == nil || cap == nil ||
		finding.EngagementID != pc.proof.EngagementID ||
		cap.EngagementID != pc.proof.EngagementID {
		return "", fmt.Errorf("%w: finding/evidence scope binding is incomplete or crosses engagements", ErrScopeDenied)
	}
	candidates := collectEvidenceScopeCandidates(finding, cap)
	proofSourceRef := strings.TrimSpace(pc.proof.SourceRef)
	proofSourceNetwork := isNetworkTargetLike(proofSourceRef)

	if len(candidates) > 0 {
		boundHost := ""
		boundValue := ""
		for _, cand := range candidates {
			if !matchScopeTarget(matcher, cand.Value) {
				return "", fmt.Errorf("%w: network target candidate from %s is out of scope", ErrScopeDenied, cand.Source)
			}
			if cand.Host == "" {
				return "", fmt.Errorf("%w: network target candidate from %s is invalid", ErrScopeDenied, cand.Source)
			}
			if boundHost == "" {
				boundHost = cand.Host
				boundValue = cand.Value
				continue
			}
			if cand.Host != boundHost {
				return "", fmt.Errorf("%w: conflicting scope target hosts", ErrScopeDenied)
			}
		}
		if proofSourceNetwork {
			if !matchScopeTarget(matcher, proofSourceRef) {
				return "", fmt.Errorf("%w: proof source_ref network target is out of scope", ErrScopeDenied)
			}
			if normalizeScopeCandidateHost(proofSourceRef) != boundHost {
				return "", fmt.Errorf("%w: proof source_ref conflicts with evidence scope target", ErrScopeDenied)
			}
		}
		return boundValue, nil
	}
	if proofSourceNetwork {
		return "", fmt.Errorf("%w: proof source_ref cannot introduce or override a network scope target", ErrScopeDenied)
	}
	// Non-network artifact/lab proof: authorize via the engagement's validated
	// allow rules and same-engagement bound finding/evidence provenance.
	sortedRules := append([]domain.ScopeRule(nil), rules...)
	sort.SliceStable(sortedRules, func(i, j int) bool { return sortedRules[i].ID < sortedRules[j].ID })
	type ruleProbe struct {
		id     string
		target string
	}
	var probes []ruleProbe
	for _, r := range sortedRules {
		if probe, ok := scopeRuleProbeTarget(r); ok {
			probes = append(probes, ruleProbe{id: r.ID, target: probe})
		}
	}
	if len(probes) == 0 {
		return "", fmt.Errorf("%w: artifact/lab proof requires a valid engagement scope allow rule", ErrScopeDenied)
	}
	for _, probe := range probes {
		if matchScopeTarget(matcher, probe.target) {
			return probe.target, nil
		}
	}
	return "", fmt.Errorf("%w: engagement scope allow rules are not authorized by the active matcher", ErrScopeDenied)
}

// validateEngagementPolicy evaluates the engagement policy for the crypto
// transfer tool both with legacy Evaluate (pack/tool allowlist, mode, risk) and
// EvaluateV2 (campaign deny rules, malformed policy JSON, step-up floor).
// Missing, malformed or denying policy fails closed.
func (s *Service) validateEngagementPolicy(ctx context.Context, pc *proofContext, targetHost string, now time.Time) error {
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	p, err := st.GetEngagementPolicy(ctx, pc.proof.EngagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: engagement policy is required", ErrPolicyDenied)
		}
		return fmt.Errorf("%w: load engagement policy: %v", ErrPolicyDenied, err)
	}
	if p.EngagementID != "" && p.EngagementID != pc.proof.EngagementID {
		return fmt.Errorf("%w: engagement policy belongs to another engagement", ErrPolicyDenied)
	}
	if _, err := policy.EffectiveCaps(*p); err != nil {
		return fmt.Errorf("%w: malformed engagement policy caps: %v", ErrPolicyDenied, err)
	}
	tool := policy.ToolMeta{
		Name: "crypto_sweep_execute", Pack: policy.PackCrypto,
		Class: policy.ClassCryptoTransfer, Risk: "critical",
		ApprovalClass: policy.ApprovalClassCryptoTransfer, RequiresApproval: true,
	}
	if d := policy.Evaluate(pc.engagement, *p, tool, now); d.Kind == policy.DecisionDeny {
		return fmt.Errorf("%w: %s", ErrPolicyDenied, sanitizeReason(d.Reason))
	}
	action := policy.ActionContext{
		Tool: "crypto_sweep_execute", ActionClass: policy.ApprovalClassCryptoTransfer,
		Risk: "critical", Engagement: pc.engagement, Policy: *p,
		TargetHost: targetHost, Now: now,
	}
	if d := policy.EvaluateV2(action); d.Decision == policy.DecisionDeny {
		return fmt.Errorf("%w: %s", ErrPolicyDenied, sanitizeReason(d.Reason))
	}
	return nil
}

func proofRPCCalls(ctx context.Context, s *Service, proof domain.CryptoProofRun) (int, error) {
	if s != nil && s.RPCCallsForProof != nil {
		n, err := s.RPCCallsForProof(ctx, proof)
		if err != nil {
			return 0, fmt.Errorf("%w: rpc call counter: %v", ErrCapsExceeded, err)
		}
		if n < 0 {
			return 0, fmt.Errorf("%w: negative rpc call count", ErrCapsExceeded)
		}
		return n, nil
	}
	raw := strings.TrimSpace(proof.CapabilityJSON)
	if raw == "" || raw == "{}" {
		return 0, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return 0, fmt.Errorf("%w: malformed proof capability_json", ErrCapsExceeded)
	}
	for _, key := range []string{"rpc_calls", "rpc_call_count", "rpcCalls"} {
		v, ok := obj[key]
		if !ok {
			continue
		}
		switch tv := v.(type) {
		case json.Number:
			n, err := strconv.Atoi(tv.String())
			if err != nil || n < 0 {
				return 0, fmt.Errorf("%w: invalid rpc call count", ErrCapsExceeded)
			}
			return n, nil
		case string:
			n, err := strconv.Atoi(strings.TrimSpace(tv))
			if err != nil || n < 0 {
				return 0, fmt.Errorf("%w: invalid rpc call count", ErrCapsExceeded)
			}
			return n, nil
		default:
			return 0, fmt.Errorf("%w: invalid rpc call count type", ErrCapsExceeded)
		}
	}
	return 0, nil
}

func captureLinkedToProof(c domain.EvidenceCapture, proof *domain.CryptoProofRun, finding *domain.CryptoWalletFinding, findingCap *domain.EvidenceCapture) bool {
	if proof == nil {
		return false
	}
	if findingCap != nil && c.ID == findingCap.ID {
		return true
	}
	if proof.RunID != "" && c.RunID == proof.RunID {
		return true
	}
	if c.RunID != "" && c.RunID == proof.ID {
		return true
	}
	if c.FindingID != "" && (c.FindingID == proof.KeyFindingID ||
		(finding != nil && c.FindingID == finding.ID)) {
		return true
	}
	if finding != nil {
		if finding.SourceRef != "" && c.SourceRef == finding.SourceRef {
			return true
		}
		if finding.ArtifactID != "" && (c.ArtifactID == finding.ArtifactID || c.SourceRef == finding.ArtifactID) {
			return true
		}
	}
	if proof.SourceRef != "" && (c.SourceRef == proof.SourceRef || c.ArtifactID == proof.SourceRef) {
		return true
	}
	if findingCap != nil && findingCap.ArtifactID != "" && c.ArtifactID == findingCap.ArtifactID {
		return true
	}
	return false
}

func linkedCaptureUsage(captures []domain.EvidenceCapture, proof *domain.CryptoProofRun, finding *domain.CryptoWalletFinding, findingCap *domain.EvidenceCapture) (maxCaptureBytes, totalBytes int64) {
	for _, c := range captures {
		if !c.PurgedAt.IsZero() || !captureLinkedToProof(c, proof, finding, findingCap) {
			continue
		}
		if c.SizeBytes > maxCaptureBytes {
			maxCaptureBytes = c.SizeBytes
		}
		totalBytes += c.SizeBytes
	}
	return maxCaptureBytes, totalBytes
}

func sumNativeAssets(chain Chain, assets []AssetAmount) (string, error) {
	total := new(big.Int)
	for _, asset := range assets {
		if asset.AssetKind != AssetNative && asset.AssetKind != AssetBTCUTXO {
			continue
		}
		n, err := parseAtomicBig("intent native asset amount", asset.AmountAtomic, true)
		if err != nil {
			return "", err
		}
		total.Add(total, n)
	}
	_ = chain
	return total.String(), nil
}

func sameStringSet(a, b []string) bool {
	na := make([]string, 0, len(a))
	for _, v := range a {
		v = strings.TrimSpace(v)
		if v != "" {
			na = append(na, v)
		}
	}
	nb := make([]string, 0, len(b))
	for _, v := range b {
		v = strings.TrimSpace(v)
		if v != "" {
			nb = append(nb, v)
		}
	}
	if len(na) != len(nb) {
		return false
	}
	sort.Strings(na)
	sort.Strings(nb)
	for i := range na {
		if na[i] != nb[i] {
			return false
		}
	}
	return true
}

func parseStringListJSON(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func parsePlanAllowlist(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var scopeDoc struct {
		Allowlist []string `json:"allowlist"`
	}
	if err := json.Unmarshal([]byte(trimmed), &scopeDoc); err != nil {
		return nil, err
	}
	return scopeDoc.Allowlist, nil
}

// validatePreconditions evaluates authorization, scope, destination, finding
// linkage, engagement policy, caps (counts/time/amount/fee/token allowlist) and
// proof/intent identity before approval request, consume and execution.
func (s *Service) validatePreconditions(ctx context.Context, pc *proofContext, now time.Time) error {
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	proof := pc.proof
	if !pc.engagement.Authorized(now) {
		return fmt.Errorf("%w: engagement is not active or outside its authorized validity window", ErrScopeDenied)
	}
	if strings.TrimSpace(pc.engagement.AuthorizedBy) == "" || strings.TrimSpace(pc.engagement.ContractRef) == "" {
		return fmt.Errorf("%w: engagement authorization record is incomplete", ErrScopeDenied)
	}
	if err := s.validateDestination(ctx, pc); err != nil {
		return err
	}
	finding, cap, err := s.loadProofFinding(ctx, proof)
	if err != nil {
		return err
	}
	if err := validateFromFindingIntent(pc, finding); err != nil {
		return err
	}
	matchedTarget, err := s.validateScopeForProof(ctx, pc, finding, cap)
	if err != nil {
		return err
	}
	if err := s.validateEngagementPolicy(ctx, pc, scopeTargetHost(matchedTarget), now); err != nil {
		return err
	}
	// Caps and time/allowlist snapshot re-evaluation.
	captures, err := st.ListEvidenceCaptures(ctx, proof.EngagementID)
	if err != nil {
		return fmt.Errorf("%w: list evidence captures: %v", ErrCapsExceeded, err)
	}
	maxCaptureBytes, runEvidenceBytes := linkedCaptureUsage(captures, proof, finding, cap)
	proofRuns, err := st.ListCryptoProofRuns(ctx, proof.EngagementID)
	if err != nil {
		return err
	}
	proofRunsToday := 0
	chainSet := map[string]bool{}
	for _, r := range proofRuns {
		if r.CreatedAt.UTC().Year() == now.UTC().Year() && r.CreatedAt.UTC().YearDay() == now.UTC().YearDay() {
			proofRunsToday++
		}
		if strings.TrimSpace(proof.RunID) != "" && r.RunID == proof.RunID {
			chainSet[string(r.Chain)] = true
		}
	}
	if strings.TrimSpace(proof.RunID) == "" {
		chainSet[string(proof.Chain)] = true
	}
	if len(chainSet) == 0 {
		chainSet[string(proof.Chain)] = true
	}
	chainsForRun := len(chainSet)
	findings, err := st.ListCryptoWalletFindings(ctx, proof.EngagementID)
	if err != nil {
		return err
	}
	findingsForProof := 0
	for _, f := range findings {
		if f.ProofRunID == proof.ID && f.PurgedAt.IsZero() {
			findingsForProof++
		}
	}
	plans, err := st.ListCryptoSweepPlansByEngagement(ctx, proof.EngagementID)
	if err != nil {
		return err
	}
	plansToday := 0
	for _, p := range plans {
		if p.CreatedAt.UTC().Year() == now.UTC().Year() && p.CreatedAt.UTC().YearDay() == now.UTC().YearDay() {
			plansToday++
		}
	}
	transfersForPlan := 0
	for _, item := range pc.doc.Items {
		if item.Transferable {
			transfersForPlan++
		}
	}
	destinations, err := st.ListCryptoDestinations(ctx, proof.EngagementID)
	if err != nil {
		return err
	}
	activeDestinations := 0
	for _, d := range destinations {
		if d.RevokedAt.IsZero() {
			activeDestinations++
		}
	}
	rpcCalls, err := proofRPCCalls(ctx, s, *proof)
	if err != nil {
		return err
	}
	nativeSwept, err := sumNativeAssets(Chain(pc.plan.Chain), pc.doc.Intent.Assets)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCapsExceeded, err)
	}
	mainnetEnabled := pc.cfg != nil && pc.cfg.MainnetEnabled
	eval := policy.CryptoCapEvaluation{
		Caps: pc.caps, EngagementID: proof.EngagementID, ProofRunID: proof.ID,
		Chain: string(pc.plan.Chain), Network: string(pc.plan.Network),
		MainnetEnabled: mainnetEnabled, Now: now, ProofCreatedAt: proof.CreatedAt,
		ProofRunsToday: proofRunsToday, FindingsForProof: findingsForProof,
		PlansToday: plansToday, TransfersForPlan: transfersForPlan,
		RPCCallsForRun: rpcCalls, CaptureBytes: maxCaptureBytes, RunEvidenceBytes: runEvidenceBytes,
		DestinationsForEngagement: activeDestinations, ChainsForRun: chainsForRun,
		NativeSweptAtomic: nativeSwept,
		FeePolicy: policy.CryptoFeePolicy{
			MaxFeeAtomic:         pc.doc.Intent.FeePolicy.MaxFeeAtomic,
			MaxPriorityFeeAtomic: pc.doc.Intent.FeePolicy.MaxPriorityFeeAtomic,
			MaxTotalFeeAtomic:    pc.doc.Intent.FeePolicy.MaxTotalFeeAtomic,
			MaxFeePercent:        pc.doc.Intent.FeePolicy.MaxFeePercent,
			MaxSatPerVbyte:       pc.doc.Intent.FeePolicy.MaxSatPerVbyte,
		},
	}
	if err := policy.EvaluateCryptoCaps(eval); err != nil {
		if errors.Is(err, policy.ErrCryptoMainnetDisabled) {
			return fmt.Errorf("%w: %w", ErrMainnetDisabled, err)
		}
		if errors.Is(err, policy.ErrCapExceeded) {
			return fmt.Errorf("%w: %w", ErrCapsExceeded, err)
		}
		return fmt.Errorf("%w: %v", ErrCapsExceeded, err)
	}
	// Token allowlist changes invalidate the preview/approval.
	if pc.cfg != nil {
		cfgAllow, cerr := parseStringListJSON(pc.cfg.TokenAllowlistJSON)
		if cerr != nil {
			return fmt.Errorf("%w: crypto proof config token allowlist is malformed", ErrCapsExceeded)
		}
		planAllow, perr := parsePlanAllowlist(pc.plan.TokenScopeJSON)
		if perr != nil {
			return fmt.Errorf("%w: plan token scope is malformed", ErrIntentMismatch)
		}
		if !sameStringSet(cfgAllow, planAllow) {
			return fmt.Errorf("%w: %w: token allowlist changed since plan", ErrCapsExceeded, ErrIntentMismatch)
		}
	}
	return nil
}

func destinationMismatch(reason string) error {
	return fmt.Errorf("%w: %w: %w: %s", ErrDestinationMismatch, ErrThirdPartyWallet, ErrIntentMismatch, reason)
}

func (s *Service) validateDestination(ctx context.Context, pc *proofContext) error {
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	proof := pc.proof
	chain := Chain(pc.plan.Chain)
	if strings.TrimSpace(proof.DestinationID) == "" {
		return fmt.Errorf("%w: %w: proof run has no registered destination", ErrDestinationNotRegistered, ErrThirdPartyWallet)
	}
	dst, err := st.GetCryptoDestination(ctx, proof.DestinationID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: %w: destination is not registered", ErrDestinationNotRegistered, ErrThirdPartyWallet)
		}
		return err
	}
	if dst.EngagementID != proof.EngagementID || dst.Chain != proof.Chain ||
		!dst.RevokedAt.IsZero() {
		return fmt.Errorf("%w: %w: destination is not an active registered destination for this engagement/chain", ErrDestinationNotRegistered, ErrThirdPartyWallet)
	}
	if !addressEqual(chain, dst.Address, pc.doc.Intent.ToAddress) ||
		(strings.TrimSpace(proof.DestinationAddress) != "" &&
			!addressEqual(chain, proof.DestinationAddress, pc.doc.Intent.ToAddress)) {
		return destinationMismatch("registered destination does not match intent destination")
	}
	return nil
}

// loadProofFinding loads and strictly validates the evidence-backed finding
// linked to a proof run, including its encrypted capture linkage.
func (s *Service) loadProofFinding(ctx context.Context, proof *domain.CryptoProofRun) (*domain.CryptoWalletFinding, *domain.EvidenceCapture, error) {
	st, err := s.requireStore()
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(proof.KeyFindingID) == "" {
		return nil, nil, fmt.Errorf("%w: proof run has no key finding", ErrFindingRequired)
	}
	finding, err := st.GetCryptoWalletFinding(ctx, proof.KeyFindingID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, fmt.Errorf("%w: key finding not found", ErrFindingRequired)
		}
		return nil, nil, err
	}
	if finding.EngagementID != proof.EngagementID {
		return nil, nil, fmt.Errorf("%w: finding belongs to another engagement", ErrFromMismatch)
	}
	if err := finding.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: finding is invalid: %v", ErrFromMismatch, err)
	}
	if !finding.Validated {
		return nil, nil, fmt.Errorf("%w: finding is not validated", ErrFindingRequired)
	}
	if strings.TrimSpace(finding.Address) == "" || finding.Chain != proof.Chain {
		return nil, nil, fmt.Errorf("%w: finding address/chain does not match proof run", ErrFromMismatch)
	}
	if !finding.PurgedAt.IsZero() {
		return nil, nil, fmt.Errorf("%w: finding evidence is purged", ErrFromMismatch)
	}
	if strings.TrimSpace(finding.EvidenceID) == "" {
		return nil, nil, fmt.Errorf("%w: finding has no evidence capture linkage", ErrFromMismatch)
	}
	cap, err := st.GetEvidenceCapture(ctx, finding.EvidenceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, fmt.Errorf("%w: finding evidence capture not found", ErrFromMismatch)
		}
		return nil, nil, err
	}
	if cap.EngagementID != proof.EngagementID || !cap.PurgedAt.IsZero() {
		return nil, nil, fmt.Errorf("%w: finding evidence capture is not active for engagement", ErrFromMismatch)
	}
	if cap.PlaintextSHA256 != finding.RawSHA256 {
		return nil, nil, fmt.Errorf("%w: finding raw hash does not match evidence capture", ErrFromMismatch)
	}
	if strings.TrimSpace(cap.KeyFingerprint) != "" && cap.KeyFingerprint != finding.KeyFingerprint {
		return nil, nil, fmt.Errorf("%w: finding fingerprint does not match evidence capture", ErrFromMismatch)
	}
	if strings.TrimSpace(cap.Address) != "" && !addressEqual(Chain(proof.Chain), cap.Address, finding.Address) {
		return nil, nil, fmt.Errorf("%w: finding address does not match evidence source", ErrFromMismatch)
	}
	if cap.Chain != "" && cap.Chain != finding.Chain {
		return nil, nil, fmt.Errorf("%w: finding chain does not match evidence source", ErrFromMismatch)
	}
	return finding, cap, nil
}

func validateFromFindingIntent(pc *proofContext, finding *domain.CryptoWalletFinding) error {
	chain := Chain(pc.plan.Chain)
	if !addressEqual(chain, finding.Address, pc.doc.Intent.FromAddress) {
		return fmt.Errorf("%w: %w: intent from address does not match finding address", ErrFromMismatch, ErrIntentMismatch)
	}
	if strings.TrimSpace(pc.proof.WalletAddress) != "" &&
		(!addressEqual(chain, pc.proof.WalletAddress, finding.Address) ||
			!addressEqual(chain, pc.proof.WalletAddress, pc.doc.Intent.FromAddress)) {
		return fmt.Errorf("%w: %w: proof wallet address does not match finding/intent", ErrFromMismatch, ErrIntentMismatch)
	}
	return nil
}

func (s *Service) validateFromFinding(ctx context.Context, pc *proofContext) error {
	finding, _, err := s.loadProofFinding(ctx, pc.proof)
	if err != nil {
		return err
	}
	return validateFromFindingIntent(pc, finding)
}

// --- Canonical approval payloads and hashes ---

type cryptoApprovalCustody struct {
	DestinationRegistered bool   `json:"destination_registered"`
	DestinationID         string `json:"destination_id"`
	DestinationAddress    string `json:"destination_address"`
	EvidencePolicy        string `json:"evidence_policy"`
}

type cryptoApprovalBasePayload struct {
	EngagementID        string        `json:"engagement_id"`
	ProofRunID          string        `json:"proof_run_id"`
	PlanID              string        `json:"plan_id"`
	IntentHash          string        `json:"intent_hash"`
	PlanHash            string        `json:"plan_hash"`
	Chain               string        `json:"chain"`
	Network             string        `json:"network"`
	FromAddress         string        `json:"from_address"`
	ToAddress           string        `json:"to_address"`
	DestinationID       string        `json:"destination_id"`
	DestinationAddress  string        `json:"destination_address"`
	Assets              []AssetAmount `json:"assets"`
	FeeCap              FeePolicy     `json:"fee_cap"`
	NativeReserveAtomic string        `json:"native_reserve_atomic"`
	TokenScopeHash      string        `json:"token_scope_hash"`
	DryRun              bool          `json:"dry_run"`
	ToolName            string        `json:"tool_name"`
	ActionClass         string        `json:"action_class"`
}

type cryptoBlastRadius struct {
	EngagementID       string                `json:"engagement_id"`
	ProofRunID         string                `json:"proof_run_id"`
	PlanID             string                `json:"plan_id"`
	IntentHash         string                `json:"intent_hash"`
	PlanHash           string                `json:"plan_hash"`
	Chain              string                `json:"chain"`
	Network            string                `json:"network"`
	FromAddress        string                `json:"from_address"`
	ToAddress          string                `json:"to_address"`
	DestinationID      string                `json:"destination_id"`
	DestinationAddress string                `json:"destination_address"`
	AssetTotals        []AssetAmount         `json:"asset_totals"`
	FeeCap             FeePolicy             `json:"fee_cap"`
	Custody            cryptoApprovalCustody `json:"custody"`
	Irreversibility    string                `json:"irreversibility"`
}

type cryptoCleanupPlan struct {
	LabTeardown         string `json:"lab_teardown"`
	Retention           string `json:"retention"`
	Attestation         string `json:"attestation"`
	CleanupOfTransfer   string `json:"cleanup_of_transfer"`
	NoCleanupOfTransfer bool   `json:"no_cleanup_of_transfer"`
}

type cryptoImpactApprovalPayload struct {
	Base        cryptoApprovalBasePayload `json:"base"`
	BlastRadius cryptoBlastRadius         `json:"blast_radius"`
	CleanupPlan cryptoCleanupPlan         `json:"cleanup_plan"`
}

type approvalArtifacts struct {
	base        cryptoApprovalBasePayload
	blast       cryptoBlastRadius
	cleanup     cryptoCleanupPlan
	baseJSON    []byte
	blastJSON   []byte
	cleanupJSON []byte
	toolHash    string
	impactHash  string
}

func buildApprovalArtifacts(pc *proofContext) (approvalArtifacts, error) {
	var zero approvalArtifacts
	assets := append([]AssetAmount(nil), pc.doc.Intent.Assets...)
	if assets == nil {
		assets = []AssetAmount{}
	}
	base := cryptoApprovalBasePayload{
		EngagementID:        pc.proof.EngagementID,
		ProofRunID:          pc.proof.ID,
		PlanID:              pc.plan.ID,
		IntentHash:          pc.plan.IntentHash,
		PlanHash:            pc.plan.PlanHash,
		Chain:               string(pc.plan.Chain),
		Network:             string(pc.plan.Network),
		FromAddress:         pc.doc.Intent.FromAddress,
		ToAddress:           pc.doc.Intent.ToAddress,
		DestinationID:       pc.proof.DestinationID,
		DestinationAddress:  pc.doc.Intent.ToAddress,
		Assets:              assets,
		FeeCap:              pc.doc.Intent.FeePolicy,
		NativeReserveAtomic: pc.doc.Intent.NativeReserveAtomic,
		TokenScopeHash:      pc.doc.Intent.TokenScopeHash,
		DryRun:              pc.doc.DryRun,
		ToolName:            "crypto_sweep_execute",
		ActionClass:         policy.ApprovalClassCryptoTransfer,
	}
	blast := cryptoBlastRadius{
		EngagementID:       base.EngagementID,
		ProofRunID:         base.ProofRunID,
		PlanID:             base.PlanID,
		IntentHash:         base.IntentHash,
		PlanHash:           base.PlanHash,
		Chain:              base.Chain,
		Network:            base.Network,
		FromAddress:        base.FromAddress,
		ToAddress:          base.ToAddress,
		DestinationID:      base.DestinationID,
		DestinationAddress: base.DestinationAddress,
		AssetTotals:        append([]AssetAmount(nil), assets...),
		FeeCap:             base.FeeCap,
		Custody: cryptoApprovalCustody{
			DestinationRegistered: true,
			DestinationID:         base.DestinationID,
			DestinationAddress:    base.DestinationAddress,
			EvidencePolicy:        "raw key/tx evidence is sealed and retained; raw access requires an active scoped exemption and hash-chained custody verification",
		},
		Irreversibility: "mainnet asset transfers are irreversible; there is no rollback or cleanup of a broadcast transfer",
	}
	cleanup := cryptoCleanupPlan{
		LabTeardown:         "stop lab containers and isolated lab network; zero staged key material from process memory best-effort",
		Retention:           "retain encrypted evidence and custody metadata per retention policy; purge staged raw evidence per retention",
		Attestation:         "write cleanup attestation artifact with lab IDs, stopped containers, retained evidence IDs, custody chain head, purge state and timestamps",
		CleanupOfTransfer:   "none",
		NoCleanupOfTransfer: true,
	}
	baseJSON, err := policy.CanonicalApprovalJSON(base)
	if err != nil {
		return zero, fmt.Errorf("impactproof: canonical approval base payload: %w", err)
	}
	blastJSON, err := policy.CanonicalApprovalJSON(blast)
	if err != nil {
		return zero, fmt.Errorf("impactproof: canonical blast radius payload: %w", err)
	}
	cleanupJSON, err := policy.CanonicalApprovalJSON(cleanup)
	if err != nil {
		return zero, fmt.Errorf("impactproof: canonical cleanup plan payload: %w", err)
	}
	toolHash, err := policy.CanonicalApprovalHash(string(domain.ApprovalKindToolInvocation), base)
	if err != nil {
		return zero, fmt.Errorf("impactproof: compute tool approval hash: %w", err)
	}
	impactHash, err := policy.CanonicalApprovalHash(string(domain.ApprovalKindImpactConfirmation), cryptoImpactApprovalPayload{
		Base: base, BlastRadius: blast, CleanupPlan: cleanup,
	})
	if err != nil {
		return zero, fmt.Errorf("impactproof: compute impact approval hash: %w", err)
	}
	return approvalArtifacts{
		base: base, blast: blast, cleanup: cleanup,
		baseJSON: baseJSON, blastJSON: blastJSON, cleanupJSON: cleanupJSON,
		toolHash: toolHash, impactHash: impactHash,
	}, nil
}

// RequestApprovals creates pending approvals for the proof run through the
// shared approval.Service. It never decides approvals. Lab/testnet creates
// only tool_invocation; live mainnet creates both impact_confirmation and
// tool_invocation bound to the same server-computed intent hash.
func (s *Service) RequestApprovals(ctx context.Context, proofID string, binding ApprovalBinding) (ApprovalRequestResult, error) {
	var zero ApprovalRequestResult
	if ctx == nil {
		ctx = context.Background()
	}
	st, err := s.requireStore()
	if err != nil {
		return zero, err
	}
	_ = st
	apprSvc, err := s.requireApprovalService()
	if err != nil {
		return zero, err
	}
	if apprSvc == nil || apprSvc.Store == nil {
		return zero, errors.New("impactproof: approval service store is not configured")
	}
	pc, err := s.loadProofContext(ctx, proofID)
	if err != nil {
		return zero, err
	}
	mainnet, err := validateApprovalBinding(pc, binding)
	if err != nil {
		return zero, err
	}
	switch pc.proof.Status {
	case domain.ProofPlanned, domain.ProofPreviewed, domain.ProofApprovalPending:
	default:
		return zero, fmt.Errorf("%w: proof run status %q cannot request approvals", ErrApprovalInvalid, pc.proof.Status)
	}
	now := s.nowUTC()
	if err := s.validatePreconditions(ctx, pc, now); err != nil {
		return zero, err
	}
	ttl, err := s.approvalTTL()
	if err != nil {
		return zero, err
	}
	arts, err := buildApprovalArtifacts(pc)
	if err != nil {
		return zero, err
	}
	expiresAt := now.Add(ttl)
	base := approval.RequestInput{
		EngagementID:       pc.proof.EngagementID,
		RunID:              pc.proof.RunID,
		NodeID:             pc.proof.NodeID,
		ToolInvocationID:   pc.proof.ID,
		Description:        "crypto sweep execute (" + string(pc.proof.Network) + ")",
		Risk:               "critical",
		ProposedActionJSON: string(arts.baseJSON),
		ExpiresAt:          expiresAt,
	}
	result := ApprovalRequestResult{
		ProofRunID: pc.proof.ID, EngagementID: pc.proof.EngagementID,
		PlanID: pc.plan.ID, IntentHash: pc.plan.IntentHash, PlanHash: pc.plan.PlanHash,
		Chain: string(pc.plan.Chain), Network: string(pc.plan.Network),
		Mainnet: mainnet, Pending: true, ExpiresAt: expiresAt,
	}
	toolReq := base
	toolReq.ApprovalKind = domain.ApprovalKindToolInvocation
	toolReq.InvocationHash = arts.toolHash
	toolApproval, err := apprSvc.Request(ctx, toolReq)
	if err != nil {
		return zero, fmt.Errorf("impactproof: request tool approval: %w", err)
	}
	result.ToolApprovalID = toolApproval.ID
	result.ToolHash = toolApproval.InvocationHash
	if mainnet {
		impactReq := base
		impactReq.ApprovalKind = domain.ApprovalKindImpactConfirmation
		impactReq.Description = "crypto mainnet transfer impact confirmation"
		impactReq.InvocationHash = arts.impactHash
		impactReq.BlastRadiusJSON = string(arts.blastJSON)
		impactReq.CleanupPlanJSON = string(arts.cleanupJSON)
		impactApproval, err := apprSvc.Request(ctx, impactReq)
		if err != nil {
			return zero, fmt.Errorf("impactproof: request impact confirmation approval: %w", err)
		}
		result.ImpactApprovalID = impactApproval.ID
		result.ImpactHash = impactApproval.InvocationHash
	}
	if pc.proof.Status != domain.ProofApprovalPending {
		pc.proof.Status = domain.ProofApprovalPending
		pc.proof.UpdatedAt = now
		if err := mapStoreConflict(s.Store.UpdateCryptoProofRun(ctx, *pc.proof)); err != nil {
			return zero, err
		}
	}
	return result, nil
}

type expectedApproval struct {
	kind         domain.ApprovalKind
	id           string
	presented    string
	canonical    string
	proposedJSON []byte
	blastJSON    []byte
	cleanupJSON  []byte
}

func canonicalStoredJSON(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = "{}"
	}
	return policy.CanonicalApprovalJSON(json.RawMessage(trimmed))
}

func canonicalEqual(storedJSON string, expected []byte) bool {
	stored, err := canonicalStoredJSON(storedJSON)
	if err != nil {
		return false
	}
	expectedCanonical, err := policy.CanonicalApprovalJSON(json.RawMessage(bytes.TrimSpace(expected)))
	if err != nil {
		return false
	}
	return bytes.Equal(stored, expectedCanonical)
}

func (s *Service) validateApprovalRecord(ctx context.Context, pc *proofContext, exp expectedApproval, now time.Time) (*domain.Approval, error) {
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	id := strings.TrimSpace(exp.id)
	presented := strings.TrimSpace(exp.presented)
	if id == "" || presented == "" {
		if exp.kind == domain.ApprovalKindImpactConfirmation {
			return nil, ErrImpactConfirmationRequired
		}
		return nil, ErrToolApprovalRequired
	}
	a, err := st.GetApproval(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: approval %s not found: %w", ErrApprovalInvalid, id, approval.ErrApprovalInvalid)
		}
		return nil, err
	}
	if a.EngagementID != pc.proof.EngagementID {
		return nil, fmt.Errorf("%w: %w: approval engagement does not match proof", ErrApprovalMismatch, ErrApprovalInvalid)
	}
	if a.ApprovalKind != exp.kind {
		return nil, fmt.Errorf("%w: %w: approval kind %q does not match required %q", ErrApprovalMismatch, ErrApprovalInvalid, a.ApprovalKind, exp.kind)
	}
	switch a.Status {
	case domain.ApprovalApproved:
	case domain.ApprovalExpired:
		return nil, fmt.Errorf("%w: approval %s expired", ErrApprovalExpired, id)
	default:
		return nil, fmt.Errorf("%w: approval %s is %s", ErrApprovalInvalid, id, a.Status)
	}
	if !a.ConsumedAt.IsZero() || strings.TrimSpace(a.ConsumedRef) != "" {
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalConsumed, id)
	}
	if a.ExpiresAt.IsZero() || !now.Before(a.ExpiresAt.UTC()) {
		return nil, fmt.Errorf("%w: approval %s", ErrApprovalExpired, id)
	}
	if a.InvocationHash == "" || exp.canonical == "" ||
		subtle.ConstantTimeCompare([]byte(a.InvocationHash), []byte(exp.canonical)) != 1 {
		return nil, fmt.Errorf("%w: %w: approval %s stored hash does not match canonical recomputation", ErrApprovalMismatch, ErrApprovalHashMismatch, id)
	}
	if subtle.ConstantTimeCompare([]byte(a.InvocationHash), []byte(presented)) != 1 {
		return nil, fmt.Errorf("%w: %w: approval %s presented hash mismatch", ErrApprovalMismatch, ErrApprovalHashMismatch, id)
	}
	if !canonicalEqual(a.ProposedActionJSON, exp.proposedJSON) {
		return nil, fmt.Errorf("%w: %w: approval %s proposed action payload tampered", ErrApprovalMismatch, ErrApprovalInvalid, id)
	}
	if exp.kind == domain.ApprovalKindImpactConfirmation {
		if !canonicalEqual(a.BlastRadiusJSON, exp.blastJSON) {
			return nil, fmt.Errorf("%w: %w: approval %s blast radius payload tampered", ErrApprovalMismatch, ErrApprovalInvalid, id)
		}
		if !canonicalEqual(a.CleanupPlanJSON, exp.cleanupJSON) {
			return nil, fmt.Errorf("%w: %w: approval %s cleanup plan payload tampered", ErrApprovalMismatch, ErrApprovalInvalid, id)
		}
	}
	return a, nil
}

func mergeProofResult(raw string, fields map[string]any) (string, error) {
	m := map[string]any{}
	if trimmed := strings.TrimSpace(raw); trimmed != "" && trimmed != "{}" {
		if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
			return "", fmt.Errorf("impactproof: proof result_json is malformed")
		}
	}
	for k, v := range fields {
		m[k] = v
	}
	data, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func proofResultString(raw, key string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// FinalizeApproval is the proof-level operator approval finalization. It
// validates both referenced approvals read-only (status, kind, expiry,
// unconsumed, canonical hash, payload bindings), re-evaluates scope/caps/time/
// destination/finding and the live mainnet gate, then consumes approvals in
// fixed order (impact_confirmation first, then tool_invocation). If the second
// consume fails it records crypto_two_key_partial, blocks the proof, emits no
// broadcast and fails closed. It never decides approvals.
func (s *Service) FinalizeApproval(ctx context.Context, proofID string, binding ApprovalBinding) (domain.CryptoProofRun, error) {
	var zero domain.CryptoProofRun
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireStore(); err != nil {
		return zero, err
	}
	if _, err := s.requireApprovalService(); err != nil {
		return zero, err
	}
	consumer, err := s.consumer()
	if err != nil {
		return zero, err
	}
	pc, err := s.loadProofContext(ctx, proofID)
	if err != nil {
		return zero, err
	}
	mainnet, err := validateApprovalBinding(pc, binding)
	if err != nil {
		return zero, err
	}
	switch pc.proof.Status {
	case domain.ProofPlanned, domain.ProofPreviewed, domain.ProofApprovalPending:
	default:
		return zero, fmt.Errorf("%w: proof run status %q cannot be finalized", ErrApprovalInvalid, pc.proof.Status)
	}
	if mainnet {
		if strings.TrimSpace(binding.ImpactApprovalID) == "" || strings.TrimSpace(binding.ImpactHash) == "" {
			return zero, ErrImpactConfirmationRequired
		}
	}
	if strings.TrimSpace(binding.ToolApprovalID) == "" || strings.TrimSpace(binding.ToolHash) == "" {
		return zero, ErrToolApprovalRequired
	}
	if mainnet && strings.TrimSpace(binding.ImpactApprovalID) == strings.TrimSpace(binding.ToolApprovalID) {
		return zero, fmt.Errorf("%w: %w: impact_confirmation and tool_invocation must be distinct approvals", ErrApprovalMismatch, ErrApprovalInvalid)
	}
	now := s.nowUTC()
	if err := s.validatePreconditions(ctx, pc, now); err != nil {
		_ = s.appendEvent(ctx, "crypto_sweep_blocked", pc.proof, map[string]any{
			"reason": sanitizeReason("precondition_denied"), "intent_hash": pc.proof.IntentHash,
			"plan_hash": pc.proof.PlanHash, "network": string(pc.proof.Network),
		})
		return zero, err
	}
	if mainnet {
		if err := s.CheckLiveGate(ctx, proofID); err != nil {
			_ = s.appendEvent(ctx, "crypto_sweep_blocked", pc.proof, map[string]any{
				"reason": sanitizeReason("live_gate_denied"), "intent_hash": pc.proof.IntentHash,
				"plan_hash": pc.proof.PlanHash, "network": string(pc.proof.Network),
			})
			return zero, fmt.Errorf("%w: %w", ErrLiveGateDenied, err)
		}
		// Reload after CheckLiveGate may persist the resolved lab proof id.
		pc, err = s.loadProofContext(ctx, proofID)
		if err != nil {
			return zero, err
		}
	}
	arts, err := buildApprovalArtifacts(pc)
	if err != nil {
		return zero, err
	}
	expTool := expectedApproval{
		kind: domain.ApprovalKindToolInvocation, id: binding.ToolApprovalID,
		presented: binding.ToolHash, canonical: arts.toolHash, proposedJSON: arts.baseJSON,
	}
	var expImpact expectedApproval
	if mainnet {
		expImpact = expectedApproval{
			kind: domain.ApprovalKindImpactConfirmation, id: binding.ImpactApprovalID,
			presented: binding.ImpactHash, canonical: arts.impactHash,
			proposedJSON: arts.baseJSON, blastJSON: arts.blastJSON, cleanupJSON: arts.cleanupJSON,
		}
	}
	// Read-only pre-validation of both approvals before any consume.
	var impactApproval, toolApproval *domain.Approval
	if mainnet {
		impactApproval, err = s.validateApprovalRecord(ctx, pc, expImpact, now)
		if err != nil {
			return zero, err
		}
	}
	toolApproval, err = s.validateApprovalRecord(ctx, pc, expTool, now)
	if err != nil {
		return zero, err
	}
	_ = impactApproval
	_ = toolApproval
	// Re-evaluate caps/scope/policy/destination/finding and live gate right
	// before consuming so a change invalidates the approval.
	now = s.nowUTC()
	if err := s.validatePreconditions(ctx, pc, now); err != nil {
		_ = s.appendEvent(ctx, "crypto_sweep_blocked", pc.proof, map[string]any{
			"reason": sanitizeReason("precondition_changed"), "intent_hash": pc.proof.IntentHash,
			"plan_hash": pc.proof.PlanHash,
		})
		return zero, err
	}
	if mainnet {
		if err := s.CheckLiveGate(ctx, proofID); err != nil {
			_ = s.appendEvent(ctx, "crypto_sweep_blocked", pc.proof, map[string]any{
				"reason": sanitizeReason("live_gate_denied"), "intent_hash": pc.proof.IntentHash,
				"plan_hash": pc.proof.PlanHash,
			})
			return zero, fmt.Errorf("%w: %w", ErrLiveGateDenied, err)
		}
		pc, err = s.loadProofContext(ctx, proofID)
		if err != nil {
			return zero, err
		}
	}
	ref := "crypto_proof:" + pc.proof.ID + ":plan:" + pc.plan.ID + ":intent:" + pc.proof.IntentHash
	impactID := ""
	if mainnet {
		impactID = binding.ImpactApprovalID
		if _, err := consumer.Consume(ctx, binding.ImpactApprovalID, binding.ImpactHash, "operator", ref); err != nil {
			_ = s.appendEvent(ctx, "crypto_sweep_failed", pc.proof, map[string]any{
				"reason": "impact_consume_failed", "intent_hash": pc.proof.IntentHash,
				"plan_hash": pc.proof.PlanHash, "impact_approval_id": binding.ImpactApprovalID,
			})
			return zero, fmt.Errorf("impactproof: consume impact confirmation: %w", err)
		}
		if _, err := consumer.Consume(ctx, binding.ToolApprovalID, binding.ToolHash, "operator", ref); err != nil {
			blockedErr := s.markProofBlocked(ctx, pc.proof.ID, "two_key_partial_consume", now)
			eventErr := s.appendEvent(ctx, "crypto_two_key_partial", pc.proof, map[string]any{
				"proof_run_id": pc.proof.ID, "plan_id": pc.plan.ID,
				"intent_hash": pc.proof.IntentHash, "plan_hash": pc.proof.PlanHash,
				"impact_approval_id": binding.ImpactApprovalID, "impact_hash": binding.ImpactHash,
				"tool_approval_id": binding.ToolApprovalID, "tool_hash": binding.ToolHash,
				"reason": "tool_consume_failed_after_impact_confirmation",
			})
			out := fmt.Errorf("%w: %w: tool approval consume failed after impact confirmation consumed: %v", ErrApprovalInvalid, err, err)
			if blockedErr != nil {
				out = errors.Join(out, blockedErr)
			}
			if eventErr != nil {
				out = errors.Join(out, eventErr)
			}
			return zero, out
		}
	} else {
		if _, err := consumer.Consume(ctx, binding.ToolApprovalID, binding.ToolHash, "operator", ref); err != nil {
			_ = s.appendEvent(ctx, "crypto_sweep_failed", pc.proof, map[string]any{
				"reason": "tool_consume_failed", "intent_hash": pc.proof.IntentHash,
				"plan_hash": pc.proof.PlanHash, "tool_approval_id": binding.ToolApprovalID,
			})
			return zero, fmt.Errorf("impactproof: consume tool approval: %w", err)
		}
	}
	// Record consumed approval ids on existing transfers (e.g. live preview).
	transfers, err := s.Store.ListCryptoTransfersByPlan(ctx, pc.plan.ID)
	if err != nil {
		return zero, err
	}
	toolID := binding.ToolApprovalID
	for _, t := range transfers {
		updated := t
		updated.ApprovalConfirmationID = impactID
		updated.ApprovalToolID = toolID
		updated.UpdatedAt = now
		if err := mapStoreConflict(s.Store.UpdateCryptoTransfer(ctx, updated)); err != nil {
			return zero, err
		}
	}
	proof, err := s.Store.GetCryptoProofRun(ctx, pc.proof.ID)
	if err != nil {
		return zero, err
	}
	resultJSON, err := mergeProofResult(proof.ResultJSON, map[string]any{
		"approval_confirmation_id": impactID,
		"impact_approval_hash":     binding.ImpactHash,
		"approval_tool_id":         toolID,
		"tool_approval_hash":       binding.ToolHash,
		"intent_hash":              pc.plan.IntentHash,
		"plan_hash":                pc.plan.PlanHash,
	})
	if err != nil {
		return zero, err
	}
	proof.ResultJSON = resultJSON
	proof.Status = domain.ProofApproved
	proof.ApprovedBy = s.actor()
	proof.DestinationAddress = pc.doc.Intent.ToAddress
	if mainnet && strings.TrimSpace(proof.LabProofRunID) == "" {
		return zero, ErrLabProofRequired
	}
	proof.UpdatedAt = now
	if err := mapStoreConflict(s.Store.UpdateCryptoProofRun(ctx, *proof)); err != nil {
		return zero, err
	}
	approvedEvent := map[string]any{
		"proof_run_id": proof.ID, "plan_id": pc.plan.ID,
		"intent_hash": pc.plan.IntentHash, "plan_hash": pc.plan.PlanHash,
		"chain": string(proof.Chain), "network": string(proof.Network),
		"tool_approval_id": toolID, "tool_hash": binding.ToolHash,
		"two_key": mainnet,
	}
	if mainnet {
		approvedEvent["impact_approval_id"] = impactID
		approvedEvent["impact_hash"] = binding.ImpactHash
	}
	if err := s.appendEvent(ctx, "crypto_sweep_approved", proof, approvedEvent); err != nil {
		return *proof, err
	}
	updated, err := s.Store.GetCryptoProofRun(ctx, proof.ID)
	if err != nil {
		return *proof, err
	}
	return *updated, nil
}

// --- Preview and Execute ---

func findTransferForSigned(transfers []domain.CryptoAssetTransfer, planID, rawHash string) *domain.CryptoAssetTransfer {
	var found *domain.CryptoAssetTransfer
	for i := range transfers {
		t := &transfers[i]
		if t.PlanID == planID && t.SignedTxSHA256 == rawHash {
			if found == nil || t.Attempt >= found.Attempt {
				found = t
			}
		}
	}
	return found
}

func findDryRunTransfer(transfers []domain.CryptoAssetTransfer, planID string) *domain.CryptoAssetTransfer {
	var found *domain.CryptoAssetTransfer
	for i := range transfers {
		t := &transfers[i]
		if t.PlanID == planID && t.SkipReason == "dry_run" && t.Status == domain.TransferSigned && t.SignedTxSHA256 != "" {
			if found == nil || t.Attempt >= found.Attempt {
				found = t
			}
		}
	}
	return found
}

func transferableItems(doc planDocument) []PlanItem {
	out := make([]PlanItem, 0, len(doc.Items))
	for _, item := range doc.Items {
		if item.Transferable {
			out = append(out, item)
		}
	}
	return out
}

func allTransferableFinal(transfers []domain.CryptoAssetTransfer, doc planDocument, proofID, intentHash string) bool {
	items := transferableItems(doc)
	if len(items) == 0 {
		return false
	}
	byKey := make(map[string]domain.CryptoAssetTransfer, len(transfers))
	for _, t := range transfers {
		byKey[t.IdempotencyKey] = t
	}
	for _, item := range items {
		key := IdempotencyKey(proofID, intentHash, item.AssetID)
		t, ok := byKey[key]
		if !ok {
			return false
		}
		if t.SkipReason == "dry_run" {
			return false
		}
		if t.Status != domain.TransferBroadcast && t.Status != domain.TransferConfirmed {
			return false
		}
	}
	return true
}

func lastFinalTransfer(transfers []domain.CryptoAssetTransfer, doc planDocument, proofID, intentHash string) *domain.CryptoAssetTransfer {
	var last *domain.CryptoAssetTransfer
	for i := range transfers {
		t := &transfers[i]
		if t.SkipReason == "dry_run" {
			continue
		}
		if t.Status == domain.TransferBroadcast || t.Status == domain.TransferConfirmed {
			last = t
		}
	}
	_ = doc
	_ = proofID
	_ = intentHash
	return last
}

func pendingTransferableItem(transfers []domain.CryptoAssetTransfer, doc planDocument, proofID, intentHash string) bool {
	byKey := make(map[string]domain.CryptoAssetTransfer, len(transfers))
	for _, t := range transfers {
		byKey[t.IdempotencyKey] = t
	}
	for _, item := range transferableItems(doc) {
		key := IdempotencyKey(proofID, intentHash, item.AssetID)
		t, ok := byKey[key]
		if !ok {
			return true
		}
		if t.SkipReason == "dry_run" {
			return true
		}
		if t.Status != domain.TransferBroadcast && t.Status != domain.TransferConfirmed {
			return true
		}
	}
	return false
}

func (s *Service) requireKeyProvider() error {
	if s == nil || s.KeyProvider == nil {
		return errors.New("impactproof: crypto signing key provider is not configured")
	}
	return nil
}

// checkConsumedApprovals verifies the approval ids recorded by FinalizeApproval
// were actually consumed and remain bound to the canonical intent hashes.
func (s *Service) checkConsumedApprovals(ctx context.Context, pc *proofContext, now time.Time) (impactID, toolID string, err error) {
	st, err := s.requireStore()
	if err != nil {
		return "", "", err
	}
	proof := pc.proof
	arts, err := buildApprovalArtifacts(pc)
	if err != nil {
		return "", "", err
	}
	toolID = proofResultString(proof.ResultJSON, "approval_tool_id")
	if toolID == "" {
		return "", "", ErrToolApprovalRequired
	}
	mainnet := proof.Network == domain.NetworkMainnet
	impactID = proofResultString(proof.ResultJSON, "approval_confirmation_id")
	if mainnet && impactID == "" {
		return "", "", ErrImpactConfirmationRequired
	}
	checkOne := func(id string, kind domain.ApprovalKind, canonical string) error {
		a, gerr := st.GetApproval(ctx, id)
		if gerr != nil {
			if errors.Is(gerr, store.ErrNotFound) {
				return fmt.Errorf("%w: %w: approval %s not found", ErrApprovalInvalid, ErrApprovalConsumed, id)
			}
			return gerr
		}
		if a.EngagementID != proof.EngagementID || a.ApprovalKind != kind {
			return fmt.Errorf("%w: %w: approval %s binding mismatch", ErrApprovalMismatch, ErrApprovalInvalid, id)
		}
		if a.InvocationHash == "" || subtle.ConstantTimeCompare([]byte(a.InvocationHash), []byte(canonical)) != 1 {
			return fmt.Errorf("%w: %w: approval %s hash mismatch", ErrApprovalMismatch, ErrApprovalHashMismatch, id)
		}
		if a.ConsumedAt.IsZero() || strings.TrimSpace(a.ConsumedRef) == "" {
			return fmt.Errorf("%w: approval %s was not consumed: %w", ErrApprovalInvalid, id, ErrApprovalConsumed)
		}
		if a.Status != domain.ApprovalApproved {
			return fmt.Errorf("%w: approval %s status %s", ErrApprovalInvalid, id, a.Status)
		}
		if !a.ExpiresAt.IsZero() && !now.Before(a.ExpiresAt.UTC()) {
			// Consumption already happened within the validity window; expiry
			// after consumption does not erase the single-use record.
			return nil
		}
		return nil
	}
	if mainnet {
		if impactID == toolID {
			return "", "", fmt.Errorf("%w: %w: approvals must be distinct", ErrApprovalMismatch, ErrApprovalInvalid)
		}
		if err := checkOne(impactID, domain.ApprovalKindImpactConfirmation, arts.impactHash); err != nil {
			return "", "", errors.Join(ErrImpactConfirmationRequired, err)
		}
	}
	if err := checkOne(toolID, domain.ApprovalKindToolInvocation, arts.toolHash); err != nil {
		return "", "", errors.Join(ErrToolApprovalRequired, err)
	}
	return impactID, toolID, nil
}

// Preview creates a sign-only dry-run preview transfer for the proof's plan.
// It never broadcasts and is a prerequisite for live mainnet approval
// finalization. It is idempotent if a dry-run signed transfer already exists.
func (s *Service) Preview(ctx context.Context, proofID string) (TransferState, error) {
	var zero TransferState
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireStore(); err != nil {
		return zero, err
	}
	if s.Executor == nil {
		return zero, errors.New("impactproof: executor is not configured")
	}
	if err := s.requireKeyProvider(); err != nil {
		return zero, err
	}
	pc, err := s.loadProofContext(ctx, proofID)
	if err != nil {
		return zero, err
	}
	switch pc.proof.Status {
	case domain.ProofPlanned, domain.ProofPreviewed, domain.ProofApprovalPending:
	default:
		return zero, fmt.Errorf("%w: proof run status %q cannot preview", ErrProofNotApproved, pc.proof.Status)
	}
	now := s.nowUTC()
	if err := s.validatePreconditions(ctx, pc, now); err != nil {
		return zero, err
	}
	if pc.proof.Network == domain.NetworkMainnet {
		if _, err := s.checkLiveGateInternal(ctx, pc, false); err != nil {
			return zero, err
		}
	}
	transfers, err := s.Store.ListCryptoTransfersByPlan(ctx, pc.plan.ID)
	if err != nil {
		return zero, err
	}
	if existing := findDryRunTransfer(transfers, pc.plan.ID); existing != nil {
		return transferStateFromTransfer(*existing), nil
	}
	km, err := s.KeyProvider(ctx, *pc.proof, pc.sweepPlan)
	if err != nil {
		return zero, fmt.Errorf("impactproof: resolve signing key: %w", err)
	}
	signed, err := s.Executor.Sign(ctx, pc.plan.ID, km, true)
	if err != nil {
		return zero, err
	}
	transfers, err = s.Store.ListCryptoTransfersByPlan(ctx, pc.plan.ID)
	if err != nil {
		return zero, err
	}
	tr := findTransferForSigned(transfers, pc.plan.ID, sha256RefBytes(signed.Raw))
	if tr == nil {
		return zero, errors.New("impactproof: preview signed transfer was not persisted")
	}
	if pc.proof.Status == domain.ProofPlanned {
		proof, perr := s.Store.GetCryptoProofRun(ctx, pc.proof.ID)
		if perr == nil {
			proof.Status = domain.ProofPreviewed
			proof.UpdatedAt = now
			_ = s.Store.UpdateCryptoProofRun(ctx, *proof)
		}
	}
	return transferStateFromTransfer(*tr), nil
}

// SignApproved signs the next pending sweep transfer for an approved proof
// under the same authorization gates as Execute (scope/policy/caps,
// destination/finding/capture linkage, live mainnet gate and lab proof,
// consumed single-use approvals, key provider) without broadcasting. It rejects
// any proof that is not approved/executing and never mutates transfer state
// beyond Executor.Sign's idempotent signed-evidence persistence.
func (s *Service) SignApproved(ctx context.Context, proofID string) (SignedTransaction, error) {
	var zero SignedTransaction
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireStore(); err != nil {
		return zero, err
	}
	if s.Executor == nil {
		return zero, errors.New("impactproof: executor is not configured")
	}
	if err := s.requireKeyProvider(); err != nil {
		return zero, err
	}
	pc, err := s.loadProofContext(ctx, proofID)
	if err != nil {
		return zero, err
	}
	now := s.nowUTC()
	if err := s.validatePreconditions(ctx, pc, now); err != nil {
		return zero, err
	}
	switch pc.proof.Status {
	case domain.ProofApproved, domain.ProofExecuting:
	default:
		return zero, fmt.Errorf("%w: proof run status %q cannot be signed", ErrProofNotApproved, pc.proof.Status)
	}
	if pc.proof.Network == domain.NetworkMainnet {
		if err := s.CheckLiveGate(ctx, proofID); err != nil {
			return zero, fmt.Errorf("%w: %w", ErrLiveGateDenied, err)
		}
		pc, err = s.loadProofContext(ctx, proofID)
		if err != nil {
			return zero, err
		}
		now = s.nowUTC()
		if err := s.validatePreconditions(ctx, pc, now); err != nil {
			return zero, err
		}
	}
	if _, _, err := s.checkConsumedApprovals(ctx, pc, now); err != nil {
		return zero, fmt.Errorf("%w: %w", ErrLiveGateDenied, err)
	}
	km, err := s.KeyProvider(ctx, *pc.proof, pc.sweepPlan)
	if err != nil {
		return zero, fmt.Errorf("impactproof: resolve signing key: %w", err)
	}
	defer km.Zero()
	signed, err := s.Executor.Sign(ctx, pc.plan.ID, km, false)
	if err != nil {
		return zero, err
	}
	return signed, nil
}

func (s *Service) executeDenial(ctx context.Context, proof *domain.CryptoProofRun, err error, blocked bool) error {
	if proof == nil {
		return err
	}
	kind := "crypto_sweep_failed"
	if blocked {
		kind = "crypto_sweep_blocked"
	}
	payload := map[string]any{
		"proof_run_id": proof.ID, "intent_hash": proof.IntentHash,
		"plan_hash": proof.PlanHash, "network": string(proof.Network),
		"reason": sanitizeReason(err.Error()),
	}
	_ = s.appendEvent(ctx, kind, proof, payload)
	if blocked {
		_ = s.markProofBlocked(ctx, proof.ID, sanitizeReason(err.Error()), s.nowUTC())
	}
	return err
}

// Execute executes the proof's approved plan. Dry-run/sign-only executions
// never broadcast. Live mainnet requires the independent verifier gate and
// two consumed approvals. Repeated calls are idempotent and return existing
// state without a second broadcast. A changed destination/amount for the same
// proof is rejected with ErrIntentMismatch.
func (s *Service) Execute(ctx context.Context, proofID string, dryRun bool) (TransferState, error) {
	var zero TransferState
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.requireStore(); err != nil {
		return zero, err
	}
	if s.Executor == nil {
		return zero, errors.New("impactproof: executor is not configured")
	}
	if err := s.requireKeyProvider(); err != nil {
		return zero, err
	}
	pc, err := s.loadProofContext(ctx, proofID)
	if err != nil {
		// Best effort audit event for intent/proof mismatch when the proof
		// row exists.
		if proof, perr := s.Store.GetCryptoProofRun(ctx, proofID); perr == nil {
			blocked := !errors.Is(err, ErrIntentMismatch)
			return zero, s.executeDenial(ctx, proof, err, blocked)
		}
		return zero, err
	}
	now := s.nowUTC()
	if err := s.validatePreconditions(ctx, pc, now); err != nil {
		blocked := errors.Is(err, ErrScopeDenied) || errors.Is(err, ErrCapsExceeded) ||
			errors.Is(err, ErrMainnetDisabled) || errors.Is(err, ErrCustodyExemptionRequired) ||
			errors.Is(err, ErrPolicyDenied)
		return zero, s.executeDenial(ctx, pc.proof, err, blocked)
	}
	transfers, err := s.Store.ListCryptoTransfersByPlan(ctx, pc.plan.ID)
	if err != nil {
		return zero, err
	}
	items := transferableItems(pc.doc)
	if len(items) == 0 {
		return zero, s.executeDenial(ctx, pc.proof, fmt.Errorf("%w: plan has no transferable assets", ErrIntentMismatch), false)
	}
	// Idempotent completion: existing broadcast/confirmed transfers return the
	// existing state without re-signing or broadcasting.
	if allTransferableFinal(transfers, pc.doc, pc.proof.ID, pc.plan.IntentHash) {
		if last := lastFinalTransfer(transfers, pc.doc, pc.proof.ID, pc.plan.IntentHash); last != nil {
			return transferStateFromTransfer(*last), nil
		}
	}
	switch pc.proof.Status {
	case domain.ProofApproved, domain.ProofExecuting:
	default:
		return zero, s.executeDenial(ctx, pc.proof, fmt.Errorf("%w: proof run status %q", ErrProofNotApproved, pc.proof.Status), true)
	}
	mainnet := pc.proof.Network == domain.NetworkMainnet
	if mainnet {
		if err := s.CheckLiveGate(ctx, proofID); err != nil {
			return zero, s.executeDenial(ctx, pc.proof, fmt.Errorf("%w: %w", ErrLiveGateDenied, err), true)
		}
	}
	impactID, toolID, err := s.checkConsumedApprovals(ctx, pc, now)
	if err != nil {
		return zero, s.executeDenial(ctx, pc.proof, fmt.Errorf("%w: %w", ErrLiveGateDenied, err), true)
	}
	if dryRun {
		if existing := findDryRunTransfer(transfers, pc.plan.ID); existing != nil {
			return transferStateFromTransfer(*existing), nil
		}
		km, err := s.KeyProvider(ctx, *pc.proof, pc.sweepPlan)
		if err != nil {
			return zero, fmt.Errorf("impactproof: resolve signing key: %w", err)
		}
		signed, err := s.Executor.Sign(ctx, pc.plan.ID, km, true)
		if err != nil {
			return zero, err
		}
		transfers, err = s.Store.ListCryptoTransfersByPlan(ctx, pc.plan.ID)
		if err != nil {
			return zero, err
		}
		tr := findTransferForSigned(transfers, pc.plan.ID, sha256RefBytes(signed.Raw))
		if tr == nil {
			return zero, errors.New("impactproof: dry-run signed transfer was not persisted")
		}
		return transferStateFromTransfer(*tr), nil
	}
	// Move approved -> executing before signing/broadcasting.
	if pc.proof.Status == domain.ProofApproved {
		pc.proof.Status = domain.ProofExecuting
		pc.proof.UpdatedAt = now
		if err := mapStoreConflict(s.Store.UpdateCryptoProofRun(ctx, *pc.proof)); err != nil {
			return zero, err
		}
	}
	lastState := zero
	maxIter := len(items) + 2
	for iter := 0; iter < maxIter; iter++ {
		transfers, err = s.Store.ListCryptoTransfersByPlan(ctx, pc.plan.ID)
		if err != nil {
			return zero, err
		}
		if !pendingTransferableItem(transfers, pc.doc, pc.proof.ID, pc.plan.IntentHash) {
			break
		}
		km, err := s.KeyProvider(ctx, *pc.proof, pc.sweepPlan)
		if err != nil {
			return zero, s.executeDenial(ctx, pc.proof, fmt.Errorf("impactproof: resolve signing key: %w", err), false)
		}
		signed, err := s.Executor.Sign(ctx, pc.plan.ID, km, false)
		if err != nil {
			return zero, err
		}
		state, err := s.Executor.Broadcast(ctx, pc.plan.ID, signed)
		if err != nil {
			if errors.Is(err, ErrIntentMismatch) {
				_ = s.appendEvent(ctx, "crypto_sweep_failed", pc.proof, map[string]any{
					"proof_run_id": pc.proof.ID, "plan_id": pc.plan.ID,
					"intent_hash": pc.plan.IntentHash, "plan_hash": pc.plan.PlanHash,
					"reason": "broadcast_intent_mismatch",
				})
			}
			return zero, err
		}
		if updated, gerr := s.Store.GetCryptoTransfer(ctx, state.TransferID); gerr == nil {
			updated.ApprovalConfirmationID = impactID
			updated.ApprovalToolID = toolID
			updated.UpdatedAt = s.nowUTC()
			if uerr := mapStoreConflict(s.Store.UpdateCryptoTransfer(ctx, *updated)); uerr != nil {
				return zero, uerr
			}
			state = transferStateFromTransfer(*updated)
			if updated.EvidenceID != "" {
				if cerr := s.VerifyCustody(ctx, updated.EvidenceID); cerr != nil {
					return zero, cerr
				}
				_ = s.auditCustodyUpdated(ctx, pc.proof, updated.EvidenceID, updated.ID,
					domain.EvidenceCustodyBroadcast, updated.TxHash, updated.RawSignedArtifactID)
			}
		}
		lastState = state
	}
	transfers, err = s.Store.ListCryptoTransfersByPlan(ctx, pc.plan.ID)
	if err != nil {
		return zero, err
	}
	if !allTransferableFinal(transfers, pc.doc, pc.proof.ID, pc.plan.IntentHash) {
		return zero, s.executeDenial(ctx, pc.proof, fmt.Errorf("%w: sweep did not reach broadcast state for every transferable asset", ErrIntentMismatch), false)
	}
	proof, err := s.Store.GetCryptoProofRun(ctx, pc.proof.ID)
	if err != nil {
		return zero, err
	}
	if proof.Status != domain.ProofBroadcast && proof.Status != domain.ProofVerified {
		proof.Status = domain.ProofBroadcast
		proof.UpdatedAt = s.nowUTC()
		if err := mapStoreConflict(s.Store.UpdateCryptoProofRun(ctx, *proof)); err != nil {
			return zero, err
		}
	}
	if lastState.TransferID == "" {
		if last := lastFinalTransfer(transfers, pc.doc, pc.proof.ID, pc.plan.IntentHash); last != nil {
			lastState = transferStateFromTransfer(*last)
		}
	}
	return lastState, nil
}
