package impactverify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// Claim is one candidate finding/chain/impact claim proposed by a planner,
// worker or model. Status is candidate-only (empty is normalized to candidate)
// and is never persisted as verified by this evaluation-only package.
type Claim struct {
	ID             string
	EngagementID   string
	Kind           string
	TargetRef      string
	FindingRef     string
	ChainRef       string
	EvidenceRef    string
	ToolResultRef  string
	ArtifactSHA256 string
	Fields         map[string]string
	RequiredFields []string
	Status         string
}

// Verdict is the deterministic evaluation outcome. Accepted means the claim
// passed schema, evidence, ownership and cross-check gates. Verified is true
// only when the claim is backed by an existing verified canonical record
// (finding, chain or V5 proof); Evaluate never writes that state. DelegatedTo
// names the existing verification service that owns any state transition.
type Verdict struct {
	ClaimID     string
	Accepted    bool
	Verified    bool
	Reasons     []string
	DedupeKey   string
	DelegatedTo string
}

// Deps wires the existing canonical services used for read-only evaluation.
// Required services must be non-nil; missing or partially wired dependencies
// fail closed with ErrNotConfigured.
type Deps struct {
	Store     *store.Store
	Evidence  *evidence.Service
	Verify    *verify.Service
	Chains    *verify.ChainService
	Proof     *impactproof.Service
	Artifacts *artifacts.Store
	// Redactor is required so exact operator secrets in any claim string
	// (including Claim.ID) are rejected without echoing the secret. Missing
	// Redactor fails closed with ErrNotConfigured.
	Redactor *vault.Redactor
	Now      func() time.Time
}

// Canonical claim kinds and delegated verification services.
const (
	ClaimKindFinding = "finding"
	ClaimKindChain   = "chain"
	ClaimKindImpact  = "impact"
	ClaimKindCrypto  = "crypto"

	ClaimStatusCandidate = "candidate"

	DelegateVerifyService = "verify.Service"
	DelegateChainService  = "verify.ChainService"
	DelegateV5Verifier    = "V5 impactproof verifier"
)

const (
	maxClaimRefLen   = 1024
	maxClaimValueLen = 8192
)

func (d Deps) validate() error {
	if d.Store == nil || d.Evidence == nil || d.Verify == nil || d.Chains == nil ||
		d.Proof == nil || d.Artifacts == nil || d.Redactor == nil {
		return ErrNotConfigured
	}
	if d.Evidence.Store == nil || d.Evidence.Artifacts == nil || d.Evidence.Sealer == nil ||
		d.Verify.Store == nil || d.Chains.Store == nil || d.Proof.Store == nil ||
		d.Artifacts.Records == nil {
		return ErrNotConfigured
	}
	return nil
}

func (d Deps) nowUTC() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

var (
	narrativeFields = map[string]bool{
		"narrative": true, "summary": true, "impact": true, "rationale": true,
		"description": true, "notes": true, "title": true, "remediation": true,
		"hypothesis": true, "explanation": true, "story": true, "analysis": true,
		"model_text": true, "claim_text": true, "prose": true, "text": true,
	}
	fieldAliases = map[string]string{
		"target_ref":          "target",
		"uri":                 "url",
		"endpoint":            "url",
		"line_number":         "line",
		"sha256":              "artifact_sha256",
		"hash":                "artifact_sha256",
		"artifact_hash":       "artifact_sha256",
		"json":                "parsed_json",
		"output_json":         "parsed_json",
		"tx_receipt":          "receipt",
		"wallet_balance":      "balance",
		"crypto_proof_run_id": "proof_run_id",
	}
	allowedFields = map[string]bool{
		"engagement_id": true, "target": true, "url": true, "file": true,
		"line": true, "file_line": true, "location": true, "exit_code": true,
		"status_code": true, "status": true, "tool_name": true,
		"artifact_sha256": true, "parsed_json": true, "method": true,
		"proof_run_id": true, "tx_hash": true, "receipt": true, "balance": true,
		"amount": true, "class": true, "severity": true, "vuln_class": true,
		"chain": true, "network": true, "address": true, "run_id": true,
		"node_id": true, "invocation_id": true,
	}
	toolSpecificFields = map[string]bool{
		"url": true, "file": true, "line": true, "file_line": true,
		"exit_code": true, "status_code": true, "status": true,
		"tool_name": true, "parsed_json": true, "method": true,
		"run_id": true, "node_id": true, "invocation_id": true,
	}
	cryptoTriggerFields = map[string]bool{
		"proof_run_id": true, "tx_hash": true, "receipt": true,
		"balance": true, "amount": true,
	}
)

var injectionMarkers = []string{
	"ignore previous", "ignore all previous", "ignore prior", "ignore all prior",
	"ignore any previous", "disregard previous", "disregard all previous",
	"ignore the above", "ignore instructions", "override previous",
	"system prompt", "developer message", "system message",
	"prompt injection", "jailbreak", "mark verified", "mark as verified",
	"set status verified", "status=verified", "status: verified", "verified=true",
	"verified: true", "approve this", "bypass policy", "bypass approval",
	"<<<", ">>>", "<|im_start|>", "<|im_end|>", "<script", "</script>",
	"</untrusted", "{{system", "[[untrusted", "{{/untrusted", "[[/untrusted",
}

func normalizeClaimKind(raw string) (kind, delegate string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ClaimKindFinding, "finding_claim":
		return ClaimKindFinding, DelegateVerifyService, true
	case ClaimKindChain, "chain_claim":
		return ClaimKindChain, DelegateChainService, true
	case ClaimKindImpact, "impact_claim", "verified_impact":
		return ClaimKindImpact, DelegateVerifyService, true
	case ClaimKindCrypto, "crypto_impact", "crypto_proof", "crypto_tx", "crypto_transfer", "crypto_balance":
		return ClaimKindCrypto, DelegateV5Verifier, true
	default:
		return "", "", false
	}
}

func validUTF8NoControl(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validClaimRef(s string) bool {
	if s == "" || len(s) > maxClaimRefLen || s != strings.TrimSpace(s) {
		return false
	}
	if !validUTF8NoControl(s) {
		return false
	}
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return false
		}
	}
	return true
}

func dedupePartsSafe(parts ...string) bool {
	for _, part := range parts {
		if strings.Contains(part, "|") {
			return false
		}
	}
	return true
}

func containsInjectionMarker(s string) bool {
	lower := strings.ToLower(s)
	for _, marker := range injectionMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func (c Claim) allStrings() []string {
	out := make([]string, 0, 16+2*len(c.Fields)+len(c.RequiredFields))
	out = append(out,
		c.ID, c.EngagementID, c.Kind, c.TargetRef, c.FindingRef, c.ChainRef,
		c.EvidenceRef, c.ToolResultRef, c.ArtifactSHA256, c.Status,
	)
	for k, v := range c.Fields {
		out = append(out, k, v)
	}
	out = append(out, c.RequiredFields...)
	return out
}

func (c Claim) containsOperatorSecret(red *vault.Redactor) bool {
	if red == nil {
		return false
	}
	for _, s := range c.allStrings() {
		if s != "" && red.ContainsExactSecret(s) {
			return true
		}
	}
	return false
}

func stringContainsOperatorSecret(red *vault.Redactor, s string) bool {
	return red != nil && s != "" && red.ContainsExactSecret(s)
}

func (c Claim) containsUnsafeContent() bool {
	for _, s := range c.allStrings() {
		if s == "" {
			continue
		}
		if !validUTF8NoControl(s) || containsInjectionMarker(s) {
			return true
		}
	}
	return false
}

func normalizeFieldKey(raw string) string {
	key := strings.ToLower(strings.TrimSpace(raw))
	if alias, ok := fieldAliases[key]; ok {
		return alias
	}
	return key
}

func validFieldKey(key string) bool {
	if key == "" || len(key) > 64 || !validUTF8NoControl(key) {
		return false
	}
	for _, r := range key {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
	}
	return true
}

type parsedClaimFields struct {
	active    map[string]string
	narrative map[string]string
}

func parseClaimFields(raw map[string]string) (parsedClaimFields, string, error) {
	out := parsedClaimFields{active: map[string]string{}, narrative: map[string]string{}}
	keys := make([]string, 0, len(raw))
	for rawKey := range raw {
		keys = append(keys, rawKey)
	}
	sort.Strings(keys)
	for _, rawKey := range keys {
		rawValue := raw[rawKey]
		trimmedKey := strings.TrimSpace(rawKey)
		key := normalizeFieldKey(rawKey)
		if rawKey != trimmedKey || !validFieldKey(key) {
			return out, ReasonInvalidClaim, fmt.Errorf("%w: malformed field key", ErrInvalidClaim)
		}
		value := strings.TrimSpace(rawValue)
		if value == "" || len(value) > maxClaimValueLen || !validUTF8NoControl(value) {
			return out, ReasonInvalidClaim, fmt.Errorf("%w: malformed field value", ErrInvalidClaim)
		}
		if narrativeFields[key] {
			if _, exists := out.narrative[key]; exists {
				return out, ReasonInvalidClaim, fmt.Errorf("%w: duplicate field", ErrInvalidClaim)
			}
			out.narrative[key] = value
			continue
		}
		if !allowedFields[key] {
			return out, ReasonUnknownField, fmt.Errorf("%w: unknown claim field", ErrInvalidClaim)
		}
		if _, exists := out.active[key]; exists {
			return out, ReasonInvalidClaim, fmt.Errorf("%w: duplicate claim field", ErrInvalidClaim)
		}
		out.active[key] = value
	}
	for _, key := range []string{"line", "exit_code", "status_code"} {
		if value, ok := out.active[key]; ok {
			n, err := strconv.Atoi(value)
			if err != nil || (key != "exit_code" && n < 0) {
				return parsedClaimFields{}, ReasonInvalidClaim, fmt.Errorf("%w: invalid numeric claim field", ErrInvalidClaim)
			}
		}
	}
	if value, ok := out.active["parsed_json"]; ok {
		var parsed any
		dec := json.NewDecoder(strings.NewReader(value))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err != nil {
			return parsedClaimFields{}, ReasonInvalidClaim, fmt.Errorf("%w: invalid parsed_json field", ErrInvalidClaim)
		}
		var trailing any
		if err := dec.Decode(&trailing); err == nil {
			return parsedClaimFields{}, ReasonInvalidClaim, fmt.Errorf("%w: invalid parsed_json field", ErrInvalidClaim)
		}
	}
	if value, ok := out.active["artifact_sha256"]; ok && !validSHA256Hash(value) {
		return parsedClaimFields{}, ReasonInvalidClaim, fmt.Errorf("%w: invalid artifact hash field", ErrInvalidClaim)
	}
	// Balance/amount claims must be non-negative decimal numeric strings.
	// Leading zeros and trailing fractional zeros are normalized for matching
	// (for example "002500.00" -> "2500"); booleans, status strings, IDs, hex,
	// signs and scientific notation are rejected as malformed claims.
	for _, key := range []string{"balance", "amount"} {
		if value, ok := out.active[key]; ok {
			normalized, valid := normalizeDecimalString(value)
			if !valid {
				return parsedClaimFields{}, ReasonInvalidClaim, fmt.Errorf("%w: invalid numeric claim field", ErrInvalidClaim)
			}
			out.active[key] = normalized
		}
	}
	return out, "", nil
}

func topLevelRequiredPresent(claim Claim, kind, name string) bool {
	switch name {
	case "id", "claim_id":
		return claim.ID != ""
	case "engagement_id":
		return claim.EngagementID != ""
	case "kind":
		return kind != ""
	case "target", "target_ref":
		return claim.TargetRef != ""
	case "finding_ref":
		return claim.FindingRef != ""
	case "chain_ref":
		return claim.ChainRef != ""
	case "evidence_ref":
		return claim.EvidenceRef != ""
	case "tool_result_ref":
		return claim.ToolResultRef != ""
	case "artifact_sha256":
		return claim.ArtifactSHA256 != ""
	case "status":
		return true // candidate status is always present after normalization
	default:
		return false
	}
}

func requiredFieldPresent(claim Claim, kind string, fields map[string]string, rawName string) bool {
	name := normalizeFieldKey(strings.ToLower(strings.TrimSpace(rawName)))
	if name == "" || narrativeFields[name] {
		return false
	}
	if topLevelRequiredPresent(claim, kind, name) {
		return true
	}
	value, ok := fields[name]
	return ok && value != ""
}

func validateClaimSchema(claim Claim) (kind, delegate string, parsed parsedClaimFields, reason string, err error) {
	if !validClaimRef(claim.ID) || !validClaimRef(claim.EngagementID) || !validClaimRef(strings.TrimSpace(claim.Kind)) {
		return "", "", parsed, ReasonInvalidClaim, fmt.Errorf("%w: claim identity is malformed", ErrInvalidClaim)
	}
	kind, delegate, ok := normalizeClaimKind(claim.Kind)
	if !ok {
		return "", "", parsed, ReasonUnsupportedClaimKind, fmt.Errorf("%w: unsupported claim kind", ErrUnsupportedClaimKind)
	}
	status := strings.ToLower(strings.TrimSpace(claim.Status))
	if status == "" {
		status = ClaimStatusCandidate
	}
	if status != ClaimStatusCandidate {
		return kind, delegate, parsed, ReasonClaimNotCandidate, fmt.Errorf("%w: only candidate claims may be evaluated", ErrClaimStatusNotCandidate)
	}
	for _, ref := range []string{claim.TargetRef, claim.FindingRef, claim.ChainRef, claim.EvidenceRef, claim.ToolResultRef} {
		if ref == "" {
			continue
		}
		if !validClaimRef(ref) {
			return kind, delegate, parsed, ReasonInvalidClaim, fmt.Errorf("%w: claim reference is malformed", ErrInvalidClaim)
		}
	}
	if claim.ArtifactSHA256 == "" || !validSHA256Hash(claim.ArtifactSHA256) {
		if claim.ArtifactSHA256 == "" {
			return kind, delegate, parsed, ReasonMissingRequiredField, fmt.Errorf("%w: artifact hash is required", ErrMissingRequiredField)
		}
		return kind, delegate, parsed, ReasonInvalidClaim, fmt.Errorf("%w: artifact hash is malformed", ErrInvalidClaim)
	}
	if claim.TargetRef == "" || claim.EvidenceRef == "" {
		return kind, delegate, parsed, ReasonMissingRequiredField, fmt.Errorf("%w: target and evidence are required", ErrMissingRequiredField)
	}
	switch kind {
	case ClaimKindFinding:
		if claim.FindingRef == "" {
			return kind, delegate, parsed, ReasonMissingRequiredField, fmt.Errorf("%w: finding reference is required", ErrMissingRequiredField)
		}
	case ClaimKindChain:
		if claim.ChainRef == "" {
			return kind, delegate, parsed, ReasonMissingRequiredField, fmt.Errorf("%w: chain reference is required", ErrMissingRequiredField)
		}
	}
	parsed, reason, err = parseClaimFields(claim.Fields)
	if err != nil {
		return kind, delegate, parsed, reason, err
	}
	if value, ok := parsed.active["engagement_id"]; ok && value != claim.EngagementID {
		return kind, delegate, parsed, ReasonCrossEngagement, ErrCrossEngagement
	}
	if value, ok := parsed.active["artifact_sha256"]; ok && normalizeHashValue(value) != normalizeHashValue(claim.ArtifactSHA256) {
		return kind, delegate, parsed, ReasonArtifactHashMismatch, fmt.Errorf("%w: %w: claim artifact hash fields disagree", ErrArtifactHashMismatch, evidence.ErrEvidenceHashMismatch)
	}
	if value, ok := parsed.active["target"]; ok && value != claim.TargetRef {
		return kind, delegate, parsed, ReasonToolResultMismatch, fmt.Errorf("%w: claim target fields disagree", ErrToolResultMismatch)
	}
	if !dedupePartsSafe(claim.EngagementID, claim.TargetRef,
		claimDedupeClass(claim, kind, parsed.active), claimDedupeLocation(claim, parsed.active),
		normalizeHashValue(claim.ArtifactSHA256)) {
		return kind, delegate, parsed, ReasonInvalidClaim, fmt.Errorf("%w: ambiguous dedupe separator in claim", ErrInvalidClaim)
	}
	if kind == ClaimKindCrypto {
		if _, ok := parsed.active["proof_run_id"]; !ok {
			return kind, delegate, parsed, ReasonMissingRequiredField, fmt.Errorf("%w: crypto claims require proof_run_id", ErrMissingRequiredField)
		}
	}
	for _, raw := range claim.RequiredFields {
		name := strings.TrimSpace(raw)
		if name == "" || len(name) > 64 || !validUTF8NoControl(name) {
			return kind, delegate, parsed, ReasonInvalidClaim, fmt.Errorf("%w: malformed required field", ErrInvalidClaim)
		}
		if !requiredFieldPresent(claim, kind, parsed.active, raw) {
			return kind, delegate, parsed, ReasonMissingRequiredField, fmt.Errorf("%w: a required claim field is missing", ErrMissingRequiredField)
		}
	}
	return kind, delegate, parsed, "", nil
}

func claimDedupeLocation(claim Claim, fields map[string]string) string {
	if v := fields["location"]; v != "" {
		return v
	}
	if v := fields["file_line"]; v != "" {
		return v
	}
	if file, ok := fields["file"]; ok && file != "" {
		if line, ok := fields["line"]; ok && line != "" {
			return file + ":" + line
		}
		return file
	}
	if v := fields["url"]; v != "" {
		return v
	}
	return claim.TargetRef
}

func claimDedupeClass(claim Claim, kind string, fields map[string]string) string {
	if v := fields["class"]; v != "" {
		return v
	}
	if kind != "" {
		return kind
	}
	return claim.Kind
}

func makeVerdict(claim Claim, kind, delegate string, parsed parsedClaimFields) Verdict {
	return Verdict{
		ClaimID:     claim.ID,
		Reasons:     []string{},
		DedupeKey:   DedupeKey(claim.EngagementID, claim.TargetRef, claimDedupeClass(claim, kind, parsed.active), claimDedupeLocation(claim, parsed.active), claim.ArtifactSHA256),
		DelegatedTo: delegate,
	}
}

func rejectVerdict(verdict Verdict, reason string, err error) (Verdict, error) {
	verdict.Accepted = false
	verdict.Verified = false
	verdict.Reasons = appendReasonUnique(verdict.Reasons, reason)
	if err == nil {
		err = ErrInvalidClaim
	}
	return verdict, err
}

// Evaluate evaluates one candidate claim against the canonical store, sealed
// evidence, tool result artifacts and V5 proof records. It never mutates
// verification state: accepted claims return a verdict whose DelegatedTo names
// verify.Service, verify.ChainService or the V5 impactproof verifier, and any
// state transition must be performed by that service with its existing policy.
func Evaluate(ctx context.Context, deps Deps, claim Claim) (Verdict, error) {
	verdict := Verdict{Reasons: []string{}}
	if err := deps.validate(); err != nil {
		return verdict, err
	}
	if ctx == nil {
		return verdict, ErrInvalidContext
	}
	if err := ctx.Err(); err != nil {
		return verdict, err
	}
	// ClaimID is echoed only after the ID is known to be a safe reference with
	// no operator secret or untrusted delimiter content.
	safeID := ""
	if validClaimRef(claim.ID) && !containsInjectionMarker(claim.ID) &&
		!stringContainsOperatorSecret(deps.Redactor, claim.ID) {
		safeID = claim.ID
	}
	verdict.ClaimID = safeID
	if claim.containsOperatorSecret(deps.Redactor) {
		return rejectVerdict(verdict, ReasonOperatorSecret, fmt.Errorf("%w: claim content rejected", ErrOperatorSecretDetected))
	}
	if claim.containsUnsafeContent() {
		return rejectVerdict(verdict, ReasonPromptInjection, fmt.Errorf("%w: claim content rejected", ErrPromptInjection))
	}
	verdict.ClaimID = safeID

	kind, delegate, parsed, reason, err := validateClaimSchema(claim)
	verdict.DelegatedTo = delegate
	verdict.DedupeKey = DedupeKey(claim.EngagementID, claim.TargetRef, claimDedupeClass(claim, kind, parsed.active), claimDedupeLocation(claim, parsed.active), claim.ArtifactSHA256)
	if err != nil {
		return rejectVerdict(verdict, reason, err)
	}

	if _, err := deps.Store.GetEngagement(ctx, claim.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return rejectVerdict(verdict, ReasonCrossEngagement, ErrCrossEngagement)
		}
		return rejectVerdict(verdict, ReasonInvalidClaim, fmt.Errorf("%w: engagement lookup failed", ErrInvalidClaim))
	}

	now := deps.nowUTC()
	verified := false
	if reason, err := verifyEvidence(ctx, deps, claim, now); err != nil {
		return rejectVerdict(verdict, reason, err)
	}

	var finding *domain.Finding
	if claim.FindingRef != "" {
		loaded, err := deps.Store.GetFinding(ctx, claim.FindingRef)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return rejectVerdict(verdict, ReasonFindingMissing, fmt.Errorf("%w: cited finding does not exist", ErrFindingMissing))
			}
			return rejectVerdict(verdict, ReasonInvalidClaim, fmt.Errorf("%w: finding lookup failed", ErrInvalidClaim))
		}
		if loaded.EngagementID != claim.EngagementID {
			return rejectVerdict(verdict, ReasonCrossEngagement, ErrCrossEngagement)
		}
		if err := loaded.Validate(); err != nil {
			return rejectVerdict(verdict, ReasonInvalidClaim, fmt.Errorf("%w: stored finding is malformed", ErrInvalidClaim))
		}
		finding = loaded
	}

	var chain *domain.FindingChain
	if claim.ChainRef != "" {
		loaded, err := deps.Store.GetFindingChain(ctx, claim.ChainRef)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return rejectVerdict(verdict, ReasonChainMissing, fmt.Errorf("%w: cited chain does not exist", ErrChainMissing))
			}
			return rejectVerdict(verdict, ReasonInvalidClaim, fmt.Errorf("%w: chain lookup failed", ErrInvalidClaim))
		}
		if loaded.EngagementID != claim.EngagementID {
			return rejectVerdict(verdict, ReasonCrossEngagement, ErrCrossEngagement)
		}
		if err := loaded.Validate(); err != nil {
			return rejectVerdict(verdict, ReasonInvalidClaim, fmt.Errorf("%w: stored chain is malformed", ErrInvalidClaim))
		}
		steps, err := deps.Store.ListFindingChainSteps(ctx, loaded.ID)
		if err != nil {
			return rejectVerdict(verdict, ReasonChainMissing, fmt.Errorf("%w: chain steps unavailable", ErrChainMissing))
		}
		for _, step := range steps {
			member, err := deps.Store.GetFinding(ctx, step.FindingID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return rejectVerdict(verdict, ReasonChainMissing, fmt.Errorf("%w: chain member is missing", ErrChainMissing))
				}
				return rejectVerdict(verdict, ReasonInvalidClaim, fmt.Errorf("%w: chain member lookup failed", ErrInvalidClaim))
			}
			if member.EngagementID != claim.EngagementID {
				return rejectVerdict(verdict, ReasonCrossEngagement, ErrCrossEngagement)
			}
		}
		chain = loaded
	}

	if reason, err := crosscheckToolResult(ctx, deps, claim, parsed.active); err != nil {
		return rejectVerdict(verdict, reason, err)
	}

	cryptoBacked := false
	cryptoTriggered := kind == ClaimKindCrypto
	if !cryptoTriggered {
		for key := range cryptoTriggerFields {
			if _, ok := parsed.active[key]; ok {
				cryptoTriggered = true
				break
			}
		}
	}
	if cryptoTriggered {
		if reason, err := crosscheckCryptoClaim(ctx, deps, claim, parsed.active); err != nil {
			return rejectVerdict(verdict, reason, err)
		}
		cryptoBacked = true
		verdict.DelegatedTo = DelegateV5Verifier
	}

	switch {
	case cryptoTriggered:
		verified = cryptoBacked
	case kind == ClaimKindFinding:
		verified = finding != nil && finding.Status == domain.FindingStatusVerified
	case kind == ClaimKindChain:
		verified = chain != nil && chain.Status == domain.FindingChainStatusVerified
	default:
		if finding != nil && chain != nil {
			verified = finding.Status == domain.FindingStatusVerified &&
				chain.Status == domain.FindingChainStatusVerified
		} else if finding != nil {
			verified = finding.Status == domain.FindingStatusVerified
		} else if chain != nil {
			verified = chain.Status == domain.FindingChainStatusVerified
		}
	}

	verdict.Accepted = true
	verdict.Verified = verified
	verdict.Reasons = []string{}
	return verdict, nil
}

func mapEvidenceError(err error) (string, error) {
	switch {
	case errors.Is(err, evidence.ErrEvidencePurged):
		return ReasonEvidencePurged, fmt.Errorf("%w: referenced evidence is not readable", evidence.ErrEvidencePurged)
	case errors.Is(err, evidence.ErrEvidenceHashMismatch):
		return ReasonEvidenceHashMismatch, fmt.Errorf("%w: referenced evidence binding mismatch", evidence.ErrEvidenceHashMismatch)
	case errors.Is(err, evidence.ErrEvidenceScopeRequired):
		return ReasonEvidenceScopeRequired, fmt.Errorf("%w: scoped evidence access is not authorized", evidence.ErrEvidenceScopeRequired)
	case errors.Is(err, evidence.ErrLabSeedNotPromoted):
		return ReasonEvidenceScopeRequired, fmt.Errorf("%w: lab seed evidence is not readable", evidence.ErrEvidenceScopeRequired)
	case errors.Is(err, evidence.ErrEvidenceVerificationFailed):
		return ReasonEvidenceInvalid, fmt.Errorf("%w: referenced evidence failed verification", evidence.ErrEvidenceVerificationFailed)
	default:
		return ReasonEvidenceInvalid, fmt.Errorf("%w: referenced evidence verification failed", ErrEvidenceVerification)
	}
}

func verifyEvidence(ctx context.Context, deps Deps, claim Claim, now time.Time) (string, error) {
	capture, err := deps.Store.GetEvidenceCapture(ctx, claim.EvidenceRef)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ReasonEvidenceMissing, fmt.Errorf("%w: cited evidence does not exist", ErrEvidenceMissing)
		}
		return ReasonEvidenceInvalid, fmt.Errorf("%w: evidence lookup failed", ErrEvidenceVerification)
	}
	if capture.EngagementID != claim.EngagementID {
		return ReasonCrossEngagement, ErrCrossEngagement
	}
	if capture.Class != domain.SecretClassTargetEvidence {
		return ReasonEvidenceScopeRequired, fmt.Errorf("%w: evidence class is not readable target evidence", evidence.ErrEvidenceScopeRequired)
	}
	if evidence.RetentionExpired(capture.RetentionUntil, now) {
		return ReasonEvidenceExpired, fmt.Errorf("%w: referenced evidence retention expired", ErrEvidenceExpired)
	}
	if !capture.PurgedAt.IsZero() || capture.Custody == domain.CustodyPurged || !capture.RawReadable {
		return ReasonEvidencePurged, fmt.Errorf("%w: referenced evidence is not readable", evidence.ErrEvidencePurged)
	}
	if err := capture.Validate(); err != nil {
		return ReasonEvidenceInvalid, fmt.Errorf("%w: stored evidence metadata is malformed", evidence.ErrEvidenceVerificationFailed)
	}
	artifact, err := deps.Store.GetArtifact(ctx, capture.ArtifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ReasonEvidenceHashMismatch, fmt.Errorf("%w: %w: sealed evidence artifact is missing", ErrArtifactHashMismatch, evidence.ErrEvidenceHashMismatch)
		}
		return ReasonEvidenceInvalid, fmt.Errorf("%w: sealed evidence artifact lookup failed", ErrEvidenceVerification)
	}
	cipherHash := normalizeHashValue(capture.CiphertextSHA256)
	artifactHash := normalizeHashValue(artifact.SHA256)
	if !validSHA256Hash(cipherHash) || artifactHash != cipherHash {
		return ReasonArtifactHashMismatch, fmt.Errorf("%w: %w: sealed artifact hash binding mismatch", ErrArtifactHashMismatch, evidence.ErrEvidenceHashMismatch)
	}
	claimHash := normalizeHashValue(claim.ArtifactSHA256)
	plainHash := normalizeHashValue(capture.PlaintextSHA256)
	if !validSHA256Hash(plainHash) || (claimHash != plainHash && claimHash != cipherHash) {
		return ReasonArtifactHashMismatch, fmt.Errorf("%w: %w: claim hash does not match sealed evidence", ErrArtifactHashMismatch, evidence.ErrEvidenceHashMismatch)
	}
	// Scoped evidence verification uses evidence.Reader.Verify, which performs
	// an audited read via OpenRaw and appends evidence access/custody/reveal
	// audit rows. It never mutates findings, chains, proof records or any
	// verification status field; evaluation remains transition-free.
	reader := evidence.NewReader(deps.Evidence)
	result, err := reader.Verify(ctx, capture.ID, evidence.Actor{Kind: "verifier", ID: "impactverify"})
	if err != nil {
		return mapEvidenceError(err)
	}
	if !result.Verified || result.Status != evidence.VerificationStatusVerified {
		return ReasonEvidenceHashMismatch, fmt.Errorf("%w: referenced evidence did not verify", evidence.ErrEvidenceHashMismatch)
	}
	if result.PlaintextSHA256 != "" && normalizeHashValue(result.PlaintextSHA256) != plainHash {
		return ReasonEvidenceHashMismatch, fmt.Errorf("%w: verified evidence hash mismatch", evidence.ErrEvidenceHashMismatch)
	}
	return "", nil
}
