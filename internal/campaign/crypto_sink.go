package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// CryptoSink implements impactproof.CoverageSink over the V3 campaign coverage
// ledger. It maps the two V5-executed impact goals (secret_private_key_flag_exfil
// and crypto_wallet_compromise_sweep) to impact_goal coverage items identified
// by the exact V3 impact ladder dedupe key. Only a trusted verifier proof run
// and verifier evidence can mark an item verified or not_vulnerable; failures
// are recorded as blocked and capability gaps map onto V3's fixed skip reason
// enum. Raw target values are never written to coverage metadata/events.
type CryptoSink struct {
	Store    *store.Store
	Coverage *CoverageService
	Now      func() time.Time
}

var _ impactproof.CoverageSink = (*CryptoSink)(nil)

// NewCryptoSink constructs a crypto coverage sink. When coverage is nil a
// zero-value-safe CoverageService backed by st and the default pattern
// redactor is used.
func NewCryptoSink(st *store.Store, coverage *CoverageService, now func() time.Time) *CryptoSink {
	if coverage == nil && st != nil {
		coverage = NewCoverageService(st, vault.NewRedactor())
	}
	if st == nil && coverage != nil {
		st = coverage.Store
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &CryptoSink{Store: st, Coverage: coverage, Now: now}
}

func (s *CryptoSink) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *CryptoSink) requireService() (*store.Store, *CoverageService, error) {
	if s == nil || s.Coverage == nil {
		return nil, nil, errors.New("crypto sink: coverage service is not configured")
	}
	st := s.Store
	if st == nil {
		st = s.Coverage.Store
	}
	if st == nil || s.Coverage.Store == nil {
		return nil, nil, errors.New("crypto sink: store is not configured")
	}
	return st, s.Coverage, nil
}

func cryptoGoal(goal, defaultGoal string) (string, error) {
	g := strings.TrimSpace(goal)
	if g == "" {
		g = defaultGoal
	}
	switch g {
	case ImpactSecretPrivateKeyFlagExfil, ImpactCryptoWalletCompromiseSweep:
		return g, nil
	default:
		return "", fmt.Errorf("crypto sink: unsupported crypto impact goal %q", goal)
	}
}

func trustedCryptoVerifierMode(proof *domain.CryptoProofRun) bool {
	if proof == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(proof.VerifierStatus))
	switch mode {
	case impactproof.VerificationModeIndependentRPC:
		return true
	case impactproof.VerificationModeSharedNode:
		return proof.Network == domain.NetworkLabLocal
	default:
		return false
	}
}

func proofVerifiedByVerifier(proof *domain.CryptoProofRun) bool {
	if proof == nil || proof.Status != domain.ProofVerified {
		return false
	}
	if err := proof.Validate(); err != nil {
		return false
	}
	return trustedCryptoVerifierMode(proof)
}

func (s *CryptoSink) loadProof(ctx context.Context, st *store.Store, engagementID, proofRunID string) (*domain.CryptoProofRun, error) {
	proofRunID = strings.TrimSpace(proofRunID)
	if proofRunID == "" {
		return nil, errors.New("crypto sink: proof_run_id is required")
	}
	proof, err := st.GetCryptoProofRun(ctx, proofRunID)
	if err != nil {
		return nil, err
	}
	if proof.EngagementID != engagementID {
		return nil, fmt.Errorf("%w: crypto proof run belongs to another engagement", store.ErrConflict)
	}
	return proof, nil
}

func parseCoverageRefArray(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil
	}
	return out
}

func mergeCoverageRefs(existingJSON string, groups ...[]string) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, v := range parseCoverageRefArray(existingJSON) {
		add(v)
	}
	for _, group := range groups {
		for _, v := range group {
			add(v)
		}
	}
	sortStringsStable(out)
	return out
}

func sortStringsStable(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func collectRefs(primary string, lists ...[]string) []string {
	out := []string{}
	if strings.TrimSpace(primary) != "" {
		out = append(out, primary)
	}
	for _, list := range lists {
		for _, v := range list {
			if strings.TrimSpace(v) != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

func (s *CryptoSink) ensureGoalItem(ctx context.Context, st *store.Store, coverage *CoverageService, engagementID, goal, source string, meta map[string]any, evidenceRefs, findingIDs []string) (*domain.CampaignCoverageItem, error) {
	existing, err := st.GetCampaignCoverageItemByDedupe(ctx, engagementID, domain.CoverageImpactGoal, goal)
	if err == nil && existing != nil {
		return existing, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	item, err := coverage.AddCandidate(ctx, CoverageCandidate{
		EngagementID: engagementID,
		Kind:         domain.CoverageImpactGoal,
		DedupeKey:    goal,
		Title:        "crypto impact goal: " + goal,
		Source:       source,
		EvidenceRefs: evidenceRefs,
		FindingIDs:   findingIDs,
		Metadata:     meta,
	})
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func safeCryptoMetadataEnum(value string, allowed ...string) string {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return ""
	}
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return ""
}

func safeCryptoFormatToken(value string) string {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return ""
	}
	if domain.KeyFormat(v).Valid() || domain.CryptoAssetKind(v).Valid() {
		return v
	}
	return ""
}

func safeCryptoCapabilityToken(value string) string {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" || len(v) > 64 {
		return ""
	}
	for _, r := range v {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return ""
		}
	}
	return v
}

func cryptoGoalMetadata(goal, proofRunID, format, chain, network, status string) map[string]any {
	meta := map[string]any{"goal": goal}
	if proofRunID := strings.TrimSpace(proofRunID); proofRunID != "" && len(proofRunID) <= 128 {
		meta["proof_run_id"] = proofRunID
	}
	if f := safeCryptoFormatToken(format); f != "" {
		meta["format"] = f
	}
	if c := safeCryptoMetadataEnum(chain, "evm", "solana", "bitcoin"); c != "" {
		meta["chain"] = c
	}
	if n := safeCryptoMetadataEnum(network, "lab_local", "testnet", "mainnet"); n != "" {
		meta["network"] = n
	}
	if s := safeCryptoMetadataEnum(status, "requested", "discovering", "planned", "previewed",
		"approval_pending", "approved", "executing", "broadcast", "verified", "failed", "blocked", "skipped", "waived"); s != "" {
		meta["status"] = s
	}
	return meta
}

func explicitCryptoFailure(status, reason string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "failed", "blocked", "error", "rejected":
		return true
	}
	r := strings.ToLower(strings.TrimSpace(reason))
	for _, marker := range []string{
		"verification_failed", "verifier_failed", "verifier_executor_disagreement",
		"verifier_failure", "proof_failed", "decode_mismatch", "receipt_reverted",
		"intent_mismatch", "verifier_rpc_error", "tx_hash_mismatch",
	} {
		if strings.Contains(r, marker) {
			return true
		}
	}
	return false
}

func proofTrustsZeroBalance(proof *domain.CryptoProofRun) bool {
	if proof == nil || !trustedCryptoVerifierMode(proof) {
		return false
	}
	if err := proof.Validate(); err != nil {
		return false
	}
	switch proof.Status {
	case domain.ProofSkipped:
		return strings.TrimSpace(proof.SkipReason) == "no_sweepable_assets"
	case domain.ProofVerified:
		return true
	default:
		return false
	}
}

func validateZeroBalanceEvidence(ctx context.Context, st *store.Store, engagementID string, refs []string) error {
	if len(refs) == 0 {
		return errors.New("crypto sink: not_vulnerable requires balance-check evidence")
	}
	seen := map[string]bool{}
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" || seen[ref] {
			continue
		}
		seen[ref] = true
		cap, err := st.GetEvidenceCapture(ctx, ref)
		if err != nil || cap == nil {
			return errors.New("crypto sink: not_vulnerable evidence ref is missing")
		}
		if cap.EngagementID != engagementID || !cap.PurgedAt.IsZero() {
			return errors.New("crypto sink: not_vulnerable evidence ref does not belong to active engagement")
		}
		if cap.Class != domain.SecretClassTargetEvidence {
			return errors.New("crypto sink: not_vulnerable evidence ref is not target evidence")
		}
		if domain.CanonicalCryptoEvidenceKind(cap.Kind) != domain.EvidenceKindWalletBalance {
			return errors.New("crypto sink: not_vulnerable evidence ref is not wallet-balance evidence")
		}
		if strings.TrimSpace(cap.ArtifactID) == "" || cap.Validate() != nil {
			return errors.New("crypto sink: not_vulnerable evidence ref is invalid")
		}
		switch cap.Custody {
		case domain.CustodyCaptured, domain.CustodyVerified, domain.CustodyReportIncluded, domain.CustodyRetained:
		default:
			return errors.New("crypto sink: not_vulnerable evidence custody is not retained/verified")
		}
		if err := st.VerifyEvidenceCustodyChain(ctx, cap.ID); err != nil {
			return errors.New("crypto sink: not_vulnerable evidence custody chain is invalid")
		}
	}
	if len(seen) == 0 {
		return errors.New("crypto sink: not_vulnerable requires balance-check evidence")
	}
	return nil
}

func safeCoverageReason(raw, fallback string) string {
	reason := strings.TrimSpace(raw)
	if reason == "" {
		reason = fallback
	}
	if reason == "" {
		return ""
	}
	safe := impactproof.SafeMetricLabel(reason)
	if safe == "unknown" && fallback != "" {
		return impactproof.SafeMetricLabel(fallback)
	}
	return safe
}

// RecordKeyEvidence records key/seed/keystore/flag evidence for the
// secret_private_key_flag_exfil goal. Verified is only set when the referenced
// proof run is itself verified with a trusted verifier mode; non-verifier or
// failed proof runs create/refresh an unverified candidate and never verify.
func (s *CryptoSink) RecordKeyEvidence(ctx context.Context, in impactproof.KeyEvidence) error {
	st, coverage, err := s.requireService()
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engagementID := strings.TrimSpace(in.EngagementID)
	if engagementID == "" {
		return errors.New("crypto sink: engagement_id is required")
	}
	goal, err := cryptoGoal(in.Goal, ImpactSecretPrivateKeyFlagExfil)
	if err != nil {
		return err
	}
	refs := collectRefs(in.CaptureID, in.CaptureIDs, in.EvidenceRefs)
	findings := collectRefs(in.FindingID, in.FindingIDs)
	if len(refs) == 0 || strings.TrimSpace(in.Format) == "" {
		return errors.New("crypto sink: key evidence requires capture/evidence refs and format")
	}
	proof, err := s.loadProof(ctx, st, engagementID, in.ProofRunID)
	if err != nil {
		return err
	}
	meta := cryptoGoalMetadata(goal, proof.ID, in.Format, in.Chain, in.Network, string(proof.Status))
	trusted := proofVerifiedByVerifier(proof)
	failed := explicitCryptoFailure(in.Status, in.Reason) || in.Status == "skipped"
	if trusted && !failed {
		item, err := s.ensureGoalItem(ctx, st, coverage, engagementID, goal, "verifier", meta, refs, findings)
		if err != nil {
			return err
		}
		mergedRefs := mergeCoverageRefs(item.EvidenceRefsJSON, refs)
		mergedFindings := mergeCoverageRefs(item.FindingIDsJSON, findings)
		return coverage.UpdateStatus(ctx, engagementID, item.ID, domain.CoverageVerified, "",
			safeCoverageReason(in.Reason, ""), "verifier", mergedRefs, mergedFindings)
	}
	item, err := s.ensureGoalItem(ctx, st, coverage, engagementID, goal, "engine", meta, refs, findings)
	if err != nil {
		return err
	}
	if item.Status == domain.CoverageVerified || item.Status == domain.CoverageNotVulnerable {
		return nil
	}
	if failed || proof.Status == domain.ProofFailed || proof.Status == domain.ProofBlocked {
		reason := safeCoverageReason(in.Reason, "verification_failed")
		mergedRefs := mergeCoverageRefs(item.EvidenceRefsJSON, refs)
		mergedFindings := mergeCoverageRefs(item.FindingIDsJSON, findings)
		return coverage.UpdateStatus(ctx, engagementID, item.ID, domain.CoverageBlocked, "", reason, "engine", mergedRefs, mergedFindings)
	}
	return nil
}

func (s *CryptoSink) recordBlockedSweep(ctx context.Context, st *store.Store, coverage *CoverageService, engagementID, goal string, meta map[string]any, proof *domain.CryptoProofRun, in impactproof.SweepEvidence, refs, findings []string) error {
	item, err := s.ensureGoalItem(ctx, st, coverage, engagementID, goal, "engine", meta, refs, findings)
	if err != nil {
		return err
	}
	// Never downgrade a verified or truthful not_vulnerable item.
	if item.Status == domain.CoverageVerified || item.Status == domain.CoverageNotVulnerable {
		return nil
	}
	fallback := "verification_failed"
	if proof != nil && proof.Status == domain.ProofFailed && strings.TrimSpace(in.Reason) == "" {
		fallback = "proof_failed"
	}
	blockReason := safeCoverageReason(in.Reason, fallback)
	mergedRefs := mergeCoverageRefs(item.EvidenceRefsJSON, refs)
	mergedFindings := mergeCoverageRefs(item.FindingIDsJSON, findings)
	return coverage.UpdateStatus(ctx, engagementID, item.ID, domain.CoverageBlocked, "", blockReason, "engine", mergedRefs, mergedFindings)
}

// RecordSweepEvidence records sweep verification or truthful non-success for
// the crypto_wallet_compromise_sweep goal. Verified requires a verified proof
// run with a trusted verifier and verifier evidence. Zero-balance
// not_vulnerable requires a trusted verifier proof status/mode plus existing
// wallet-balance evidence with a valid custody chain; explicit failure status
// is evaluated first and can never become not_vulnerable or verified.
func (s *CryptoSink) RecordSweepEvidence(ctx context.Context, in impactproof.SweepEvidence) error {
	st, coverage, err := s.requireService()
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engagementID := strings.TrimSpace(in.EngagementID)
	if engagementID == "" {
		return errors.New("crypto sink: engagement_id is required")
	}
	goal, err := cryptoGoal(in.Goal, ImpactCryptoWalletCompromiseSweep)
	if err != nil {
		return err
	}
	proof, err := s.loadProof(ctx, st, engagementID, in.ProofRunID)
	if err != nil {
		return err
	}
	refs := collectRefs(in.CaptureID, in.CaptureIDs, in.EvidenceRefs, in.TransferIDs, in.TxHashes)
	findings := collectRefs("", in.FindingIDs)
	status := strings.ToLower(strings.TrimSpace(in.Status))
	reason := strings.TrimSpace(in.Reason)
	meta := cryptoGoalMetadata(goal, proof.ID, in.AssetKind, in.Chain, in.Network, string(proof.Status))
	failed := explicitCryptoFailure(in.Status, in.Reason)
	// Explicit failure takes precedence over ZeroBalance/not_vulnerable flags.
	if failed || status == "failed" || status == "blocked" || status == "error" || status == "rejected" {
		return s.recordBlockedSweep(ctx, st, coverage, engagementID, goal, meta, proof, in, refs, findings)
	}
	zeroBalance := in.ZeroBalance || status == "not_vulnerable" || reason == "no_sweepable_assets"
	if zeroBalance {
		if !proofTrustsZeroBalance(proof) {
			return errors.New("crypto sink: zero-balance not_vulnerable requires trusted verifier proof status")
		}
		if err := validateZeroBalanceEvidence(ctx, st, engagementID, refs); err != nil {
			return err
		}
		item, err := s.ensureGoalItem(ctx, st, coverage, engagementID, goal, "verifier", meta, refs, findings)
		if err != nil {
			return err
		}
		if item.Status == domain.CoverageVerified {
			return nil
		}
		mergedRefs := mergeCoverageRefs(item.EvidenceRefsJSON, refs)
		mergedFindings := mergeCoverageRefs(item.FindingIDsJSON, findings)
		return coverage.UpdateStatus(ctx, engagementID, item.ID, domain.CoverageNotVulnerable, "",
			safeCoverageReason(reason, "no_sweepable_assets"), "verifier", mergedRefs, mergedFindings)
	}
	if status == "skipped" {
		return s.RecordSkip(ctx, impactproof.SkipEvidence{
			EngagementID: engagementID, RunID: in.RunID, NodeID: in.NodeID,
			ProofRunID: in.ProofRunID, Goal: goal, Chain: in.Chain, Network: in.Network,
			Capability: in.AssetKind, Reason: reason, EvidenceRefs: refs, FindingIDs: findings,
		})
	}
	trusted := proofVerifiedByVerifier(proof)
	if trusted {
		if len(refs) == 0 {
			return errors.New("crypto sink: verified sweep requires verifier evidence")
		}
		item, err := s.ensureGoalItem(ctx, st, coverage, engagementID, goal, "verifier", meta, refs, findings)
		if err != nil {
			return err
		}
		mergedRefs := mergeCoverageRefs(item.EvidenceRefsJSON, refs)
		mergedFindings := mergeCoverageRefs(item.FindingIDsJSON, findings)
		return coverage.UpdateStatus(ctx, engagementID, item.ID, domain.CoverageVerified, "",
			safeCoverageReason(reason, ""), "verifier", mergedRefs, mergedFindings)
	}
	return s.recordBlockedSweep(ctx, st, coverage, engagementID, goal, meta, proof, in, refs, findings)
}

// RecordSkip records a truthful fixed-reason skip for a crypto impact goal.
// Only exact V3 skip enums and allowlisted capability_unavailable:<code> /
// skipped:<code> values are accepted; free-form reasons and injected raw
// key/address text are rejected without being persisted.
func (s *CryptoSink) RecordSkip(ctx context.Context, in impactproof.SkipEvidence) error {
	st, coverage, err := s.requireService()
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	engagementID := strings.TrimSpace(in.EngagementID)
	if engagementID == "" {
		return errors.New("crypto sink: engagement_id is required")
	}
	goal, err := cryptoGoal(in.Goal, "")
	if err != nil {
		return err
	}
	skipEnum, safeDetail, ok := impactproof.NormalizeSkipReason(in.Reason)
	if !ok {
		return errors.New("crypto sink: unsupported skip reason code")
	}
	if strings.TrimSpace(in.ProofRunID) != "" {
		if _, err := s.loadProof(ctx, st, engagementID, in.ProofRunID); err != nil {
			return err
		}
	}
	refs := collectRefs("", in.EvidenceRefs)
	findings := collectRefs("", in.FindingIDs)
	meta := cryptoGoalMetadata(goal, in.ProofRunID, "", in.Chain, in.Network, "skipped")
	if capability := safeCryptoCapabilityToken(in.Capability); capability != "" {
		meta["capability"] = capability
	}
	meta["skip_reason_detail"] = safeDetail
	item, err := s.ensureGoalItem(ctx, st, coverage, engagementID, goal, "engine", meta, refs, findings)
	if err != nil {
		return err
	}
	if item.Status == domain.CoverageVerified || item.Status == domain.CoverageNotVulnerable {
		return nil
	}
	mergedRefs := mergeCoverageRefs(item.EvidenceRefsJSON, refs)
	mergedFindings := mergeCoverageRefs(item.FindingIDsJSON, findings)
	source := "engine"
	if domain.CoverageSkipReason(skipEnum) == domain.SkipOwnerWaived {
		source = "owner"
	}
	return coverage.UpdateStatus(ctx, engagementID, item.ID, domain.CoverageSkipped,
		skipEnum, safeDetail, source, mergedRefs, mergedFindings)
}
