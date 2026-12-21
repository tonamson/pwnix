package impactproof

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/store"
)

// V5 Task 11 wallet milestone trigger boundary. impactproof stays neutral: it
// defines the white-listed event/payload contract and a validating/deduping
// sink wrapper, while internal/campaign adapts the event onto the V3
// campaign_triggers notifier. No raw evidence, key, seed, flag, address or
// signature may enter a TriggerEvent or its payload.

// Exact wallet milestone names (closed vocabulary).
const (
	MilestoneWalletKeyFound       = "wallet_key_found"
	MilestoneWalletBalanceChecked = "wallet_balance_checked"
	MilestoneSweepPlanned         = "sweep_planned"
	MilestoneSweepApproved        = "sweep_approved"
	MilestoneSweepBroadcast       = "sweep_broadcast"
	MilestoneSweepConfirmed       = "sweep_confirmed"
	MilestoneSweepSkipped         = "sweep_skipped"
	MilestoneVerificationFailed   = "verification_failed"

	// MilestoneTriggerPhaseLab / Live mirror domain.TriggerPhase values.
	MilestoneTriggerPhaseLab  = "lab"
	MilestoneTriggerPhaseLive = "live"

	milestoneMaxListEntries = 64
	milestoneMaxSummaryLen  = 200
)

var cryptoWalletMilestones = []string{
	MilestoneWalletKeyFound,
	MilestoneWalletBalanceChecked,
	MilestoneSweepPlanned,
	MilestoneSweepApproved,
	MilestoneSweepBroadcast,
	MilestoneSweepConfirmed,
	MilestoneSweepSkipped,
	MilestoneVerificationFailed,
}

// CryptoWalletMilestones returns the closed milestone vocabulary in stable
// order. A fresh slice is returned.
func CryptoWalletMilestones() []string {
	return append([]string(nil), cryptoWalletMilestones...)
}

// ValidCryptoMilestone reports whether milestone is one of the exact V5
// wallet milestone names.
func ValidCryptoMilestone(milestone string) bool {
	milestone = strings.TrimSpace(milestone)
	for _, allowed := range cryptoWalletMilestones {
		if milestone == allowed {
			return true
		}
	}
	return false
}

// TriggerEvent is the redaction-safe milestone event exchanged between the
// engine and the V3 campaign notifier adapter.
type TriggerEvent struct {
	EngagementID  string
	ProofRunID    string
	Phase         string
	Milestone     string
	Chain         string
	Network       string
	MaskedSummary string
	CaptureIDs    []string
	Hashes        []string
}

// TriggerSink is implemented by the V3 campaign notifier adapter
// (campaign.CryptoTriggerSink). impactproof never imports campaign.
type TriggerSink interface {
	EnqueueCryptoMilestone(ctx context.Context, ev TriggerEvent) error
}

// MilestoneSink validates, sanitizes and dedupes milestone events before
// handing them to Sink. It validates the event against the persisted
// engagement/proof run and checks the V3 campaign_triggers dedupe key so a
// retried job or repeated call never enqueues a duplicate notification.
type MilestoneSink struct {
	Sink  TriggerSink
	Store *store.Store
	Now   func() time.Time
}

// CryptoMilestoneDedupeKey returns the exact V3 trigger dedupe key for one
// proof run milestone.
func CryptoMilestoneDedupeKey(proofRunID, milestone string) string {
	return "crypto:" + strings.TrimSpace(proofRunID) + ":" + strings.TrimSpace(milestone)
}

var (
	milestoneIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	milestoneHashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	milestoneRawHexLike  = regexp.MustCompile(`(?i)(^|[^0-9a-z])(0x[0-9a-f]{40,}|[0-9a-f]{64,})([^0-9a-z]|$)`)
	milestoneRawB58Like  = regexp.MustCompile(`(^|[^0-9A-Za-z])([1-9A-HJ-NP-Za-km-z]{40,})([^0-9A-Za-z]|$)`)
)

// ValidCryptoMilestoneHash accepts only content-style sha256 hashes. Raw
// addresses, private keys, base58 secret keys and arbitrary tokens are
// rejected fail closed.
func ValidCryptoMilestoneHash(hash string) bool {
	return milestoneHashPattern.MatchString(strings.TrimSpace(hash))
}

func validMilestoneID(value string) bool {
	if !milestoneIDPattern.MatchString(value) {
		return false
	}
	if milestoneRawHexLike.MatchString(value) || milestoneRawB58Like.MatchString(value) {
		return false
	}
	return true
}

func expectedMilestonePhase(network string) string {
	if network == string(NetworkLabLocal) {
		return MilestoneTriggerPhaseLab
	}
	return MilestoneTriggerPhaseLive
}

func normalizeMilestoneList(values []string, validate func(string) bool, field string) ([]string, error) {
	if len(values) > milestoneMaxListEntries {
		return nil, fmt.Errorf("impactproof: crypto milestone %s exceeds %d entries", field, milestoneMaxListEntries)
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			return nil, fmt.Errorf("impactproof: crypto milestone %s contains an empty entry", field)
		}
		if !validate(value) {
			return nil, fmt.Errorf("impactproof: crypto milestone %s contains an invalid or raw-looking entry", field)
		}
		if _, dup := seen[value]; dup {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out, nil
}

// ValidateTriggerEvent validates the closed milestone/phase/chain/network
// vocabulary, safe engagement/proof/capture IDs and sha256-only hashes, then
// returns a normalized copy with MaskedSummary sanitized. Unknown milestones
// and raw-looking IDs/hashes fail closed; errors never echo the offending
// value.
func ValidateTriggerEvent(ev TriggerEvent) (TriggerEvent, error) {
	var out TriggerEvent
	out.Milestone = strings.TrimSpace(ev.Milestone)
	if !ValidCryptoMilestone(out.Milestone) {
		return TriggerEvent{}, errors.New("impactproof: unknown crypto wallet milestone")
	}
	out.Phase = strings.TrimSpace(ev.Phase)
	if out.Phase != MilestoneTriggerPhaseLab && out.Phase != MilestoneTriggerPhaseLive {
		return TriggerEvent{}, errors.New("impactproof: invalid crypto milestone phase")
	}
	out.EngagementID = strings.TrimSpace(ev.EngagementID)
	if !validMilestoneID(out.EngagementID) {
		return TriggerEvent{}, errors.New("impactproof: invalid crypto milestone engagement_id")
	}
	out.ProofRunID = strings.TrimSpace(ev.ProofRunID)
	if !validMilestoneID(out.ProofRunID) {
		return TriggerEvent{}, errors.New("impactproof: invalid crypto milestone proof_run_id")
	}
	out.Chain = strings.TrimSpace(ev.Chain)
	if err := Chain(out.Chain).Validate(); err != nil {
		return TriggerEvent{}, errors.New("impactproof: invalid crypto milestone chain")
	}
	out.Network = strings.TrimSpace(ev.Network)
	if err := Network(out.Network).Validate(); err != nil {
		return TriggerEvent{}, errors.New("impactproof: invalid crypto milestone network")
	}
	if out.Phase != expectedMilestonePhase(out.Network) {
		return TriggerEvent{}, errors.New("impactproof: crypto milestone phase does not match network")
	}
	captures, err := normalizeMilestoneList(ev.CaptureIDs, validMilestoneID, "capture_ids")
	if err != nil {
		return TriggerEvent{}, err
	}
	hashes, err := normalizeMilestoneList(ev.Hashes, ValidCryptoMilestoneHash, "hashes")
	if err != nil {
		return TriggerEvent{}, err
	}
	out.CaptureIDs = captures
	out.Hashes = hashes
	out.MaskedSummary = sanitizeMilestoneSummary(ev.MaskedSummary)
	return out, nil
}

// CryptoMilestonePayload returns the explicit allowlisted payload fields for
// a validated milestone event: milestone, proof_run_id, capture_ids, hashes,
// chain, network and masked_preview only. No raw evidence field is ever
// included.
func CryptoMilestonePayload(ev TriggerEvent) (map[string]any, error) {
	norm, err := ValidateTriggerEvent(ev)
	if err != nil {
		return nil, err
	}
	captures := append([]string{}, norm.CaptureIDs...)
	hashes := append([]string{}, norm.Hashes...)
	return map[string]any{
		"milestone":      norm.Milestone,
		"proof_run_id":   norm.ProofRunID,
		"capture_ids":    captures,
		"hashes":         hashes,
		"chain":          norm.Chain,
		"network":        norm.Network,
		"masked_preview": norm.MaskedSummary,
	}, nil
}

var (
	milestoneSeedPhrasePattern = regexp.MustCompile(`\b(?:[a-z]{3,8}[ \t]+){9,}[a-z]{3,8}\b`)
	milestoneFlagPattern       = regexp.MustCompile(`(?i)[a-z0-9_]*\{[^{}\s]{1,256}\}`)
	milestoneLongTokenPattern  = regexp.MustCompile(`[A-Za-z0-9+/=]{24,}`)
)

// sanitizeMilestoneSummary converts an already-masked preview or summary into
// a bounded, control-free string and strips any raw-looking key/seed/flag/
// token shape even when a caller mistakenly supplied raw text. Exact target
// values known to the evidence registry are additionally removed by the
// campaign adapter's RedactAll boundary.
func sanitizeMilestoneSummary(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "-----BEGIN") || strings.Contains(s, "-----END") {
		return "[REDACTED]"
	}
	// Normalize whitespace/control characters first.
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, s)
	s = strings.Join(strings.Fields(s), " ")

	s = milestoneSeedPhrasePattern.ReplaceAllString(s, "[REDACTED]")
	s = milestoneRawHexLike.ReplaceAllStringFunc(s, func(match string) string {
		// Preserve non-secret boundary characters around the raw match.
		start := 0
		end := len(match)
		if start < end && !isMilestoneAlnum(match[start]) {
			start++
		}
		if end > start && !isMilestoneAlnum(match[end-1]) {
			end--
		}
		return match[:start] + "[REDACTED]" + match[end:]
	})
	s = milestoneFlagPattern.ReplaceAllString(s, "[REDACTED]")
	s = milestoneLongTokenPattern.ReplaceAllString(s, "[REDACTED]")
	s = strings.Join(strings.Fields(s), " ")
	return truncateMilestoneUTF8(s, milestoneMaxSummaryLen)
}

func isMilestoneAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func truncateMilestoneUTF8(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	b := []byte(s)[:max]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

// Emit validates ev against the persisted engagement/proof run, dedupes via
// the V3 campaign_triggers dedupe key and dispatches through Sink. A
// notification failure is returned to the caller but never mutates the proof
// run; callers (engine jobs) must not roll back proof state because of it.
func (m *MilestoneSink) Emit(ctx context.Context, ev TriggerEvent) error {
	if m == nil {
		return errors.New("impactproof: milestone sink is not configured")
	}
	if m.Store == nil {
		return errors.New("impactproof: milestone store is not configured")
	}
	if m.Sink == nil {
		return errors.New("impactproof: milestone destination is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	norm, err := ValidateTriggerEvent(ev)
	if err != nil {
		return err
	}
	if _, err := m.Store.GetEngagement(ctx, norm.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errors.New("impactproof: milestone engagement was not found")
		}
		return errors.New("impactproof: load milestone engagement failed")
	}
	proof, err := m.Store.GetCryptoProofRun(ctx, norm.ProofRunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errors.New("impactproof: milestone proof run was not found")
		}
		return errors.New("impactproof: load milestone proof run failed")
	}
	if proof.EngagementID != norm.EngagementID {
		return errors.New("impactproof: milestone proof run belongs to another engagement")
	}
	if string(proof.Chain) != norm.Chain || string(proof.Network) != norm.Network {
		return errors.New("impactproof: milestone chain/network does not match proof run")
	}
	dedupe := CryptoMilestoneDedupeKey(norm.ProofRunID, norm.Milestone)
	existing, err := m.Store.GetCampaignTriggerByDedupe(ctx, norm.EngagementID, dedupe)
	if err == nil && existing != nil {
		return nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return errors.New("impactproof: lookup milestone dedupe failed")
	}
	if err := m.Sink.EnqueueCryptoMilestone(ctx, norm); err != nil {
		return err
	}
	return nil
}
