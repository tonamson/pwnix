package impactproof_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

var (
	milestoneTestNow  = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	milestoneTestKey  = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	milestoneTestAddr = "0x4c0883a69102937d6231471b5dbb6204fe512961"
	milestoneSeed     = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	milestoneFlag     = "flag{raw_flag_sentinel_v5_task11}"
)

type milestoneFakeSender struct {
	mu    sync.Mutex
	calls int
	texts []string
	err   error
}

func (s *milestoneFakeSender) Send(_ context.Context, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.texts = append(s.texts, text)
	return s.err
}

func (s *milestoneFakeSender) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *milestoneFakeSender) Texts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.texts...)
}

func seedMilestoneProof(t *testing.T, st *store.Store, id, engagementID string, chain impactproof.Chain, network impactproof.Network) domain.CryptoProofRun {
	t.Helper()
	proof := domain.CryptoProofRun{
		ID: id, EngagementID: engagementID, Kind: domain.ProofLabSweep,
		Status: domain.ProofRequested, Chain: domain.Chain(chain), Network: domain.Network(network),
		SourceKind: domain.SourceConfig, SourceRef: "config/app.env",
		CreatedBy: "operator", CreatedAt: milestoneTestNow, UpdatedAt: milestoneTestNow,
	}
	require.NoError(t, st.CreateCryptoProofRun(context.Background(), proof))
	return proof
}

func newMilestoneEnv(t *testing.T) (*store.Store, *milestoneFakeSender, domain.Engagement) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "milestones.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	eng := domain.Engagement{
		ID: "eng-milestone-1", Name: "Milestone Campaign", Status: domain.EngagementDraft,
		CreatedAt: milestoneTestNow, UpdatedAt: milestoneTestNow,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	seedMilestoneProof(t, st, "proof-1", eng.ID, impactproof.ChainEVM, impactproof.NetworkLabLocal)
	return st, &milestoneFakeSender{}, eng
}

func TestWalletMilestonesDedupeAndRedactRawEvidence(t *testing.T) {
	ctx := context.Background()
	st, sender, eng := newMilestoneEnv(t)
	n := &campaign.NotifyService{Store: st, Redactor: vault.NewRedactor(), Sender: sender}
	sink := &campaign.CryptoTriggerSink{Notifier: n}
	m := &impactproof.MilestoneSink{Sink: sink, Store: st}
	ev := impactproof.TriggerEvent{
		EngagementID: eng.ID, ProofRunID: "proof-1", Phase: "lab",
		Milestone: "wallet_key_found", CaptureIDs: []string{"cap-1"},
		Hashes: []string{"sha256:" + strings.Repeat("a", 64)}, Chain: "evm", Network: "lab_local",
		MaskedSummary: "0x4c08…2318",
	}
	require.NoError(t, m.Emit(ctx, ev))
	require.NoError(t, m.Emit(ctx, ev))
	trigs, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, trigs, 1)
	require.NotContains(t, trigs[0].PayloadRedactedJSON, "4c0883a69102937d")
	require.Contains(t, trigs[0].PayloadRedactedJSON, "cap-1")
	require.Equal(t, "chain_milestone", string(trigs[0].Kind))
	require.Equal(t, "crypto:proof-1:wallet_key_found", trigs[0].DedupeKey)
	require.Equal(t, domain.TriggerPhaseLab, trigs[0].Phase)
	require.Equal(t, 1, sender.Calls())
	var payload map[string]any
	require.NoError(t, json.Unmarshal([]byte(trigs[0].PayloadRedactedJSON), &payload))
	require.Equal(t, "wallet_key_found", payload["milestone"])
	require.Equal(t, "proof-1", payload["proof_run_id"])
	require.Equal(t, "0x4c08…2318", payload["masked_preview"])
	require.Equal(t, "evm", payload["chain"])
	require.Equal(t, "lab_local", payload["network"])
}

func TestMilestoneValidationRejectsUnknownAndRawLooking(t *testing.T) {
	ctx := context.Background()
	st, sender, eng := newMilestoneEnv(t)
	// Second engagement/proof to test cross-engagement proof rejection.
	eng2 := domain.Engagement{
		ID: "eng-milestone-2", Name: "Other Campaign", Status: domain.EngagementDraft,
		CreatedAt: milestoneTestNow, UpdatedAt: milestoneTestNow,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng2))
	seedMilestoneProof(t, st, "proof-other", eng2.ID, impactproof.ChainEVM, impactproof.NetworkLabLocal)

	n := &campaign.NotifyService{Store: st, Redactor: vault.NewRedactor(), Sender: sender, Now: func() time.Time { return milestoneTestNow }}
	sink := &campaign.CryptoTriggerSink{Notifier: n}
	m := &impactproof.MilestoneSink{Sink: sink, Store: st, Now: func() time.Time { return milestoneTestNow }}
	base := impactproof.TriggerEvent{
		EngagementID: eng.ID, ProofRunID: "proof-1", Phase: "lab",
		Milestone: "wallet_key_found", CaptureIDs: []string{"cap-1"},
		Hashes: []string{"sha256:" + strings.Repeat("a", 64)}, Chain: "evm", Network: "lab_local",
		MaskedSummary: "0x4c08…2318",
	}
	require.NoError(t, m.Emit(ctx, base))
	countRows := func() int {
		trigs, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
		require.NoError(t, err)
		return len(trigs)
	}
	before := countRows()
	require.Equal(t, 1, before)

	cases := map[string]func(*impactproof.TriggerEvent){
		"unknown milestone":      func(e *impactproof.TriggerEvent) { e.Milestone = "wallet_teleported" },
		"empty milestone":        func(e *impactproof.TriggerEvent) { e.Milestone = "" },
		"invalid phase":          func(e *impactproof.TriggerEvent) { e.Phase = "staging" },
		"phase/network mismatch": func(e *impactproof.TriggerEvent) { e.Phase = "live" },
		"missing engagement":     func(e *impactproof.TriggerEvent) { e.EngagementID = "" },
		"unknown engagement":     func(e *impactproof.TriggerEvent) { e.EngagementID = "eng-missing" },
		"missing proof":          func(e *impactproof.TriggerEvent) { e.ProofRunID = "" },
		"unknown proof":          func(e *impactproof.TriggerEvent) { e.ProofRunID = "proof-missing" },
		"foreign proof":          func(e *impactproof.TriggerEvent) { e.EngagementID = eng2.ID },
		"invalid chain":          func(e *impactproof.TriggerEvent) { e.Chain = "dogecoin" },
		"chain mismatch proof":   func(e *impactproof.TriggerEvent) { e.Chain = "solana" },
		"network mismatch proof": func(e *impactproof.TriggerEvent) { e.Network = "mainnet" },
		"raw key capture id":     func(e *impactproof.TriggerEvent) { e.CaptureIDs = []string{milestoneTestKey} },
		"raw wallet capture id":  func(e *impactproof.TriggerEvent) { e.CaptureIDs = []string{milestoneTestAddr} },
		"raw key hash":           func(e *impactproof.TriggerEvent) { e.Hashes = []string{milestoneTestKey} },
		"invalid hash":           func(e *impactproof.TriggerEvent) { e.Hashes = []string{"not-a-hash"} },
	}
	for name, mutate := range cases {
		ev := base
		ev.Milestone = "wallet_balance_checked"
		mutate(&ev)
		err := m.Emit(ctx, ev)
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), milestoneTestKey, name)
		require.NotContains(t, err.Error(), milestoneTestAddr, name)
		require.Equal(t, before, countRows(), name)
	}
	// The only persisted trigger remains the valid base event.
	trigs, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, trigs, 1)
	require.Equal(t, "wallet_key_found", notifyPayloadMilestone(t, trigs[0].PayloadRedactedJSON))
}

func notifyPayloadMilestone(t *testing.T, raw string) string {
	t.Helper()
	var obj map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &obj))
	v, _ := obj["milestone"].(string)
	return v
}

func TestMilestoneSafePayloadAllowlist(t *testing.T) {
	ev := impactproof.TriggerEvent{
		EngagementID: "eng-1", ProofRunID: "proof-1", Phase: "lab",
		Milestone: "wallet_key_found", CaptureIDs: []string{"cap-1", "cap-1", "cap-2"},
		Hashes: []string{"sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)},
		Chain:  "evm", Network: "lab_local",
		MaskedSummary: "key=" + milestoneTestKey + " seed=" + milestoneSeed + " flag=" + milestoneFlag + " preview=0x4c08…2318 opaque-sentinel-alpha-bravo",
	}
	payload, err := impactproof.CryptoMilestonePayload(ev)
	require.NoError(t, err)
	keys := make([]string, 0, len(payload))
	for key := range payload {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	require.Equal(t, []string{
		"capture_ids", "chain", "hashes", "masked_preview", "milestone", "network", "proof_run_id",
	}, keys)
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	text := string(raw)
	require.NotContains(t, text, milestoneTestKey)
	require.NotContains(t, text, milestoneTestAddr)
	require.NotContains(t, text, milestoneSeed)
	require.NotContains(t, text, milestoneFlag)
	require.Contains(t, text, "cap-1")
	require.Contains(t, text, "cap-2")
	require.NotContains(t, text, "cap-1\",\"cap-1")
	preview, _ := payload["masked_preview"].(string)
	require.Contains(t, preview, "0x4c08…2318")
	require.NotContains(t, preview, milestoneTestKey)
	require.NotContains(t, preview, milestoneSeed)
	require.NotContains(t, preview, milestoneFlag)

	// Invalid milestones and raw-looking IDs/hashes fail closed with no raw
	// value echoed in the error.
	bad := ev
	bad.Milestone = "unknown_milestone"
	_, err = impactproof.CryptoMilestonePayload(bad)
	require.Error(t, err)
	bad = ev
	bad.CaptureIDs = []string{milestoneTestKey}
	_, err = impactproof.CryptoMilestonePayload(bad)
	require.Error(t, err)
	require.NotContains(t, err.Error(), milestoneTestKey)
	bad = ev
	bad.Hashes = []string{"sha256:nothex"}
	_, err = impactproof.CryptoMilestonePayload(bad)
	require.Error(t, err)
}

func TestMilestoneSinkRequiresConfiguredSinkAndStore(t *testing.T) {
	ctx := context.Background()
	st, sender, eng := newMilestoneEnv(t)
	ev := impactproof.TriggerEvent{
		EngagementID: eng.ID, ProofRunID: "proof-1", Phase: "lab",
		Milestone: "sweep_planned", Chain: "evm", Network: "lab_local",
	}
	var nilSink *impactproof.MilestoneSink
	require.Error(t, nilSink.Emit(ctx, ev))
	require.Error(t, (&impactproof.MilestoneSink{Store: st}).Emit(ctx, ev))
	require.Error(t, (&impactproof.MilestoneSink{Sink: &campaign.CryptoTriggerSink{Notifier: &campaign.NotifyService{Store: st, Redactor: vault.NewRedactor(), Sender: sender}}}).Emit(ctx, ev))
	trigs, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, trigs)
}
