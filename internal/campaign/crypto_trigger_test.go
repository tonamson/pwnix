package campaign

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	triggerTestRawKey    = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
	triggerTestWallet    = "0x4c0883a69102937d6231471b5dbb6204fe512961"
	triggerTestSeed      = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	triggerTestFlag      = "flag{raw_flag_sentinel_v5_task11}"
	triggerTestOpaque    = "opaque-sentinel-alpha-bravo"
	triggerTestHash      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	triggerTestMilestone = "wallet_key_found"
)

var _ impactproof.TriggerSink = (*CryptoTriggerSink)(nil)

func newCryptoTriggerEnv(t *testing.T) (*store.Store, *vault.Redactor, domain.Engagement) {
	t.Helper()
	st, red := newNotifyTestEnv(t)
	eng := seedNotifyEngagement(t, st)
	return st, red, eng
}

func TestMilestoneNoRawInTelegram(t *testing.T) {
	ctx := context.Background()
	st, red, eng := newCryptoTriggerEnv(t)
	proof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)

	// Register target values in the V5 evidence registry (not in the operator
	// redactor) so the CryptoTriggerSink RedactAll boundary is exercised.
	reg := evidence.NewRegistry(st, red)
	reg.Now = func() time.Time { return coverageTestNow }
	for i, raw := range []string{triggerTestRawKey, triggerTestSeed, triggerTestFlag, triggerTestOpaque} {
		require.NoError(t, reg.AddForEngagement(
			eng.ID, "cap-raw-"+string(rune('a'+i)), domain.SecretClassTargetEvidence,
			[]byte(raw), []string{domain.EvidenceScopeVerifier},
		))
	}

	sender := &notifyFakeSender{}
	n := &NotifyService{
		Store: st, Redactor: red, Sender: sender,
		Now: func() time.Time { return coverageTestNow },
	}
	sink := &CryptoTriggerSink{Notifier: n, Registry: reg}
	m := &impactproof.MilestoneSink{Sink: sink, Store: st}

	ev := impactproof.TriggerEvent{
		EngagementID: eng.ID, ProofRunID: proof.ID, Phase: "lab",
		Milestone: triggerTestMilestone, CaptureIDs: []string{"cap-1"},
		Hashes: []string{triggerTestHash}, Chain: "evm", Network: "lab_local",
		MaskedSummary: "key=" + triggerTestRawKey + " wallet=" + triggerTestWallet +
			" seed=" + triggerTestSeed + " flag=" + triggerTestFlag +
			" opaque=" + triggerTestOpaque + " preview=0x4c08…2318",
	}
	require.NoError(t, m.Emit(ctx, ev))
	require.Equal(t, 1, sender.Calls())
	msg := sender.Texts()[0]
	require.Contains(t, msg, "kind: chain_milestone")
	require.Contains(t, msg, "milestone: wallet_key_found")

	trigs, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, trigs, 1)
	payload := trigs[0].PayloadRedactedJSON
	require.Contains(t, payload, "cap-1")
	require.Contains(t, payload, "wallet_key_found")
	require.Contains(t, payload, "[REDACTED]")

	for _, secret := range []string{triggerTestRawKey, triggerTestWallet, triggerTestSeed, triggerTestFlag, triggerTestOpaque} {
		require.NotContains(t, msg, secret)
		require.NotContains(t, payload, secret)
		require.NotContains(t, trigs[0].NotifyError, secret)
	}
	require.NotContains(t, msg, "4c0883a69102937d")
	require.NotContains(t, payload, "4c0883a69102937d")

	// No raw target sentinel may exist anywhere in SQLite/events/WAL.
	for _, secret := range []string{triggerTestRawKey, triggerTestSeed, triggerTestFlag} {
		assertNotifyNoSecretInDB(t, st, secret)
	}
}

func TestMilestoneAllPhases(t *testing.T) {
	ctx := context.Background()
	st, red, eng := newCryptoTriggerEnv(t)
	labProof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	liveProof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkMainnet, domain.ProofRequested)
	testnetProof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkTestnet, domain.ProofRequested)

	sender := &notifyFakeSender{}
	n := &NotifyService{
		Store: st, Redactor: red, Sender: sender,
		Now: func() time.Time { return coverageTestNow },
	}
	m := &impactproof.MilestoneSink{Sink: &CryptoTriggerSink{Notifier: n}, Store: st}

	labEv := impactproof.TriggerEvent{
		EngagementID: eng.ID, ProofRunID: labProof.ID, Phase: "lab",
		Milestone: "wallet_key_found", CaptureIDs: []string{"cap-lab"},
		Hashes: []string{triggerTestHash}, Chain: "evm", Network: "lab_local",
		MaskedSummary: "0x4c08…2318",
	}
	liveEv := impactproof.TriggerEvent{
		EngagementID: eng.ID, ProofRunID: liveProof.ID, Phase: "live",
		Milestone: "wallet_balance_checked", CaptureIDs: []string{"cap-live"},
		Hashes: []string{triggerTestHash}, Chain: "evm", Network: "mainnet",
		MaskedSummary: "wallet balance checked",
	}
	testnetEv := impactproof.TriggerEvent{
		EngagementID: eng.ID, ProofRunID: testnetProof.ID, Phase: "live",
		Milestone: "sweep_planned", Chain: "evm", Network: "testnet",
		MaskedSummary: "sweep planned",
	}
	require.NoError(t, m.Emit(ctx, labEv))
	require.NoError(t, m.Emit(ctx, liveEv))
	require.NoError(t, m.Emit(ctx, testnetEv))

	trigs, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, trigs, 3)
	phases := map[domain.TriggerPhase]int{}
	for _, trig := range trigs {
		phases[trig.Phase]++
		require.Equal(t, domain.TriggerChainMilestone, trig.Kind)
	}
	require.Equal(t, 1, phases[domain.TriggerPhaseLab])
	require.Equal(t, 2, phases[domain.TriggerPhaseLive])
	require.Equal(t, 3, sender.Calls())
	require.Contains(t, sender.Texts()[0], "phase: lab")
	joined := strings.Join(sender.Texts(), "\n")
	require.Contains(t, joined, "phase: live")
	require.Contains(t, joined, "milestone: wallet_balance_checked")
	require.Contains(t, joined, "milestone: sweep_planned")

	// Phase/network mismatch fails closed and creates no trigger.
	bad := labEv
	bad.Milestone = "sweep_skipped"
	bad.Phase = "live"
	require.Error(t, m.Emit(ctx, bad))
	trigs, err = st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, trigs, 3)
}

func TestMilestoneNotificationFailureDoesNotRollbackProof(t *testing.T) {
	ctx := context.Background()
	st, red, eng := newCryptoTriggerEnv(t)
	proof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofVerified)
	before, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)

	sender := &notifyFakeSender{err: errors.New("telegram delivery failed")}
	n := &NotifyService{
		Store: st, Redactor: red, Sender: sender,
		Now: func() time.Time { return coverageTestNow },
	}
	m := &impactproof.MilestoneSink{Sink: &CryptoTriggerSink{Notifier: n}, Store: st}
	ev := impactproof.TriggerEvent{
		EngagementID: eng.ID, ProofRunID: proof.ID, Phase: "lab",
		Milestone: "sweep_confirmed", CaptureIDs: []string{"cap-confirm"},
		Hashes: []string{triggerTestHash}, Chain: "evm", Network: "lab_local",
		MaskedSummary: "sweep confirmed",
	}
	require.NoError(t, m.Emit(ctx, ev))

	trigs, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, trigs, 1)
	require.True(t, trigs[0].NotifiedAt.IsZero())
	require.Contains(t, trigs[0].NotifyError, "attempt 1/3:")
	require.NotContains(t, trigs[0].NotifyError, triggerTestRawKey)
	require.NotContains(t, trigs[0].NotifyError, triggerTestSeed)
	require.NotContains(t, trigs[0].NotifyError, triggerTestFlag)
	require.Equal(t, 1, sender.Calls())

	after, err := st.GetCryptoProofRun(ctx, proof.ID)
	require.NoError(t, err)
	require.Equal(t, domain.ProofVerified, after.Status)
	require.Equal(t, before.Status, after.Status)
	require.True(t, before.UpdatedAt.Equal(after.UpdatedAt))
	require.Equal(t, before.IntentHash, after.IntentHash)
	require.Equal(t, before.PlanHash, after.PlanHash)
	require.Equal(t, before.VerifierStatus, after.VerifierStatus)
}

func TestMilestoneDedupeAcrossRetries(t *testing.T) {
	ctx := context.Background()
	st, red, eng := newCryptoTriggerEnv(t)
	proof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	sender := &notifyFakeSender{err: errors.New("temporary outage")}
	n := &NotifyService{
		Store: st, Redactor: red, Sender: sender,
		Now: func() time.Time { return coverageTestNow },
	}
	m := &impactproof.MilestoneSink{Sink: &CryptoTriggerSink{Notifier: n}, Store: st}
	ev := impactproof.TriggerEvent{
		EngagementID: eng.ID, ProofRunID: proof.ID, Phase: "lab",
		Milestone: "wallet_balance_checked", CaptureIDs: []string{"cap-1"},
		Hashes: []string{triggerTestHash}, Chain: "evm", Network: "lab_local",
		MaskedSummary: "wallet balance checked",
	}
	require.NoError(t, m.Emit(ctx, ev))
	require.Equal(t, 1, sender.Calls())
	// Duplicate emit before retry is deduped and does not call the sender.
	require.NoError(t, m.Emit(ctx, ev))
	require.Equal(t, 1, sender.Calls())
	trigs, err := st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, trigs, 1)
	require.Contains(t, trigs[0].NotifyError, "attempt 1/3:")

	// Retry succeeds via DispatchPending; the trigger row is reused.
	sender.SetErr(nil)
	delivered, err := n.DispatchPending(ctx, 10)
	require.NoError(t, err)
	require.Equal(t, 1, delivered)
	require.Equal(t, 2, sender.Calls())
	trigs, err = st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, trigs, 1)
	require.False(t, trigs[0].NotifiedAt.IsZero())
	require.Empty(t, trigs[0].NotifyError)

	// Duplicate emit after notification is still deduped.
	require.NoError(t, m.Emit(ctx, ev))
	require.Equal(t, 2, sender.Calls())
	require.Len(t, trigs, 1)

	// A different milestone on the same proof is a distinct dedupe key.
	next := ev
	next.Milestone = "wallet_key_found"
	next.MaskedSummary = "key found"
	require.NoError(t, m.Emit(ctx, next))
	require.Equal(t, 3, sender.Calls())
	trigs, err = st.ListCampaignTriggersByEngagement(ctx, eng.ID)
	require.NoError(t, err)
	require.Len(t, trigs, 2)
}

func TestMilestoneNoNewNotifierTable(t *testing.T) {
	ctx := context.Background()
	st, red, eng := newCryptoTriggerEnv(t)
	proof := seedCryptoProofRun(t, st, eng.ID, impactproof.NetworkLabLocal, domain.ProofRequested)
	sender := &notifyFakeSender{}
	n := &NotifyService{Store: st, Redactor: red, Sender: sender, Now: func() time.Time { return coverageTestNow }}
	m := &impactproof.MilestoneSink{Sink: &CryptoTriggerSink{Notifier: n}, Store: st}
	require.NoError(t, m.Emit(ctx, impactproof.TriggerEvent{
		EngagementID: eng.ID, ProofRunID: proof.ID, Phase: "lab",
		Milestone: "wallet_key_found", CaptureIDs: []string{"cap-1"},
		Hashes: []string{triggerTestHash}, Chain: "evm", Network: "lab_local",
		MaskedSummary: "0x4c08…2318",
	}))

	rows, err := st.DB().Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	require.NoError(t, err)
	defer rows.Close()
	var triggerTables, notifierTables []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		lower := strings.ToLower(name)
		if strings.Contains(lower, "trigger") {
			triggerTables = append(triggerTables, name)
		}
		if strings.Contains(lower, "notif") {
			notifierTables = append(notifierTables, name)
		}
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{"campaign_triggers"}, triggerTables)
	// V2 U8 Task 1 adds the encrypted channel config and delivery ledger
	// tables; no other notifier tables may be introduced by the trigger path.
	require.Equal(t, []string{"notification_channels", "notification_deliveries", "partner_notifications"}, notifierTables)

	// Migration table names likewise add no notifier/trigger table beyond V3
	// campaign_triggers and the explicit V2 U8 notification tables.
	files, err := filepath.Glob("../store/migrations/*.sql")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(strings.ToLower(strings.TrimSpace(line)))
			tableName := ""
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] != "create" || fields[i+1] != "table" {
					continue
				}
				j := i + 2
				if j+2 < len(fields) && fields[j] == "if" && fields[j+1] == "not" && fields[j+2] == "exists" {
					j += 3
				}
				if j < len(fields) {
					tableName = strings.Trim(fields[j], "(\"`;")
				}
				break
			}
			if tableName == "" {
				continue
			}
			if strings.Contains(tableName, "notif") &&
				tableName != "notification_channels" &&
				tableName != "notification_deliveries" &&
				tableName != "partner_notifications" {
				t.Fatalf("%s creates unexpected notification table: %s", filepath.Base(file), strings.TrimSpace(line))
			}
			if strings.Contains(tableName, "trigger") && tableName != "campaign_triggers" {
				t.Fatalf("%s creates unexpected trigger table: %s", filepath.Base(file), strings.TrimSpace(line))
			}
		}
	}
}
