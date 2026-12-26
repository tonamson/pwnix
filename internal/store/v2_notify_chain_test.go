package store

import (
	"context"
	"encoding/json"
	"io/fs"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func u8MigrationNumber(t *testing.T) int {
	t.Helper()
	matches, err := fs.Glob(migrationsFS, "migrations/*_v2_notifications_chains.sql")
	require.NoError(t, err)
	require.Len(t, matches, 1, "expected exactly one *_v2_notifications_chains.sql migration")
	base := path.Base(matches[0])
	prefix := strings.SplitN(base, "_", 2)[0]
	n, err := strconv.Atoi(prefix)
	require.NoError(t, err)
	require.Greater(t, n, 1)
	return n
}

func TestNotificationChannelDeliveryDedupeAndChainSteps(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)

	f1 := storeFinding("f-1", engID, "run-u8", domain.FindingStatusCandidate)
	f1.CreatedAt, f1.UpdatedAt = now, now
	require.NoError(t, st.CreateFinding(ctx, f1))
	f2 := storeFinding("f-2", engID, "run-u8", domain.FindingStatusVerified)
	f2.CreatedAt, f2.UpdatedAt = now, now
	require.NoError(t, st.CreateFinding(ctx, f2))

	// Channel encrypted blob round-trip, defaults, deterministic list ordering
	// and masked view.
	blob := []byte{0xde, 0xad, 0xbe, 0xef, 0x01}
	ch := domain.NotificationChannel{
		ID: "ch-1", Name: "Ops Telegram", Kind: domain.NotificationChannelKindTelegram,
		BotTokenEncrypted: blob, ChatIDsJSON: `["111","222"]`, Enabled: true,
		MinSeverity: domain.SeverityMedium, NotifyOnJSON: domain.DefaultNotifyOnJSON,
		EngagementFilterJSON: `["` + engID + `"]`, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateNotificationChannel(ctx, ch))
	got, err := st.GetNotificationChannel(ctx, "ch-1")
	require.NoError(t, err)
	require.Equal(t, ch.ID, got.ID)
	require.Equal(t, ch.Name, got.Name)
	require.Equal(t, ch.Kind, got.Kind)
	require.Equal(t, blob, got.BotTokenEncrypted)
	require.Equal(t, ch.ChatIDsJSON, got.ChatIDsJSON)
	require.True(t, got.Enabled)
	require.Equal(t, domain.SeverityMedium, got.MinSeverity)
	require.Equal(t, domain.DefaultNotifyOnJSON, got.NotifyOnJSON)
	require.Equal(t, ch.EngagementFilterJSON, got.EngagementFilterJSON)
	require.Equal(t, now, got.CreatedAt)
	require.Equal(t, now, got.UpdatedAt)

	masked := domain.MaskNotificationChannel(*got)
	require.True(t, masked.TokenSet)
	require.Equal(t, "****", masked.TokenMasked)
	require.Equal(t, got.ID, masked.ID)
	require.Equal(t, got.Name, masked.Name)
	require.Equal(t, got.Kind, masked.Kind)
	require.Equal(t, got.ChatIDsJSON, masked.ChatIDsJSON)
	require.True(t, masked.Enabled)
	require.Equal(t, got.MinSeverity, masked.MinSeverity)
	require.Equal(t, got.NotifyOnJSON, masked.NotifyOnJSON)
	require.Equal(t, got.EngagementFilterJSON, masked.EngagementFilterJSON)
	require.Equal(t, got.UpdatedAt, masked.UpdatedAt)
	rawMasked, err := json.Marshal(masked)
	require.NoError(t, err)
	require.NotContains(t, string(rawMasked), "bot_token_encrypted")

	// Missing optional defaults normalize on create.
	def := domain.NotificationChannel{ID: "ch-def", Name: "Defaults", BotTokenEncrypted: []byte{1, 2, 3}, Enabled: true}
	require.NoError(t, st.CreateNotificationChannel(ctx, def))
	gotDef, err := st.GetNotificationChannel(ctx, "ch-def")
	require.NoError(t, err)
	require.Equal(t, domain.NotificationChannelKindTelegram, gotDef.Kind)
	require.Equal(t, "[]", gotDef.ChatIDsJSON)
	require.Equal(t, domain.SeverityLow, gotDef.MinSeverity)
	require.Equal(t, domain.DefaultNotifyOnJSON, gotDef.NotifyOnJSON)
	require.Equal(t, "[]", gotDef.EngagementFilterJSON)
	require.Equal(t, now, gotDef.CreatedAt)
	require.Equal(t, now, gotDef.UpdatedAt)

	list, err := st.ListNotificationChannels(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, []string{"ch-1", "ch-def"}, []string{list[0].ID, list[1].ID})

	// Update channel fields (encrypted token replacement, disable, severity).
	updated := *got
	updated.Name = "Ops Telegram Renamed"
	updated.BotTokenEncrypted = []byte{9, 8, 7}
	updated.ChatIDsJSON = `["333"]`
	updated.Enabled = false
	updated.MinSeverity = domain.SeverityInfo
	updated.UpdatedAt = now.Add(time.Minute)
	require.NoError(t, st.UpdateNotificationChannel(ctx, updated))
	got, err = st.GetNotificationChannel(ctx, "ch-1")
	require.NoError(t, err)
	require.Equal(t, updated.Name, got.Name)
	require.Equal(t, []byte{9, 8, 7}, got.BotTokenEncrypted)
	require.Equal(t, `["333"]`, got.ChatIDsJSON)
	require.False(t, got.Enabled)
	require.Equal(t, domain.SeverityInfo, got.MinSeverity)
	require.Equal(t, now, got.CreatedAt)
	require.Equal(t, now.Add(time.Minute), got.UpdatedAt)

	// Delivery dedupe via InsertNotificationDeliveryIfNew.
	d := domain.NotificationDelivery{
		ID: "del-1", ChannelID: "ch-1", DedupeKey: "f1:new_finding",
		EventKind: domain.NotificationEventNewFinding, FindingID: "f-1", RunID: "run-u8",
		ChatID: "111", Status: domain.NotificationDeliveryStatusQueued,
	}
	created, err := st.InsertNotificationDeliveryIfNew(ctx, d)
	require.NoError(t, err)
	require.True(t, created)

	dup := d
	dup.ID = "del-dup"
	created, err = st.InsertNotificationDeliveryIfNew(ctx, dup)
	require.NoError(t, err)
	require.False(t, created, "duplicate (channel_id,dedupe_key) must not insert")

	// CreateNotificationDelivery returns conflict for duplicate dedupe key and
	// duplicate primary key.
	require.ErrorIs(t, st.CreateNotificationDelivery(ctx, dup), ErrConflict)
	dupPK := d
	dupPK.DedupeKey = "other:key"
	require.ErrorIs(t, st.CreateNotificationDelivery(ctx, dupPK), ErrConflict)

	byDedupe, err := st.ListNotificationDeliveriesByDedupe(ctx, "ch-1", "f1:new_finding")
	require.NoError(t, err)
	require.Len(t, byDedupe, 1)
	gotD := byDedupe[0]
	require.Equal(t, "del-1", gotD.ID)
	require.Equal(t, domain.NotificationDeliveryStatusQueued, gotD.Status)
	require.Equal(t, 0, gotD.Attempts)
	require.Equal(t, "", gotD.LastError)
	require.Equal(t, "", gotD.MessageSHA256)
	require.True(t, gotD.SentAt.IsZero())
	require.Equal(t, now, gotD.CreatedAt)
	require.Equal(t, now, gotD.UpdatedAt)

	// Failure status transitions and retry accounting.
	gotD.Status = domain.NotificationDeliveryStatusRetrying
	gotD.Attempts = 1
	gotD.LastError = "telegram timeout"
	gotD.MessageSHA256 = strings.Repeat("a", 64)
	gotD.UpdatedAt = now.Add(2 * time.Minute)
	require.NoError(t, st.UpdateNotificationDelivery(ctx, gotD))
	byDedupe, err = st.ListNotificationDeliveriesByDedupe(ctx, "ch-1", "f1:new_finding")
	require.NoError(t, err)
	require.Len(t, byDedupe, 1)
	require.Equal(t, domain.NotificationDeliveryStatusRetrying, byDedupe[0].Status)
	require.Equal(t, 1, byDedupe[0].Attempts)
	require.Equal(t, "telegram timeout", byDedupe[0].LastError)
	require.Equal(t, strings.Repeat("a", 64), byDedupe[0].MessageSHA256)

	gotD = byDedupe[0]
	gotD.Status = domain.NotificationDeliveryStatusFailed
	gotD.Attempts = 3
	gotD.LastError = "telegram 500"
	gotD.UpdatedAt = now.Add(3 * time.Minute)
	require.NoError(t, st.UpdateNotificationDelivery(ctx, gotD))
	gotD.Status = domain.NotificationDeliveryStatusSent
	gotD.Attempts = 4
	gotD.LastError = ""
	gotD.SentAt = now.Add(4 * time.Minute)
	gotD.UpdatedAt = now.Add(4 * time.Minute)
	require.NoError(t, st.UpdateNotificationDelivery(ctx, gotD))
	byDedupe, err = st.ListNotificationDeliveriesByDedupe(ctx, "ch-1", "f1:new_finding")
	require.NoError(t, err)
	require.Len(t, byDedupe, 1)
	require.Equal(t, domain.NotificationDeliveryStatusSent, byDedupe[0].Status)
	require.Equal(t, 4, byDedupe[0].Attempts)
	require.Equal(t, "", byDedupe[0].LastError)
	require.Equal(t, now.Add(4*time.Minute), byDedupe[0].SentAt)
	require.Equal(t, now.Add(4*time.Minute), byDedupe[0].UpdatedAt)

	// Second delivery for ordering/limit checks.
	d3 := domain.NotificationDelivery{
		ID: "del-2", ChannelID: "ch-1", DedupeKey: "f2:finding_verified",
		EventKind: domain.NotificationEventFindingVerified, FindingID: "f-2", RunID: "run-u8",
		ChatID: "222", Status: domain.NotificationDeliveryStatusQueued,
		CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(time.Minute),
	}
	require.NoError(t, st.CreateNotificationDelivery(ctx, d3))
	deliveries, err := st.ListNotificationDeliveries(ctx, "ch-1", 10)
	require.NoError(t, err)
	require.Len(t, deliveries, 2)
	require.Equal(t, []string{"del-2", "del-1"}, []string{deliveries[0].ID, deliveries[1].ID})
	limited, err := st.ListNotificationDeliveries(ctx, "ch-1", 1)
	require.NoError(t, err)
	require.Len(t, limited, 1)
	require.Equal(t, "del-2", limited[0].ID)
	zeroLimit, err := st.ListNotificationDeliveries(ctx, "ch-1", 0)
	require.NoError(t, err)
	require.Len(t, zeroLimit, 2)
	missingDeliveries, err := st.ListNotificationDeliveries(ctx, "missing-channel", 10)
	require.NoError(t, err)
	require.NotNil(t, missingDeliveries)
	require.Empty(t, missingDeliveries)

	// Chain candidate + ordered steps; deterministic Get/List by run and
	// engagement; duplicate step sequence conflicts.
	chain := domain.FindingChain{
		ID: "chain-1", EngagementID: engID, RunID: "run-u8",
		Title: "Open redirect to account takeover", Status: domain.FindingChainStatusCandidate,
		ChainSeverity: domain.SeverityMedium, ProposedSeverity: domain.SeverityCritical,
		Summary: "Low and medium compose to critical impact", PrerequisitesJSON: `["victim session"]`,
		StepsJSON: `[]`, Impact: "Account takeover", Remediation: "Fix redirect allowlist",
		VerificationRecordJSON: "{}", ProvenanceAgent: "analyst", ProvenanceNode: "node-1",
	}
	require.NoError(t, st.CreateFindingChain(ctx, chain))
	gotChain, err := st.GetFindingChain(ctx, "chain-1")
	require.NoError(t, err)
	require.Equal(t, chain.ID, gotChain.ID)
	require.Equal(t, engID, gotChain.EngagementID)
	require.Equal(t, "run-u8", gotChain.RunID)
	require.Equal(t, chain.Title, gotChain.Title)
	require.Equal(t, domain.FindingChainStatusCandidate, gotChain.Status)
	require.Equal(t, domain.SeverityMedium, gotChain.ChainSeverity)
	require.Equal(t, domain.SeverityCritical, gotChain.ProposedSeverity)
	require.Equal(t, chain.Summary, gotChain.Summary)
	require.Equal(t, `["victim session"]`, gotChain.PrerequisitesJSON)
	require.Equal(t, "[]", gotChain.StepsJSON)
	require.Equal(t, chain.Impact, gotChain.Impact)
	require.Equal(t, chain.Remediation, gotChain.Remediation)
	require.Equal(t, "{}", gotChain.VerificationRecordJSON)
	require.Equal(t, "", gotChain.VerificationArtifactID)
	require.Equal(t, "", gotChain.ApprovalID)
	require.Equal(t, "analyst", gotChain.ProvenanceAgent)
	require.Equal(t, "node-1", gotChain.ProvenanceNode)
	require.Equal(t, now, gotChain.CreatedAt)
	require.Equal(t, now, gotChain.UpdatedAt)

	// Defaults normalize on chain create.
	defaultChain := domain.FindingChain{ID: "chain-def", EngagementID: engID, Title: "Defaulted chain"}
	require.NoError(t, st.CreateFindingChain(ctx, defaultChain))
	gotDefaultChain, err := st.GetFindingChain(ctx, "chain-def")
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, gotDefaultChain.Status)
	require.Equal(t, domain.SeverityLow, gotDefaultChain.ChainSeverity)
	require.Equal(t, domain.Severity(""), gotDefaultChain.ProposedSeverity)
	require.Equal(t, "[]", gotDefaultChain.PrerequisitesJSON)
	require.Equal(t, "[]", gotDefaultChain.StepsJSON)
	require.Equal(t, "{}", gotDefaultChain.VerificationRecordJSON)
	require.Equal(t, now, gotDefaultChain.CreatedAt)
	require.Equal(t, now, gotDefaultChain.UpdatedAt)

	step1 := domain.FindingChainStep{
		ID: "step-1", ChainID: "chain-1", Seq: 1, FindingID: "f-1",
		StepRole: "prerequisite", Description: "Open redirect", EvidenceRefJSON: `["ev-1"]`,
	}
	step2 := domain.FindingChainStep{
		ID: "step-2", ChainID: "chain-1", Seq: 2, FindingID: "f-2",
		StepRole: "impact", Description: "Session theft",
	}
	require.NoError(t, st.AddFindingChainStep(ctx, step1))
	require.NoError(t, st.AddFindingChainStep(ctx, step2))
	steps, err := st.ListFindingChainSteps(ctx, "chain-1")
	require.NoError(t, err)
	require.Len(t, steps, 2)
	require.Equal(t, []int{1, 2}, []int{steps[0].Seq, steps[1].Seq})
	require.Equal(t, []string{"step-1", "step-2"}, []string{steps[0].ID, steps[1].ID})
	require.Equal(t, `["ev-1"]`, steps[0].EvidenceRefJSON)
	require.Equal(t, "[]", steps[1].EvidenceRefJSON)

	dupSeq := step1
	dupSeq.ID = "step-dup"
	require.ErrorIs(t, st.AddFindingChainStep(ctx, dupSeq), ErrConflict)

	// ListFindingsByIDs returns deduped canonical findings and ignores unknown IDs.
	byIDs, err := st.ListFindingsByIDs(ctx, []string{"f-2", "f-1", "missing", "f-2"})
	require.NoError(t, err)
	require.Len(t, byIDs, 2)
	require.Equal(t, []string{"f-1", "f-2"}, []string{byIDs[0].ID, byIDs[1].ID})
	emptyIDs, err := st.ListFindingsByIDs(ctx, nil)
	require.NoError(t, err)
	require.NotNil(t, emptyIDs)
	require.Empty(t, emptyIDs)

	byRun, err := st.ListFindingChainsByRun(ctx, "run-u8")
	require.NoError(t, err)
	require.Len(t, byRun, 1)
	require.Equal(t, "chain-1", byRun[0].ID)
	byEng, err := st.ListFindingChainsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, byEng, 2)
	require.Equal(t, []string{"chain-1", "chain-def"}, []string{byEng[0].ID, byEng[1].ID})
	otherChains, err := st.ListFindingChainsByEngagement(ctx, otherEng)
	require.NoError(t, err)
	require.NotNil(t, otherChains)
	require.Empty(t, otherChains)

	// Update chain to verified/critical with verification artifact, approval and
	// record; other fields are preserved.
	verified := *gotChain
	verified.Status = domain.FindingChainStatusVerified
	verified.ChainSeverity = domain.SeverityCritical
	verified.VerificationArtifactID = "art-chain-1"
	verified.ApprovalID = "appr-1"
	verified.VerificationRecordJSON = `{"approval_id":"appr-1","demonstrated_severity":"critical"}`
	verified.UpdatedAt = now.Add(5 * time.Minute)
	require.NoError(t, st.UpdateFindingChainStatus(ctx, verified))
	gotVerified, err := st.GetFindingChain(ctx, "chain-1")
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, gotVerified.Status)
	require.Equal(t, domain.SeverityCritical, gotVerified.ChainSeverity)
	require.Equal(t, "art-chain-1", gotVerified.VerificationArtifactID)
	require.Equal(t, "appr-1", gotVerified.ApprovalID)
	require.Equal(t, verified.VerificationRecordJSON, gotVerified.VerificationRecordJSON)
	require.Equal(t, chain.Title, gotVerified.Title)
	require.Equal(t, chain.Summary, gotVerified.Summary)
	require.Equal(t, chain.ProposedSeverity, gotVerified.ProposedSeverity)
	require.Equal(t, now, gotVerified.CreatedAt)
	require.Equal(t, now.Add(5*time.Minute), gotVerified.UpdatedAt)

	// Verified is terminal and cannot be downgraded or rejected.
	rejectVerified := *gotVerified
	rejectVerified.Status = domain.FindingChainStatusRejected
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, rejectVerified), ErrConflict)
	downgradeVerified := *gotVerified
	downgradeVerified.ChainSeverity = domain.SeverityHigh
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, downgradeVerified), ErrConflict)
	toCandidate := *gotVerified
	toCandidate.Status = domain.FindingChainStatusCandidate
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, toCandidate), ErrConflict)
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, domain.FindingChain{ID: "missing", Status: domain.FindingChainStatusRejected}), ErrNotFound)

	// Rejected is terminal as well.
	rejectCandidate := *gotDefaultChain
	rejectCandidate.Status = domain.FindingChainStatusRejected
	require.NoError(t, st.UpdateFindingChainStatus(ctx, rejectCandidate))
	reopen := *gotDefaultChain
	reopen.Status = domain.FindingChainStatusCandidate
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, reopen), ErrConflict)

	// FK cascade: deleting a channel removes its deliveries.
	require.NoError(t, st.DeleteNotificationChannel(ctx, "ch-1"))
	byDedupe, err = st.ListNotificationDeliveriesByDedupe(ctx, "ch-1", "f1:new_finding")
	require.NoError(t, err)
	require.Empty(t, byDedupe)
	deliveries, err = st.ListNotificationDeliveries(ctx, "ch-1", 10)
	require.NoError(t, err)
	require.Empty(t, deliveries)
	require.Error(t, st.CreateNotificationDelivery(ctx, domain.NotificationDelivery{
		ID: "del-orphan", ChannelID: "ch-1", DedupeKey: "orphan", EventKind: domain.NotificationEventNewFinding,
		ChatID: "111", Status: domain.NotificationDeliveryStatusQueued,
	}))

	// FK cascade: deleting the engagement removes chains and chain steps; other
	// engagement data stays intact.
	require.NoError(t, st.DeleteEngagement(ctx, engID))
	_, err = st.GetFindingChain(ctx, "chain-1")
	require.ErrorIs(t, err, ErrNotFound)
	steps, err = st.ListFindingChainSteps(ctx, "chain-1")
	require.NoError(t, err)
	require.Empty(t, steps)
	_, err = st.GetFinding(ctx, "f-1")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = st.GetFindingChain(ctx, "chain-def")
	require.ErrorIs(t, err, ErrNotFound)

	// Deleting ch-def removes it; missing delete maps to ErrNotFound.
	require.NoError(t, st.DeleteNotificationChannel(ctx, "ch-def"))
	_, err = st.GetNotificationChannel(ctx, "ch-def")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteNotificationChannel(ctx, "ch-def"), ErrNotFound)
}

func TestNotifyValidationErrorsAndNoTokenLeakage(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	engID := seedV2Engagement(t, st)
	now := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }

	// A token sentinel placed in the encrypted blob and error text must never
	// appear in returned errors or masked JSON.
	sentinel := "123456:SUPERSECRETtoken"
	secretBlob := []byte(sentinel)
	validChannel := domain.NotificationChannel{
		ID: "ch-valid", Name: "Valid", Kind: domain.NotificationChannelKindTelegram,
		BotTokenEncrypted: secretBlob, Enabled: true,
	}
	require.NoError(t, st.CreateNotificationChannel(ctx, validChannel))
	require.ErrorIs(t, st.CreateNotificationChannel(ctx, validChannel), ErrConflict)

	badChannels := map[string]domain.NotificationChannel{
		"missing id":        {Name: "x", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: secretBlob},
		"missing name":      {ID: "bad-name", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: secretBlob},
		"bad kind":          {ID: "bad-kind", Name: "x", Kind: "slack", BotTokenEncrypted: secretBlob},
		"missing token":     {ID: "bad-token", Name: "x", Kind: domain.NotificationChannelKindTelegram},
		"bad chat json":     {ID: "bad-chat", Name: "x", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: secretBlob, ChatIDsJSON: `{"chat":"1"}`},
		"invalid chat json": {ID: "bad-chat2", Name: "x", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: secretBlob, ChatIDsJSON: `[`},
		"bad severity":      {ID: "bad-sev", Name: "x", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: secretBlob, MinSeverity: "urgent"},
		"bad notify json":   {ID: "bad-notify", Name: "x", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: secretBlob, NotifyOnJSON: `"new_finding"`},
		"bad filter json":   {ID: "bad-filter", Name: "x", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: secretBlob, EngagementFilterJSON: `{}`},
		"control char":      {ID: "bad-ctrl", Name: "bad\x00name", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: secretBlob},
	}
	for name, bad := range badChannels {
		err := st.CreateNotificationChannel(ctx, bad)
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), sentinel, name)
		require.NotContains(t, err.Error(), "SUPERSECRET", name)
	}

	// Update/delete missing rows and invalid update fields.
	require.ErrorIs(t, st.UpdateNotificationChannel(ctx, domain.NotificationChannel{
		ID: "missing", Name: "x", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: secretBlob,
	}), ErrNotFound)
	badUpdate := validChannel
	badUpdate.MinSeverity = "bogus"
	require.Error(t, st.UpdateNotificationChannel(ctx, badUpdate))
	require.ErrorIs(t, st.DeleteNotificationChannel(ctx, "missing"), ErrNotFound)

	// Delivery validation.
	validDelivery := domain.NotificationDelivery{
		ID: "del-valid", ChannelID: "ch-valid", DedupeKey: "finding:f-1:new_finding",
		EventKind: domain.NotificationEventNewFinding, ChatID: "111",
	}
	created, err := st.InsertNotificationDeliveryIfNew(ctx, validDelivery)
	require.NoError(t, err)
	require.True(t, created)
	// InsertIfNew with duplicate returns false without error; defaults persisted.
	byDedupe, err := st.ListNotificationDeliveriesByDedupe(ctx, "ch-valid", validDelivery.DedupeKey)
	require.NoError(t, err)
	require.Len(t, byDedupe, 1)
	require.Equal(t, domain.NotificationDeliveryStatusQueued, byDedupe[0].Status)
	require.Equal(t, now, byDedupe[0].CreatedAt)
	require.Equal(t, now, byDedupe[0].UpdatedAt)

	badDeliveries := map[string]domain.NotificationDelivery{
		"missing id":     {ChannelID: "ch-valid", DedupeKey: "k", EventKind: "new_finding", ChatID: "1"},
		"missing chan":   {ID: "d-bad1", DedupeKey: "k", EventKind: "new_finding", ChatID: "1"},
		"missing dedupe": {ID: "d-bad2", ChannelID: "ch-valid", EventKind: "new_finding", ChatID: "1"},
		"missing event":  {ID: "d-bad3", ChannelID: "ch-valid", DedupeKey: "k", ChatID: "1"},
		"missing chat":   {ID: "d-bad4", ChannelID: "ch-valid", DedupeKey: "k", EventKind: "new_finding"},
		"bad status":     {ID: "d-bad5", ChannelID: "ch-valid", DedupeKey: "k", EventKind: "new_finding", ChatID: "1", Status: "done"},
		"neg attempts":   {ID: "d-bad6", ChannelID: "ch-valid", DedupeKey: "k", EventKind: "new_finding", ChatID: "1", Status: domain.NotificationDeliveryStatusQueued, Attempts: -1},
		"control error":  {ID: "d-bad7", ChannelID: "ch-valid", DedupeKey: "k", EventKind: "new_finding", ChatID: "1", Status: domain.NotificationDeliveryStatusQueued, LastError: "bad\x00error"},
	}
	for name, bad := range badDeliveries {
		err := st.CreateNotificationDelivery(ctx, bad)
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), sentinel, name)
		created, err := st.InsertNotificationDeliveryIfNew(ctx, bad)
		require.Error(t, err, name)
		require.False(t, created, name)
	}
	// Orphan channel rejected by FK.
	require.Error(t, st.CreateNotificationDelivery(ctx, domain.NotificationDelivery{
		ID: "del-orphan", ChannelID: "missing-channel", DedupeKey: "k",
		EventKind: domain.NotificationEventNewFinding, ChatID: "1", Status: domain.NotificationDeliveryStatusQueued,
	}))
	// ListByDedupe requires a dedupe key.
	_, err = st.ListNotificationDeliveriesByDedupe(ctx, "ch-valid", "")
	require.Error(t, err)

	// Update delivery validation and missing row.
	require.ErrorIs(t, st.UpdateNotificationDelivery(ctx, domain.NotificationDelivery{ID: "missing", Status: domain.NotificationDeliveryStatusSent}), ErrNotFound)
	badStatus := byDedupe[0]
	badStatus.Status = "unknown"
	require.Error(t, st.UpdateNotificationDelivery(ctx, badStatus))
	negAttempts := byDedupe[0]
	negAttempts.Attempts = -1
	require.Error(t, st.UpdateNotificationDelivery(ctx, negAttempts))
	badLastError := byDedupe[0]
	badLastError.LastError = "bad\x00error"
	require.Error(t, st.UpdateNotificationDelivery(ctx, badLastError))

	// Chain validation and defaults.
	validChain := domain.FindingChain{
		ID: "chain-valid", EngagementID: engID, RunID: "run-1", Title: "Valid chain",
		Status: domain.FindingChainStatusCandidate, ChainSeverity: domain.SeverityHigh,
	}
	require.NoError(t, st.CreateFindingChain(ctx, validChain))
	require.ErrorIs(t, st.CreateFindingChain(ctx, validChain), ErrConflict)

	badChains := map[string]domain.FindingChain{
		"missing id":           {EngagementID: engID, Title: "x"},
		"missing engagement":   {ID: "c-bad1", Title: "x"},
		"missing title":        {ID: "c-bad2", EngagementID: engID, Title: "  "},
		"bad status":           {ID: "c-bad3", EngagementID: engID, Title: "x", Status: "draft"},
		"bad severity":         {ID: "c-bad4", EngagementID: engID, Title: "x", ChainSeverity: "urgent"},
		"bad proposed":         {ID: "c-bad5", EngagementID: engID, Title: "x", ProposedSeverity: "urgent"},
		"bad prereq json":      {ID: "c-bad6", EngagementID: engID, Title: "x", PrerequisitesJSON: `{}`},
		"bad steps json":       {ID: "c-bad7", EngagementID: engID, Title: "x", StepsJSON: `"x"`},
		"bad record json":      {ID: "c-bad8", EngagementID: engID, Title: "x", VerificationRecordJSON: `[]`},
		"control title":        {ID: "c-bad9", EngagementID: engID, Title: "bad\x00title"},
		"verified no record":   {ID: "c-bad10", EngagementID: engID, Title: "x", Status: domain.FindingChainStatusVerified, ChainSeverity: domain.SeverityHigh},
		"verified no artifact": {ID: "c-bad11", EngagementID: engID, Title: "x", Status: domain.FindingChainStatusVerified, ChainSeverity: domain.SeverityHigh, ApprovalID: "appr"},
		"verified no approval": {ID: "c-bad12", EngagementID: engID, Title: "x", Status: domain.FindingChainStatusVerified, ChainSeverity: domain.SeverityHigh, VerificationArtifactID: "art"},
	}
	for name, bad := range badChains {
		err := st.CreateFindingChain(ctx, bad)
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), sentinel, name)
	}
	// Orphan engagement rejected by FK.
	require.Error(t, st.CreateFindingChain(ctx, domain.FindingChain{ID: "c-orphan", EngagementID: "missing-eng", Title: "x"}))

	// Update chain validation.
	badUpdateChain := validChain
	badUpdateChain.Status = "bogus"
	require.Error(t, st.UpdateFindingChainStatus(ctx, badUpdateChain))
	missingArtifact := validChain
	missingArtifact.Status = domain.FindingChainStatusVerified
	missingArtifact.ChainSeverity = domain.SeverityCritical
	missingArtifact.VerificationRecordJSON = `{"ok":true}`
	require.Error(t, st.UpdateFindingChainStatus(ctx, missingArtifact))
	missingApproval := missingArtifact
	missingApproval.VerificationArtifactID = "art"
	require.Error(t, st.UpdateFindingChainStatus(ctx, missingApproval))
	missingRecord := missingArtifact
	missingRecord.ApprovalID = "appr"
	missingRecord.VerificationArtifactID = "art"
	missingRecord.VerificationRecordJSON = ""
	require.Error(t, st.UpdateFindingChainStatus(ctx, missingRecord))
	badRecord := missingArtifact
	badRecord.ApprovalID = "appr"
	badRecord.VerificationArtifactID = "art"
	badRecord.VerificationRecordJSON = `[]`
	require.Error(t, st.UpdateFindingChainStatus(ctx, badRecord))
	ownership := validChain
	ownership.EngagementID = "other-engagement"
	ownership.Status = domain.FindingChainStatusRejected
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, ownership), ErrConflict)
	badSeverity := validChain
	badSeverity.Status = domain.FindingChainStatusRejected
	badSeverity.ChainSeverity = "urgent"
	require.Error(t, st.UpdateFindingChainStatus(ctx, badSeverity))

	// Chain step validation and defaults.
	validStep := domain.FindingChainStep{ID: "step-valid", ChainID: "chain-valid", Seq: 1, FindingID: "f-1"}
	require.NoError(t, st.AddFindingChainStep(ctx, validStep))
	steps, err := st.ListFindingChainSteps(ctx, "chain-valid")
	require.NoError(t, err)
	require.Len(t, steps, 1)
	require.Equal(t, "[]", steps[0].EvidenceRefJSON)
	badSteps := map[string]domain.FindingChainStep{
		"missing id":        {ChainID: "chain-valid", Seq: 2, FindingID: "f-1"},
		"missing chain":     {ID: "s-bad1", Seq: 2, FindingID: "f-1"},
		"zero seq":          {ID: "s-bad2", ChainID: "chain-valid", Seq: 0, FindingID: "f-1"},
		"negative seq":      {ID: "s-bad3", ChainID: "chain-valid", Seq: -1, FindingID: "f-1"},
		"missing finding":   {ID: "s-bad4", ChainID: "chain-valid", Seq: 2},
		"bad evidence json": {ID: "s-bad5", ChainID: "chain-valid", Seq: 2, FindingID: "f-1", EvidenceRefJSON: `{}`},
		"control desc":      {ID: "s-bad6", ChainID: "chain-valid", Seq: 2, FindingID: "f-1", Description: "bad\x00desc"},
	}
	for name, bad := range badSteps {
		require.Error(t, st.AddFindingChainStep(ctx, bad), name)
	}
	require.Error(t, st.AddFindingChainStep(ctx, domain.FindingChainStep{
		ID: "s-orphan", ChainID: "missing-chain", Seq: 1, FindingID: "f-1",
	}))
	// Step sequence and ID conflicts map to ErrConflict.
	dupStep := validStep
	dupStep.ID = "step-dup-seq"
	require.ErrorIs(t, st.AddFindingChainStep(ctx, dupStep), ErrConflict)
	dupStepID := validStep
	dupStepID.Seq = 2
	require.ErrorIs(t, st.AddFindingChainStep(ctx, dupStepID), ErrConflict)

	// Masked JSON never exposes ciphertext or plaintext token.
	ch, err := st.GetNotificationChannel(ctx, "ch-valid")
	require.NoError(t, err)
	maskedJSON, err := json.Marshal(domain.MaskNotificationChannel(*ch))
	require.NoError(t, err)
	require.NotContains(t, string(maskedJSON), sentinel)
	require.NotContains(t, string(maskedJSON), "123456")
	fullJSON, err := json.Marshal(ch)
	require.NoError(t, err)
	require.NotContains(t, string(fullJSON), sentinel)
}

func TestNotifyDeliveryLastErrorRedactsTelegramTokenWithoutRedactor(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }
	ch := domain.NotificationChannel{
		ID: "ch-redact", Name: "Redact", Kind: domain.NotificationChannelKindTelegram,
		BotTokenEncrypted: []byte{1}, Enabled: true,
	}
	require.NoError(t, st.CreateNotificationChannel(ctx, ch))

	botToken := "bot123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"
	bareToken := "987654321:ZYXWVUTSRQPONMLKJIHGFEDCBA987654321"
	rawErr := "send failed for " + botToken + " and " + bareToken + " retry"
	d := domain.NotificationDelivery{
		ID: "del-redact", ChannelID: ch.ID, DedupeKey: "redact-key",
		EventKind: domain.NotificationEventNewFinding, ChatID: "111",
		Status: domain.NotificationDeliveryStatusFailed, Attempts: 1, LastError: rawErr,
	}
	require.NoError(t, st.CreateNotificationDelivery(ctx, d))
	gotList, err := st.ListNotificationDeliveriesByDedupe(ctx, ch.ID, "redact-key")
	require.NoError(t, err)
	require.Len(t, gotList, 1)
	got := gotList[0]
	require.NotContains(t, got.LastError, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi")
	require.NotContains(t, got.LastError, "ZYXWVUTSRQPONMLKJIHGFEDCBA987654321")
	require.NotContains(t, got.LastError, "123456789:")
	require.NotContains(t, got.LastError, "987654321:")
	require.Contains(t, got.LastError, "[REDACTED]")
	require.Contains(t, got.LastError, "retry")

	// Update path redacts too.
	upd := got
	upd.LastError = "retry failed bot555555555:TOKENtokenTOKENtokenTOKENtokenTOKEN"
	require.NoError(t, st.UpdateNotificationDelivery(ctx, upd))
	gotList, err = st.ListNotificationDeliveriesByDedupe(ctx, ch.ID, "redact-key")
	require.NoError(t, err)
	require.Len(t, gotList, 1)
	require.NotContains(t, gotList[0].LastError, "TOKENtoken")
	require.NotContains(t, gotList[0].LastError, "555555555:")
	require.Contains(t, gotList[0].LastError, "[REDACTED]")

	// Raw DB check: no plaintext token pattern is persisted either.
	var stored string
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT last_error FROM notification_deliveries WHERE id=?`, d.ID).Scan(&stored))
	require.NotContains(t, stored, "TOKENtoken")
	require.NotContains(t, stored, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi")
	require.NotContains(t, stored, "987654321:")
}

func TestChainPartialVerifiedUpdateAndCreateCandidateOnly(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 22, 19, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }
	engID := seedV2Engagement(t, st)

	// Direct creation of verified/rejected chains is rejected; only candidate
	// rows may be created and lifecycle changes go through Update.
	directVerified := domain.FindingChain{
		ID: "chain-direct-verified", EngagementID: engID, RunID: "run-1",
		Title: "Direct verified", Status: domain.FindingChainStatusVerified,
		ChainSeverity: domain.SeverityHigh, VerificationArtifactID: "art-1",
		ApprovalID: "appr-1", VerificationRecordJSON: `{"approval_id":"appr-1"}`,
	}
	err := st.CreateFindingChain(ctx, directVerified)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrFindingChainNotCandidate)
	require.ErrorIs(t, err, ErrConflict)
	_, err = st.GetFindingChain(ctx, directVerified.ID)
	require.ErrorIs(t, err, ErrNotFound)

	directRejected := domain.FindingChain{
		ID: "chain-direct-rejected", EngagementID: engID, Title: "Direct rejected",
		Status: domain.FindingChainStatusRejected,
	}
	err = st.CreateFindingChain(ctx, directRejected)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrFindingChainNotCandidate)
	require.ErrorIs(t, err, ErrConflict)
	_, err = st.GetFindingChain(ctx, directRejected.ID)
	require.ErrorIs(t, err, ErrNotFound)

	chain := domain.FindingChain{
		ID: "chain-partial", EngagementID: engID, RunID: "run-1",
		Title: "Partial verified chain", ChainSeverity: domain.SeverityMedium,
	}
	require.NoError(t, st.CreateFindingChain(ctx, chain))

	verifiedUpdate := domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified, ChainSeverity: domain.SeverityHigh,
		VerificationArtifactID: "art-1", ApprovalID: "appr-1",
		VerificationRecordJSON: `{"approval_id":"appr-1","demonstrated_severity":"high"}`,
		UpdatedAt:              now.Add(time.Minute),
	}
	require.NoError(t, st.UpdateFindingChainStatus(ctx, verifiedUpdate))
	got, err := st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, got.Status)
	require.Equal(t, domain.SeverityHigh, got.ChainSeverity)
	require.Equal(t, "art-1", got.VerificationArtifactID)
	require.Equal(t, "appr-1", got.ApprovalID)
	require.Equal(t, verifiedUpdate.VerificationRecordJSON, got.VerificationRecordJSON)
	require.Equal(t, now.Add(time.Minute), got.UpdatedAt)

	// Verified->verified partial severity upgrade uses stored evidence fields.
	upgrade := domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified,
		ChainSeverity: domain.SeverityCritical, UpdatedAt: now.Add(2 * time.Minute),
	}
	require.NoError(t, st.UpdateFindingChainStatus(ctx, upgrade))
	got, err = st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusVerified, got.Status)
	require.Equal(t, domain.SeverityCritical, got.ChainSeverity)
	require.Equal(t, "art-1", got.VerificationArtifactID)
	require.Equal(t, "appr-1", got.ApprovalID)
	require.Equal(t, verifiedUpdate.VerificationRecordJSON, got.VerificationRecordJSON)
	require.Equal(t, now.Add(2*time.Minute), got.UpdatedAt)

	// Idempotent verified->verified with no optional fields preserves all
	// stored verification fields.
	idempotent := domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified, UpdatedAt: now.Add(3 * time.Minute),
	}
	require.NoError(t, st.UpdateFindingChainStatus(ctx, idempotent))
	got, err = st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SeverityCritical, got.ChainSeverity)
	require.Equal(t, "art-1", got.VerificationArtifactID)
	require.Equal(t, "appr-1", got.ApprovalID)
	require.Equal(t, verifiedUpdate.VerificationRecordJSON, got.VerificationRecordJSON)
	require.Equal(t, now.Add(3*time.Minute), got.UpdatedAt)

	// Empty fields preserve required verified fields; explicit empty/whitespace
	// or "{}" cannot clear them.
	preserve := domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified,
		VerificationArtifactID: "", ApprovalID: "", VerificationRecordJSON: "",
		UpdatedAt: now.Add(4 * time.Minute),
	}
	require.NoError(t, st.UpdateFindingChainStatus(ctx, preserve))
	require.Error(t, st.UpdateFindingChainStatus(ctx, domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified, VerificationRecordJSON: "{}",
	}))
	require.Error(t, st.UpdateFindingChainStatus(ctx, domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified, VerificationArtifactID: " ",
	}))
	require.Error(t, st.UpdateFindingChainStatus(ctx, domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified, ApprovalID: " ",
	}))
	got, err = st.GetFindingChain(ctx, chain.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SeverityCritical, got.ChainSeverity)
	require.Equal(t, "art-1", got.VerificationArtifactID)
	require.Equal(t, "appr-1", got.ApprovalID)
	require.Equal(t, verifiedUpdate.VerificationRecordJSON, got.VerificationRecordJSON)

	// Forged ownership/transitions and severity downgrade are denied.
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified,
		EngagementID: "other-eng", ChainSeverity: domain.SeverityCritical,
	}), ErrConflict)
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified,
		RunID: "run-other", ChainSeverity: domain.SeverityCritical,
	}), ErrConflict)
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusVerified, ChainSeverity: domain.SeverityHigh,
	}), ErrConflict)
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusRejected,
	}), ErrConflict)
	require.ErrorIs(t, st.UpdateFindingChainStatus(ctx, domain.FindingChain{
		ID: chain.ID, Status: domain.FindingChainStatusCandidate,
	}), ErrConflict)

	// Candidate->verified still requires effective evidence (default "{}"
	// placeholder record is not sufficient).
	chain2 := domain.FindingChain{ID: "chain-missing-evidence", EngagementID: engID, Title: "Missing evidence"}
	require.NoError(t, st.CreateFindingChain(ctx, chain2))
	require.Error(t, st.UpdateFindingChainStatus(ctx, domain.FindingChain{
		ID: chain2.ID, Status: domain.FindingChainStatusVerified, ChainSeverity: domain.SeverityHigh,
		VerificationArtifactID: "art", ApprovalID: "appr", VerificationRecordJSON: "{}",
	}))
	got2, err := st.GetFindingChain(ctx, chain2.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, got2.Status)
}

func TestChainOrderingAndDeliveryLimits(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 22, 17, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }
	engID := seedV2Engagement(t, st)
	otherEng := seedV2Engagement(t, st)

	// Chain list ordering deterministic by created_at then id.
	c1 := domain.FindingChain{ID: "c-b", EngagementID: engID, RunID: "run-1", Title: "B", CreatedAt: now, UpdatedAt: now}
	c2 := domain.FindingChain{ID: "c-a", EngagementID: engID, RunID: "run-1", Title: "A", CreatedAt: now, UpdatedAt: now}
	c3 := domain.FindingChain{ID: "c-c", EngagementID: engID, RunID: "run-2", Title: "C", CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(time.Minute)}
	c4 := domain.FindingChain{ID: "c-other", EngagementID: otherEng, RunID: "run-1", Title: "Other", CreatedAt: now, UpdatedAt: now}
	for _, c := range []domain.FindingChain{c1, c2, c3, c4} {
		require.NoError(t, st.CreateFindingChain(ctx, c))
	}
	byRun, err := st.ListFindingChainsByRun(ctx, "run-1")
	require.NoError(t, err)
	require.Len(t, byRun, 3)
	require.Equal(t, []string{"c-a", "c-b", "c-other"}, []string{byRun[0].ID, byRun[1].ID, byRun[2].ID})
	byEng, err := st.ListFindingChainsByEngagement(ctx, engID)
	require.NoError(t, err)
	require.Len(t, byEng, 3)
	require.Equal(t, []string{"c-a", "c-b", "c-c"}, []string{byEng[0].ID, byEng[1].ID, byEng[2].ID})

	// Step ordering is seq then id.
	for _, step := range []domain.FindingChainStep{
		{ID: "s-3", ChainID: "c-b", Seq: 3, FindingID: "f-1"},
		{ID: "s-1", ChainID: "c-b", Seq: 1, FindingID: "f-1"},
		{ID: "s-2", ChainID: "c-b", Seq: 2, FindingID: "f-1"},
	} {
		require.NoError(t, st.AddFindingChainStep(ctx, step))
	}
	steps, err := st.ListFindingChainSteps(ctx, "c-b")
	require.NoError(t, err)
	require.Len(t, steps, 3)
	require.Equal(t, []int{1, 2, 3}, []int{steps[0].Seq, steps[1].Seq, steps[2].Seq})
	emptySteps, err := st.ListFindingChainSteps(ctx, "missing-chain")
	require.NoError(t, err)
	require.NotNil(t, emptySteps)
	require.Empty(t, emptySteps)

	// Delivery list limit clamping and deterministic ordering.
	ch := domain.NotificationChannel{ID: "ch-order", Name: "Order", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: []byte{1}, Enabled: true}
	require.NoError(t, st.CreateNotificationChannel(ctx, ch))
	for i := 0; i < 5; i++ {
		d := domain.NotificationDelivery{
			ID: "d-" + strconv.Itoa(i), ChannelID: ch.ID, DedupeKey: "key-" + strconv.Itoa(i),
			EventKind: domain.NotificationEventNewFinding, ChatID: "111",
			Status:    domain.NotificationDeliveryStatusQueued,
			CreatedAt: now.Add(time.Duration(i) * time.Second),
			UpdatedAt: now.Add(time.Duration(i) * time.Second),
		}
		require.NoError(t, st.CreateNotificationDelivery(ctx, d))
	}
	all, err := st.ListNotificationDeliveries(ctx, ch.ID, 1000)
	require.NoError(t, err)
	require.Len(t, all, 5)
	require.Equal(t, []string{"d-4", "d-3", "d-2", "d-1", "d-0"}, []string{all[0].ID, all[1].ID, all[2].ID, all[3].ID, all[4].ID})
	two, err := st.ListNotificationDeliveries(ctx, ch.ID, 2)
	require.NoError(t, err)
	require.Len(t, two, 2)
	require.Equal(t, []string{"d-4", "d-3"}, []string{two[0].ID, two[1].ID})
	// Negative limit falls back to the default (all 5 rows here).
	neg, err := st.ListNotificationDeliveries(ctx, ch.ID, -1)
	require.NoError(t, err)
	require.Len(t, neg, 5)
	// Channel filter isolation.
	other, err := st.ListNotificationDeliveries(ctx, "missing", 100)
	require.NoError(t, err)
	require.Empty(t, other)

	// ByDedupe without channel filters across channels.
	byKey, err := st.ListNotificationDeliveriesByDedupe(ctx, "", "key-3")
	require.NoError(t, err)
	require.Len(t, byKey, 1)
	require.Equal(t, "d-3", byKey[0].ID)
}

func TestNotifyChainU8MigrationUpDownRoundTrip(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "u8.db")
	st, err := Open(ctx, dbPath)
	require.NoError(t, err)
	latest := embeddedLatestMigrationVersion(t)
	require.Equal(t, latest, assistantMigrationVersion(t, st.DB()))
	require.GreaterOrEqual(t, latest, int64(u8MigrationNumber(t)))

	u8Tables := []string{"notification_channels", "notification_deliveries", "finding_chains", "finding_chain_steps"}
	for _, table := range u8Tables {
		require.True(t, tableExists(t, st.DB(), table), "missing table %s", table)
	}
	u8Indexes := []string{
		"idx_notification_channels_enabled", "idx_notification_channels_created",
		"idx_notification_deliveries_channel_created", "idx_notification_deliveries_status",
		"idx_notification_deliveries_dedupe_key",
		"idx_finding_chains_engagement_created", "idx_finding_chains_run_created",
		"idx_finding_chains_status", "idx_finding_chains_engagement_status",
		"idx_finding_chain_steps_chain_seq", "idx_finding_chain_steps_finding",
	}
	for _, index := range u8Indexes {
		require.True(t, objectExists(t, st.DB(), "index", index), "missing index %s", index)
	}

	// Seed prior U2/U5 data plus U8 data before rolling back U8 only.
	engID := seedV2Engagement(t, st)
	ts := formatTime(time.Date(2026, 12, 22, 18, 0, 0, 0, time.UTC))

	// Raw SQL defaults match the migration contract.
	_, err = st.DB().ExecContext(ctx, `INSERT INTO notification_channels (id, name, bot_token_encrypted, created_at, updated_at)
		VALUES ('ch-sql-default','SQL defaults',X'0102',?,?)`, ts, ts)
	require.NoError(t, err)
	sqlDefaultChannel, err := st.GetNotificationChannel(ctx, "ch-sql-default")
	require.NoError(t, err)
	require.Equal(t, domain.NotificationChannelKindTelegram, sqlDefaultChannel.Kind)
	require.Equal(t, "[]", sqlDefaultChannel.ChatIDsJSON)
	require.True(t, sqlDefaultChannel.Enabled)
	require.Equal(t, domain.SeverityLow, sqlDefaultChannel.MinSeverity)
	require.Equal(t, domain.DefaultNotifyOnJSON, sqlDefaultChannel.NotifyOnJSON)
	require.Equal(t, "[]", sqlDefaultChannel.EngagementFilterJSON)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO notification_deliveries (id, channel_id, dedupe_key, event_kind, chat_id, created_at, updated_at)
		VALUES ('d-sql-default','ch-sql-default','sql-key','new_finding','111',?,?)`, ts, ts)
	require.NoError(t, err)
	sqlDefaultDeliveries, err := st.ListNotificationDeliveriesByDedupe(ctx, "ch-sql-default", "sql-key")
	require.NoError(t, err)
	require.Len(t, sqlDefaultDeliveries, 1)
	require.Equal(t, domain.NotificationDeliveryStatusQueued, sqlDefaultDeliveries[0].Status)
	require.Equal(t, 0, sqlDefaultDeliveries[0].Attempts)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO finding_chains (id, engagement_id, title, created_at, updated_at)
		VALUES ('chain-sql-default',?,'SQL chain',?,?)`, engID, ts, ts)
	require.NoError(t, err)
	sqlDefaultChain, err := st.GetFindingChain(ctx, "chain-sql-default")
	require.NoError(t, err)
	require.Equal(t, domain.FindingChainStatusCandidate, sqlDefaultChain.Status)
	require.Equal(t, domain.SeverityLow, sqlDefaultChain.ChainSeverity)
	require.Equal(t, domain.Severity(""), sqlDefaultChain.ProposedSeverity)
	require.Equal(t, "[]", sqlDefaultChain.PrerequisitesJSON)
	require.Equal(t, "[]", sqlDefaultChain.StepsJSON)
	require.Equal(t, "{}", sqlDefaultChain.VerificationRecordJSON)

	_, err = st.DB().ExecContext(ctx, `INSERT INTO kb_ttps (id, technique_id, tactic, platform, name, description, created_at, updated_at)
		VALUES ('ttp-u8-keep','T1998','discovery','linux','U2 preserved','keep me',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO source_assets (id, engagement_id, kind, uri, artifact_id, ref_commit, license, authorization_note, status, metadata_json, created_at, updated_at)
		VALUES ('sa-u8-keep',?,'repo','https://example.test/repo','','','MIT','operator lab fixture','uploaded','{}',?,?)`, engID, ts, ts)
	require.NoError(t, err)
	f := storeFinding("f-u8", engID, "run-u8", domain.FindingStatusVerified)
	require.NoError(t, st.CreateFinding(ctx, f))
	ch := domain.NotificationChannel{ID: "ch-u8", Name: "U8", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: []byte{1, 2, 3}, Enabled: true}
	require.NoError(t, st.CreateNotificationChannel(ctx, ch))
	require.NoError(t, st.CreateNotificationDelivery(ctx, domain.NotificationDelivery{
		ID: "d-u8", ChannelID: "ch-u8", DedupeKey: "k", EventKind: domain.NotificationEventNewFinding,
		ChatID: "111", Status: domain.NotificationDeliveryStatusQueued,
	}))
	require.NoError(t, st.CreateFindingChain(ctx, domain.FindingChain{
		ID: "c-u8", EngagementID: engID, RunID: "run-u8", Title: "U8 chain",
		Status: domain.FindingChainStatusCandidate, ChainSeverity: domain.SeverityMedium,
	}))
	require.NoError(t, st.AddFindingChainStep(ctx, domain.FindingChainStep{ID: "s-u8", ChainID: "c-u8", Seq: 1, FindingID: f.ID}))

	migNum := u8MigrationNumber(t)
	require.NoError(t, goose.DownToContext(ctx, st.DB(), "migrations", int64(migNum-1)))
	for _, table := range u8Tables {
		require.False(t, tableExists(t, st.DB(), table), "table %s should be dropped", table)
	}
	for _, index := range u8Indexes {
		require.False(t, objectExists(t, st.DB(), "index", index), "index %s should be dropped", index)
	}
	// Prior data and U2/U5 tables survive U8 down.
	require.True(t, objectExists(t, st.DB(), "table", "kb_ttps"), "U2 table kb_ttps must survive U8 down")
	require.True(t, objectExists(t, st.DB(), "table", "source_assets"), "U5 table source_assets must survive U8 down")
	var kept int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_ttps WHERE id='ttp-u8-keep'`).Scan(&kept))
	require.Equal(t, 1, kept)
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM source_assets WHERE id='sa-u8-keep'`).Scan(&kept))
	require.Equal(t, 1, kept)
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE id='f-u8'`).Scan(&kept))
	require.Equal(t, 1, kept)
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM engagements WHERE id=?`, engID).Scan(&kept))
	require.Equal(t, 1, kept)

	// Migration SQL is strictly additive for U8 objects and never alters or
	// drops U2/U5 tables.
	raw, err := fs.ReadFile(migrationsFS, "migrations/"+path.Base(mustU8MigrationGlob(t)))
	require.NoError(t, err)
	sqlText := string(raw)
	for _, foreign := range []string{
		"TABLE kb_ttps", "TABLE IF EXISTS kb_ttps",
		"TABLE source_assets", "TABLE IF EXISTS source_assets",
		"DROP TABLE findings", "DROP TABLE IF EXISTS findings",
		"DROP TABLE engagements", "DROP TABLE IF EXISTS engagements",
	} {
		require.NotContains(t, sqlText, foreign)
	}

	// Reopen applies Up cleanly and U8 data can be written again while prior
	// data remains intact.
	require.NoError(t, st.Close())
	st, err = Open(ctx, dbPath)
	require.NoError(t, err)
	defer st.Close()
	require.Equal(t, latest, assistantMigrationVersion(t, st.DB()))
	for _, table := range u8Tables {
		require.True(t, tableExists(t, st.DB(), table), "table %s should be recreated", table)
	}
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM kb_ttps WHERE id='ttp-u8-keep'`).Scan(&kept))
	require.Equal(t, 1, kept)
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM source_assets WHERE id='sa-u8-keep'`).Scan(&kept))
	require.Equal(t, 1, kept)
	require.NoError(t, st.CreateNotificationChannel(ctx, domain.NotificationChannel{
		ID: "ch-u8-after", Name: "U8 after", Kind: domain.NotificationChannelKindTelegram, BotTokenEncrypted: []byte{4}, Enabled: true,
	}))
}

func mustU8MigrationGlob(t *testing.T) string {
	t.Helper()
	matches, err := fs.Glob(migrationsFS, "migrations/*_v2_notifications_chains.sql")
	require.NoError(t, err)
	require.Len(t, matches, 1)
	return matches[0]
}
