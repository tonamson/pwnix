package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/vault"
)

// CryptoTriggerSink adapts V5 wallet milestone TriggerEvents onto the V3
// campaign trigger notifier (campaign_triggers + NotifyService.Enqueue). It
// reuses the existing V3 notifier/Telegram Sender and adds no new client,
// sender or database table. Payloads use the explicit impactproof allowlist
// and are passed through evidence.Registry.RedactAll before persistence, so
// raw target evidence/keys/seeds/flags never reach the trigger row or
// Telegram. Notification failures are recorded on the trigger row/error but
// never roll back the proof run.
type CryptoTriggerSink struct {
	Notifier *NotifyService
	// Registry optionally supplies the loaded V5 evidence registry used for
	// RedactAll. When nil a bare registry over the notifier store/redactor is
	// used (base redaction still applies; production wiring supplies the
	// shared loaded registry).
	Registry *evidence.Registry
}

var _ impactproof.TriggerSink = (*CryptoTriggerSink)(nil)

func cryptoTriggerRedact(reg *evidence.Registry, red *vault.Redactor, value string) string {
	if value == "" {
		return value
	}
	var base func(string) string
	if red != nil {
		base = red.RedactString
	}
	if reg != nil {
		return reg.RedactAll(value, base)
	}
	if red != nil {
		return red.RedactString(value)
	}
	return vault.NewRedactor().RedactString(value)
}

func cryptoTriggerRedactList(reg *evidence.Registry, red *vault.Redactor, values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, cryptoTriggerRedact(reg, red, value))
	}
	return out
}

func cryptoTriggerSafeError(red *vault.Redactor, reg *evidence.Registry, err error) string {
	if err == nil {
		return ""
	}
	msg := cryptoTriggerRedact(reg, red, err.Error())
	msg = notifyInline(red, msg, notifyMaxErrorDetailBytes)
	if msg == "" {
		msg = "notification enqueue failed"
	}
	return msg
}

// EnqueueCryptoMilestone converts ev into a redacted chain_milestone V3
// campaign trigger and enqueues it through NotifyService. Raw evidence is
// never placed in the payload, dedupe key, error or trigger row.
func (s *CryptoTriggerSink) EnqueueCryptoMilestone(ctx context.Context, ev impactproof.TriggerEvent) error {
	if s == nil || s.Notifier == nil {
		return errors.New("campaign crypto trigger: notifier is not configured")
	}
	if s.Notifier.Store == nil {
		return errors.New("campaign crypto trigger: notifier store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	norm, err := impactproof.ValidateTriggerEvent(ev)
	if err != nil {
		return err
	}
	allowlisted, err := impactproof.CryptoMilestonePayload(norm)
	if err != nil {
		return err
	}
	red := s.Notifier.redactor()
	reg := s.Registry
	if reg == nil {
		reg = evidence.NewRegistry(s.Notifier.Store, red)
	}

	// Explicit payload allowlist only: scalar IDs/enums + masked preview, and
	// ID/hash arrays. Every string passes through RedactAll.
	payload := map[string]any{}
	for _, key := range []string{"milestone", "proof_run_id", "chain", "network", "masked_preview"} {
		if value, ok := allowlisted[key].(string); ok {
			payload[key] = cryptoTriggerRedact(reg, red, value)
		}
	}
	if ids, ok := allowlisted["capture_ids"].([]string); ok {
		payload["capture_ids"] = cryptoTriggerRedactList(reg, red, ids)
	} else {
		payload["capture_ids"] = []string{}
	}
	if hashes, ok := allowlisted["hashes"].([]string); ok {
		payload["hashes"] = cryptoTriggerRedactList(reg, red, hashes)
	} else {
		payload["hashes"] = []string{}
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return errors.New("campaign crypto trigger: encode redacted payload failed")
	}

	phase := domain.TriggerPhaseLab
	if norm.Phase == impactproof.MilestoneTriggerPhaseLive {
		phase = domain.TriggerPhaseLive
	}
	dedupe := cryptoTriggerRedact(reg, red,
		impactproof.CryptoMilestoneDedupeKey(norm.ProofRunID, norm.Milestone))
	trig := domain.CampaignTrigger{
		EngagementID:        norm.EngagementID,
		Phase:               phase,
		Kind:                domain.TriggerChainMilestone,
		DedupeKey:           dedupe,
		PayloadRedactedJSON: string(rawPayload),
		CreatedAt:           s.Notifier.now(),
	}
	if _, enqErr := s.Notifier.Enqueue(ctx, trig); enqErr != nil {
		detail := cryptoTriggerSafeError(red, reg, enqErr)
		// Best-effort failure recording on an existing trigger row; never
		// mutates proof state and never includes raw values.
		lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if existing, lookupErr := s.Notifier.Store.GetCampaignTriggerByDedupe(lookupCtx, norm.EngagementID, dedupe); lookupErr == nil &&
			existing != nil && existing.NotifyError == "" && existing.NotifiedAt.IsZero() {
			_ = s.Notifier.Store.UpdateCampaignTriggerNotification(lookupCtx, existing.ID, time.Time{},
				notifyFormatAttemptError(1, s.Notifier.effectiveMaxAttempts(), detail))
		}
		return errors.New(detail)
	}
	return nil
}
