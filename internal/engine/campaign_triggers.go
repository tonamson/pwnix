package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/oast"
	"pwnix/internal/oasttools"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// EventCampaignTrigger is the hash-chained audit event emitted once for each
// newly persisted campaign trigger. Delivery itself is audited separately by
// campaign.NotifyService (campaign_trigger_notified/notify_failed).
const EventCampaignTrigger = "campaign_trigger"

const campaignTriggerMaxPayloadBytes = 64 * 1024

// EmitCampaignTrigger validates a campaign trigger against the engagement and
// campaign state, recursively redacts operator/system secrets from its JSON
// payload while keeping a valid JSON object, dedupes through the store/notifier
// and appends one campaign_trigger event. It returns the persisted trigger ID.
//
// When a Notifier (for example campaign.NotifyService) is configured it is
// invoked first so persistence/dispatch share the notifier's single
// implementation; when it succeeds without persisting (e.g. a minimal test
// notifier) the already-redacted trigger is persisted directly. When no
// notifier is configured, the trigger is still persisted with notified_at
// empty (Enqueue returning nil never implies delivery). Delivery failures are
// recorded by NotifyService on the trigger row and do not discard the event.
func (e *Engine) EmitCampaignTrigger(ctx context.Context, trig domain.CampaignTrigger) (string, error) {
	if e == nil || e.Store == nil {
		return "", errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	red := e.effectiveRedactor()
	prepared, err := e.prepareCampaignTrigger(trig, red)
	if err != nil {
		return "", err
	}
	if _, err := e.Store.GetEngagement(ctx, prepared.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("engine: campaign trigger engagement %q not found", prepared.EngagementID)
		}
		return "", fmt.Errorf("engine: load engagement for campaign trigger: %w", err)
	}
	if _, err := e.Store.GetCampaignState(ctx, prepared.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("engine: campaign trigger requires campaign state for engagement %q", prepared.EngagementID)
		}
		return "", fmt.Errorf("engine: load campaign state for campaign trigger: %w", err)
	}
	existing, err := e.Store.GetCampaignTriggerByDedupe(ctx, prepared.EngagementID, prepared.DedupeKey)
	if err == nil {
		return existing.ID, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("engine: lookup campaign trigger dedupe: %w", err)
	}

	notifier := e.campaignNotifier()
	stored := domain.CampaignTrigger{}
	if notifier != nil {
		if enq, ok := notifier.(interface {
			Enqueue(context.Context, domain.CampaignTrigger) (string, error)
		}); ok {
			id, enqErr := enq.Enqueue(ctx, prepared)
			if enqErr != nil {
				return "", redactEngineError(red, enqErr)
			}
			if id != "" {
				prepared.ID = id
			}
		} else if nerr := notifier.NotifyTrigger(ctx, prepared); nerr != nil {
			return "", redactEngineError(red, nerr)
		}
		if got, lookupErr := e.Store.GetCampaignTriggerByDedupe(ctx, prepared.EngagementID, prepared.DedupeKey); lookupErr == nil {
			stored = *got
		} else if !errors.Is(lookupErr, store.ErrNotFound) {
			return "", fmt.Errorf("engine: load campaign trigger after notify: %w", lookupErr)
		}
	}
	if stored.ID == "" {
		if err := e.Store.CreateCampaignTrigger(ctx, prepared); err != nil {
			if got, lookupErr := e.Store.GetCampaignTriggerByDedupe(ctx, prepared.EngagementID, prepared.DedupeKey); lookupErr == nil {
				return got.ID, nil
			}
			return "", fmt.Errorf("engine: persist campaign trigger: %w", err)
		}
		got, getErr := e.Store.GetCampaignTriggerByDedupe(ctx, prepared.EngagementID, prepared.DedupeKey)
		if getErr != nil {
			return prepared.ID, fmt.Errorf("engine: load persisted campaign trigger: %w", getErr)
		}
		stored = *got
	}

	milestone := campaignTriggerMilestone(stored.PayloadRedactedJSON)
	payload := map[string]any{
		"trigger_id":    stored.ID,
		"engagement_id": stored.EngagementID,
		"phase":         string(stored.Phase),
		"kind":          string(stored.Kind),
		"dedupe_key":    stored.DedupeKey,
		"milestone":     milestone,
		"notified":      !stored.NotifiedAt.IsZero(),
	}
	if stored.RunID != "" {
		payload["run_id"] = stored.RunID
	}
	if stored.NodeID != "" {
		payload["node_id"] = stored.NodeID
	}
	if stored.LabID != "" {
		payload["lab_id"] = stored.LabID
	}
	if stored.NotifyError != "" {
		payload["notify_error"] = stored.NotifyError
	}
	runID := stored.RunID
	if err := e.appendCampaignAuditEvent(ctx, EventCampaignTrigger, stored.EngagementID, stored.NodeID, runID, payload); err != nil {
		return stored.ID, err
	}
	return stored.ID, nil
}

func (e *Engine) campaignNotifier() campaign.Notifier {
	if e == nil {
		return nil
	}
	if e.CampaignNotifier != nil {
		return e.CampaignNotifier
	}
	if e.LabService != nil && e.LabService.Notifier != nil {
		return e.LabService.Notifier
	}
	return nil
}

func (e *Engine) effectiveRedactor() *vault.Redactor {
	var base *vault.Redactor
	if e != nil {
		switch {
		case e.Redactor != nil:
			base = e.Redactor
		case e.LabService != nil && e.LabService.Redactor != nil:
			base = e.LabService.Redactor
		case e.Notifier != nil && e.Notifier.Redactor != nil:
			base = e.Notifier.Redactor
		default:
			if ns, ok := e.CampaignNotifier.(*campaign.NotifyService); ok && ns != nil && ns.Redactor != nil {
				base = ns.Redactor
			}
		}
	}
	if base == nil {
		base = vault.NewRedactor()
	}
	if e == nil {
		return base
	}
	// Merge exact operator secrets from Vault.Redactor (and any distinct
	// service redactors) so summary/fact/limitation/error redaction boundaries
	// never silently drop Vault-registered secrets.
	merged := base
	others := make([]*vault.Redactor, 0, 3)
	if e.Vault != nil && e.Vault.Redactor != nil && e.Vault.Redactor != merged {
		others = append(others, e.Vault.Redactor)
	}
	if e.LabService != nil && e.LabService.Redactor != nil && e.LabService.Redactor != merged {
		others = append(others, e.LabService.Redactor)
	}
	if e.Notifier != nil && e.Notifier.Redactor != nil && e.Notifier.Redactor != merged {
		others = append(others, e.Notifier.Redactor)
	}
	if ns, ok := e.CampaignNotifier.(*campaign.NotifyService); ok && ns != nil && ns.Redactor != nil && ns.Redactor != merged {
		others = append(others, ns.Redactor)
	}
	for _, other := range others {
		merged = merged.CloneMergedExact(other)
	}
	return merged
}

func (e *Engine) prepareCampaignTrigger(trig domain.CampaignTrigger, red *vault.Redactor) (domain.CampaignTrigger, error) {
	if red == nil {
		red = vault.NewRedactor()
	}
	trig.EngagementID = strings.TrimSpace(trig.EngagementID)
	if trig.EngagementID == "" {
		return domain.CampaignTrigger{}, errors.New("engine: campaign trigger engagement_id is required")
	}
	if !trig.Phase.Valid() {
		return domain.CampaignTrigger{}, fmt.Errorf("engine: campaign trigger phase %q is invalid", trig.Phase)
	}
	if !trig.Kind.Valid() {
		return domain.CampaignTrigger{}, fmt.Errorf("engine: campaign trigger kind %q is invalid", trig.Kind)
	}
	eventKind := trig.Kind
	platformEvent := false
	if persisted, mapped := campaign.PersistableTriggerKind(eventKind); mapped {
		trig.Kind = persisted
		platformEvent = true
	}
	trig.ID = strings.TrimSpace(trig.ID)
	if trig.ID == "" {
		trig.ID = uuid.NewString()
	} else if redacted := red.RedactString(trig.ID); redacted != trig.ID {
		trig.ID = uuid.NewString()
	}
	trig.RunID = triggerRedactString(red, strings.TrimSpace(trig.RunID))
	trig.NodeID = triggerRedactString(red, strings.TrimSpace(trig.NodeID))
	trig.LabID = triggerRedactString(red, strings.TrimSpace(trig.LabID))
	trig.DedupeKey = triggerRedactString(red, strings.TrimSpace(trig.DedupeKey))
	if trig.DedupeKey == "" || strings.TrimSpace(trig.DedupeKey) != trig.DedupeKey {
		return domain.CampaignTrigger{}, errors.New("engine: campaign trigger dedupe_key is required")
	}
	if trig.CreatedAt.IsZero() {
		trig.CreatedAt = e.now()
	} else {
		trig.CreatedAt = trig.CreatedAt.UTC()
	}
	trig.NotifiedAt = time.Time{}
	trig.NotifyError = ""

	raw := strings.TrimSpace(trig.PayloadRedactedJSON)
	if raw == "" {
		raw = "{}"
	}
	if len(raw) > campaignTriggerMaxPayloadBytes {
		return domain.CampaignTrigger{}, errors.New("engine: campaign trigger payload exceeds size limit")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return domain.CampaignTrigger{}, errors.New("engine: campaign trigger payload is not valid JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return domain.CampaignTrigger{}, errors.New("engine: campaign trigger payload contains trailing data")
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return domain.CampaignTrigger{}, errors.New("engine: campaign trigger payload must be a JSON object")
	}
	clean := triggerRedactJSONValue(red, obj).(map[string]any)
	clean["engagement_id"] = trig.EngagementID
	clean["phase"] = string(trig.Phase)
	clean["kind"] = string(trig.Kind)
	clean["dedupe_key"] = trig.DedupeKey
	if trig.RunID != "" {
		clean["run_id"] = trig.RunID
	}
	if trig.NodeID != "" {
		clean["node_id"] = trig.NodeID
	}
	if trig.LabID != "" {
		clean["lab_id"] = trig.LabID
	}
	if _, exists := clean["timestamp"]; !exists {
		clean["timestamp"] = trig.CreatedAt.UTC().Format(time.RFC3339)
	}
	if platformEvent {
		if _, exists := clean["event_kind"]; !exists {
			clean["event_kind"] = string(eventKind)
		}
	}
	if s, _ := clean["milestone"].(string); strings.TrimSpace(s) == "" {
		if platformEvent {
			clean["milestone"] = string(eventKind)
		} else {
			clean["milestone"] = string(trig.Kind)
		}
	}
	out, err := json.Marshal(clean)
	if err != nil {
		return domain.CampaignTrigger{}, errors.New("engine: campaign trigger payload cannot be encoded")
	}
	if len(out) > campaignTriggerMaxPayloadBytes {
		return domain.CampaignTrigger{}, errors.New("engine: redacted campaign trigger payload exceeds size limit")
	}
	trig.PayloadRedactedJSON = string(out)
	if err := trig.Validate(); err != nil {
		return domain.CampaignTrigger{}, redactEngineError(red, fmt.Errorf("engine: invalid campaign trigger: %w", err))
	}
	return trig, nil
}

func triggerRedactString(red *vault.Redactor, s string) string {
	if s == "" {
		return s
	}
	if red != nil {
		s = red.RedactString(s)
	}
	return s
}

func triggerRedactJSONValue(red *vault.Redactor, v any) any {
	switch t := v.(type) {
	case string:
		return triggerRedactString(red, t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = triggerRedactJSONValue(red, item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, item := range t {
			key := triggerRedactString(red, k)
			if triggerSensitiveKey(k) {
				out[key] = vault.RedactionMarker
				continue
			}
			out[key] = triggerRedactJSONValue(red, item)
		}
		return out
	default:
		return v
	}
}

func triggerSensitiveKey(key string) bool {
	l := strings.ToLower(strings.TrimSpace(key))
	if l == "" {
		return false
	}
	switch l {
	case "token", "secret", "password", "passwd", "pwd", "authorization",
		"proxy-authorization", "cookie", "set-cookie", "api_key", "apikey",
		"api-key", "private_key", "privatekey", "credential", "credentials",
		"bot_token", "raw_request", "raw_response", "raw_payload", "payload",
		"exploit", "exploit_code", "request_body", "response_body":
		return true
	}
	for _, suffix := range []string{
		"_token", "-token", "_secret", "-secret", "_password", "-password",
		"_passwd", "_pwd", "_api_key", "-api-key", "_apikey", "_credential",
		"_payload", "-payload",
	} {
		if strings.HasSuffix(l, suffix) {
			return true
		}
	}
	return false
}

func campaignTriggerMilestone(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > campaignTriggerMaxPayloadBytes {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return ""
	}
	if s, ok := obj["milestone"].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func redactEngineError(red *vault.Redactor, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if red != nil {
		msg = red.RedactString(msg)
	}
	if strings.TrimSpace(msg) == "" {
		msg = "engine error"
	}
	return errors.New(msg)
}

func (e *Engine) appendCampaignAuditEvent(ctx context.Context, kind, engagementID, nodeID, runID string, payload map[string]any) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	red := e.effectiveRedactor()
	clean := triggerRedactJSONValue(red, payload)
	raw, err := json.Marshal(clean)
	if err != nil {
		return fmt.Errorf("engine: encode %s event payload: %w", kind, err)
	}
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		v := strings.TrimSpace(runID)
		runPtr = &v
	}
	_, err = e.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          e.now(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     triggerRedactString(red, engagementID),
		NodeID:      triggerRedactString(red, nodeID),
		PayloadJSON: string(raw),
	})
	if err != nil {
		return fmt.Errorf("engine: append %s event: %w", kind, err)
	}
	return nil
}

// emitLiveOASTCampaignTriggers runs after a successful interactsh_poll
// internal tool execution. For campaign engagements it emits one redacted
// live/victim_trigger per new interaction with the canonical dedupe key
// live:<run_id>:<node_id>:<interaction_id>. Legacy engagements without a
// campaign_states row are skipped unchanged.
func (e *Engine) emitLiveOASTCampaignTriggers(ctx context.Context, run *domain.Run, node *domain.Node, toolName, canonicalArgs, output string) error {
	if e == nil || run == nil || node == nil || toolName != oasttools.ToolName {
		return nil
	}
	var args struct {
		Action string `json:"action"`
	}
	if err := json.Unmarshal([]byte(canonicalArgs), &args); err != nil || args.Action != "poll" {
		return nil
	}
	var out struct {
		Status        string             `json:"status"`
		Action        string             `json:"action"`
		CorrelationID string             `json:"correlation_id"`
		Interactions  []oast.Interaction `json:"interactions"`
	}
	if err := json.Unmarshal([]byte(output), &out); err != nil {
		return nil
	}
	if out.Status != "oast_polled" || len(out.Interactions) == 0 {
		return nil
	}
	if _, err := e.Store.GetCampaignState(ctx, run.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil // legacy engagement: keep existing OAST-only behavior
		}
		return fmt.Errorf("engine: load campaign state for live trigger: %w", err)
	}
	for _, interaction := range out.Interactions {
		id := strings.TrimSpace(interaction.UniqueID)
		if id == "" {
			id = strings.TrimSpace(interaction.FullID)
		}
		if id == "" {
			id = oastInteractionFallbackID(interaction)
		}
		dedupeKey := "live:" + run.ID + ":" + node.ID + ":" + id
		payload := map[string]any{
			"milestone":      "oast_interaction",
			"interaction_id": id,
			"source":         "interactsh",
		}
		if interaction.Protocol != "" {
			payload["protocol"] = interaction.Protocol
		}
		if interaction.QType != "" {
			payload["q_type"] = interaction.QType
		}
		if interaction.Timestamp != "" {
			payload["interaction_timestamp"] = interaction.Timestamp
		}
		rawPayload, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("engine: encode live trigger payload: %w", err)
		}
		trig := domain.CampaignTrigger{
			EngagementID:        run.EngagementID,
			Phase:               domain.TriggerPhaseLive,
			Kind:                domain.TriggerVictimTrigger,
			RunID:               run.ID,
			NodeID:              node.ID,
			DedupeKey:           dedupeKey,
			PayloadRedactedJSON: string(rawPayload),
		}
		if _, err := e.EmitCampaignTrigger(ctx, trig); err != nil {
			return err
		}
	}
	return nil
}

func oastInteractionFallbackID(in oast.Interaction) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		in.Protocol, in.QType, in.Timestamp, in.RemoteAddress, in.RawRequest,
	}, "\x00")))
	return "oast-" + hex.EncodeToString(sum[:8])
}
