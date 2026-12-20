package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Campaign trigger notifications (V3 Task 6).
//
// NotifyService persists each deduplicated trigger through campaign_triggers
// (payload recursively redacted while keeping valid JSON), renders a small
// allowlisted English message, performs bounded delivery attempts through the
// injected Sender (the minimal Telegram adapter in internal/notify, or a U8
// notification adapter when present), and records notified_at/notify_error
// plus redacted audit events. Delivery failures never lose the trigger row:
// failures are persisted on the row and retried by DispatchPending up to
// MaxAttempts attempts. No operator/system secret is stored in payloads,
// notify_error, audit event payloads, messages or returned errors.
//
// Concurrency: Enqueue and DispatchPending serialize through an internal
// mutex so concurrent calls in one process cannot double-send the same
// trigger; attempts are synchronous and bounded (no orphan goroutines).

const (
	// EventCampaignTriggerNotified is the audit event appended after a
	// successful trigger notification attempt.
	EventCampaignTriggerNotified = "campaign_trigger_notified"
	// EventCampaignTriggerNotifyFailed is the audit event appended after a
	// failed trigger notification attempt.
	EventCampaignTriggerNotifyFailed = "campaign_trigger_notify_failed"

	notifyDefaultMaxAttempts   = 3
	notifyDefaultDispatchLimit = 100
	notifyAttemptTimeout       = 10 * time.Second
	notifyMaxPayloadBytes      = 64 * 1024
	notifyMaxStoredErrorBytes  = 1024
	notifyMaxErrorDetailBytes  = 512
	notifyMaxMessageBytes      = 4096
	notifyMaxInlineFieldBytes  = 256
	notifyMaxLinkBytes         = 300
	notifyMaxAuditFieldBytes   = 128
)

// Notifier is the campaign trigger notification boundary consumed by the
// engine/lab trigger emitters. Implementations persist first and must not
// require the caller to succeed before the event is retained.
type Notifier interface {
	NotifyTrigger(ctx context.Context, trig domain.CampaignTrigger) error
}

// Sender delivers a rendered plain-text notification to the operator. The
// minimal implementation is notify.TelegramSender.
type Sender interface {
	Send(ctx context.Context, text string) error
}

// NotifyService persists redacted campaign triggers and dispatches them
// through Sender with bounded retries and audit events.
type NotifyService struct {
	Store       *store.Store
	Redactor    *vault.Redactor
	Sender      Sender
	Now         func() time.Time
	MaxAttempts int

	mu sync.Mutex
}

var _ Notifier = (*NotifyService)(nil)

func (s *NotifyService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func (s *NotifyService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *NotifyService) effectiveMaxAttempts() int {
	if s != nil && s.MaxAttempts > 0 {
		return s.MaxAttempts
	}
	return notifyDefaultMaxAttempts
}

// NotifyTrigger implements Notifier. Delivery failures are recorded on the
// trigger row for DispatchPending retry; only validation/persistence/audit
// errors are returned.
func (s *NotifyService) NotifyTrigger(ctx context.Context, trig domain.CampaignTrigger) error {
	_, err := s.Enqueue(ctx, trig)
	return err
}

// PersistableTriggerKind maps additive V4 platform trigger kinds onto the
// fixed V3 campaign_triggers CHECK enum. The original event kind is preserved
// in the redacted payload as "event_kind" so existing V3 storage, notifier and
// Telegram delivery remain compatible without a schema migration.
func PersistableTriggerKind(kind domain.TriggerKind) (domain.TriggerKind, bool) {
	switch kind {
	case domain.TriggerPlatformLabCreated, domain.TriggerPlatformLabStarted,
		domain.TriggerPlatformLabReplayPassed, domain.TriggerPlatformLabReplayFailed,
		domain.TriggerPlatformLabCleanup, domain.TriggerImpactGoalVerified,
		domain.TriggerLivePromotionGranted, domain.TriggerLivePromotionDenied:
		return domain.TriggerChainMilestone, true
	}
	return kind, false
}

func injectTriggerEventKind(raw, eventKind string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = "{}"
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return raw
	}
	if _, exists := obj["event_kind"]; !exists {
		obj["event_kind"] = eventKind
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return string(out)
}

// Enqueue redacts, validates and persists trig with (engagement_id,
// dedupe_key) idempotency, then performs one bounded delivery attempt for a
// newly persisted trigger. Duplicate calls return the existing trigger ID and
// never send again. A sender failure is recorded as notify_error with an
// attempt count and does not discard the row; Enqueue still returns the ID and
// nil so callers can keep exploiting evidence and DispatchPending can retry.
func (s *NotifyService) Enqueue(ctx context.Context, trig domain.CampaignTrigger) (string, error) {
	if s == nil {
		return "", errors.New("campaign notify: nil service")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Store == nil {
		return "", errors.New("campaign notify: store not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	red := s.redactor()

	prepared, err := s.prepareTrigger(trig, red)
	if err != nil {
		return "", notifySafeErr(red, err)
	}

	existing, err := s.Store.GetCampaignTriggerByDedupe(ctx, prepared.EngagementID, prepared.DedupeKey)
	if err == nil {
		return existing.ID, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return "", notifySafeErr(red, fmt.Errorf("campaign notify: lookup trigger: %w", err))
	}
	if err := s.Store.CreateCampaignTrigger(ctx, prepared); err != nil {
		// Another process may have inserted the same dedupe key concurrently.
		if raced, lookupErr := s.Store.GetCampaignTriggerByDedupe(ctx, prepared.EngagementID, prepared.DedupeKey); lookupErr == nil {
			return raced.ID, nil
		}
		return "", notifySafeErr(red, fmt.Errorf("campaign notify: persist trigger: %w", err))
	}
	stored, err := s.Store.GetCampaignTriggerByDedupe(ctx, prepared.EngagementID, prepared.DedupeKey)
	if err != nil {
		return prepared.ID, notifySafeErr(red, fmt.Errorf("campaign notify: load persisted trigger: %w", err))
	}
	if stored.ID != prepared.ID || !stored.NotifiedAt.IsZero() {
		return stored.ID, nil
	}
	res := s.dispatchAttemptLocked(ctx, *stored, red)
	if res.internalErr != nil {
		return stored.ID, notifySafeErr(red, res.internalErr)
	}
	return stored.ID, nil
}

// DispatchPending retries unnotified triggers that still have attempts left,
// oldest first, up to limit attempts (limit <= 0 uses a default of 100). It
// returns how many triggers were successfully notified in this call and a
// joined redacted error for any attempts that failed; exhausted triggers are
// skipped and never marked notified. Attempt counts are persisted in
// notify_error as "attempt N/M: ..." so retries survive process restarts
// without a schema change.
func (s *NotifyService) DispatchPending(ctx context.Context, limit int) (int, error) {
	if s == nil {
		return 0, errors.New("campaign notify: nil service")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Store == nil {
		return 0, errors.New("campaign notify: store not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = notifyDefaultDispatchLimit
	}
	red := s.redactor()
	pending, err := s.listPendingLocked(ctx, red)
	if err != nil {
		return 0, err
	}
	if len(pending) > limit {
		pending = pending[:limit]
	}
	delivered := 0
	var errs []error
	for _, trig := range pending {
		if ctxErr := ctx.Err(); ctxErr != nil {
			errs = append(errs, notifySafeErr(red, ctxErr))
			break
		}
		res := s.dispatchAttemptLocked(ctx, trig, red)
		if !res.attempted {
			continue
		}
		if res.delivered {
			delivered++
		}
		if res.deliveryErr != nil {
			errs = append(errs, res.deliveryErr)
		}
		if res.internalErr != nil {
			errs = append(errs, notifySafeErr(red, res.internalErr))
		}
	}
	return delivered, errors.Join(errs...)
}

type notifyAttemptResult struct {
	attempted   bool
	delivered   bool
	deliveryErr error
	internalErr error
}

func (s *NotifyService) dispatchAttemptLocked(ctx context.Context, trig domain.CampaignTrigger, red *vault.Redactor) notifyAttemptResult {
	maxAttempts := s.effectiveMaxAttempts()
	attempts := notifyParseAttempts(trig.NotifyError)
	if !trig.NotifiedAt.IsZero() || attempts >= maxAttempts {
		return notifyAttemptResult{}
	}
	attempt := attempts + 1

	engagementName := ""
	if eng, err := s.Store.GetEngagement(ctx, trig.EngagementID); err == nil && eng != nil {
		engagementName = eng.Name
	}
	message := notifyRenderTriggerMessage(trig, engagementName, red)

	var sendErr error
	if s.Sender == nil {
		sendErr = errors.New("notification sender not configured")
	} else {
		sendCtx, cancel := context.WithTimeout(ctx, notifyAttemptTimeout)
		sendErr = s.Sender.Send(sendCtx, message)
		cancel()
	}
	now := s.now()
	if sendErr != nil {
		detail := notifySafeDetail(red, sendErr.Error())
		storedErr := notifyFormatAttemptError(attempt, maxAttempts, detail)
		if updateErr := s.Store.UpdateCampaignTriggerNotification(ctx, trig.ID, time.Time{}, storedErr); updateErr != nil {
			return notifyAttemptResult{
				attempted:   true,
				deliveryErr: notifyAttemptDeliveryErr(red, trig.ID, attempt, maxAttempts, detail),
				internalErr: fmt.Errorf("campaign notify: update trigger notification: %w", updateErr),
			}
		}
		auditErr := s.appendAuditEvent(ctx, trig, EventCampaignTriggerNotifyFailed, attempt, maxAttempts, detail, time.Time{}, now, red)
		return notifyAttemptResult{
			attempted:   true,
			deliveryErr: notifyAttemptDeliveryErr(red, trig.ID, attempt, maxAttempts, detail),
			internalErr: auditErr,
		}
	}

	notifiedAt := now
	if err := s.Store.UpdateCampaignTriggerNotification(ctx, trig.ID, notifiedAt, ""); err != nil {
		return notifyAttemptResult{
			attempted:   true,
			internalErr: fmt.Errorf("campaign notify: mark trigger notified: %w", err),
		}
	}
	auditErr := s.appendAuditEvent(ctx, trig, EventCampaignTriggerNotified, attempt, maxAttempts, "", notifiedAt, notifiedAt, red)
	return notifyAttemptResult{attempted: true, delivered: true, internalErr: auditErr}
}

func (s *NotifyService) listPendingLocked(ctx context.Context, red *vault.Redactor) ([]domain.CampaignTrigger, error) {
	engagements, err := s.Store.ListEngagements(ctx)
	if err != nil {
		return nil, notifySafeErr(red, fmt.Errorf("campaign notify: list engagements: %w", err))
	}
	maxAttempts := s.effectiveMaxAttempts()
	pending := []domain.CampaignTrigger{}
	for _, eng := range engagements {
		triggers, err := s.Store.ListCampaignTriggersByEngagement(ctx, eng.ID)
		if err != nil {
			return nil, notifySafeErr(red, fmt.Errorf("campaign notify: list triggers: %w", err))
		}
		for _, trig := range triggers {
			if !trig.NotifiedAt.IsZero() {
				continue
			}
			if notifyParseAttempts(trig.NotifyError) >= maxAttempts {
				continue
			}
			pending = append(pending, trig)
		}
	}
	sort.SliceStable(pending, func(i, j int) bool {
		if !pending[i].CreatedAt.Equal(pending[j].CreatedAt) {
			return pending[i].CreatedAt.Before(pending[j].CreatedAt)
		}
		return pending[i].ID < pending[j].ID
	})
	return pending, nil
}

func (s *NotifyService) prepareTrigger(trig domain.CampaignTrigger, red *vault.Redactor) (domain.CampaignTrigger, error) {
	if trig.ID == "" {
		trig.ID = uuid.NewString()
	} else if redacted := notifyRedactString(red, trig.ID); redacted != trig.ID {
		// Never persist a caller-supplied ID containing a known secret; a fresh
		// random ID keeps uniqueness while avoiding collisions between redacted
		// values.
		trig.ID = uuid.NewString()
	}
	if trig.CreatedAt.IsZero() {
		trig.CreatedAt = s.now()
	}
	trig.DedupeKey = notifyRedactString(red, trig.DedupeKey)
	trig.RunID = notifyRedactString(red, trig.RunID)
	trig.NodeID = notifyRedactString(red, trig.NodeID)
	trig.LabID = notifyRedactString(red, trig.LabID)
	trig.NotifiedAt = time.Time{}
	trig.NotifyError = ""
	if persisted, mapped := PersistableTriggerKind(trig.Kind); mapped {
		trig.PayloadRedactedJSON = injectTriggerEventKind(trig.PayloadRedactedJSON, string(trig.Kind))
		trig.Kind = persisted
	}

	payload, err := notifyRedactPayload(trig, red)
	if err != nil {
		return domain.CampaignTrigger{}, err
	}
	trig.PayloadRedactedJSON = payload
	if err := trig.Validate(); err != nil {
		return domain.CampaignTrigger{}, err
	}
	return trig, nil
}

func notifyRedactPayload(trig domain.CampaignTrigger, red *vault.Redactor) (string, error) {
	raw := strings.TrimSpace(trig.PayloadRedactedJSON)
	if raw == "" {
		raw = "{}"
	}
	if len(raw) > notifyMaxPayloadBytes {
		return "", errors.New("campaign notify: payload exceeds size limit")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return "", errors.New("campaign notify: payload is not valid JSON")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", errors.New("campaign notify: payload contains trailing JSON data")
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return "", errors.New("campaign notify: payload must be a JSON object")
	}
	// Canonical metadata is always derived from the trigger fields; other
	// payload content (milestone, target, evidence link, metadata) is
	// recursively string-redacted below before persistence.
	obj["engagement_id"] = trig.EngagementID
	obj["phase"] = string(trig.Phase)
	obj["kind"] = string(trig.Kind)
	obj["dedupe_key"] = trig.DedupeKey
	if trig.RunID != "" {
		obj["run_id"] = trig.RunID
	}
	if trig.NodeID != "" {
		obj["node_id"] = trig.NodeID
	}
	if trig.LabID != "" {
		obj["lab_id"] = trig.LabID
	}
	if _, exists := obj["timestamp"]; !exists && !trig.CreatedAt.IsZero() {
		obj["timestamp"] = trig.CreatedAt.UTC().Format(time.RFC3339)
	}
	out, err := json.Marshal(notifyRedactJSONValue(red, obj))
	if err != nil {
		return "", errors.New("campaign notify: payload could not be encoded")
	}
	if len(out) > notifyMaxPayloadBytes {
		return "", errors.New("campaign notify: redacted payload exceeds size limit")
	}
	return string(out), nil
}

func notifyRedactJSONValue(red *vault.Redactor, v any) any {
	switch t := v.(type) {
	case string:
		return notifyRedactString(red, t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = notifyRedactJSONValue(red, item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, item := range t {
			key := notifyRedactString(red, k)
			if notifySensitiveJSONKey(k) {
				out[key] = vault.RedactionMarker
				continue
			}
			out[key] = notifyRedactJSONValue(red, item)
		}
		return out
	default:
		return v
	}
}

// RenderTriggerMessage renders a stable, redacted plain-text trigger
// notification for Telegram. It includes campaign, trigger, phase, kind,
// target, lab, run, node, milestone, timestamp and evidence/trigger link, and
// extracts only an allowlist of safe payload fields: raw exploit code, request
// payloads, metadata and arbitrary detail are never rendered. The exported
// function applies the default vault redactor; NotifyService dispatches use
// the service's configured Redactor for exact-secret redaction.
func RenderTriggerMessage(trig domain.CampaignTrigger, engagementName string) string {
	return notifyRenderTriggerMessage(trig, engagementName, vault.NewRedactor())
}

func notifyRenderTriggerMessage(trig domain.CampaignTrigger, engagementName string, red *vault.Redactor) string {
	if red == nil {
		red = vault.NewRedactor()
	}
	payload, ok := notifyDecodePayloadObject(trig.PayloadRedactedJSON)
	if !ok {
		payload = map[string]any{}
	}

	engagementID := notifyInline(red, trig.EngagementID, 128)
	campaign := engagementID
	if name := notifyInline(red, engagementName, 160); name != "" {
		if engagementID != "" && name != engagementID {
			campaign = name + " (" + engagementID + ")"
		} else {
			campaign = name
		}
	}
	if campaign == "" {
		campaign = "unknown"
	}

	triggerID := notifyInline(red, trig.ID, 128)
	if triggerID == "" {
		triggerID = "unknown"
	}
	phase := notifyInline(red, string(trig.Phase), 64)
	if phase == "" {
		phase = "unknown"
	}
	kind := notifyInline(red, string(trig.Kind), 64)
	if kind == "" {
		kind = "unknown"
	}

	target := notifyInline(red, notifyPayloadString(payload, "target", "target_ref", "host", "asset"), 200)
	if target == "" {
		target = "unspecified"
	}
	lab := notifyInline(red, firstNonEmptyString(trig.LabID, notifyPayloadString(payload, "lab_id", "lab")), 128)
	if lab == "" {
		lab = "none"
	}
	run := notifyInline(red, firstNonEmptyString(trig.RunID, notifyPayloadString(payload, "run_id", "run")), 128)
	if run == "" {
		run = "none"
	}
	node := notifyInline(red, firstNonEmptyString(trig.NodeID, notifyPayloadString(payload, "node_id", "node")), 128)
	if node == "" {
		node = "none"
	}
	milestone := notifyInline(red, notifyPayloadString(payload, "milestone"), 200)
	if milestone == "" {
		milestone = kind
	}
	timestamp := notifyInline(red, notifyPayloadString(payload, "timestamp", "ts", "time"), 64)
	if timestamp == "" {
		if !trig.CreatedAt.IsZero() {
			timestamp = trig.CreatedAt.UTC().Format(time.RFC3339)
		} else {
			timestamp = "unknown"
		}
	}

	link := notifyInline(red, notifyPayloadString(payload, "evidence_link", "event_link", "link"), notifyMaxLinkBytes)
	if !notifySafeLink(link) {
		artifact := notifyInline(red, notifyPayloadString(payload, "evidence_artifact_id", "artifact_id", "evidence_id", "evidence_ref", "artifact_ref"), 128)
		switch {
		case artifact != "":
			link = "/api/v1/artifacts/" + url.PathEscape(artifact)
		case engagementID != "":
			link = "/api/v1/campaigns/" + url.PathEscape(engagementID) + "/triggers"
		default:
			link = "/api/v1/campaigns"
		}
	}

	fields := [][2]string{
		{"campaign", campaign},
		{"trigger", triggerID},
		{"phase", phase},
		{"kind", kind},
		{"target", target},
		{"lab", lab},
		{"run", run},
		{"node", node},
		{"milestone", milestone},
		{"timestamp", timestamp},
		{"link", link},
	}
	// V4 platform summaries may carry safe evidence IDs and proof hashes only
	// (never raw target evidence). They are optional so existing V3 messages
	// remain byte-identical.
	if evidenceID := notifyInline(red, notifyPayloadString(payload, "evidence_id", "evidence_ref"), 128); evidenceID != "" {
		fields = append(fields, [2]string{"evidence", evidenceID})
	}
	if proofHash := notifyInline(red, notifyPayloadString(payload, "proof_sha256", "evidence_sha256"), 128); proofHash != "" {
		fields = append(fields, [2]string{"proof", proofHash})
	}
	var b strings.Builder
	b.WriteString("[Pwnix] Campaign trigger")
	for _, field := range fields {
		b.WriteByte('\n')
		b.WriteString(field[0])
		b.WriteString(": ")
		b.WriteString(field[1])
	}
	return notifyTruncateUTF8(b.String(), notifyMaxMessageBytes)
}

func notifyDecodePayloadObject(raw string) (map[string]any, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}, true
	}
	if len(trimmed) > notifyMaxPayloadBytes {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	obj, ok := root.(map[string]any)
	return obj, ok
}

func notifyPayloadString(payload map[string]any, keys ...string) string {
	for _, key := range keys {
		v, ok := payload[key]
		if !ok || v == nil {
			continue
		}
		if s := notifyExtractString(v, "host", "name", "value", "url", "ref", "target"); strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func notifyExtractString(v any, prefer ...string) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case map[string]any:
		for _, key := range prefer {
			if sub, ok := t[key]; ok {
				if s := notifyExtractString(sub); strings.TrimSpace(s) != "" {
					return s
				}
			}
		}
	}
	return ""
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func notifySafeLink(link string) bool {
	if link == "" || len(link) > notifyMaxLinkBytes || strings.ContainsAny(link, " \t\r\n") {
		return false
	}
	lower := strings.ToLower(link)
	if strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(link)
		return err == nil && strings.EqualFold(u.Scheme, "https") && u.Host != "" && u.User == nil
	}
	if strings.HasPrefix(link, "/") && !strings.HasPrefix(link, "//") {
		return true
	}
	return false
}

func notifyInline(red *vault.Redactor, raw string, maxBytes int) string {
	if raw == "" {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = notifyMaxInlineFieldBytes
	}
	raw = notifyRedactString(red, raw)
	raw = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, raw)
	raw = strings.Join(strings.Fields(raw), " ")
	return notifyTruncateUTF8(raw, maxBytes)
}

func notifyTruncateUTF8(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	b := []byte(s)[:max]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

func notifySafeDetail(red *vault.Redactor, raw string) string {
	detail := notifyInline(red, raw, notifyMaxErrorDetailBytes)
	if detail == "" {
		detail = "delivery failed"
	}
	return detail
}

var (
	notifyAttemptPattern = regexp.MustCompile(`^attempt ([0-9]{1,6})/([0-9]{1,6}): `)
	notifyBotTokenShape  = regexp.MustCompile(`(?i)\b(?:bot)?[0-9]{4,}:[A-Za-z0-9_-]{6,}\b`)
)

// notifyRedactString applies the configured vault redactor plus a conservative
// Telegram bot-token shape guard (bot<digits>:<token> / <digits>:<token>) so
// operator-class Telegram credentials are removed even when the caller did not
// register the exact token with the redactor.
func notifyRedactString(red *vault.Redactor, s string) string {
	if s == "" {
		return s
	}
	if red != nil {
		s = red.RedactString(s)
	}
	return notifyBotTokenShape.ReplaceAllString(s, vault.RedactionMarker)
}

// notifySensitiveJSONKey reports structured keys whose values must always be
// redacted (even when the value is short or the exact secret was not
// registered). This covers JSON-object token/password/secret assignments that
// the redactor's text-pattern mode would otherwise only catch as raw
// "token": "value" text.
func notifySensitiveJSONKey(key string) bool {
	l := strings.ToLower(strings.TrimSpace(key))
	if l == "" {
		return false
	}
	switch l {
	case "token", "secret", "password", "passwd", "pwd",
		"authorization", "proxy-authorization", "cookie", "set-cookie",
		"api_key", "apikey", "api-key", "private_key", "privatekey",
		"credential", "credentials", "bot_token":
		return true
	}
	for _, suffix := range []string{
		"_token", "-token", "_secret", "-secret",
		"_password", "-password", "_passwd", "_pwd",
		"_api_key", "-api-key", "_apikey",
	} {
		if strings.HasSuffix(l, suffix) {
			return true
		}
	}
	return false
}

func notifyFormatAttemptError(attempt, maxAttempts int, detail string) string {
	msg := fmt.Sprintf("attempt %d/%d: %s", attempt, maxAttempts, detail)
	return notifyTruncateUTF8(msg, notifyMaxStoredErrorBytes)
}

func notifyParseAttempts(notifyError string) int {
	trimmed := strings.TrimSpace(notifyError)
	if trimmed == "" {
		return 0
	}
	if m := notifyAttemptPattern.FindStringSubmatch(trimmed); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			return n
		}
	}
	// Legacy/foreign error text without the attempt prefix still counts as one
	// failed attempt so retries remain bounded.
	return 1
}

func notifyAttemptDeliveryErr(red *vault.Redactor, id string, attempt, maxAttempts int, detail string) error {
	msg := fmt.Sprintf("campaign notify: trigger %s attempt %d/%d failed: %s",
		notifyInline(red, id, 128), attempt, maxAttempts, detail)
	return notifySafeErr(red, errors.New(msg))
}

func notifySafeErr(red *vault.Redactor, err error) error {
	if err == nil {
		return nil
	}
	msg := notifyInline(red, err.Error(), 2048)
	if msg == "" {
		msg = "campaign notify error"
	}
	return errors.New(msg)
}

func (s *NotifyService) appendAuditEvent(ctx context.Context, trig domain.CampaignTrigger, kind string, attempt, maxAttempts int, detail string, notifiedAt, eventTime time.Time, red *vault.Redactor) error {
	payload := map[string]any{
		"trigger_id":    notifyInline(red, trig.ID, notifyMaxAuditFieldBytes),
		"engagement_id": notifyInline(red, trig.EngagementID, notifyMaxAuditFieldBytes),
		"phase":         string(trig.Phase),
		"kind":          string(trig.Kind),
		"attempt":       attempt,
		"max_attempts":  maxAttempts,
	}
	if trig.RunID != "" {
		payload["run_id"] = notifyInline(red, trig.RunID, notifyMaxAuditFieldBytes)
	}
	if trig.NodeID != "" {
		payload["node_id"] = notifyInline(red, trig.NodeID, notifyMaxAuditFieldBytes)
	}
	if trig.LabID != "" {
		payload["lab_id"] = notifyInline(red, trig.LabID, notifyMaxAuditFieldBytes)
	}
	if detail != "" {
		payload["error"] = notifyInline(red, detail, notifyMaxErrorDetailBytes)
	}
	if !notifiedAt.IsZero() {
		payload["notified_at"] = notifiedAt.UTC().Format(time.RFC3339)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return errors.New("campaign notify: encode audit event failed")
	}
	var runID *string
	if trig.RunID != "" {
		v := trig.RunID
		runID = &v
	}
	ev := domain.Event{
		RunID:       runID,
		Ts:          eventTime.UTC(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     trig.EngagementID,
		NodeID:      trig.NodeID,
		PayloadJSON: string(raw),
	}
	if _, err := s.Store.AppendEvent(ctx, ev); err != nil {
		return fmt.Errorf("campaign notify: append audit event: %w", err)
	}
	return nil
}
