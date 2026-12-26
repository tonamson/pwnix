package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/notify"
	"pwnix/internal/store"
)

// V2 U8 Task 3 notification job handler, dedupe and retry policy.
//
// notify_finding jobs are asynchronous and best-effort: enqueue/send failures
// are recorded on notification_deliveries and hash-chained audit events but
// never fail runs or findings. Delivery dedupe is enforced by the store's
// (channel_id, dedupe_key) unique key; the job dedupe key is
// payload.DedupeKey + ":" + chatID. Bot tokens are decrypted only in memory,
// never included in errors/events/logs, and every persisted error is redacted.

const (
	// EventNotificationSent is emitted after a chat message is delivered.
	EventNotificationSent = "notification_sent"
	// EventNotificationFailed is emitted when enqueue or delivery fails.
	EventNotificationFailed = "notification_failed"

	notifyFindingMaxAttempts        = 3
	notifyFindingBaseBackoff        = 500 * time.Millisecond
	notifyFindingMaxBackoff         = 30 * time.Second
	notifyFindingMaxErrorRunes      = 512
	notifyFindingMaxDedupeBaseBytes = 400
	notifyFindingMaxIDBytes         = 128
)

// NotifyFindingPayload is the queue payload for notify_finding jobs. Finding
// events carry FindingID; chain events carry ChainID. DedupeKey is computed by
// the caller (for example finding:<id>:<eventKind> or
// chain:<id>:<eventKind>:<severity>).
type NotifyFindingPayload struct {
	FindingID    string `json:"finding_id,omitempty"`
	ChainID      string `json:"chain_id,omitempty"`
	EventKind    string `json:"event_kind"`
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id,omitempty"`
	Severity     string `json:"severity"`
	DedupeKey    string `json:"dedupe_key"`
}

func validateNotifyPayloadID(field, value string) error {
	if value == "" {
		return fmt.Errorf("engine: notify_finding payload missing %s", field)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("engine: notify_finding payload %s must not have surrounding whitespace", field)
	}
	if len(value) > notifyFindingMaxIDBytes {
		return fmt.Errorf("engine: notify_finding payload %s exceeds %d bytes", field, notifyFindingMaxIDBytes)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("engine: notify_finding payload %s contains control characters", field)
		}
	}
	return nil
}

func validateNotifyFindingPayload(payload NotifyFindingPayload) error {
	switch payload.EventKind {
	case domain.NotificationEventNewFinding, domain.NotificationEventFindingVerified:
		if payload.FindingID == "" {
			return errors.New("engine: notify_finding payload missing finding_id")
		}
		if payload.ChainID != "" {
			return errors.New("engine: notify_finding finding event must not include chain_id")
		}
	case domain.NotificationEventChainCreated, domain.NotificationEventChainUpgraded:
		if payload.ChainID == "" {
			return errors.New("engine: notify_finding payload missing chain_id")
		}
		if payload.FindingID != "" {
			return errors.New("engine: notify_finding chain event must not include finding_id")
		}
	default:
		return fmt.Errorf("engine: notify_finding payload has unknown event_kind %q", payload.EventKind)
	}
	if err := validateNotifyPayloadID("engagement_id", payload.EngagementID); err != nil {
		return err
	}
	if payload.FindingID != "" {
		if err := validateNotifyPayloadID("finding_id", payload.FindingID); err != nil {
			return err
		}
	}
	if payload.ChainID != "" {
		if err := validateNotifyPayloadID("chain_id", payload.ChainID); err != nil {
			return err
		}
	}
	if payload.RunID != "" {
		if err := validateNotifyPayloadID("run_id", payload.RunID); err != nil {
			return err
		}
	}
	if !domain.Severity(payload.Severity).Valid() {
		return fmt.Errorf("engine: notify_finding payload has invalid severity %q", payload.Severity)
	}
	if payload.DedupeKey == "" {
		return errors.New("engine: notify_finding payload missing dedupe_key")
	}
	if strings.TrimSpace(payload.DedupeKey) != payload.DedupeKey {
		return errors.New("engine: notify_finding payload dedupe_key must not have surrounding whitespace")
	}
	if len(payload.DedupeKey) > notifyFindingMaxDedupeBaseBytes {
		return fmt.Errorf("engine: notify_finding payload dedupe_key exceeds %d bytes", notifyFindingMaxDedupeBaseBytes)
	}
	for _, r := range payload.DedupeKey {
		if r < 0x20 || r == 0x7f {
			return errors.New("engine: notify_finding payload dedupe_key contains control characters")
		}
	}
	return nil
}

func decodeNotifyFindingPayload(raw []byte) (NotifyFindingPayload, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var payload NotifyFindingPayload
	if err := dec.Decode(&payload); err != nil {
		return NotifyFindingPayload{}, fmt.Errorf("engine: decode notify_finding job payload: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return NotifyFindingPayload{}, errors.New("engine: decode notify_finding job payload: trailing data")
	}
	if err := validateNotifyFindingPayload(payload); err != nil {
		return NotifyFindingPayload{}, err
	}
	return payload, nil
}

// EnqueueNotification enqueues one notify_finding job. The payload must be
// valid and carry a caller-computed dedupe key.
func (e *Engine) EnqueueNotification(ctx context.Context, payload NotifyFindingPayload) (string, error) {
	if ctx == nil {
		return "", errors.New("engine: context is required")
	}
	if err := validateNotifyFindingPayload(payload); err != nil {
		return "", err
	}
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("engine: encode notify_finding job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindNotifyFinding, raw, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue notify_finding job: %w", err)
	}
	return id, nil
}

// EnqueueNotificationBestEffort never fails the caller: enqueue/validation
// errors are logged and recorded as a redacted notification_failed event. The
// returned error is always nil (kept for API symmetry with
// EnqueueNotification).
func (e *Engine) EnqueueNotificationBestEffort(ctx context.Context, payload NotifyFindingPayload) (string, error) {
	if e == nil {
		return "", nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	id, err := e.EnqueueNotification(ctx, payload)
	if err == nil {
		return id, nil
	}
	msg := e.sanitizeNotifyError(err, "")
	slog.Default().Warn("engine: enqueue notification failed", "error", msg)
	if e.Store != nil {
		_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
			"stage": "enqueue",
			"error": msg,
		})
	}
	return "", nil
}

func notifySeverityRank(severity string) int {
	switch domain.Severity(severity) {
	case domain.SeverityInfo:
		return 0
	case domain.SeverityLow:
		return 1
	case domain.SeverityMedium:
		return 2
	case domain.SeverityHigh:
		return 3
	case domain.SeverityCritical:
		return 4
	default:
		return -1
	}
}

func notifyChannelMatches(ch domain.NotificationChannel, payload NotifyFindingPayload) (bool, error) {
	if notifySeverityRank(payload.Severity) < notifySeverityRank(string(ch.MinSeverity)) {
		return false, nil
	}
	var engagementFilter []string
	if err := json.Unmarshal([]byte(ch.EngagementFilterJSON), &engagementFilter); err != nil {
		return false, errors.New("invalid engagement_filter_json")
	}
	if len(engagementFilter) > 0 {
		found := false
		for _, id := range engagementFilter {
			if id == payload.EngagementID {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	var notifyOn []string
	if err := json.Unmarshal([]byte(ch.NotifyOnJSON), &notifyOn); err != nil {
		return false, errors.New("invalid notify_on_json")
	}
	for _, eventKind := range notifyOn {
		if eventKind == payload.EventKind {
			return true, nil
		}
	}
	return false, nil
}

func notifyRetryDelay(failedAttempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		if retryAfter > notifyFindingMaxBackoff {
			return notifyFindingMaxBackoff
		}
		return retryAfter
	}
	if failedAttempt < 1 {
		failedAttempt = 1
	}
	delay := notifyFindingBaseBackoff
	for i := 1; i < failedAttempt; i++ {
		delay *= 2
		if delay >= notifyFindingMaxBackoff {
			return notifyFindingMaxBackoff
		}
	}
	if delay > notifyFindingMaxBackoff {
		return notifyFindingMaxBackoff
	}
	return delay
}

func (e *Engine) sleepNotifyContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if e != nil && e.Sleep != nil {
		return e.Sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (e *Engine) sanitizeNotifyError(err error, token string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	msg = notify.RedactToken(msg, token)
	if e != nil {
		if red := e.effectiveRedactor(); red != nil {
			msg = red.RedactString(msg)
		}
	}
	msg = notify.RedactToken(msg, token)
	msg = strings.Join(strings.Fields(msg), " ")
	if msg == "" {
		msg = "notification failed"
	}
	return truncateRunes(msg, notifyFindingMaxErrorRunes)
}

func (e *Engine) appendNotificationEvent(ctx context.Context, payload NotifyFindingPayload, kind string, extra map[string]any) error {
	if e == nil || e.Store == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	body := map[string]any{
		"event_kind":    payload.EventKind,
		"engagement_id": payload.EngagementID,
		"finding_id":    payload.FindingID,
		"chain_id":      payload.ChainID,
		"run_id":        payload.RunID,
		"severity":      payload.Severity,
		"dedupe_key":    payload.DedupeKey,
	}
	for key, value := range extra {
		body[key] = value
	}
	var runPtr *string
	if strings.TrimSpace(payload.RunID) != "" {
		runID := payload.RunID
		runPtr = &runID
	}
	return e.appendEvent(ctx, runPtr, "", kind, domain.EventActorSystem, "notifier", body)
}

func (e *Engine) loadNotifyEventFacts(ctx context.Context, payload NotifyFindingPayload) (notify.NotifyEvent, error) {
	engagementName := ""
	if engagement, err := e.Store.GetEngagement(ctx, payload.EngagementID); err == nil && engagement != nil {
		engagementName = engagement.Name
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return notify.NotifyEvent{}, fmt.Errorf("load engagement: %w", err)
	}
	event := notify.NotifyEvent{
		EventKind:      payload.EventKind,
		EngagementName: engagementName,
		RunID:          payload.RunID,
	}
	switch payload.EventKind {
	case domain.NotificationEventNewFinding, domain.NotificationEventFindingVerified:
		finding, err := e.Store.GetFinding(ctx, payload.FindingID)
		if err != nil {
			return notify.NotifyEvent{}, fmt.Errorf("load finding: %w", err)
		}
		if finding.EngagementID != payload.EngagementID {
			return notify.NotifyEvent{}, errors.New("finding engagement does not match payload engagement_id")
		}
		if event.RunID == "" {
			event.RunID = finding.RunID
		}
		event.Finding = finding
	case domain.NotificationEventChainCreated, domain.NotificationEventChainUpgraded:
		chain, err := e.Store.GetFindingChain(ctx, payload.ChainID)
		if err != nil {
			return notify.NotifyEvent{}, fmt.Errorf("load chain: %w", err)
		}
		if chain.EngagementID != payload.EngagementID {
			return notify.NotifyEvent{}, errors.New("chain engagement does not match payload engagement_id")
		}
		steps, err := e.Store.ListFindingChainSteps(ctx, chain.ID)
		if err != nil {
			return notify.NotifyEvent{}, fmt.Errorf("load chain steps: %w", err)
		}
		memberTitles := map[string]string{}
		memberIDs := make([]string, 0, len(steps))
		for _, step := range steps {
			memberIDs = append(memberIDs, step.FindingID)
		}
		if len(memberIDs) > 0 {
			members, err := e.Store.ListFindingsByIDs(ctx, memberIDs)
			if err != nil {
				return notify.NotifyEvent{}, fmt.Errorf("load chain members: %w", err)
			}
			for _, member := range members {
				if member.EngagementID == chain.EngagementID {
					memberTitles[member.ID] = member.Title
				}
			}
		}
		if event.RunID == "" {
			event.RunID = chain.RunID
		}
		event.Chain = chain
		event.Steps = steps
		event.MemberTitles = memberTitles
	}
	return event, nil
}

// ExecuteNotifyFinding runs one notify_finding job. Malformed payloads return
// an error so poison jobs are visible to the queue; once the payload is valid,
// all channel/delivery/send failures are recorded on notification_deliveries
// and notification_failed events and the job returns nil (best-effort, never
// failing runs or findings).
func (e *Engine) ExecuteNotifyFinding(ctx context.Context, payload NotifyFindingPayload) error {
	if err := validateNotifyFindingPayload(payload); err != nil {
		return err
	}
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if e.NotifyPolicy != nil {
		allowed, perr := e.NotifyPolicy.ExternalDeliveryAllowed(ctx, payload.EngagementID)
		if perr != nil || !allowed {
			if e.LocalNotifications != nil {
				_ = e.LocalNotifications.CreateLocal(ctx, notify.LocalNotification{
					EngagementID: payload.EngagementID, Kind: "incident", Severity: payload.Severity,
					Summary: "finding=" + payload.FindingID + " event=" + payload.EventKind,
				})
			}
			_ = e.appendNotificationEvent(ctx, payload, "notification_suppressed", map[string]any{
				"reason": "external delivery suppressed by anonymity policy",
			})
			return nil
		}
	}
	if e.Notifier == nil {
		return nil
	}
	event, err := e.loadNotifyEventFacts(ctx, payload)
	if err != nil {
		msg := e.sanitizeNotifyError(err, "")
		_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
			"stage": "facts",
			"error": msg,
		})
		return nil
	}
	channels, err := e.Store.ListNotificationChannels(ctx)
	if err != nil {
		msg := e.sanitizeNotifyError(err, "")
		_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
			"stage": "channels",
			"error": msg,
		})
		return nil
	}
	for _, channel := range channels {
		if !channel.Enabled || channel.Kind != domain.NotificationChannelKindTelegram {
			continue
		}
		matches, matchErr := notifyChannelMatches(channel, payload)
		if matchErr != nil {
			msg := e.sanitizeNotifyError(matchErr, "")
			_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
				"stage":      "channel_config",
				"channel_id": channel.ID,
				"error":      msg,
			})
			continue
		}
		if !matches {
			continue
		}
		e.executeNotifyChannel(ctx, e.Notifier, payload, event, channel)
	}
	return nil
}

func (e *Engine) executeNotifyChannel(ctx context.Context, notifier *notify.Service, payload NotifyFindingPayload, event notify.NotifyEvent, channel domain.NotificationChannel) {
	chatIDs, err := notify.ParseChatIDsJSON(channel.ChatIDsJSON)
	if err != nil {
		msg := e.sanitizeNotifyError(err, "")
		_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
			"stage":      "channel_chat_ids",
			"channel_id": channel.ID,
			"error":      msg,
		})
		return
	}
	if notifier.Sealer == nil {
		_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
			"stage":      "channel_decrypt",
			"channel_id": channel.ID,
			"error":      "notification sealer is not configured",
		})
		return
	}
	plain, err := notifier.Sealer.Open(channel.BotTokenEncrypted)
	if err != nil {
		_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
			"stage":      "channel_decrypt",
			"channel_id": channel.ID,
			"error":      "decrypt channel bot token failed",
		})
		return
	}
	token := string(plain)
	for _, chatID := range chatIDs {
		e.executeNotifyChat(ctx, notifier, payload, event, channel, token, chatID)
	}
}

func (e *Engine) executeNotifyChat(ctx context.Context, notifier *notify.Service, payload NotifyFindingPayload, event notify.NotifyEvent, channel domain.NotificationChannel, token string, chatID int64) {
	now := e.now()
	chatIDText := strconv.FormatInt(chatID, 10)
	delivery := domain.NotificationDelivery{
		ID:        uuid.NewString(),
		ChannelID: channel.ID,
		DedupeKey: payload.DedupeKey + ":" + chatIDText,
		EventKind: payload.EventKind,
		FindingID: payload.FindingID,
		ChainID:   payload.ChainID,
		RunID:     payload.RunID,
		ChatID:    chatIDText,
		Status:    domain.NotificationDeliveryStatusQueued,
		CreatedAt: now,
		UpdatedAt: now,
	}
	created, err := e.Store.InsertNotificationDeliveryIfNew(ctx, delivery)
	if err != nil {
		msg := e.sanitizeNotifyError(err, token)
		_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
			"stage":      "delivery_insert",
			"channel_id": channel.ID,
			"chat_id":    chatIDText,
			"error":      msg,
		})
		return
	}
	if !created {
		return
	}
	text, err := notifier.RenderMessage(ctx, event)
	if err != nil {
		msg := e.sanitizeNotifyError(err, token)
		delivery.Status = domain.NotificationDeliveryStatusFailed
		delivery.LastError = msg
		delivery.UpdatedAt = e.now()
		_ = e.Store.UpdateNotificationDelivery(ctx, delivery)
		_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
			"stage":       "render",
			"delivery_id": delivery.ID,
			"channel_id":  channel.ID,
			"chat_id":     chatIDText,
			"attempts":    0,
			"error":       msg,
		})
		return
	}
	sum := sha256.Sum256([]byte(text))
	delivery.MessageSHA256 = hex.EncodeToString(sum[:])

	attempts := 0
	for attempts < notifyFindingMaxAttempts {
		attempts++
		messageID, retryAfter, sendErr := notifier.SendTelegram(ctx, token, chatID, text)
		if sendErr == nil {
			sentAt := e.now()
			delivery.Status = domain.NotificationDeliveryStatusSent
			delivery.Attempts = attempts
			delivery.LastError = ""
			delivery.SentAt = sentAt
			delivery.UpdatedAt = sentAt
			_ = e.Store.UpdateNotificationDelivery(ctx, delivery)
			_ = e.appendNotificationEvent(ctx, payload, EventNotificationSent, map[string]any{
				"stage":          "sent",
				"delivery_id":    delivery.ID,
				"channel_id":     channel.ID,
				"chat_id":        chatIDText,
				"attempts":       attempts,
				"message_id":     messageID,
				"message_sha256": delivery.MessageSHA256,
			})
			return
		}
		msg := e.sanitizeNotifyError(sendErr, token)
		delivery.Attempts = attempts
		delivery.LastError = msg
		delivery.UpdatedAt = e.now()
		retryable := errors.Is(sendErr, notify.ErrTelegramRetryable)
		if !retryable || attempts >= notifyFindingMaxAttempts {
			delivery.Status = domain.NotificationDeliveryStatusFailed
			_ = e.Store.UpdateNotificationDelivery(ctx, delivery)
			_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
				"stage":       "send",
				"delivery_id": delivery.ID,
				"channel_id":  channel.ID,
				"chat_id":     chatIDText,
				"attempts":    attempts,
				"retryable":   retryable,
				"error":       msg,
			})
			return
		}
		delivery.Status = domain.NotificationDeliveryStatusRetrying
		_ = e.Store.UpdateNotificationDelivery(ctx, delivery)
		wait := notifyRetryDelay(attempts, retryAfter)
		if wait > 0 {
			if sleepErr := e.sleepNotifyContext(ctx, wait); sleepErr != nil {
				delivery.Status = domain.NotificationDeliveryStatusFailed
				delivery.LastError = e.sanitizeNotifyError(fmt.Errorf("notification retry canceled: %w", sleepErr), token)
				delivery.UpdatedAt = e.now()
				_ = e.Store.UpdateNotificationDelivery(ctx, delivery)
				_ = e.appendNotificationEvent(ctx, payload, EventNotificationFailed, map[string]any{
					"stage":       "retry_wait",
					"delivery_id": delivery.ID,
					"channel_id":  channel.ID,
					"chat_id":     chatIDText,
					"attempts":    attempts,
					"error":       delivery.LastError,
				})
				return
			}
		}
	}
}
