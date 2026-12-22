package domain

import (
	"fmt"
	"strings"
	"time"
)

// Notification channel/delivery domain types (V2 U8 Task 1).
//
// BotTokenEncrypted is opaque ciphertext produced by the notification service
// (AES-256-GCM via secrets.Sealer). The raw token is never part of the domain
// model; API/UI code must use MaskedNotificationChannel. Store validation
// never echoes the encrypted bytes or derived plaintext in errors.

const (
	NotificationChannelKindTelegram = "telegram"

	NotificationEventNewFinding      = "new_finding"
	NotificationEventFindingVerified = "finding_verified"
	NotificationEventChainCreated    = "chain_created"
	NotificationEventChainUpgraded   = "chain_upgraded"

	DefaultNotifyOnJSON = `["new_finding","finding_verified","chain_created","chain_upgraded"]`

	NotificationDeliveryStatusQueued   = "queued"
	NotificationDeliveryStatusRetrying = "retrying"
	NotificationDeliveryStatusSent     = "sent"
	NotificationDeliveryStatusFailed   = "failed"
	NotificationDeliveryStatusSkipped  = "skipped"
)

const maxNotificationKeyLen = 512

func ValidNotificationChannelKind(kind string) bool {
	return kind == NotificationChannelKindTelegram
}

func ValidNotificationDeliveryStatus(status string) bool {
	switch status {
	case NotificationDeliveryStatusQueued, NotificationDeliveryStatusRetrying,
		NotificationDeliveryStatusSent, NotificationDeliveryStatusFailed,
		NotificationDeliveryStatusSkipped:
		return true
	}
	return false
}

// NotificationChannel is one encrypted outbound notification channel config.
type NotificationChannel struct {
	ID                   string    `json:"id"`
	Name                 string    `json:"name"`
	Kind                 string    `json:"kind"`
	BotTokenEncrypted    []byte    `json:"-"`
	ChatIDsJSON          string    `json:"chat_ids_json"`
	Enabled              bool      `json:"enabled"`
	MinSeverity          Severity  `json:"min_severity"`
	NotifyOnJSON         string    `json:"notify_on_json"`
	EngagementFilterJSON string    `json:"engagement_filter_json"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

func (c NotificationChannel) Validate() error {
	if err := validateTopologyID("notification channel id", c.ID); err != nil {
		return err
	}
	if err := validateFindingName("notification channel name", c.Name); err != nil {
		return err
	}
	if !ValidNotificationChannelKind(c.Kind) {
		return fmt.Errorf("unknown notification channel kind %q", c.Kind)
	}
	if len(c.BotTokenEncrypted) == 0 {
		return fmt.Errorf("notification channel bot_token_encrypted is required")
	}
	if err := validateTopologyJSON("notification channel chat_ids_json", c.ChatIDsJSON, "array"); err != nil {
		return err
	}
	if !c.MinSeverity.Valid() {
		return fmt.Errorf("unknown notification channel min_severity %q", c.MinSeverity)
	}
	if err := validateTopologyJSON("notification channel notify_on_json", c.NotifyOnJSON, "array"); err != nil {
		return err
	}
	if err := validateTopologyJSON("notification channel engagement_filter_json", c.EngagementFilterJSON, "array"); err != nil {
		return err
	}
	return nil
}

// MaskedNotificationChannel is the safe read view of a channel: it carries
// only whether a token is set and a fixed mask, never ciphertext or plaintext.
type MaskedNotificationChannel struct {
	ID                   string    `json:"id"`
	Name                 string    `json:"name"`
	Kind                 string    `json:"kind"`
	TokenSet             bool      `json:"token_set"`
	TokenMasked          string    `json:"token_masked"`
	ChatIDsJSON          string    `json:"chat_ids_json"`
	Enabled              bool      `json:"enabled"`
	MinSeverity          Severity  `json:"min_severity"`
	NotifyOnJSON         string    `json:"notify_on_json"`
	EngagementFilterJSON string    `json:"engagement_filter_json"`
	UpdatedAt            time.Time `json:"updated_at"`
}

func MaskNotificationChannel(c NotificationChannel) MaskedNotificationChannel {
	m := MaskedNotificationChannel{
		ID:                   c.ID,
		Name:                 c.Name,
		Kind:                 c.Kind,
		TokenSet:             len(c.BotTokenEncrypted) > 0,
		ChatIDsJSON:          c.ChatIDsJSON,
		Enabled:              c.Enabled,
		MinSeverity:          c.MinSeverity,
		NotifyOnJSON:         c.NotifyOnJSON,
		EngagementFilterJSON: c.EngagementFilterJSON,
		UpdatedAt:            c.UpdatedAt,
	}
	if m.TokenSet {
		m.TokenMasked = "****"
	}
	return m
}

func (c NotificationChannel) Masked() MaskedNotificationChannel {
	return MaskNotificationChannel(c)
}

// NotificationDelivery records one per-chat delivery attempt stream, deduped
// by (ChannelID, DedupeKey). LastError must be redacted by callers/store.
type NotificationDelivery struct {
	ID            string    `json:"id"`
	ChannelID     string    `json:"channel_id"`
	DedupeKey     string    `json:"dedupe_key"`
	EventKind     string    `json:"event_kind"`
	FindingID     string    `json:"finding_id"`
	ChainID       string    `json:"chain_id"`
	RunID         string    `json:"run_id"`
	ChatID        string    `json:"chat_id"`
	Status        string    `json:"status"`
	Attempts      int       `json:"attempts"`
	LastError     string    `json:"last_error"`
	MessageSHA256 string    `json:"message_sha256"`
	SentAt        time.Time `json:"sent_at"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (d NotificationDelivery) Validate() error {
	if err := validateTopologyID("notification delivery id", d.ID); err != nil {
		return err
	}
	if err := validateTopologyID("notification delivery channel_id", d.ChannelID); err != nil {
		return err
	}
	if strings.TrimSpace(d.DedupeKey) == "" {
		return fmt.Errorf("notification delivery dedupe_key is required")
	}
	if len(d.DedupeKey) > maxNotificationKeyLen {
		return fmt.Errorf("notification delivery dedupe_key exceeds %d bytes", maxNotificationKeyLen)
	}
	if strings.TrimSpace(d.DedupeKey) != d.DedupeKey {
		return fmt.Errorf("notification delivery dedupe_key must not have surrounding whitespace")
	}
	if err := validateFindingText("notification delivery dedupe_key", d.DedupeKey); err != nil {
		return err
	}
	if strings.TrimSpace(d.EventKind) == "" {
		return fmt.Errorf("notification delivery event_kind is required")
	}
	if err := validateFindingText("notification delivery event_kind", d.EventKind); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"notification delivery finding_id": d.FindingID,
		"notification delivery chain_id":   d.ChainID,
		"notification delivery run_id":     d.RunID,
	} {
		if v == "" {
			continue
		}
		if err := validateTopologyID(field, v); err != nil {
			return err
		}
	}
	if strings.TrimSpace(d.ChatID) == "" {
		return fmt.Errorf("notification delivery chat_id is required")
	}
	if len(d.ChatID) > 128 {
		return fmt.Errorf("notification delivery chat_id exceeds 128 bytes")
	}
	if err := validateFindingText("notification delivery chat_id", d.ChatID); err != nil {
		return err
	}
	if !ValidNotificationDeliveryStatus(d.Status) {
		return fmt.Errorf("unknown notification delivery status %q", d.Status)
	}
	if d.Attempts < 0 {
		return fmt.Errorf("notification delivery attempts must be non-negative")
	}
	if err := validateFindingText("notification delivery last_error", d.LastError); err != nil {
		return err
	}
	if err := validateFindingText("notification delivery message_sha256", d.MessageSHA256); err != nil {
		return err
	}
	return nil
}
