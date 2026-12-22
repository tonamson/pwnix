package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/domain"
)

// Notification channel and delivery persistence (V2 U8 Task 1).
//
// Channel tokens are stored only as opaque encrypted bytes and are never
// logged or included in returned errors. Missing rows map to ErrNotFound and
// duplicate IDs or (channel_id, dedupe_key) pairs map to ErrConflict.

const notificationChannelCols = `id, name, kind, bot_token_encrypted, chat_ids_json, enabled, min_severity, notify_on_json, engagement_filter_json, created_at, updated_at`

const notificationDeliveryCols = `id, channel_id, dedupe_key, event_kind, finding_id, chain_id, run_id, chat_id, status, attempts, last_error, message_sha256, sent_at, created_at, updated_at`

func validateNotifyStoreID(field, v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(v) > 128 {
		return fmt.Errorf("%s exceeds 128 bytes", field)
	}
	if strings.TrimSpace(v) != v {
		return fmt.Errorf("%s must not have surrounding whitespace", field)
	}
	return validateAutoStoreText(field, v, 128)
}

func validateNotifyStoreText(field, v string) error {
	return validateAutoStoreText(field, v, 8192)
}

// telegramBotTokenPattern is the store-level defensive floor for redacting
// Telegram bot tokens from persisted delivery errors even when no operator
// redactor is installed. It strips "bot<digits>:<token>" and bare
// "<digits>:<token>" forms before the optional shared redactor runs.
var telegramBotTokenPattern = regexp.MustCompile(`bot\d+:[A-Za-z0-9_-]+|\d+:[A-Za-z0-9_-]{20,}`)

func (s *Store) redactNotificationError(raw string) string {
	if raw == "" {
		return raw
	}
	redacted := telegramBotTokenPattern.ReplaceAllString(raw, "[REDACTED]")
	return s.redactString(redacted)
}

func (s *Store) normalizeNotificationChannelForCreate(ch domain.NotificationChannel) domain.NotificationChannel {
	if ch.Kind == "" {
		ch.Kind = domain.NotificationChannelKindTelegram
	}
	if strings.TrimSpace(ch.ChatIDsJSON) == "" {
		ch.ChatIDsJSON = "[]"
	}
	if ch.MinSeverity == "" {
		ch.MinSeverity = domain.SeverityLow
	}
	if strings.TrimSpace(ch.NotifyOnJSON) == "" {
		ch.NotifyOnJSON = domain.DefaultNotifyOnJSON
	}
	if strings.TrimSpace(ch.EngagementFilterJSON) == "" {
		ch.EngagementFilterJSON = "[]"
	}
	now := s.nowUTC()
	if ch.CreatedAt.IsZero() {
		ch.CreatedAt = now
	} else {
		ch.CreatedAt = ch.CreatedAt.UTC()
	}
	if ch.UpdatedAt.IsZero() {
		ch.UpdatedAt = ch.CreatedAt
	} else {
		ch.UpdatedAt = ch.UpdatedAt.UTC()
	}
	return ch
}

func (s *Store) normalizeNotificationChannelForUpdate(ch domain.NotificationChannel) domain.NotificationChannel {
	if ch.Kind == "" {
		ch.Kind = domain.NotificationChannelKindTelegram
	}
	if strings.TrimSpace(ch.ChatIDsJSON) == "" {
		ch.ChatIDsJSON = "[]"
	}
	if ch.MinSeverity == "" {
		ch.MinSeverity = domain.SeverityLow
	}
	if strings.TrimSpace(ch.NotifyOnJSON) == "" {
		ch.NotifyOnJSON = domain.DefaultNotifyOnJSON
	}
	if strings.TrimSpace(ch.EngagementFilterJSON) == "" {
		ch.EngagementFilterJSON = "[]"
	}
	if ch.UpdatedAt.IsZero() {
		ch.UpdatedAt = s.nowUTC()
	} else {
		ch.UpdatedAt = ch.UpdatedAt.UTC()
	}
	return ch
}

func scanNotificationChannel(sc scanner) (domain.NotificationChannel, error) {
	var ch domain.NotificationChannel
	var enabled int
	var minSeverity, createdAt, updatedAt string
	if err := sc.Scan(&ch.ID, &ch.Name, &ch.Kind, &ch.BotTokenEncrypted, &ch.ChatIDsJSON,
		&enabled, &minSeverity, &ch.NotifyOnJSON, &ch.EngagementFilterJSON, &createdAt, &updatedAt); err != nil {
		return ch, err
	}
	if !domain.ValidNotificationChannelKind(ch.Kind) {
		return domain.NotificationChannel{}, fmt.Errorf("stored notification channel %s has invalid kind %q", ch.ID, ch.Kind)
	}
	ch.MinSeverity = domain.Severity(minSeverity)
	if !ch.MinSeverity.Valid() {
		return domain.NotificationChannel{}, fmt.Errorf("stored notification channel %s has invalid min_severity %q", ch.ID, minSeverity)
	}
	ch.Enabled = enabled != 0
	ch.CreatedAt = parseTime(createdAt)
	ch.UpdatedAt = parseTime(updatedAt)
	return ch, nil
}

func getNotificationChannelQ(ctx context.Context, q queryRower, id string) (*domain.NotificationChannel, error) {
	ch, err := scanNotificationChannel(q.QueryRowContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &ch, nil
}

func (s *Store) CreateNotificationChannel(ctx context.Context, ch domain.NotificationChannel) error {
	ch = s.normalizeNotificationChannelForCreate(ch)
	if err := ch.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO notification_channels (`+notificationChannelCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		ch.ID, ch.Name, ch.Kind, ch.BotTokenEncrypted, ch.ChatIDsJSON, boolInt(ch.Enabled),
		string(ch.MinSeverity), ch.NotifyOnJSON, ch.EngagementFilterJSON,
		formatTime(ch.CreatedAt), formatTime(ch.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *Store) GetNotificationChannel(ctx context.Context, id string) (*domain.NotificationChannel, error) {
	return getNotificationChannelQ(ctx, s.db, id)
}

// ListNotificationChannels lists all channels ordered by created_at then id.
func (s *Store) ListNotificationChannels(ctx context.Context) ([]domain.NotificationChannel, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.NotificationChannel{}
	for rows.Next() {
		ch, err := scanNotificationChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

// UpdateNotificationChannel replaces the mutable channel fields. created_at is
// never changed; a missing row maps to ErrNotFound.
func (s *Store) UpdateNotificationChannel(ctx context.Context, ch domain.NotificationChannel) error {
	ch = s.normalizeNotificationChannelForUpdate(ch)
	if err := ch.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE notification_channels SET name=?, kind=?, bot_token_encrypted=?, chat_ids_json=?, enabled=?, min_severity=?, notify_on_json=?, engagement_filter_json=?, updated_at=? WHERE id=?`,
		ch.Name, ch.Kind, ch.BotTokenEncrypted, ch.ChatIDsJSON, boolInt(ch.Enabled),
		string(ch.MinSeverity), ch.NotifyOnJSON, ch.EngagementFilterJSON,
		formatTime(ch.UpdatedAt), ch.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// NotificationChannelPatch describes a partial notification channel update
// for PatchNotificationChannel. Nil pointer fields and a nil
// BotTokenEncrypted preserve the stored value, so a partial update only
// touches the supplied columns and never overwrites a concurrent change with a
// stale full-row snapshot.
type NotificationChannelPatch struct {
	Name                 *string
	Kind                 *string
	BotTokenEncrypted    []byte
	ChatIDsJSON          *string
	Enabled              *bool
	MinSeverity          *domain.Severity
	NotifyOnJSON         *string
	EngagementFilterJSON *string
	UpdatedAt            time.Time
}

// PatchNotificationChannel atomically applies a partial channel update inside
// a BEGIN IMMEDIATE transaction. It reads the latest row, applies only the
// supplied fields (nil BotTokenEncrypted leaves the sealed token untouched),
// validates the merged row and writes it back. Immediate transaction
// serialization prevents concurrent name/config updates from clobbering a
// token rotation (and vice versa). A missing row maps to ErrNotFound.
func (s *Store) PatchNotificationChannel(ctx context.Context, id string, patch NotificationChannelPatch) (*domain.NotificationChannel, error) {
	if err := validateNotifyStoreID("notification channel id", id); err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, errors.New("store: context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var updated domain.NotificationChannel
	err := s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		existing, err := getNotificationChannelQ(ctx, conn, id)
		if err != nil {
			return err
		}
		ch := *existing
		if patch.Name != nil {
			ch.Name = *patch.Name
		}
		if patch.Kind != nil {
			ch.Kind = *patch.Kind
		}
		if patch.BotTokenEncrypted != nil {
			if len(patch.BotTokenEncrypted) == 0 {
				return errors.New("notification channel bot_token_encrypted must not be empty")
			}
			ch.BotTokenEncrypted = append([]byte(nil), patch.BotTokenEncrypted...)
		}
		if patch.ChatIDsJSON != nil {
			ch.ChatIDsJSON = *patch.ChatIDsJSON
		}
		if patch.Enabled != nil {
			ch.Enabled = *patch.Enabled
		}
		if patch.MinSeverity != nil {
			ch.MinSeverity = *patch.MinSeverity
		}
		if patch.NotifyOnJSON != nil {
			ch.NotifyOnJSON = *patch.NotifyOnJSON
		}
		if patch.EngagementFilterJSON != nil {
			ch.EngagementFilterJSON = *patch.EngagementFilterJSON
		}
		if patch.UpdatedAt.IsZero() {
			ch.UpdatedAt = s.nowUTC()
		} else {
			ch.UpdatedAt = patch.UpdatedAt.UTC()
		}
		if err := ch.Validate(); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx, `UPDATE notification_channels SET name=?, kind=?, bot_token_encrypted=?, chat_ids_json=?, enabled=?, min_severity=?, notify_on_json=?, engagement_filter_json=?, updated_at=? WHERE id=?`,
			ch.Name, ch.Kind, ch.BotTokenEncrypted, ch.ChatIDsJSON, boolInt(ch.Enabled),
			string(ch.MinSeverity), ch.NotifyOnJSON, ch.EngagementFilterJSON,
			formatTime(ch.UpdatedAt), ch.ID)
		if err != nil {
			return mapConstraintErr(err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		updated = ch
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &updated, nil
}

// DeleteNotificationChannel removes a channel and cascades its deliveries. A
// missing row maps to ErrNotFound.
func (s *Store) DeleteNotificationChannel(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=?`, id)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) normalizeNotificationDeliveryForCreate(d domain.NotificationDelivery) domain.NotificationDelivery {
	if d.Status == "" {
		d.Status = domain.NotificationDeliveryStatusQueued
	}
	d.LastError = s.redactNotificationError(d.LastError)
	now := s.nowUTC()
	if d.CreatedAt.IsZero() {
		d.CreatedAt = now
	} else {
		d.CreatedAt = d.CreatedAt.UTC()
	}
	if d.UpdatedAt.IsZero() {
		d.UpdatedAt = d.CreatedAt
	} else {
		d.UpdatedAt = d.UpdatedAt.UTC()
	}
	if !d.SentAt.IsZero() {
		d.SentAt = d.SentAt.UTC()
	}
	return d
}

func (s *Store) scanNotificationDelivery(sc scanner) (domain.NotificationDelivery, error) {
	var d domain.NotificationDelivery
	var sentAt, createdAt, updatedAt string
	if err := sc.Scan(&d.ID, &d.ChannelID, &d.DedupeKey, &d.EventKind, &d.FindingID,
		&d.ChainID, &d.RunID, &d.ChatID, &d.Status, &d.Attempts, &d.LastError,
		&d.MessageSHA256, &sentAt, &createdAt, &updatedAt); err != nil {
		return d, err
	}
	if !domain.ValidNotificationDeliveryStatus(d.Status) {
		return domain.NotificationDelivery{}, fmt.Errorf("stored notification delivery %s has invalid status %q", d.ID, d.Status)
	}
	if d.Attempts < 0 {
		return domain.NotificationDelivery{}, fmt.Errorf("stored notification delivery %s has negative attempts", d.ID)
	}
	d.LastError = s.redactNotificationError(d.LastError)
	if sentAt != "" {
		d.SentAt = parseTime(sentAt)
	}
	d.CreatedAt = parseTime(createdAt)
	d.UpdatedAt = parseTime(updatedAt)
	return d, nil
}

func deliverySentAtString(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return formatTime(t.UTC())
}

// CreateNotificationDelivery inserts a delivery and maps duplicate IDs or
// duplicate (channel_id, dedupe_key) rows to ErrConflict.
func (s *Store) CreateNotificationDelivery(ctx context.Context, d domain.NotificationDelivery) error {
	d = s.normalizeNotificationDeliveryForCreate(d)
	if err := d.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO notification_deliveries (`+notificationDeliveryCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.ChannelID, d.DedupeKey, d.EventKind, d.FindingID, d.ChainID, d.RunID,
		d.ChatID, d.Status, d.Attempts, d.LastError, d.MessageSHA256,
		deliverySentAtString(d.SentAt), formatTime(d.CreatedAt), formatTime(d.UpdatedAt))
	return mapConstraintErr(err)
}

// InsertNotificationDeliveryIfNew inserts a delivery unless one already exists
// for the same (channel_id, dedupe_key). It returns created=true only when a
// new row was inserted. Invalid records still return validation errors.
func (s *Store) InsertNotificationDeliveryIfNew(ctx context.Context, d domain.NotificationDelivery) (bool, error) {
	d = s.normalizeNotificationDeliveryForCreate(d)
	if err := d.Validate(); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO notification_deliveries (`+notificationDeliveryCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.ChannelID, d.DedupeKey, d.EventKind, d.FindingID, d.ChainID, d.RunID,
		d.ChatID, d.Status, d.Attempts, d.LastError, d.MessageSHA256,
		deliverySentAtString(d.SentAt), formatTime(d.CreatedAt), formatTime(d.UpdatedAt))
	if err != nil {
		return false, mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// UpdateNotificationDelivery updates the mutable delivery outcome fields
// (status, attempts, last_error, message_sha256, sent_at, updated_at). A
// missing row maps to ErrNotFound.
func (s *Store) UpdateNotificationDelivery(ctx context.Context, d domain.NotificationDelivery) error {
	if err := validateNotifyStoreID("notification delivery id", d.ID); err != nil {
		return err
	}
	if !domain.ValidNotificationDeliveryStatus(d.Status) {
		return fmt.Errorf("unknown notification delivery status %q", d.Status)
	}
	if d.Attempts < 0 {
		return fmt.Errorf("notification delivery attempts must be non-negative")
	}
	if err := validateNotifyStoreText("notification delivery last_error", d.LastError); err != nil {
		return err
	}
	if err := validateNotifyStoreText("notification delivery message_sha256", d.MessageSHA256); err != nil {
		return err
	}
	lastError := s.redactNotificationError(d.LastError)
	updatedAt := d.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = s.nowUTC()
	} else {
		updatedAt = updatedAt.UTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE notification_deliveries SET status=?, attempts=?, last_error=?, message_sha256=?, sent_at=?, updated_at=? WHERE id=?`,
		d.Status, d.Attempts, lastError, d.MessageSHA256, deliverySentAtString(d.SentAt),
		formatTime(updatedAt), d.ID)
	if err != nil {
		return mapConstraintErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListNotificationDeliveries lists deliveries newest-first, optionally scoped
// to one channel. Limit defaults to 50 and is clamped to 200.
func (s *Store) ListNotificationDeliveries(ctx context.Context, channelID string, limit int) ([]domain.NotificationDelivery, error) {
	limit = assistantLimit(limit, 50, 200)
	query := `SELECT ` + notificationDeliveryCols + ` FROM notification_deliveries`
	args := []any{}
	if channelID != "" {
		query += ` WHERE channel_id=?`
		args = append(args, channelID)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.NotificationDelivery{}
	for rows.Next() {
		d, err := s.scanNotificationDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListNotificationDeliveriesByDedupe lists deliveries matching a required
// dedupe key and optional channel, newest-first.
func (s *Store) ListNotificationDeliveriesByDedupe(ctx context.Context, channelID, dedupeKey string) ([]domain.NotificationDelivery, error) {
	if strings.TrimSpace(dedupeKey) == "" {
		return nil, fmt.Errorf("notification delivery dedupe_key is required")
	}
	query := `SELECT ` + notificationDeliveryCols + ` FROM notification_deliveries WHERE dedupe_key=?`
	args := []any{dedupeKey}
	if channelID != "" {
		query += ` AND channel_id=?`
		args = append(args, channelID)
	}
	query += ` ORDER BY created_at DESC, id DESC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.NotificationDelivery{}
	for rows.Next() {
		d, err := s.scanNotificationDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
