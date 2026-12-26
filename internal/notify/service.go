package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// V2 U8 Task 2 notification channel service.
//
// Channel configuration is validated strictly and bot tokens are sealed with
// the shared AES-256-GCM Sealer before persistence. Plaintext tokens are never
// stored, logged or returned in errors; every channel read view is masked.

const (
	// MaxChannelChatIDs bounds a single channel's allowlisted Telegram chats.
	MaxChannelChatIDs = 20

	maxChannelNameBytes       = 255
	maxChannelTokenBytes      = 256
	maxChannelIDBytes         = 128
	maxChannelFilterEntries   = 100
	maxChannelFilterEntrySize = 128
)

var (
	// ErrTelegramRetryable classifies Telegram failures that may be retried
	// (HTTP 429, 5xx and transport failures).
	ErrTelegramRetryable = errors.New("notify: telegram request retryable")
	// ErrTelegramPermanent classifies Telegram failures that must not be
	// retried (validation failures, 4xx except 429, malformed responses).
	ErrTelegramPermanent = errors.New("notify: telegram request failed permanently")
	// ErrTelegramRedirect is returned when Telegram responds with a redirect.
	// Redirects are never followed because they could leak the bot token.
	ErrTelegramRedirect = errors.New("notify: telegram redirect rejected")
)

const telegramRedactionMarker = "[REDACTED]"

var (
	telegramBotTokenPattern = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)
	// botTokenTextPattern redacts bot-prefixed Telegram tokens embedded in
	// arbitrary text (for example upstream error messages or finding titles).
	botTokenTextPattern = regexp.MustCompile(`bot[0-9]+:[A-Za-z0-9_-]+`)
	// bareTokenTextPattern redacts bare Telegram token shapes matching the
	// documented "^[0-9]+:[A-Za-z0-9_-]+$" format, including all-digit suffixes.
	bareTokenTextPattern = regexp.MustCompile(`\b[0-9]+:[A-Za-z0-9_-]+`)
)

var validNotificationEvents = map[string]struct{}{
	domain.NotificationEventNewFinding:      {},
	domain.NotificationEventFindingVerified: {},
	domain.NotificationEventChainCreated:    {},
	domain.NotificationEventChainUpgraded:   {},
}

// MaskedChannel is the safe read view of a channel. It aliases the domain
// masked type so API and notification layers share one shape.
type MaskedChannel = domain.MaskedNotificationChannel

// Service owns encrypted notification channel configuration and Telegram
// delivery primitives. Store and Sealer are required for channel operations;
// HTTP, Now, Redactor and TelegramBaseURL are optional and default safely.
type Service struct {
	Store           *store.Store
	Sealer          *secrets.Sealer
	Redactor        *vault.Redactor
	HTTP            *http.Client
	Now             func() time.Time
	TelegramBaseURL string
	// PublicBaseURL is the optional validated http(s) base URL used to add
	// run/finding/chain links in rendered messages when the event does not
	// carry its own BaseURL. Invalid values are ignored by message rendering.
	PublicBaseURL string
	// Policy gates external delivery for anonymized/partner engagements. Nil
	// preserves legacy non-partner allow behavior.
	Policy DeliveryPolicy
}

func (s *Service) externalDeliveryAllowed(ctx context.Context, engagementID string) (bool, error) {
	if strings.TrimSpace(engagementID) == "" {
		return false, errors.New("notify: engagement_id is required")
	}
	if s == nil || s.Policy == nil {
		return true, nil
	}
	allowed, err := s.Policy.ExternalDeliveryAllowed(ctx, strings.TrimSpace(engagementID))
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrDeliverySuppressed, err)
	}
	if !allowed {
		return false, ErrDeliverySuppressed
	}
	return true, nil
}

// SendTelegramForEngagement consults the delivery policy before validating
// the token or issuing any HTTP request.
func (s *Service) SendTelegramForEngagement(ctx context.Context, engagementID, token string, chatID int64, text string) (int64, time.Duration, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := checkNotifyContext(ctx); err != nil {
		return 0, 0, err
	}
	if _, err := s.externalDeliveryAllowed(ctx, engagementID); err != nil {
		return 0, 0, err
	}
	return s.SendTelegram(ctx, token, chatID, text)
}

// SendTestForEngagement consults the delivery policy before channel lookup,
// token decryption or any HTTP request.
func (s *Service) SendTestForEngagement(ctx context.Context, engagementID, channelID string) ([]ChatTestResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := checkNotifyContext(ctx); err != nil {
		return nil, err
	}
	if _, err := s.externalDeliveryAllowed(ctx, engagementID); err != nil {
		return nil, err
	}
	return s.SendTest(ctx, channelID)
}

// ChannelInput is the create-channel configuration. ID is optional (a UUID is
// generated when empty). Kind defaults to telegram, MinSeverity defaults to
// low and NotifyOn defaults to all documented notification events.
type ChannelInput struct {
	ID               string
	Name             string
	Kind             string
	BotToken         string
	ChatIDs          []int64
	Enabled          bool
	MinSeverity      domain.Severity
	NotifyOn         []string
	EngagementFilter []string
}

// String redacts credentials for safe logging.
func (in ChannelInput) String() string {
	return fmt.Sprintf("notify.ChannelInput{Name:%q, Kind:%q, BotToken:%s, ChatIDs:%v, Enabled:%t, MinSeverity:%q}",
		in.Name, in.Kind, redactedTokenText(in.BotToken), in.ChatIDs, in.Enabled, in.MinSeverity)
}

// GoString redacts credentials for Go-syntax formatting.
func (in ChannelInput) GoString() string { return in.String() }

// ChannelUpdate is a partial update of an existing channel. Empty string
// values and nil slices/pointers preserve the stored value, except BotToken
// which is re-sealed and replaces the stored ciphertext when non-empty.
type ChannelUpdate struct {
	Name             string
	Kind             string
	BotToken         string
	ChatIDs          []int64
	Enabled          *bool
	MinSeverity      domain.Severity
	NotifyOn         []string
	EngagementFilter []string
}

// String redacts credentials for safe logging.
func (u ChannelUpdate) String() string {
	return fmt.Sprintf("notify.ChannelUpdate{Name:%q, Kind:%q, BotToken:%s, ChatIDs:%v, Enabled:%v, MinSeverity:%q}",
		u.Name, u.Kind, redactedTokenText(u.BotToken), u.ChatIDs, u.Enabled, u.MinSeverity)
}

// GoString redacts credentials for Go-syntax formatting.
func (u ChannelUpdate) GoString() string { return u.String() }

func redactedTokenText(token string) string {
	if token == "" {
		return `""`
	}
	return `"` + telegramRedactionMarker + `"`
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func checkNotifyContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("notify: context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func (s *Service) requireStore() (*store.Store, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("notify: store is not configured")
	}
	return s.Store, nil
}

func (s *Service) requireSealer() (*secrets.Sealer, error) {
	if s == nil || s.Sealer == nil {
		return nil, errors.New("notify: sealer is not configured")
	}
	return s.Sealer, nil
}

func validateTelegramBotToken(token string) error {
	if token == "" || len(token) > maxChannelTokenBytes || !telegramBotTokenPattern.MatchString(token) {
		return errors.New("notify: invalid telegram bot token format")
	}
	return nil
}

func validateChannelID(id string) error {
	if strings.TrimSpace(id) == "" || len(id) > maxChannelIDBytes || strings.TrimSpace(id) != id ||
		!utf8.ValidString(id) || hasNotifyControlRune(id) {
		return errors.New("notify: invalid channel id")
	}
	return nil
}

func validateChannelName(name string) error {
	if strings.TrimSpace(name) == "" || len(name) > maxChannelNameBytes ||
		strings.TrimSpace(name) != name || !utf8.ValidString(name) || hasNotifyControlRune(name) {
		return errors.New("notify: invalid channel name")
	}
	return nil
}

func hasNotifyControlRune(v string) bool {
	for _, r := range v {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return true
		}
	}
	return false
}

// SanitizeChatIDs validates and canonicalizes an allowlisted chat ID list:
// IDs must be non-zero, the list non-empty and bounded by MaxChannelChatIDs.
// Duplicate IDs are removed deterministically while preserving first order.
func SanitizeChatIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, errors.New("notify: at least one chat id is required")
	}
	if len(ids) > MaxChannelChatIDs {
		return nil, fmt.Errorf("notify: at most %d chat ids are allowed", MaxChannelChatIDs)
	}
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id == 0 {
			return nil, errors.New("notify: chat id must not be zero")
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func parseChatIDString(raw string) (int64, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return 0, errors.New("notify: invalid chat id")
	}
	digits := raw
	neg := false
	if strings.HasPrefix(digits, "-") {
		neg = true
		digits = digits[1:]
	}
	if digits == "" {
		return 0, errors.New("notify: invalid chat id")
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, errors.New("notify: invalid chat id")
		}
	}
	if len(digits) > 1 && digits[0] == '0' {
		return 0, errors.New("notify: invalid chat id")
	}
	if neg && digits == "0" {
		return 0, errors.New("notify: invalid chat id")
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id == 0 {
		return 0, errors.New("notify: invalid chat id")
	}
	return id, nil
}

// ParseChatIDsJSON parses the strict stored chat_ids_json array. Items must be
// JSON integers or canonical decimal integer strings; floats, booleans, null,
// duplicate IDs, out-of-range IDs and trailing data are rejected.
func ParseChatIDsJSON(raw string) ([]int64, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("notify: chat_ids_json is required")
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.UseNumber()
	var items []json.RawMessage
	if err := dec.Decode(&items); err != nil {
		return nil, errors.New("notify: invalid chat_ids_json")
	}
	if items == nil {
		return nil, errors.New("notify: invalid chat_ids_json")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("notify: invalid chat_ids_json trailing data")
	}
	if len(items) == 0 {
		return nil, errors.New("notify: at least one chat id is required")
	}
	if len(items) > MaxChannelChatIDs {
		return nil, fmt.Errorf("notify: at most %d chat ids are allowed", MaxChannelChatIDs)
	}
	ids := make([]int64, 0, len(items))
	seen := make(map[int64]struct{}, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(string(item))
		if trimmed == "" {
			return nil, errors.New("notify: invalid chat id")
		}
		var id int64
		switch {
		case strings.HasPrefix(trimmed, `"`):
			var text string
			if err := json.Unmarshal([]byte(trimmed), &text); err != nil {
				return nil, errors.New("notify: invalid chat id")
			}
			parsed, err := parseChatIDString(text)
			if err != nil {
				return nil, err
			}
			id = parsed
		case trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9'):
			parsed, err := strconv.ParseInt(trimmed, 10, 64)
			if err != nil || parsed == 0 {
				return nil, errors.New("notify: invalid chat id")
			}
			id = parsed
		default:
			return nil, errors.New("notify: invalid chat id")
		}
		if _, ok := seen[id]; ok {
			return nil, errors.New("notify: duplicate chat id")
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return SanitizeChatIDs(ids)
}

// MarshalChatIDsJSON returns the canonical stored chat_ids_json: a JSON array
// of decimal strings (for example ["111","-100222"]).
func MarshalChatIDsJSON(ids []int64) (string, error) {
	clean, err := SanitizeChatIDs(ids)
	if err != nil {
		return "", err
	}
	text := make([]string, len(clean))
	for i, id := range clean {
		text[i] = strconv.FormatInt(id, 10)
	}
	raw, err := json.Marshal(text)
	if err != nil {
		return "", errors.New("notify: invalid chat ids")
	}
	return string(raw), nil
}

// SanitizeChatIDsJSON parses and re-marshals a chat IDs JSON array strictly.
func SanitizeChatIDsJSON(raw string) (string, error) {
	ids, err := ParseChatIDsJSON(raw)
	if err != nil {
		return "", err
	}
	return MarshalChatIDsJSON(ids)
}

func validateNotifyOnList(events []string) ([]string, error) {
	if len(events) == 0 {
		return nil, errors.New("notify: notify_on must include at least one event")
	}
	seen := make(map[string]struct{}, len(events))
	out := make([]string, 0, len(events))
	for _, ev := range events {
		if _, ok := validNotificationEvents[ev]; !ok {
			return nil, errors.New("notify: unknown notification event in notify_on")
		}
		if _, ok := seen[ev]; ok {
			return nil, errors.New("notify: duplicate notification event in notify_on")
		}
		seen[ev] = struct{}{}
		out = append(out, ev)
	}
	return out, nil
}

func parseNotifyOnJSON(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("notify: notify_on_json is required")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	var events []string
	if err := dec.Decode(&events); err != nil {
		return nil, errors.New("notify: invalid notify_on_json")
	}
	if events == nil {
		return nil, errors.New("notify: invalid notify_on_json")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("notify: invalid notify_on_json trailing data")
	}
	return validateNotifyOnList(events)
}

func marshalNotifyOnList(events []string) (string, error) {
	clean, err := validateNotifyOnList(events)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return "", errors.New("notify: invalid notify_on")
	}
	return string(raw), nil
}

func validateEngagementFilterList(ids []string) ([]string, error) {
	if len(ids) > maxChannelFilterEntries {
		return nil, fmt.Errorf("notify: at most %d engagement filter entries are allowed", maxChannelFilterEntries)
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" || len(id) > maxChannelFilterEntrySize || strings.TrimSpace(id) != id ||
			!utf8.ValidString(id) || hasNotifyControlRune(id) {
			return nil, errors.New("notify: invalid engagement filter entry")
		}
		if _, ok := seen[id]; ok {
			return nil, errors.New("notify: duplicate engagement filter entry")
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func parseEngagementFilterJSON(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("notify: engagement_filter_json is required")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	var ids []string
	if err := dec.Decode(&ids); err != nil {
		return nil, errors.New("notify: invalid engagement_filter_json")
	}
	if ids == nil {
		return nil, errors.New("notify: invalid engagement_filter_json")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("notify: invalid engagement_filter_json trailing data")
	}
	return validateEngagementFilterList(ids)
}

func marshalEngagementFilterList(ids []string) (string, error) {
	if ids == nil {
		ids = []string{}
	}
	clean, err := validateEngagementFilterList(ids)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return "", errors.New("notify: invalid engagement filter")
	}
	return string(raw), nil
}

// ValidateChannel strictly validates a notification channel domain record:
// kind/name/severity enums, chat_ids_json, notify_on_json,
// engagement_filter_json and non-empty encrypted token bytes. It never echoes
// token material in errors.
func ValidateChannel(ch domain.NotificationChannel) error {
	if err := validateChannelName(ch.Name); err != nil {
		return err
	}
	if !domain.ValidNotificationChannelKind(ch.Kind) {
		return errors.New("notify: invalid notification channel kind")
	}
	if len(ch.BotTokenEncrypted) == 0 {
		return errors.New("notify: notification channel token is not set")
	}
	if _, err := ParseChatIDsJSON(ch.ChatIDsJSON); err != nil {
		return err
	}
	if !ch.MinSeverity.Valid() {
		return errors.New("notify: invalid notification channel min_severity")
	}
	if _, err := parseNotifyOnJSON(ch.NotifyOnJSON); err != nil {
		return err
	}
	if _, err := parseEngagementFilterJSON(ch.EngagementFilterJSON); err != nil {
		return err
	}
	return nil
}

// ValidateChannel validates a channel record using the service's strict rules.
func (s *Service) ValidateChannel(ch domain.NotificationChannel) error {
	return ValidateChannel(ch)
}

func (s *Service) sealBotToken(token string) ([]byte, error) {
	if err := validateTelegramBotToken(token); err != nil {
		return nil, err
	}
	sealer, err := s.requireSealer()
	if err != nil {
		return nil, err
	}
	sealed, err := sealer.Seal([]byte(token))
	if err != nil {
		return nil, errors.New("notify: seal bot token failed")
	}
	return sealed, nil
}

// CreateChannel validates, seals and persists a new notification channel. The
// returned channel carries only ciphertext; the plaintext token never reaches
// the database, errors or logs.
func (s *Service) CreateChannel(ctx context.Context, input ChannelInput) (*domain.NotificationChannel, error) {
	if err := checkNotifyContext(ctx); err != nil {
		return nil, err
	}
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	if _, err := s.requireSealer(); err != nil {
		return nil, err
	}
	id := input.ID
	if id == "" {
		id = uuid.NewString()
	}
	if err := validateChannelID(id); err != nil {
		return nil, err
	}
	kind := input.Kind
	if kind == "" {
		kind = domain.NotificationChannelKindTelegram
	}
	if !domain.ValidNotificationChannelKind(kind) {
		return nil, errors.New("notify: invalid notification channel kind")
	}
	if err := validateTelegramBotToken(input.BotToken); err != nil {
		return nil, err
	}
	name := RedactToken(input.Name, input.BotToken)
	if err := validateChannelName(name); err != nil {
		return nil, err
	}
	minSeverity := input.MinSeverity
	if minSeverity == "" {
		minSeverity = domain.SeverityLow
	}
	if !minSeverity.Valid() {
		return nil, errors.New("notify: invalid notification channel min_severity")
	}
	var notifyOn []string
	if input.NotifyOn == nil {
		notifyOn, err = parseNotifyOnJSON(domain.DefaultNotifyOnJSON)
		if err != nil {
			return nil, err
		}
	} else {
		notifyOn, err = validateNotifyOnList(input.NotifyOn)
		if err != nil {
			return nil, err
		}
	}
	notifyOnJSON, err := marshalNotifyOnList(notifyOn)
	if err != nil {
		return nil, err
	}
	chatIDsJSON, err := MarshalChatIDsJSON(input.ChatIDs)
	if err != nil {
		return nil, err
	}
	engagementFilterJSON, err := marshalEngagementFilterList(input.EngagementFilter)
	if err != nil {
		return nil, err
	}
	sealed, err := s.sealBotToken(input.BotToken)
	if err != nil {
		return nil, err
	}
	now := s.nowUTC()
	channel := domain.NotificationChannel{
		ID:                   id,
		Name:                 name,
		Kind:                 kind,
		BotTokenEncrypted:    sealed,
		ChatIDsJSON:          chatIDsJSON,
		Enabled:              input.Enabled,
		MinSeverity:          minSeverity,
		NotifyOnJSON:         notifyOnJSON,
		EngagementFilterJSON: engagementFilterJSON,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := ValidateChannel(channel); err != nil {
		return nil, err
	}
	if err := st.CreateNotificationChannel(ctx, channel); err != nil {
		return nil, fmt.Errorf("notify: create channel: %w", err)
	}
	return &channel, nil
}

// UpdateChannel applies a partial channel update. An empty BotToken keeps the
// existing encrypted token untouched; a non-empty token is validated and
// re-sealed. The store patch runs inside a serialized transaction so concurrent
// name/config updates and token rotations merge instead of overwriting each
// other with stale full-row snapshots.
func (s *Service) UpdateChannel(ctx context.Context, id string, update ChannelUpdate) (*domain.NotificationChannel, error) {
	if err := checkNotifyContext(ctx); err != nil {
		return nil, err
	}
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	if _, err := s.requireSealer(); err != nil {
		return nil, err
	}
	if err := validateChannelID(id); err != nil {
		return nil, err
	}
	patch := store.NotificationChannelPatch{UpdatedAt: s.nowUTC()}
	tokenForRedaction := ""
	if update.BotToken != "" {
		if err := validateTelegramBotToken(update.BotToken); err != nil {
			return nil, err
		}
		sealed, err := s.sealBotToken(update.BotToken)
		if err != nil {
			return nil, err
		}
		patch.BotTokenEncrypted = sealed
		tokenForRedaction = update.BotToken
	}
	if update.Name != "" {
		name := RedactToken(update.Name, tokenForRedaction)
		if err := validateChannelName(name); err != nil {
			return nil, err
		}
		patch.Name = &name
	}
	if update.Kind != "" {
		if !domain.ValidNotificationChannelKind(update.Kind) {
			return nil, errors.New("notify: invalid notification channel kind")
		}
		kind := update.Kind
		patch.Kind = &kind
	}
	if update.ChatIDs != nil {
		chatIDsJSON, err := MarshalChatIDsJSON(update.ChatIDs)
		if err != nil {
			return nil, err
		}
		patch.ChatIDsJSON = &chatIDsJSON
	}
	if update.Enabled != nil {
		enabled := *update.Enabled
		patch.Enabled = &enabled
	}
	if update.MinSeverity != "" {
		if !update.MinSeverity.Valid() {
			return nil, errors.New("notify: invalid notification channel min_severity")
		}
		severity := update.MinSeverity
		patch.MinSeverity = &severity
	}
	if update.NotifyOn != nil {
		notifyOnJSON, err := marshalNotifyOnList(update.NotifyOn)
		if err != nil {
			return nil, err
		}
		patch.NotifyOnJSON = &notifyOnJSON
	}
	if update.EngagementFilter != nil {
		engagementFilterJSON, err := marshalEngagementFilterList(update.EngagementFilter)
		if err != nil {
			return nil, err
		}
		patch.EngagementFilterJSON = &engagementFilterJSON
	}
	updated, err := st.PatchNotificationChannel(ctx, id, patch)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("notify: channel not found: %w", err)
		}
		return nil, fmt.Errorf("notify: update channel: %w", err)
	}
	if err := ValidateChannel(*updated); err != nil {
		return nil, err
	}
	return updated, nil
}

// ListMasked lists all channels in the safe masked shape (no ciphertext and no
// plaintext token).
func (s *Service) ListMasked(ctx context.Context) ([]MaskedChannel, error) {
	if err := checkNotifyContext(ctx); err != nil {
		return nil, err
	}
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	channels, err := st.ListNotificationChannels(ctx)
	if err != nil {
		return nil, fmt.Errorf("notify: list channels: %w", err)
	}
	out := make([]MaskedChannel, 0, len(channels))
	for _, ch := range channels {
		out = append(out, domain.MaskNotificationChannel(ch))
	}
	return out, nil
}

// GetChannel returns the safe masked read view of one channel.
func (s *Service) GetChannel(ctx context.Context, id string) (*MaskedChannel, error) {
	if err := checkNotifyContext(ctx); err != nil {
		return nil, err
	}
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	if err := validateChannelID(id); err != nil {
		return nil, err
	}
	ch, err := st.GetNotificationChannel(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("notify: channel not found: %w", err)
		}
		return nil, fmt.Errorf("notify: load channel: %w", err)
	}
	masked := domain.MaskNotificationChannel(*ch)
	return &masked, nil
}

// DeleteChannel deletes a channel (cascading its deliveries).
func (s *Service) DeleteChannel(ctx context.Context, id string) error {
	if err := checkNotifyContext(ctx); err != nil {
		return err
	}
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	if err := validateChannelID(id); err != nil {
		return err
	}
	if err := st.DeleteNotificationChannel(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("notify: channel not found: %w", err)
		}
		return fmt.Errorf("notify: delete channel: %w", err)
	}
	return nil
}

// SendTest sends a test message to every configured chat ID of a channel and
// returns one sanitized result per chat. Channel lookup/decryption/validation
// errors fail closed before any outbound request; per-chat send errors are
// reported in the result list without leaking the bot token.
func (s *Service) SendTest(ctx context.Context, channelID string) ([]ChatTestResult, error) {
	if err := checkNotifyContext(ctx); err != nil {
		return nil, err
	}
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	sealer, err := s.requireSealer()
	if err != nil {
		return nil, err
	}
	if err := validateChannelID(channelID); err != nil {
		return nil, err
	}
	ch, err := st.GetNotificationChannel(ctx, channelID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("notify: channel not found: %w", err)
		}
		return nil, fmt.Errorf("notify: load channel: %w", err)
	}
	plain, err := sealer.Open(ch.BotTokenEncrypted)
	if err != nil {
		return nil, errors.New("notify: decrypt channel bot token failed")
	}
	token := string(plain)
	if err := validateTelegramBotToken(token); err != nil {
		return nil, errors.New("notify: channel bot token is invalid")
	}
	chatIDs, err := ParseChatIDsJSON(ch.ChatIDsJSON)
	if err != nil {
		return nil, errors.New("notify: channel chat ids are invalid")
	}
	if len(chatIDs) == 0 {
		return nil, errors.New("notify: channel has no chat ids configured")
	}
	safeName := s.sanitizeField(ch.Name, maxChannelNameBytes)
	text := RedactToken(fmt.Sprintf("Pwnix Telegram test notification\nChannel: %s\nTime (UTC): %s\nThis is a test message from Pwnix notifications.",
		safeName, s.nowUTC().Format(time.RFC3339)), token)
	text = truncateUTF8Bytes(text, MaxTelegramMessageBytes)

	results := make([]ChatTestResult, 0, len(chatIDs))
	for _, chatID := range chatIDs {
		_, _, sendErr := s.SendTelegram(ctx, token, chatID, text)
		result := ChatTestResult{ChatID: chatID, OK: sendErr == nil}
		if sendErr != nil {
			msg := RedactToken(sendErr.Error(), token)
			msg = sanitizeErrorMessage(msg, 1024)
			msg = RedactToken(msg, token)
			result.Error = msg
		}
		results = append(results, result)
	}
	if ctx.Err() != nil {
		return results, ctx.Err()
	}
	return results, nil
}
