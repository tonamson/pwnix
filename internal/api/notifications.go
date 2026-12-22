package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/notify"
	"pwnix/internal/store"
)

// V2 U8 Task 7 notification settings API.
//
// Channel bot tokens are write-only: they are sealed by notify.Service and
// every response returns only the masked domain view. Audit events carry
// channel metadata and sanitized test counts, never the token or ciphertext.

const (
	notificationAuditCreated = "notification_channel_created"
	notificationAuditUpdated = "notification_channel_updated"
	notificationAuditDeleted = "notification_channel_deleted"
	notificationAuditTested  = "notification_channel_tested"

	notificationDeliveryDefaultLimit = 50
	notificationDeliveryMaxLimit     = 200
)

type optionalJSONField struct {
	Set  bool
	Null bool
	Raw  json.RawMessage
}

func (f *optionalJSONField) UnmarshalJSON(data []byte) error {
	f.Set = true
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		f.Null = true
		f.Raw = nil
		return nil
	}
	f.Null = false
	f.Raw = append([]byte(nil), trimmed...)
	return nil
}

func (f optionalJSONField) stringValue(field string) (string, error) {
	if f.Null {
		return "", fmt.Errorf("%s must not be null", field)
	}
	var value string
	if err := json.Unmarshal(f.Raw, &value); err != nil {
		return "", fmt.Errorf("%s must be a string", field)
	}
	return value, nil
}

func (f optionalJSONField) boolValue(field string) (bool, error) {
	if f.Null {
		return false, fmt.Errorf("%s must not be null", field)
	}
	var value bool
	if err := json.Unmarshal(f.Raw, &value); err != nil {
		return false, fmt.Errorf("%s must be a boolean", field)
	}
	return value, nil
}

func (f optionalJSONField) arrayValue(field string) (json.RawMessage, error) {
	if f.Null {
		return nil, fmt.Errorf("%s must not be null", field)
	}
	return f.Raw, nil
}

type notificationChannelCreateRequest struct {
	Name             optionalJSONField `json:"name"`
	Kind             optionalJSONField `json:"kind"`
	BotToken         optionalJSONField `json:"bot_token"`
	ChatIDs          optionalJSONField `json:"chat_ids"`
	Enabled          optionalJSONField `json:"enabled"`
	MinSeverity      optionalJSONField `json:"min_severity"`
	NotifyOn         optionalJSONField `json:"notify_on"`
	EngagementFilter optionalJSONField `json:"engagement_filter"`
}

type notificationChannelUpdateRequest struct {
	Name             optionalJSONField `json:"name"`
	Kind             optionalJSONField `json:"kind"`
	BotToken         optionalJSONField `json:"bot_token"`
	ChatIDs          optionalJSONField `json:"chat_ids"`
	Enabled          optionalJSONField `json:"enabled"`
	MinSeverity      optionalJSONField `json:"min_severity"`
	NotifyOn         optionalJSONField `json:"notify_on"`
	EngagementFilter optionalJSONField `json:"engagement_filter"`
}

func (s *Server) requireNotify(w http.ResponseWriter) bool {
	if s.deps.Notify == nil || s.deps.Notify.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "notification service is not configured")
		return false
	}
	return true
}

func (s *Server) requireNotifySealer(w http.ResponseWriter) bool {
	if !s.requireNotify(w) {
		return false
	}
	if s.deps.Notify.Sealer == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "notification sealer is not configured")
		return false
	}
	return true
}

func (s *Server) sanitizeAPIError(err error) string {
	if err == nil {
		return ""
	}
	msg := notify.RedactToken(err.Error(), "")
	msg = s.vaultRedactor().RedactString(msg)
	msg = strings.ToValidUTF8(msg, "")
	var b strings.Builder
	b.Grow(len(msg))
	for _, r := range msg {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	msg = strings.TrimSpace(b.String())
	runes := []rune(msg)
	if len(runes) > 512 {
		msg = strings.TrimSpace(string(runes[:512]))
	}
	if msg == "" {
		return "request failed"
	}
	return msg
}

func parseNotificationChatIDs(raw json.RawMessage, required bool) ([]int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if required {
			return nil, errors.New("chat_ids is required")
		}
		return nil, nil
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("chat_ids must be a JSON array")
	}
	ids, err := notify.ParseChatIDsJSON(string(trimmed))
	if err != nil {
		return nil, errors.New("chat_ids must be a non-empty array of numeric chat ids")
	}
	return ids, nil
}

func parseNotificationStringList(raw json.RawMessage, field string) ([]string, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false, nil
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, false, fmt.Errorf("%s must be a JSON array", field)
	}
	var items []string
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return nil, false, fmt.Errorf("%s must be an array of strings", field)
	}
	if items == nil {
		items = []string{}
	}
	return items, true, nil
}

func parseNotificationSeverity(raw string) (domain.Severity, error) {
	sev := domain.Severity(strings.TrimSpace(raw))
	if sev == "" {
		return "", nil
	}
	if !sev.Valid() {
		return "", errors.New("min_severity must be info, low, medium, high, or critical")
	}
	return sev, nil
}

func parseNotificationDeliveryLimit(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return notificationDeliveryDefaultLimit, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > notificationDeliveryMaxLimit {
		return 0, fmt.Errorf("limit must be an integer between 1 and %d", notificationDeliveryMaxLimit)
	}
	return n, nil
}

func (s *Server) writeNotifyServiceErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "notification channel not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "notification channel already exists")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusBadGateway, "notification_test_failed", "notification request failed")
	default:
		writeError(w, http.StatusBadRequest, "bad_request", s.sanitizeAPIError(err))
	}
}

func (s *Server) writeNotifyTestErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "notification channel not found")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusBadGateway, "notification_test_failed", "notification test failed")
	default:
		msg := s.sanitizeAPIError(err)
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "decrypt") || strings.Contains(lower, "store is not configured") ||
			strings.Contains(lower, "sealer is not configured") {
			writeError(w, http.StatusBadGateway, "notification_test_failed", "notification test failed")
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", msg)
	}
}

func (s *Server) recordNotificationAudit(r *http.Request, kind string, ch domain.MaskedNotificationChannel, extra map[string]any) {
	if s == nil || s.deps.Store == nil {
		return
	}
	red := s.vaultRedactor()
	payload := map[string]any{
		"channel_id":   ch.ID,
		"name":         notify.RedactToken(red.RedactString(ch.Name), ""),
		"kind":         ch.Kind,
		"enabled":      ch.Enabled,
		"min_severity": string(ch.MinSeverity),
		"token_set":    ch.TokenSet,
	}
	for key, value := range extra {
		if text, ok := value.(string); ok {
			payload[key] = notify.RedactToken(red.RedactString(text), "")
			continue
		}
		payload[key] = value
	}
	s.recordOperatorAuditEvent(r, kind, payload, s.deps.Now().UTC())
}

func (s *Server) listNotificationChannels(w http.ResponseWriter, r *http.Request) {
	if !s.requireNotify(w) {
		return
	}
	channels, err := s.deps.Notify.ListMasked(r.Context())
	if err != nil {
		writeStoreErr(w, err, "notification channels not found")
		return
	}
	if channels == nil {
		channels = []notify.MaskedChannel{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": channels})
}

func (s *Server) createNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !s.requireNotifySealer(w) {
		return
	}
	var req notificationChannelCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", s.sanitizeAPIError(err))
		return
	}
	name := ""
	if req.Name.Set {
		value, err := req.Name.stringValue("name")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		name = strings.TrimSpace(value)
	}
	if name == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required")
		return
	}
	kind := domain.NotificationChannelKindTelegram
	if req.Kind.Set {
		value, err := req.Kind.stringValue("kind")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			kind = trimmed
		}
	}
	if !domain.ValidNotificationChannelKind(kind) {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be telegram")
		return
	}
	botToken := ""
	if req.BotToken.Set {
		value, err := req.BotToken.stringValue("bot_token")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		botToken = value
	}
	if botToken == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "bot_token is required")
		return
	}
	if !req.ChatIDs.Set {
		writeError(w, http.StatusBadRequest, "bad_request", "chat_ids is required")
		return
	}
	chatRaw, err := req.ChatIDs.arrayValue("chat_ids")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	chatIDs, err := parseNotificationChatIDs(chatRaw, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	minSeverityRaw := ""
	if req.MinSeverity.Set {
		value, err := req.MinSeverity.stringValue("min_severity")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		minSeverityRaw = value
	}
	minSeverity, err := parseNotificationSeverity(minSeverityRaw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var notifyOn []string
	if req.NotifyOn.Set {
		raw, err := req.NotifyOn.arrayValue("notify_on")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		list, _, err := parseNotificationStringList(raw, "notify_on")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		notifyOn = list
	}
	var engagementFilter []string
	if req.EngagementFilter.Set {
		raw, err := req.EngagementFilter.arrayValue("engagement_filter")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		list, _, err := parseNotificationStringList(raw, "engagement_filter")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		engagementFilter = list
	}
	enabled := true
	if req.Enabled.Set {
		value, err := req.Enabled.boolValue("enabled")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		enabled = value
	}
	created, err := s.deps.Notify.CreateChannel(r.Context(), notify.ChannelInput{
		Name:             name,
		Kind:             kind,
		BotToken:         botToken,
		ChatIDs:          chatIDs,
		Enabled:          enabled,
		MinSeverity:      minSeverity,
		NotifyOn:         notifyOn,
		EngagementFilter: engagementFilter,
	})
	if err != nil {
		s.writeNotifyServiceErr(w, err)
		return
	}
	masked := domain.MaskNotificationChannel(*created)
	s.recordNotificationAudit(r, notificationAuditCreated, masked, nil)
	writeJSON(w, http.StatusCreated, masked)
}

func (s *Server) updateNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !s.requireNotifySealer(w) {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	var req notificationChannelUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", s.sanitizeAPIError(err))
		return
	}
	var update notify.ChannelUpdate
	if req.Name.Set {
		value, err := req.Name.stringValue("name")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		name := strings.TrimSpace(value)
		if name == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "name must not be empty")
			return
		}
		update.Name = name
	}
	if req.Kind.Set {
		value, err := req.Kind.stringValue("kind")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		kind := strings.TrimSpace(value)
		if kind == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "kind must not be empty")
			return
		}
		if !domain.ValidNotificationChannelKind(kind) {
			writeError(w, http.StatusBadRequest, "bad_request", "kind must be telegram")
			return
		}
		update.Kind = kind
	}
	if req.BotToken.Set {
		value, err := req.BotToken.stringValue("bot_token")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if value != "" {
			update.BotToken = value
		}
	}
	if req.ChatIDs.Set {
		raw, err := req.ChatIDs.arrayValue("chat_ids")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		chatIDs, err := parseNotificationChatIDs(raw, false)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		update.ChatIDs = chatIDs
	}
	if req.Enabled.Set {
		value, err := req.Enabled.boolValue("enabled")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		enabled := value
		update.Enabled = &enabled
	}
	if req.MinSeverity.Set {
		value, err := req.MinSeverity.stringValue("min_severity")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		raw := strings.TrimSpace(value)
		if raw == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "min_severity must not be empty")
			return
		}
		sev, err := parseNotificationSeverity(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		update.MinSeverity = sev
	}
	if req.NotifyOn.Set {
		raw, err := req.NotifyOn.arrayValue("notify_on")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		list, _, err := parseNotificationStringList(raw, "notify_on")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		update.NotifyOn = list
	}
	if req.EngagementFilter.Set {
		raw, err := req.EngagementFilter.arrayValue("engagement_filter")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		list, _, err := parseNotificationStringList(raw, "engagement_filter")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		update.EngagementFilter = list
	}
	updated, err := s.deps.Notify.UpdateChannel(r.Context(), id, update)
	if err != nil {
		s.writeNotifyServiceErr(w, err)
		return
	}
	masked := domain.MaskNotificationChannel(*updated)
	s.recordNotificationAudit(r, notificationAuditUpdated, masked, map[string]any{
		"token_updated": update.BotToken != "",
	})
	writeJSON(w, http.StatusOK, masked)
}

func (s *Server) deleteNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !s.requireNotify(w) {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	masked, err := s.deps.Notify.GetChannel(r.Context(), id)
	if err != nil {
		s.writeNotifyServiceErr(w, err)
		return
	}
	if err := s.deps.Notify.DeleteChannel(r.Context(), id); err != nil {
		s.writeNotifyServiceErr(w, err)
		return
	}
	s.recordNotificationAudit(r, notificationAuditDeleted, *masked, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !s.requireNotifySealer(w) {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	channel, err := s.deps.Notify.GetChannel(r.Context(), id)
	if err != nil {
		s.writeNotifyServiceErr(w, err)
		return
	}
	results, err := s.deps.Notify.SendTest(r.Context(), id)
	if err != nil {
		s.writeNotifyTestErr(w, err)
		s.recordNotificationAudit(r, notificationAuditTested, *channel, map[string]any{
			"ok":    false,
			"error": s.sanitizeAPIError(err),
		})
		return
	}
	red := s.vaultRedactor()
	sanitized := make([]notify.ChatTestResult, 0, len(results))
	okCount := 0
	for _, res := range results {
		out := notify.ChatTestResult{ChatID: res.ChatID, OK: res.OK}
		if res.Error != "" {
			msg := notify.RedactToken(red.RedactString(res.Error), "")
			runes := []rune(msg)
			if len(runes) > 512 {
				msg = string(runes[:512])
			}
			out.Error = msg
		}
		if out.OK {
			okCount++
		}
		sanitized = append(sanitized, out)
	}
	s.recordNotificationAudit(r, notificationAuditTested, *channel, map[string]any{
		"ok":           okCount == len(sanitized) && len(sanitized) > 0,
		"result_count": len(sanitized),
		"ok_count":     okCount,
		"failed_count": len(sanitized) - okCount,
	})
	writeJSON(w, http.StatusOK, map[string]any{"results": sanitized})
}

func (s *Server) listNotificationDeliveries(w http.ResponseWriter, r *http.Request) {
	if !s.requireNotify(w) {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	limit, err := parseNotificationDeliveryLimit(r.URL.Query().Get("limit"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if _, err := s.deps.Notify.GetChannel(r.Context(), id); err != nil {
		s.writeNotifyServiceErr(w, err)
		return
	}
	deliveries, err := s.deps.Notify.Store.ListNotificationDeliveries(r.Context(), id, limit)
	if err != nil {
		writeStoreErr(w, err, "notification deliveries not found")
		return
	}
	red := s.vaultRedactor()
	out := make([]domain.NotificationDelivery, 0, len(deliveries))
	for _, delivery := range deliveries {
		delivery.LastError = notify.RedactToken(red.RedactString(delivery.LastError), "")
		out = append(out, delivery)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}
