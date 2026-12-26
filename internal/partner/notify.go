package partner

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/notify"
	"pwnix/internal/store"
)

type NotificationService interface {
	notify.DeliveryPolicy
	notify.LocalNotifier
	ListLocal(ctx context.Context, engagementID string) ([]domain.PartnerNotification, error)
	Acknowledge(ctx context.Context, id, by string) error
}

type PartnerNotificationService struct {
	Store *store.Store
	Now   func() time.Time
}

func NewPartnerNotificationService(st *store.Store, now func() time.Time) *PartnerNotificationService {
	return &PartnerNotificationService{Store: st, Now: now}
}

var _ NotificationService = (*PartnerNotificationService)(nil)

func (s *PartnerNotificationService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// ExternalDeliveryAllowed always suppresses external delivery for anonymous
// partner engagements; non-partner engagements remain allowed.
func (s *PartnerNotificationService) ExternalDeliveryAllowed(ctx context.Context, engagementID string) (bool, error) {
	if s == nil || s.Store == nil {
		return false, errors.New("partner: store is not configured")
	}
	if strings.TrimSpace(engagementID) == "" {
		return false, errors.New("partner: engagement_id is required")
	}
	_, err := s.Store.GetPartnerEngagement(ctx, engagementID)
	if err == nil {
		return false, nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	return false, err
}

func validNotificationKind(kind string) bool {
	switch kind {
	case "tor_outage", "incident", "source_license":
		return true
	}
	return false
}

func validNotificationSeverity(sev string) bool {
	switch sev {
	case "info", "low", "medium", "high", "critical":
		return true
	}
	return false
}

func (s *PartnerNotificationService) CreateLocal(ctx context.Context, n notify.LocalNotification) error {
	if s == nil || s.Store == nil {
		return errors.New("partner: store is not configured")
	}
	if strings.TrimSpace(n.EngagementID) == "" {
		return errors.New("partner: engagement_id is required")
	}
	if !validNotificationKind(n.Kind) {
		return errors.New("partner: invalid notification kind")
	}
	if !validNotificationSeverity(n.Severity) {
		return errors.New("partner: invalid notification severity")
	}
	summary := strings.TrimSpace(n.Summary)
	if len(summary) > 1024 || strings.ContainsAny(summary, "\x00\r\n") {
		return errors.New("partner: invalid notification summary")
	}
	row := domain.PartnerNotification{
		ID: uuid.NewString(), EngagementID: n.EngagementID, OperationID: n.OperationID,
		Kind: n.Kind, Severity: n.Severity, Status: "pending", Summary: summary,
		ArtifactID: n.ArtifactID, CreatedAt: s.now(),
	}
	return s.Store.CreatePartnerNotification(ctx, row)
}

func (s *PartnerNotificationService) ListLocal(ctx context.Context, engagementID string) ([]domain.PartnerNotification, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("partner: store is not configured")
	}
	return s.Store.ListPartnerNotifications(ctx, strings.TrimSpace(engagementID))
}

func (s *PartnerNotificationService) Acknowledge(ctx context.Context, id, by string) error {
	if s == nil || s.Store == nil {
		return errors.New("partner: store is not configured")
	}
	if strings.TrimSpace(id) == "" || strings.TrimSpace(by) == "" {
		return errors.New("partner: notification id and acknowledged_by are required")
	}
	return s.Store.AcknowledgePartnerNotification(ctx, strings.TrimSpace(id), strings.TrimSpace(by), s.now())
}
