package notify

import (
	"context"
	"errors"
)

// DeliveryPolicy is the neutral external-delivery gate consumed by
// notify.Service and engine notification jobs; partner implements it without
// importing engine.
type DeliveryPolicy interface {
	ExternalDeliveryAllowed(ctx context.Context, engagementID string) (bool, error)
}

// LocalNotification is a content-free local notification row request.
type LocalNotification struct {
	EngagementID string
	OperationID  string
	Kind         string
	Severity     string
	Summary      string
	ArtifactID   string
}

// LocalNotifier persists a local notification when external delivery is
// suppressed (for example for anonymous partner engagements).
type LocalNotifier interface {
	CreateLocal(ctx context.Context, n LocalNotification) error
}

// ErrDeliverySuppressed is returned when the external delivery policy denies
// or fails closed before any token validation or HTTP request.
var ErrDeliverySuppressed = errors.New("notify: external delivery suppressed")
