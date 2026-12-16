package queue

import (
	"context"
	"errors"
	"time"
)

var ErrLeaseLost = errors.New("queue lease lost")

type Job struct {
	ID             string
	Kind           string
	Payload        []byte
	Attempts       int
	LeaseOwner     string
	LeaseExpiresAt time.Time
	RunAt          time.Time
}

type Queue interface {
	Enqueue(ctx context.Context, kind string, payload []byte, runAt time.Time) (string, error)
	Claim(ctx context.Context, owner string, leaseTTL time.Duration) (*Job, error)
	Heartbeat(ctx context.Context, id, owner string, leaseTTL time.Duration) error
	Complete(ctx context.Context, id, owner string) error
	Fail(ctx context.Context, id, owner, reason string) error
	ReclaimExpired(ctx context.Context) (int64, error)
}
