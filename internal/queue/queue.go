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
	// Release returns a leased job owned by owner to the queued state without
	// counting a failure: it clears lease_owner/lease_expires_at, sets status
	// back to queued and preserves attempts/payload. It is used for graceful
	// worker drain so an interrupted job is reclaimed promptly instead of
	// waiting for its lease to expire. Ownership mismatch or a job that is not
	// leased yields ErrLeaseLost.
	Release(ctx context.Context, id, owner string) error
	ReclaimExpired(ctx context.Context) (int64, error)
}
