package c2relay

import (
	"context"
	"errors"

	"pwnix/internal/implant"
)

// Dispatcher owns bounded server-to-implant command queues and result lookup
// keyed by registered session ID only.
type Dispatcher struct {
	sessions *SessionRegistry
}

func NewDispatcher(sessions *SessionRegistry) *Dispatcher {
	return &Dispatcher{sessions: sessions}
}

func (d *Dispatcher) Enqueue(ctx context.Context, gate EgressGate, sessionID string, cmd implant.CommandPayload) error {
	if err := requireTorGate(ctx, gate); err != nil {
		return err
	}
	if d == nil || d.sessions == nil {
		return ErrSessionNotFound
	}
	return d.sessions.EnqueueCommand(sessionID, cmd)
}

func (d *Dispatcher) Next(ctx context.Context, gate EgressGate, sessionID string) (implant.CommandPayload, error) {
	var zero implant.CommandPayload
	if err := requireTorGate(ctx, gate); err != nil {
		return zero, err
	}
	if d == nil || d.sessions == nil {
		return zero, ErrSessionNotFound
	}
	return d.sessions.PopCommand(sessionID)
}

func (d *Dispatcher) Complete(ctx context.Context, gate EgressGate, sessionID string, res implant.ResultPayload) error {
	if err := requireTorGate(ctx, gate); err != nil {
		return err
	}
	if d == nil || d.sessions == nil {
		return ErrSessionNotFound
	}
	return d.sessions.CompleteCommand(sessionID, res)
}

func (d *Dispatcher) Result(ctx context.Context, gate EgressGate, sessionID, commandID string) (implant.ResultPayload, error) {
	var zero implant.ResultPayload
	if err := requireTorGate(ctx, gate); err != nil {
		return zero, err
	}
	if d == nil || d.sessions == nil {
		return zero, ErrSessionNotFound
	}
	return d.sessions.Result(sessionID, commandID)
}

func (d *Dispatcher) Pending(sessionID string) (int, error) {
	if d == nil || d.sessions == nil {
		return 0, ErrSessionNotFound
	}
	meta, err := d.sessions.Get(sessionID)
	if err != nil {
		return 0, err
	}
	return meta.Pending, nil
}

var _ = errors.New
