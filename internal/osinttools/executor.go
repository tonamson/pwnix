package osinttools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/store"
)

const (
	auditKindRequested = "osint_lookup_requested"
	auditKindCompleted = "osint_lookup_completed"
	auditKindFailed    = "osint_lookup_failed"

	// maxOutputBytes bounds the sanitized JSON output returned to callers.
	maxOutputBytes = 64 * 1024
)

// OSINTService is the provider lookup boundary (production: *intel.Service).
type OSINTService interface {
	OSINTLookup(ctx context.Context, req intel.OSINTRequest) (intel.OSINTResult, error)
}

// Request is one osint_lookup execution.
type Request struct {
	EngagementID string
	RunID        string
	NodeID       string
	Args         json.RawMessage
}

// Result is the bounded sanitized output of one osint_lookup execution.
type Result struct {
	Output      string
	ArtifactIDs []string
}

// Service executes osint_lookup with durable audit events. Store is required
// (fail closed) and Intel must be configured.
type Service struct {
	Intel OSINTService
	Store *store.Store
	Now   func() time.Time
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) appendAudit(ctx context.Context, req Request, ts time.Time, kind, provider, domainName, status string, cached, stale bool) error {
	payload, err := json.Marshal(map[string]any{
		"provider": provider,
		"domain":   domainName,
		"status":   status,
		"cached":   cached,
		"stale":    stale,
	})
	if err != nil {
		return err
	}
	event := domain.Event{
		Ts:          ts,
		Kind:        kind,
		ActorType:   domain.EventActorTool,
		ActorID:     ToolName,
		NodeID:      req.NodeID,
		PayloadJSON: string(payload),
	}
	if strings.TrimSpace(req.RunID) != "" {
		runID := req.RunID
		event.RunID = &runID
	}
	_, err = s.Store.AppendEvent(ctx, event)
	return err
}

// Execute validates and canonicalizes args, audits osint_lookup_requested,
// performs the provider lookup, audits osint_lookup_completed or
// osint_lookup_failed (never keys or raw results), and returns bounded
// sanitized JSON including cached/stale flags. Any audit append failure fails
// closed; a nil Store fails closed.
func (s *Service) Execute(ctx context.Context, req Request) (Result, error) {
	if s == nil || s.Store == nil {
		return Result{}, errors.New("osint service: store is not configured")
	}
	if s.Intel == nil {
		return Result{}, errors.New("osint service is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	canonical, err := ValidateArgs(req.Args)
	if err != nil {
		return Result{}, err
	}
	args, err := decodeStrict(canonical)
	if err != nil {
		return Result{}, err
	}
	provider := strings.TrimSpace(args.Provider)
	domainName := args.Domain
	limit := args.Limit
	ts := s.now()
	if err := s.appendAudit(ctx, req, ts, auditKindRequested, provider, domainName, "requested", false, false); err != nil {
		return Result{}, fmt.Errorf("osint service: append %s audit event: %w", auditKindRequested, err)
	}
	result, lookupErr := s.Intel.OSINTLookup(ctx, intel.OSINTRequest{Provider: provider, Domain: domainName, Limit: limit})
	if lookupErr != nil {
		if auditErr := s.appendAudit(ctx, req, ts, auditKindFailed, provider, domainName, "failed", false, false); auditErr != nil {
			return Result{}, fmt.Errorf("osint service: append %s audit event: %w", auditKindFailed, auditErr)
		}
		// OSINTLookup errors are already sanitized (no key material).
		return Result{}, lookupErr
	}
	if err := s.appendAudit(ctx, req, ts, auditKindCompleted, provider, domainName, "completed", result.Cached, result.Stale); err != nil {
		return Result{}, fmt.Errorf("osint service: append %s audit event: %w", auditKindCompleted, err)
	}
	output, err := marshalBoundedResult(result)
	if err != nil {
		return Result{}, err
	}
	return Result{Output: output}, nil
}

func marshalBoundedResult(res intel.OSINTResult) (string, error) {
	for {
		encoded, err := json.Marshal(res)
		if err != nil {
			return "", fmt.Errorf("osint service: encode result: %w", err)
		}
		out := intel.RedactSecrets(string(encoded), nil)
		if len(out) <= maxOutputBytes {
			return out, nil
		}
		if len(res.Records) == 0 {
			if len(out) > maxOutputBytes {
				out = out[:maxOutputBytes]
			}
			return out, nil
		}
		res.Records = res.Records[:len(res.Records)-1]
		res.Truncated = true
	}
}
