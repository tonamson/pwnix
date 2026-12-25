package assignedtarget

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Resolver resolves operator-assigned targets, enforces scope allowlists and
// pins endpoint identity before any credentialed connection.
type Resolver struct {
	Store   *store.Store
	Matcher *scope.Matcher
	Vault   *vault.Service
	Now     func() time.Time
}

// Resolved is a resolved assigned target bound to its active engagement.
type Resolved struct {
	Target     domain.AssignedTarget
	Engagement domain.Engagement
}

// ObservedFingerprint is one observed unauthenticated endpoint fingerprint.
type ObservedFingerprint struct {
	Kind   domain.FingerprintKind
	SHA256 string
}

func (r *Resolver) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Resolver) matcherFor(ctx context.Context, engagementID string) (*scope.Matcher, error) {
	if r.Matcher != nil {
		return r.Matcher, nil
	}
	if r.Store == nil {
		return nil, errors.New("assignedtarget: store is not configured")
	}
	rules, err := r.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("assignedtarget: load scope rules: %w", err)
	}
	matcher, err := scope.Compile(rules)
	if err != nil {
		return nil, fmt.Errorf("assignedtarget: compile scope rules: %w", err)
	}
	return matcher, nil
}

func (r *Resolver) checkEndpointScope(ctx context.Context, resolved Resolved, ep domain.AssignedTargetEndpoint) error {
	matcher, err := r.matcherFor(ctx, resolved.Engagement.ID)
	if err != nil {
		return err
	}
	if matcher == nil {
		return fmt.Errorf("%w: scope matcher is not configured", ErrTargetOutOfScope)
	}
	match := matcher.CheckHost(ep.Host, ep.Port)
	if !match.Allowed {
		return fmt.Errorf("%w: endpoint %q host/port denied: %s", ErrTargetOutOfScope, ep.Ref, match.Reason)
	}
	return nil
}

// Resolve loads the active engagement, finds the assigned target by ID, verifies
// every target endpoint passes the explicit scope allowlist, and verifies every
// credential_ref resolves through the U1 vault.
func (r *Resolver) Resolve(ctx context.Context, engagementID, targetID string) (Resolved, error) {
	if r == nil || r.Store == nil {
		return Resolved{}, errors.New("assignedtarget: resolver store is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	targetID = strings.TrimSpace(targetID)
	if engagementID == "" || targetID == "" {
		return Resolved{}, fmt.Errorf("%w: engagement_id and target_id are required", ErrTargetNotFound)
	}
	eng, err := r.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Resolved{}, fmt.Errorf("%w: engagement %q", ErrTargetNotFound, engagementID)
		}
		return Resolved{}, fmt.Errorf("assignedtarget: load engagement: %w", err)
	}
	if !eng.Authorized(r.now()) {
		return Resolved{}, fmt.Errorf("%w: engagement %q is not active or is outside its validity window", ErrTargetNotFound, engagementID)
	}
	pol, err := r.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Resolved{}, fmt.Errorf("%w: engagement policy %q", ErrTargetNotFound, engagementID)
		}
		return Resolved{}, fmt.Errorf("assignedtarget: load engagement policy: %w", err)
	}
	targets, err := ParseTargetsPolicy(pol.AssignedTargetsJSON)
	if err != nil {
		return Resolved{}, fmt.Errorf("assignedtarget: parse assigned targets: %w", err)
	}
	var target domain.AssignedTarget
	found := false
	for _, t := range targets {
		if t.ID == targetID {
			target = t
			found = true
			break
		}
	}
	if !found {
		return Resolved{}, fmt.Errorf("%w: target %q not assigned to engagement %q", ErrTargetNotFound, targetID, engagementID)
	}
	if err := target.Validate(); err != nil {
		return Resolved{}, fmt.Errorf("assignedtarget: invalid target %q: %w", targetID, err)
	}
	resolved := Resolved{Target: target, Engagement: *eng}
	for _, ep := range target.Endpoints {
		if err := r.checkEndpointScope(ctx, resolved, ep); err != nil {
			return Resolved{}, err
		}
	}
	if len(target.CredentialRefs) > 0 {
		if r.Vault == nil {
			return Resolved{}, fmt.Errorf("assignedtarget: vault is not configured for credential_refs")
		}
		for _, ref := range target.CredentialRefs {
			if _, err := r.Vault.Resolve(ctx, ref, engagementID); err != nil {
				return Resolved{}, fmt.Errorf("assignedtarget: credential_ref %q is not resolvable: %w", ref, err)
			}
		}
	}
	return resolved, nil
}

func (r *Resolver) appendIdentityEvent(ctx context.Context, resolved Resolved, ep domain.AssignedTargetEndpoint, serviceRef string, observed ObservedFingerprint) error {
	if r.Store == nil {
		return errors.New("assignedtarget: store is not configured to record identity verification")
	}
	payload := map[string]any{
		"engagement_id":      resolved.Engagement.ID,
		"target_id":          resolved.Target.ID,
		"endpoint_ref":       ep.Ref,
		"service_ref":        serviceRef,
		"fingerprint_kind":   string(ep.FingerprintKind),
		"fingerprint_sha256": observed.SHA256,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if _, err := r.Store.AppendEvent(context.WithoutCancel(ctx), domain.Event{
		Ts:          r.now(),
		Kind:        "target_identity_verified",
		ActorType:   domain.EventActorSystem,
		ActorID:     resolved.Engagement.ID,
		PayloadJSON: string(body),
	}); err != nil {
		return fmt.Errorf("assignedtarget: record target identity event: %w", err)
	}
	return nil
}

func (r *Resolver) verifyEndpointIdentity(ctx context.Context, resolved Resolved, ep domain.AssignedTargetEndpoint, serviceRef string) error {
	observed, err := r.ObserveFingerprint(ctx, ep)
	if err != nil {
		return err
	}
	if err := r.Pin(ctx, ep, observed); err != nil {
		return err
	}
	return r.appendIdentityEvent(ctx, resolved, ep, serviceRef, observed)
}

// Endpoint resolves one endpoint_ref for a resolved target, checks scope and
// pins its fingerprint before returning it.
func (r *Resolver) Endpoint(ctx context.Context, resolved Resolved, endpointRef string) (domain.AssignedTargetEndpoint, error) {
	ep, ok := resolved.Target.Endpoint(strings.TrimSpace(endpointRef))
	if !ok {
		return domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: endpoint %q", ErrTargetNotFound, endpointRef)
	}
	if !resolved.Engagement.Authorized(r.now()) {
		return domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: engagement %q is not active", ErrTargetNotFound, resolved.Engagement.ID)
	}
	if err := r.checkEndpointScope(ctx, resolved, ep); err != nil {
		return domain.AssignedTargetEndpoint{}, err
	}
	if err := r.verifyEndpointIdentity(ctx, resolved, ep, ""); err != nil {
		return domain.AssignedTargetEndpoint{}, err
	}
	return ep, nil
}

// Service resolves one service_ref and its endpoint, checks scope and pins the
// endpoint fingerprint before returning both.
func (r *Resolver) Service(ctx context.Context, resolved Resolved, serviceRef string) (domain.AssignedTargetService, domain.AssignedTargetEndpoint, error) {
	svc, ok := resolved.Target.Service(strings.TrimSpace(serviceRef))
	if !ok {
		return domain.AssignedTargetService{}, domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: service %q", ErrTargetServiceUnavailable, serviceRef)
	}
	ep, ok := resolved.Target.Endpoint(svc.EndpointRef)
	if !ok {
		return domain.AssignedTargetService{}, domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: service %q endpoint %q does not resolve", ErrTargetServiceUnavailable, svc.ID, svc.EndpointRef)
	}
	if !resolved.Engagement.Authorized(r.now()) {
		return domain.AssignedTargetService{}, domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: engagement %q is not active", ErrTargetNotFound, resolved.Engagement.ID)
	}
	if err := r.checkEndpointScope(ctx, resolved, ep); err != nil {
		return domain.AssignedTargetService{}, domain.AssignedTargetEndpoint{}, err
	}
	if err := r.verifyEndpointIdentity(ctx, resolved, ep, svc.ID); err != nil {
		return domain.AssignedTargetService{}, domain.AssignedTargetEndpoint{}, err
	}
	return svc, ep, nil
}

// SessionHost verifies that an existing U1 session's metadata maps to the given
// endpoint_ref/host, checks scope and pins the endpoint fingerprint.
func (r *Resolver) SessionHost(ctx context.Context, resolved Resolved, endpointRef, sessionID string) (domain.AssignedTargetEndpoint, error) {
	if r == nil || r.Store == nil {
		return domain.AssignedTargetEndpoint{}, errors.New("assignedtarget: resolver store is not configured")
	}
	ep, ok := resolved.Target.Endpoint(strings.TrimSpace(endpointRef))
	if !ok {
		return domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: endpoint %q", ErrTargetNotFound, endpointRef)
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: session_id is required", ErrTargetServiceUnavailable)
	}
	sess, err := r.Store.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: session %q not found", ErrTargetServiceUnavailable, sessionID)
		}
		return domain.AssignedTargetEndpoint{}, fmt.Errorf("assignedtarget: load session: %w", err)
	}
	if sess.EngagementID != resolved.Engagement.ID {
		return domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: session %q belongs to another engagement", ErrTargetOutOfScope, sessionID)
	}
	if !sessionMapsToEndpoint(sess.MetadataJSON, endpointRef, ep.Host) {
		return domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: session %q host/address does not map to endpoint %q", ErrTargetServiceUnavailable, sessionID, endpointRef)
	}
	if !resolved.Engagement.Authorized(r.now()) {
		return domain.AssignedTargetEndpoint{}, fmt.Errorf("%w: engagement %q is not active", ErrTargetNotFound, resolved.Engagement.ID)
	}
	if err := r.checkEndpointScope(ctx, resolved, ep); err != nil {
		return domain.AssignedTargetEndpoint{}, err
	}
	if err := r.verifyEndpointIdentity(ctx, resolved, ep, ""); err != nil {
		return domain.AssignedTargetEndpoint{}, err
	}
	return ep, nil
}

func sessionMapsToEndpoint(metadataJSON, endpointRef, host string) bool {
	trimmed := strings.TrimSpace(metadataJSON)
	if trimmed == "" {
		return false
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(trimmed), &meta); err != nil {
		return false
	}
	if ref, ok := meta["endpoint_ref"].(string); ok && strings.TrimSpace(ref) != "" {
		return strings.EqualFold(strings.TrimSpace(ref), endpointRef)
	}
	hostMatch := func(v string) bool {
		v = strings.TrimSpace(v)
		return v != "" && strings.EqualFold(v, host)
	}
	for _, key := range []string{"host", "address", "ip"} {
		if v, ok := meta[key].(string); ok && hostMatch(v) {
			return true
		}
	}
	if networks, ok := meta["networks"].([]any); ok {
		for _, raw := range networks {
			entry, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			for _, key := range []string{"alias", "ip", "host", "address"} {
				if v, ok := entry[key].(string); ok && hostMatch(v) {
					return true
				}
			}
		}
	}
	return false
}
