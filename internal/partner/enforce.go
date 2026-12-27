package partner

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/egresspolicy"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
	"pwnix/internal/tor"
)

type NetworkEnsurer interface {
	EnsureEngagementNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error)
}

type PartnerEgressPolicy struct {
	Store       *store.Store
	Profiles    *tor.ProfileService
	Guards      GuardProfilePusher
	Network     NetworkEnsurer
	Endpoint    func() (sandbox.TorEndpoint, bool)
	ProxySecret func(engagementID string) string
}

var _ egresspolicy.InternalToolPolicy = (*PartnerEgressPolicy)(nil)
var _ egresspolicy.SessionPolicy = (*PartnerEgressPolicy)(nil)

var m9TorAwareInternalTools = map[string]bool{
	"session_collect": true, "stage_data": true, "exfil_stage": true, "exfil_c2_send": true,
	"impact_simulate": true, "phishing_simulate": true, "defense_impairment": true,
	"remote_access_check": true, "supply_chain_simulate": true, "coverage_validate": true,
}

var m11LocalControlTools = map[string]bool{
	"partner_operation_start": true, "partner_evidence_manifest": true, "partner_source_manifest": true,
	"partner_anonymity_check": true, "partner_dev_report": true,
}

func (p *PartnerEgressPolicy) partnerEngagement(ctx context.Context, engagementID string) (*store.Store, bool, error) {
	if p == nil || p.Store == nil {
		return nil, false, errors.New("partner: store is not configured")
	}
	_, err := p.Store.GetPartnerEngagement(ctx, engagementID)
	if err == nil {
		return p.Store, true, nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return p.Store, false, nil
	}
	return p.Store, false, err
}

func (p *PartnerEgressPolicy) requireTorReady(ctx context.Context, engagementID string) (tor.Credentials, sandbox.TorEndpoint, error) {
	if p == nil || p.Profiles == nil {
		return tor.Credentials{}, sandbox.TorEndpoint{}, tor.ErrTorProfileRequired
	}
	creds, err := p.Profiles.Resolve(ctx, engagementID)
	if err != nil {
		return tor.Credentials{}, sandbox.TorEndpoint{}, fmt.Errorf("%w: %v", tor.ErrTorProfileRequired, err)
	}
	if p.Endpoint == nil {
		return tor.Credentials{}, sandbox.TorEndpoint{}, tor.ErrTorUnavailable
	}
	ep, ok := p.Endpoint()
	if !ok || strings.TrimSpace(ep.SOCKSAddr) == "" || strings.TrimSpace(ep.DNSAddr) == "" {
		return tor.Credentials{}, sandbox.TorEndpoint{}, tor.ErrTorUnavailable
	}
	return creds, ep, nil
}

func (p *PartnerEgressPolicy) anonymityProfile(creds tor.Credentials, ep sandbox.TorEndpoint) rtguard.AnonymityProfile {
	return rtguard.AnonymityProfile{
		Required: true, Enabled: true, SocksAddr: ep.SOCKSAddr, DNSAddr: ep.DNSAddr,
		SocksUsername: creds.Username, SocksPassword: creds.Password,
	}
}

func (p *PartnerEgressPolicy) AllowInternalTool(ctx context.Context, engagementID, toolName, networkMode string) error {
	st, isPartner, err := p.partnerEngagement(ctx, engagementID)
	if err != nil {
		return err
	}
	toolName = strings.TrimSpace(toolName)
	if isPartner {
		if _, _, err := p.requireTorReady(ctx, engagementID); err != nil {
			return err
		}
		if m9TorAwareInternalTools[toolName] || m11LocalControlTools[toolName] {
			return nil
		}
		return fmt.Errorf("%w: %s", ErrToolEgressDenied, toolName)
	}
	if m11LocalControlTools[toolName] {
		return nil
	}
	// Explicit local/private lab sessions may bypass Tor only for non-gateway,
	// explicitly local lab modes. Internal control-plane tools run with
	// NetworkMode "local" and perform no Internet/target dialing.
	if eng, gerr := st.GetEngagement(ctx, engagementID); gerr == nil && eng != nil &&
		strings.EqualFold(string(eng.Environment), "lab") {
		switch strings.ToLower(strings.TrimSpace(networkMode)) {
		case "local", "offline", "none", "lab_isolated":
			return nil
		}
	}
	// Global mandatory Tor-only policy for non-partner Internet-target tools.
	if _, _, err := p.requireTorReady(ctx, engagementID); err != nil {
		return err
	}
	if p.Guards == nil {
		return tor.ErrTorUnavailable
	}
	return nil
}

func (p *PartnerEgressPolicy) ApproveSessionEgress(ctx context.Context, req egresspolicy.SessionRequest) (egresspolicy.SessionGrant, error) {
	if p == nil || p.Store == nil {
		return egresspolicy.SessionGrant{}, errors.New("partner: store is not configured")
	}
	_, isPartner, err := p.partnerEngagement(ctx, req.EngagementID)
	if err != nil {
		return egresspolicy.SessionGrant{}, err
	}
	if req.Gateway || req.L3 {
		return egresspolicy.SessionGrant{}, ErrTorUnsupportedNetworkMode
	}
	if isPartner {
		if req.SegmentID != "" {
			return egresspolicy.SessionGrant{}, ErrTorUnsupportedNetworkMode
		}
		if p.Network == nil {
			return egresspolicy.SessionGrant{}, ErrNetworkEnsurerRequired
		}
		if p.ProxySecret == nil || strings.TrimSpace(p.ProxySecret(req.EngagementID)) == "" {
			return egresspolicy.SessionGrant{}, ErrNetworkEnsurerRequired
		}
		if p.Guards == nil {
			return egresspolicy.SessionGrant{}, tor.ErrTorUnavailable
		}
		creds, ep, terr := p.requireTorReady(ctx, req.EngagementID)
		if terr != nil {
			return egresspolicy.SessionGrant{}, terr
		}
		profile := p.anonymityProfile(creds, ep)
		if err := p.Guards.PushAnonymity(ctx, req.EngagementID, profile, true); err != nil {
			return egresspolicy.SessionGrant{}, fmt.Errorf("partner: push guard anonymity: %w", err)
		}
		info, nerr := p.Network.EnsureEngagementNetwork(ctx, req.EngagementID, p.ProxySecret(req.EngagementID))
		if nerr != nil || strings.TrimSpace(info.Name) == "" {
			return egresspolicy.SessionGrant{}, fmt.Errorf("partner: ensure anonymous network: %v", nerr)
		}
		return egresspolicy.SessionGrant{RequireAnonymity: true, NetworkName: info.Name, ProxyURL: info.ProxyURL}, nil
	}
	// Non-partner: only explicitly local lab sessions may bypass Tor.
	if eng, gerr := p.Store.GetEngagement(ctx, req.EngagementID); gerr == nil && eng != nil &&
		strings.EqualFold(string(eng.Environment), "lab") && req.SegmentID == "" {
		return egresspolicy.SessionGrant{}, nil
	}
	creds, ep, terr := p.requireTorReady(ctx, req.EngagementID)
	if terr != nil {
		return egresspolicy.SessionGrant{}, terr
	}
	if p.Guards == nil || p.Network == nil {
		return egresspolicy.SessionGrant{}, tor.ErrTorUnavailable
	}
	if p.ProxySecret == nil || strings.TrimSpace(p.ProxySecret(req.EngagementID)) == "" {
		return egresspolicy.SessionGrant{}, ErrNetworkEnsurerRequired
	}
	if err := p.Guards.PushAnonymity(ctx, req.EngagementID, p.anonymityProfile(creds, ep), true); err != nil {
		return egresspolicy.SessionGrant{}, fmt.Errorf("partner: push guard anonymity: %w", err)
	}
	info, nerr := p.Network.EnsureEngagementNetwork(ctx, req.EngagementID, p.ProxySecret(req.EngagementID))
	if nerr != nil || strings.TrimSpace(info.Name) == "" {
		return egresspolicy.SessionGrant{}, fmt.Errorf("partner: ensure anonymous network: %v", nerr)
	}
	return egresspolicy.SessionGrant{RequireAnonymity: true, NetworkName: info.Name, ProxyURL: info.ProxyURL}, nil
}
