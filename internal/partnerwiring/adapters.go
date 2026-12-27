package partnerwiring

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/partner"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/tor"
)

type TorResolver struct{ Dialer *tor.Dialer }

func (r TorResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if r.Dialer == nil {
		return nil, tor.ErrTorUnavailable
	}
	return r.Dialer.LookupIP(ctx, host)
}

var _ partner.Resolver = TorResolver{}

type GuardAdminPusher struct{ Client *rtguard.AdminClient }

func (p GuardAdminPusher) PushAnonymity(ctx context.Context, engagementID string, profile rtguard.AnonymityProfile, require bool) error {
	if p.Client == nil {
		return errors.New("partnerwiring: guard admin client is not configured")
	}
	return p.Client.PushAnonymity(ctx, engagementID, profile, require)
}

var _ partner.GuardProfilePusher = GuardAdminPusher{}

type TorHealthTester struct {
	Endpoint func() (sandbox.TorEndpoint, bool)
	Control  func(ctx context.Context) (*tor.ControlClient, error)
}

func (t TorHealthTester) TestTor(ctx context.Context) (partner.TorHealthStatus, error) {
	if t.Endpoint == nil {
		return partner.TorHealthStatus{Ready: false, CheckedAt: time.Now().UTC()}, tor.ErrTorUnavailable
	}
	if _, ok := t.Endpoint(); !ok {
		return partner.TorHealthStatus{Ready: false, CheckedAt: time.Now().UTC()}, tor.ErrTorUnavailable
	}
	if t.Control == nil {
		return partner.TorHealthStatus{Ready: true, BootstrapPercent: 100, CheckedAt: time.Now().UTC()}, nil
	}
	cc, err := t.Control(ctx)
	if err != nil || cc == nil {
		return partner.TorHealthStatus{Ready: false, CheckedAt: time.Now().UTC()}, tor.ErrTorUnavailable
	}
	st, err := cc.BootstrapPhase(ctx)
	if err != nil {
		return partner.TorHealthStatus{Ready: false, CheckedAt: time.Now().UTC()}, tor.ErrTorUnavailable
	}
	return partner.TorHealthStatus{Ready: st.Progress >= 100, BootstrapPercent: st.Progress, CheckedAt: time.Now().UTC()}, nil
}

var _ partner.TorHealthTester = TorHealthTester{}

// TorManagerProvider builds the explicit TorSpec from persisted settings and
// profile, ensures the pwnix-tor container, retries Tor-only and rotates the
// profile credentials.
type TorManagerProvider struct {
	Store    *store.Store
	Manager  *sandbox.Manager
	Settings *tor.SettingsService
	Profiles *tor.ProfileService
	Sealer   *secrets.Sealer
	Now      func() time.Time
}

func (p *TorManagerProvider) BuildSpec(ctx context.Context, engagementID string) (sandbox.TorSpec, error) {
	if p == nil || p.Store == nil || p.Settings == nil || p.Profiles == nil || p.Sealer == nil {
		return sandbox.TorSpec{}, errors.New("partnerwiring: tor manager provider is not configured")
	}
	settings, err := p.Store.GetTorSettings(ctx)
	if err != nil {
		return sandbox.TorSpec{}, err
	}
	profile, err := p.Store.GetTorProfile(ctx, strings.TrimSpace(engagementID))
	if err != nil || profile == nil || !profile.Enabled || len(profile.SocksPasswordEncrypted) == 0 {
		return sandbox.TorSpec{}, tor.ErrTorProfileRequired
	}
	var bridges []byte
	if len(settings.BridgesEncrypted) > 0 {
		plain, oerr := p.Sealer.Open(settings.BridgesEncrypted)
		if oerr != nil {
			return sandbox.TorSpec{}, tor.ErrTorBootstrap
		}
		bridges = plain
	}
	spec := sandbox.TorSpec{
		Enabled: settings.Enabled, ControlEnabled: settings.ControlEnabled,
		Bridges: bridges, BridgeTransport: settings.BridgeTransport,
		BootstrapTimeout: time.Duration(settings.BootstrapTimeoutSeconds) * time.Second,
		Ports:            sandbox.TorPorts{SOCKS: settings.SocksPort, DNS: settings.DNSPort, Control: settings.ControlPort},
	}
	if settings.ControlEnabled {
		pw, perr := p.Settings.ControlPassword(ctx)
		if perr != nil || strings.TrimSpace(pw) == "" {
			return sandbox.TorSpec{}, tor.ErrTorControlPasswordRequired
		}
		spec.ControlPassword = pw
	}
	return spec, nil
}

func (p *TorManagerProvider) EnsureTor(ctx context.Context, _ string, spec sandbox.TorSpec) (sandbox.TorEndpoint, error) {
	if p == nil || p.Manager == nil {
		return sandbox.TorEndpoint{}, tor.ErrTorUnavailable
	}
	return p.Manager.EnsureTor(ctx, spec)
}

func (p *TorManagerProvider) Retry(ctx context.Context, engagementID string, op func(context.Context) error) error {
	if op == nil {
		return errors.New("partnerwiring: retry op is nil")
	}
	policy := tor.RetryPolicy{
		MaxAttempts: 3, MaxRotations: 2, BaseDelay: 250 * time.Millisecond, MaxDelay: 2 * time.Second,
		Rotate: func(rctx context.Context) error {
			_, err := p.Rotate(rctx, engagementID)
			return err
		},
	}
	_, err := tor.RetryTor(ctx, policy, func(ctx context.Context) (tor.TorState, error) {
		if p.Manager != nil {
			if _, ok := p.Manager.TorEndpoint(); ok {
				return tor.TorState{BootstrapPercent: 100}, nil
			}
		}
		return tor.TorState{}, nil
	}, func(rctx context.Context, _ tor.TorState) error { return op(rctx) })
	return err
}

func (p *TorManagerProvider) Rotate(ctx context.Context, engagementID string) (domain.TorProfile, error) {
	if p == nil || p.Profiles == nil {
		return domain.TorProfile{}, tor.ErrTorProfileRequired
	}
	return p.Profiles.Rotate(ctx, strings.TrimSpace(engagementID), nil)
}

var _ partner.TorProvider = (*TorManagerProvider)(nil)

// TorEndpointEnsurer adapts TorManagerProvider to toolexec.TorEndpointProvider
// (EnsureTor(ctx, engagementID) builds the explicit spec then ensures it).
type TorEndpointEnsurer struct{ Provider *TorManagerProvider }

func (e TorEndpointEnsurer) EnsureTor(ctx context.Context, engagementID string) (sandbox.TorEndpoint, error) {
	if e.Provider == nil {
		return sandbox.TorEndpoint{}, tor.ErrTorUnavailable
	}
	spec, err := e.Provider.BuildSpec(ctx, engagementID)
	if err != nil {
		return sandbox.TorEndpoint{}, err
	}
	return e.Provider.EnsureTor(ctx, engagementID, spec)
}

// TorControlProofClient queries Tor circuit status over the control port using
// the persisted sealed control password.
type TorControlProofClient struct {
	Endpoint func() (sandbox.TorEndpoint, bool)
	Password func(ctx context.Context) (string, error)
	Timeout  time.Duration
}

func (c TorControlProofClient) CircuitStatus(ctx context.Context) ([]tor.Circuit, error) {
	if c.Endpoint == nil || c.Password == nil {
		return nil, tor.ErrTorUnavailable
	}
	ep, ok := c.Endpoint()
	if !ok || strings.TrimSpace(ep.ControlAddr) == "" {
		return nil, tor.ErrTorUnavailable
	}
	pw, err := c.Password(ctx)
	if err != nil || strings.TrimSpace(pw) == "" {
		return nil, tor.ErrTorControlPasswordRequired
	}
	cc := &tor.ControlClient{Addr: ep.ControlAddr, Password: pw, Timeout: c.Timeout}
	return cc.CircuitStatus(ctx)
}

var _ partner.ProofClient = TorControlProofClient{}
