package partner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/anon"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/rtguard"
	pwnixsandbox "pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/tor"
)

type SessionService interface {
	CreateSession(ctx context.Context, s domain.Session) error
	GetSession(ctx context.Context, id string) (*domain.Session, error)
	CreateSessionAction(ctx context.Context, a domain.SessionAction) error
	ListSessionActionsBySession(ctx context.Context, sessionID string) ([]domain.SessionAction, error)
}

type SessionOpPayload struct {
	Op             string
	SessionID      string
	ActionID       string
	ApprovalID     string
	ApprovalHash   string
	ServiceProfile string
	Action         string
	InputJSON      string
	CredentialRef  string
}

type SessionOperator interface {
	EnqueueSessionOp(ctx context.Context, op SessionOpPayload) (string, error)
}

const (
	jumpPivotImageRef = "pwnix-sandbox-web:local"
	jumpSessionTTL    = 30 * time.Minute
	jumpPollAttempts  = 100
	jumpPollInterval  = 20 * time.Millisecond
)

type U1JumpProvider struct {
	Store       *store.Store
	Sessions    SessionService
	Ops         SessionOperator
	Approvals   *approval.Service
	Artifacts   *artifacts.Store
	Resolver    Resolver
	Matcher     *scope.Matcher
	Guards      GuardProfilePusher
	Profiles    *tor.ProfileService
	Network     NetworkEnsurer
	ProxySecret func(engagementID string) string
	Endpoint    func() (pwnixsandbox.TorEndpoint, bool)
	Now         func() time.Time
}

func (p *U1JumpProvider) now() time.Time {
	if p != nil && p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func resolveJumpHost(ctx context.Context, resolve Resolver, host string) ([]net.IP, error) {
	if resolve == nil {
		return nil, ErrTorResolutionFailed
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	ips, err := resolve.LookupIP(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, ErrTorResolutionFailed
	}
	return ips, nil
}

func (p *U1JumpProvider) EnsureJumpSession(ctx context.Context, req JumpSessionRequest) (string, error) {
	if p == nil || p.Store == nil || p.Sessions == nil || p.Ops == nil || p.Resolver == nil || p.Matcher == nil {
		return "", errors.New("partner: jump provider dependencies are not configured")
	}
	if strings.TrimSpace(req.EngagementID) == "" || strings.TrimSpace(req.CredentialRef) == "" {
		return "", errors.New("partner: jump session requires engagement_id and credential_ref")
	}
	if p.Network == nil {
		return "", ErrNetworkEnsurerRequired
	}
	if p.ProxySecret == nil || strings.TrimSpace(p.ProxySecret(req.EngagementID)) == "" {
		return "", ErrNetworkEnsurerRequired
	}
	host, port, err := endpointHostAndPort(req.Endpoint, 0)
	if err != nil {
		return "", err
	}
	if err := checkScopeHost(p.Matcher, host, port); err != nil {
		return "", err
	}
	ips, err := resolveJumpHost(ctx, p.Resolver, host)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		addr, ok := ipAddrFromNet(ip)
		if !ok || anon.ClassifyAddress(addr) != anon.AddressPublic {
			return "", ErrJumpHostRequiresTorReachable
		}
	}
	netInfo, err := p.Network.EnsureEngagementNetwork(ctx, req.EngagementID, p.ProxySecret(req.EngagementID))
	if err != nil || strings.TrimSpace(netInfo.Name) == "" {
		return "", fmt.Errorf("partner: ensure jump network: %v", err)
	}
	if p.Profiles != nil {
		creds, perr := p.Profiles.Resolve(ctx, req.EngagementID)
		if perr != nil {
			return "", tor.ErrTorProfileRequired
		}
		if p.Guards != nil {
			var ep pwnixsandbox.TorEndpoint
			ok := false
			if p.Endpoint != nil {
				ep, ok = p.Endpoint()
			}
			if !ok {
				return "", tor.ErrTorUnavailable
			}
			if gerr := p.Guards.PushAnonymity(ctx, req.EngagementID, rtguard.AnonymityProfile{
				Required: true, Enabled: true, SocksAddr: ep.SOCKSAddr, DNSAddr: ep.DNSAddr,
				SocksUsername: creds.Username, SocksPassword: creds.Password,
			}, true); gerr != nil {
				return "", gerr
			}
		}
	}
	now := p.now()
	meta := map[string]any{
		domain.SessionMetadataSecretRefsKey: []string{req.CredentialRef},
		"anonymous_network":                 netInfo.Name,
		"guard_profile":                     true,
	}
	metaJSON, _ := json.Marshal(meta)
	sessionID := uuid.NewString()
	sess := domain.Session{
		ID: sessionID, EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		Provider: domain.SessionProviderDind, Kind: domain.SessionKindPivot,
		Status: domain.SessionStatusCreating, ImageRef: jumpPivotImageRef,
		ExpiresAt: now.Add(jumpSessionTTL), MetadataJSON: string(metaJSON),
		CreatedAt: now, UpdatedAt: now,
	}
	if err := p.Sessions.CreateSession(ctx, sess); err != nil {
		return "", err
	}
	if _, err := p.Ops.EnqueueSessionOp(ctx, SessionOpPayload{Op: "start", SessionID: sessionID}); err != nil {
		return "", err
	}
	for i := 0; i < jumpPollAttempts; i++ {
		cur, gerr := p.Sessions.GetSession(ctx, sessionID)
		if gerr != nil {
			return "", gerr
		}
		switch cur.Status {
		case domain.SessionStatusRunning:
			return sessionID, nil
		case domain.SessionStatusFailed, domain.SessionStatusStopped, domain.SessionStatusCleaned:
			return "", fmt.Errorf("partner: jump session ended with status %s", cur.Status)
		}
		time.Sleep(jumpPollInterval)
	}
	_, _ = p.Ops.EnqueueSessionOp(ctx, SessionOpPayload{Op: "stop", SessionID: sessionID})
	return "", errors.New("partner: jump session start timed out")
}

func (p *U1JumpProvider) ExecInSession(ctx context.Context, sessionID string, cmd []string) ([]byte, int, error) {
	if p == nil || p.Sessions == nil || p.Ops == nil {
		return nil, 0, errors.New("partner: jump provider dependencies are not configured")
	}
	if len(cmd) == 0 || len(cmd) > 32 {
		return nil, 0, errors.New("partner: jump exec requires a bounded command")
	}
	for _, part := range cmd {
		if strings.TrimSpace(part) == "" || strings.ContainsAny(part, "\x00\r\n") {
			return nil, 0, errors.New("partner: invalid jump exec argument")
		}
	}
	sess, err := p.Sessions.GetSession(ctx, sessionID)
	if err != nil {
		return nil, 0, err
	}
	if sess.Status != domain.SessionStatusRunning {
		return nil, 0, fmt.Errorf("partner: jump session is not running (%s)", sess.Status)
	}
	input, _ := json.Marshal(map[string]any{"cmd": cmd})
	action := domain.SessionAction{
		ID: uuid.NewString(), SessionID: sessionID, RunID: sess.RunID, NodeID: sess.NodeID,
		Action: "exec", InputJSON: string(input), Status: domain.SessionActionPending,
	}
	if err := p.Sessions.CreateSessionAction(ctx, action); err != nil {
		return nil, 0, err
	}
	if _, err := p.Ops.EnqueueSessionOp(ctx, SessionOpPayload{
		Op: "exec", SessionID: sessionID, ActionID: action.ID, InputJSON: action.InputJSON,
	}); err != nil {
		return nil, 0, err
	}
	for i := 0; i < jumpPollAttempts; i++ {
		actions, lerr := p.Sessions.ListSessionActionsBySession(ctx, sessionID)
		if lerr != nil {
			return nil, 0, lerr
		}
		for _, a := range actions {
			if a.ID != action.ID {
				continue
			}
			switch a.Status {
			case domain.SessionActionDone:
				if p.Artifacts == nil || strings.TrimSpace(a.OutputArtifactID) == "" {
					return nil, 0, nil
				}
				data, _, rerr := p.Artifacts.Read(ctx, a.OutputArtifactID, 1<<20)
				if rerr != nil {
					return nil, 1, rerr
				}
				return data, 0, nil
			case domain.SessionActionFailed, domain.SessionActionDenied:
				return nil, 1, fmt.Errorf("partner: jump action ended with status %s", a.Status)
			}
		}
		time.Sleep(jumpPollInterval)
	}
	return nil, 1, errors.New("partner: jump action timed out")
}
