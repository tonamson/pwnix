package toolexec

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/tor"
)

type fakeTorProvider struct{ called bool }

func (f *fakeTorProvider) EnsureTor(context.Context, string) (sandbox.TorEndpoint, error) {
	f.called = true
	return sandbox.TorEndpoint{SOCKSAddr: "172.28.0.2:9050", DNSAddr: "172.28.0.2:5353"}, nil
}

func TestToolexecTorEndpointProvider(t *testing.T) {
	ex := &Executor{}
	_, err := ex.ResolveAnonymityProfile(context.Background(), "eng-1")
	require.ErrorIs(t, err, tor.ErrTorProfileRequired, "missing Profiles fails closed")

	// With Profiles set but no provider, Resolve fails before provider check when
	// profile service is unconfigured store; explicit nil provider fails closed.
	ex.Profiles = &tor.ProfileService{}
	_, err = ex.ResolveAnonymityProfile(context.Background(), "eng-1")
	require.Error(t, err)

	var _ TorEndpointProvider = (*fakeTorProvider)(nil)
	fp := &fakeTorProvider{}
	ex.TorProvider = fp
	require.False(t, fp.called)
}

func TestPartnerEngagementTorFailClosed(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	_, err := h.records.DB().ExecContext(h.ctx, `INSERT INTO partner_engagements
		(engagement_id, partner_name, target_kind, flag_fingerprint_salt, created_at, updated_at)
		VALUES (?,?,?,?,?,?)`, testEngagementID, "partner", "honeypot", make([]byte, 32), now, now)
	require.NoError(t, err)

	// Partner engagement with no Tor profile fails closed before approval/container.
	_, err = h.ex.Execute(h.ctx, h.httpRequest(""))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.Contains(t, err.Error(), "tor_profile_required")
	invs, ierr := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, ierr)
	require.Empty(t, invs, "no approval/container for missing Tor profile")

	// Partner engagement: gateway network mode denied regardless of scope.
	h2, _, _, _ := setupGatewayHarness(t)
	now2 := h2.clock.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	_, err = h2.records.DB().ExecContext(h2.ctx, `INSERT INTO partner_engagements
		(engagement_id, partner_name, target_kind, flag_fingerprint_salt, created_at, updated_at)
		VALUES (?,?,?,?,?,?)`, testEngagementID, "partner", "honeypot", make([]byte, 32), now2, now2)
	require.NoError(t, err)
	req := gatewayRequest(h2, "", `{"protocol":"smb","targets":["10.20.30.40"],"action":"enum_shares"}`)
	req.ToolName = "netexec_action"
	_, err = h2.ex.Execute(h2.ctx, req)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.Contains(t, err.Error(), "tor_unsupported_network_mode")
	require.Empty(t, h2.sb.getRunSpecs())
}

func TestPartnerTorExecutionDNSAndApprovalHash(t *testing.T) {
	h := newHarness(t)
	now := h.clock.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	_, err := h.records.DB().ExecContext(h.ctx, `INSERT INTO partner_engagements
		(engagement_id, partner_name, target_kind, flag_fingerprint_salt, created_at, updated_at)
		VALUES (?,?,?,?,?,?)`, testEngagementID, "partner", "honeypot", make([]byte, 32), now, now)
	require.NoError(t, err)

	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	profiles := &tor.ProfileService{Store: h.records, Sealer: sealer, Now: h.clock.Now}
	profile, err := profiles.Ensure(h.ctx, testEngagementID)
	require.NoError(t, err)
	require.True(t, profile.Enabled)
	h.ex.Profiles = profiles
	fp := &fakeTorProvider{}
	h.ex.TorProvider = fp

	// First pending approval binds the current Tor credential hash.
	_, err = h.ex.Execute(h.ctx, h.httpRequest(""))
	var are1 *ApprovalRequiredError
	require.ErrorAs(t, err, &are1)
	require.True(t, fp.called, "Tor endpoint provider must be ensured")
	require.NotEmpty(t, are1.Approval.InvocationHash)

	// Rotate the sealed SOCKS password: hash must change so the old approval
	// can never be consumed for the new Tor identity.
	newSealed, err := sealer.Seal([]byte("rotated-password"))
	require.NoError(t, err)
	profile.SocksPasswordEncrypted = newSealed
	profile.CircuitGeneration++
	profile.UpdatedAt = h.clock.Now()
	require.NoError(t, h.records.UpsertTorProfile(h.ctx, profile))

	_, err = h.ex.Execute(h.ctx, h.httpRequest(""))
	var are2 *ApprovalRequiredError
	require.ErrorAs(t, err, &are2)
	require.NotEqual(t, are1.Approval.InvocationHash, are2.Approval.InvocationHash)
	// Old approval ID must not authorize the rotated Tor identity.
	_, err = h.ex.Execute(h.ctx, h.httpRequest(are1.ApprovalID))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrApprovalInvalid)

	// Approve and execute the rotated invocation: sandbox spec pins DNS to
	// loopback so DNS resolution has to go through Tor in rtguard.
	h.approve(are2.ApprovalID)
	h.sb.setRunResult(httpFetchResult("ok", false, 0))
	_, err = h.ex.Execute(h.ctx, h.httpRequest(are2.ApprovalID))
	require.NoError(t, err)
	specs := h.sb.getRunSpecs()
	require.NotEmpty(t, specs)
	require.Equal(t, []string{"127.0.0.1"}, specs[len(specs)-1].DNS)
	require.False(t, specs[len(specs)-1].Offline)
	guardProfile, required := h.guard.getAnonymity(testEngagementID)
	require.True(t, required, "partner run must pin require_anonymity in rtguard")
	require.True(t, guardProfile.Required)
	require.True(t, guardProfile.Enabled)
	require.Equal(t, "172.28.0.2:9050", guardProfile.SocksAddr)
	require.Equal(t, "172.28.0.2:5353", guardProfile.DNSAddr)
	require.NotEmpty(t, guardProfile.SocksUsername)
	require.NotEmpty(t, guardProfile.SocksPassword)
}

func TestProductionInternetToolRequiresAnonymity(t *testing.T) {
	// Production proxy/research tools fail closed without a Tor profile so an
	// internet-facing run can never use the operator/control-plane IP.
	h := newHarness(t)
	h.engagement.Environment = domain.EnvironmentProduction
	_, err := h.ex.Execute(h.ctx, h.httpRequest(""))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDenied)
	require.Contains(t, err.Error(), "tor_profile_required")
	invs, ierr := h.records.ListToolInvocationsByRun(h.ctx, testRunID)
	require.NoError(t, ierr)
	require.Empty(t, invs, "no approval/container before Tor anonymity is available")
	require.Empty(t, h.sb.getRunSpecs())

	// With a profile + Tor endpoint, the run is pinned to Tor-only in rtguard
	// and DNS is loopback so resolution must go through Tor.
	configureTestTor(t, h)
	fp, _ := h.ex.TorProvider.(*fakeTorProvider)

	_, err = h.ex.Execute(h.ctx, h.httpRequest(""))
	var are *ApprovalRequiredError
	require.ErrorAs(t, err, &are)
	require.True(t, fp.called)
	h.approve(are.ApprovalID)
	h.sb.setRunResult(httpFetchResult("ok", false, 0))
	_, err = h.ex.Execute(h.ctx, h.httpRequest(are.ApprovalID))
	require.NoError(t, err)
	specs := h.sb.getRunSpecs()
	require.NotEmpty(t, specs)
	require.Equal(t, []string{"127.0.0.1"}, specs[len(specs)-1].DNS)
	profile, required := h.guard.getAnonymity(testEngagementID)
	require.True(t, required)
	require.True(t, profile.Enabled)
	require.Equal(t, "172.28.0.2:9050", profile.SocksAddr)
	require.Equal(t, "172.28.0.2:5353", profile.DNSAddr)

	// Lab engagements remain isolated/local and do not require Tor.
	lab := newHarness(t)
	lab.engagement.Environment = domain.EnvironmentLab
	_, err = lab.ex.Execute(lab.ctx, lab.httpRequest(""))
	var labAre *ApprovalRequiredError
	require.ErrorAs(t, err, &labAre)
	lab.approve(labAre.ApprovalID)
	lab.sb.setRunResult(httpFetchResult("ok", false, 0))
	_, err = lab.ex.Execute(lab.ctx, lab.httpRequest(labAre.ApprovalID))
	require.NoError(t, err)
	require.NotEmpty(t, lab.sb.getRunSpecs())
}
