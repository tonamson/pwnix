package exfil_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
	"pwnix/internal/exfil"
)

func resolvedTarget(t *testing.T, services []domain.AssignedTargetService, endpoints []domain.AssignedTargetEndpoint, creds []string) assignedtarget.Resolved {
	t.Helper()
	now := time.Now().UTC()
	return assignedtarget.Resolved{
		Engagement: domain.Engagement{
			ID: "eng-exfil", Status: domain.EngagementActive,
			ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		},
		Target: domain.AssignedTarget{
			ID: "tgt-1", Kind: domain.AssignedTargetSandbox, AuthorizationRef: "auth-1",
			Endpoints: endpoints, Services: services, CredentialRefs: creds,
		},
	}
}

func TestExfilDestinations(t *testing.T) {
	dests := exfil.Destinations()
	require.Len(t, dests, 4)
	ids := map[string]bool{}
	for _, d := range dests {
		require.NotEmpty(t, d.ID)
		require.True(t, d.Channel.Valid())
		require.True(t, d.HarnessControlled || d.AssignedTarget, "destination %s must be harness or assigned target", d.ID)
		require.False(t, ids[d.ID], "duplicate destination %s", d.ID)
		ids[d.ID] = true
		got, ok := exfil.LookupDestination(d.ID)
		require.True(t, ok)
		require.Equal(t, d, got)
	}
	require.True(t, ids["oast-http"] && ids["oast-dns"] && ids["target-smb"] && ids["target-c2"])
	_, ok := exfil.LookupDestination("https://evil.example/upload")
	require.False(t, ok)
	require.ErrorIs(t, exfil.ValidateDestination("https://evil.example/upload", assignedtarget.Resolved{}), exfil.ErrUnknownDestination)
	require.ErrorIs(t, exfil.ValidateDestination("third-party-dropbox", assignedtarget.Resolved{}), exfil.ErrUnknownDestination)

	// Harness-controlled destinations need no assigned target descriptor.
	require.NoError(t, exfil.ValidateDestination("oast-http", assignedtarget.Resolved{}))
	require.NoError(t, exfil.ValidateDestination("oast-dns", assignedtarget.Resolved{}))

	// No free-form URL/host field exists on Destination.
	dt := reflect.TypeOf(exfil.Destination{})
	_, hasURL := dt.FieldByName("URL")
	_, hasHost := dt.FieldByName("Host")
	require.False(t, hasURL || hasHost, "Destination must not accept a free-form URL/host")

	smbEP := domain.AssignedTargetEndpoint{Ref: "ep-smb", Host: "10.0.0.10", Port: 445, Protocol: "smb"}
	smbSvc := domain.AssignedTargetService{ID: "svc-smb", Kind: "smb", EndpointRef: "ep-smb"}
	c2EP := domain.AssignedTargetEndpoint{Ref: "ep-c2", Host: "10.0.0.10", Port: 8443, Protocol: "https"}
	c2Svc := domain.AssignedTargetService{ID: "svc-c2", Kind: "c2", EndpointRef: "ep-c2"}

	// target-smb requires an assigned smb service on port 445 and a credential_ref.
	require.ErrorIs(t, exfil.ValidateDestination("target-smb", assignedtarget.Resolved{}), exfil.ErrDestinationUnavailable)
	require.ErrorIs(t, exfil.ValidateDestination("target-smb", resolvedTarget(t, []domain.AssignedTargetService{smbSvc}, []domain.AssignedTargetEndpoint{smbEP}, nil)), exfil.ErrDestinationNeedsCred)
	badPortEP := smbEP
	badPortEP.Port = 1445
	require.ErrorIs(t, exfil.ValidateDestination("target-smb", resolvedTarget(t, []domain.AssignedTargetService{smbSvc}, []domain.AssignedTargetEndpoint{badPortEP}, []string{"cred-1"})), exfil.ErrDestinationUnavailable)
	require.NoError(t, exfil.ValidateDestination("target-smb", resolvedTarget(t, []domain.AssignedTargetService{smbSvc}, []domain.AssignedTargetEndpoint{smbEP}, []string{"cred-1"})))

	// target-c2 requires an assigned c2 service endpoint.
	require.ErrorIs(t, exfil.ValidateDestination("target-c2", assignedtarget.Resolved{}), exfil.ErrDestinationUnavailable)
	require.ErrorIs(t, exfil.ValidateDestination("target-c2", resolvedTarget(t, []domain.AssignedTargetService{smbSvc}, []domain.AssignedTargetEndpoint{smbEP}, nil)), exfil.ErrDestinationUnavailable)
	require.NoError(t, exfil.ValidateDestination("target-c2", resolvedTarget(t, []domain.AssignedTargetService{c2Svc}, []domain.AssignedTargetEndpoint{c2EP}, nil)))

	// An inactive engagement is rejected for assigned-target destinations.
	inactive := resolvedTarget(t, []domain.AssignedTargetService{smbSvc}, []domain.AssignedTargetEndpoint{smbEP}, []string{"cred-1"})
	inactive.Engagement.ValidTo = time.Now().UTC().Add(-time.Minute)
	require.ErrorIs(t, exfil.ValidateDestination("target-smb", inactive), exfil.ErrDestinationOutOfScope)
}
