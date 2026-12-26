package initialaccess_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/initialaccess"
)

func TestInitialAccessGuards(t *testing.T) {
	target := domain.AssignedTarget{
		ID: "tgt-1", Kind: domain.AssignedTargetSandbox, AuthorizationRef: "auth-1",
		Endpoints:      []domain.AssignedTargetEndpoint{{Ref: "ep-smb", Host: "10.0.0.5", Port: 445, Protocol: "smb"}},
		Recipients:     []domain.AssignedRecipient{{Ref: "rec-1", Address: "lab@assigned.example"}},
		Packages:       []domain.AssignedPackage{{Ref: "pkg-1", Name: "demo-pkg", Version: "1.2.3"}},
		DemoUsers:      []domain.AssignedDemoUser{{Ref: "demo-1", Username: "demo", PasswordCredentialRef: "cred-1"}},
		CredentialRefs: []string{"cred-1"},
		Services: []domain.AssignedTargetService{
			{ID: "svc-smb", Kind: "smb", EndpointRef: "ep-smb"},
			{ID: "svc-reg", Kind: "package_registry", EndpointRef: "ep-smb", PackageRefs: []string{"pkg-1"}},
		},
	}
	svc, err := initialaccess.ValidateService(target, "svc-smb", "smb")
	require.NoError(t, err)
	require.Equal(t, "svc-smb", svc.ID)
	_, err = initialaccess.ValidateService(target, "svc-missing", "smb")
	require.ErrorIs(t, err, initialaccess.ErrServiceInvalid)
	_, err = initialaccess.ValidateService(target, "svc-smb", "smtp")
	require.ErrorIs(t, err, initialaccess.ErrServiceInvalid)

	rec, err := initialaccess.ValidateRecipient(target, "rec-1")
	require.NoError(t, err)
	require.Equal(t, "lab@assigned.example", rec.Address)
	_, err = initialaccess.ValidateRecipient(target, "rec-unknown")
	require.ErrorIs(t, err, initialaccess.ErrRecipientInvalid)
	_, err = initialaccess.ValidateRecipient(target, "")
	require.ErrorIs(t, err, initialaccess.ErrRecipientInvalid)

	pkg, err := initialaccess.ValidatePackage(target, "svc-reg", "pkg-1", "1.2.3")
	require.NoError(t, err)
	require.Equal(t, "demo-pkg", pkg.Name)
	_, err = initialaccess.ValidatePackage(target, "svc-reg", "pkg-1", "9.9.9")
	require.ErrorIs(t, err, initialaccess.ErrPackageInvalid)
	_, err = initialaccess.ValidatePackage(target, "svc-reg", "pkg-unknown", "1.2.3")
	require.ErrorIs(t, err, initialaccess.ErrPackageInvalid)
	_, err = initialaccess.ValidatePackage(target, "svc-smb", "pkg-1", "1.2.3")
	require.ErrorIs(t, err, initialaccess.ErrPackageRegistryUnavailable)

	du, err := initialaccess.ValidateDemoUser(target, "demo-1")
	require.NoError(t, err)
	require.Equal(t, "demo", du.Username)
	_, err = initialaccess.ValidateDemoUser(target, "demo-unknown")
	require.ErrorIs(t, err, initialaccess.ErrDemoUserInvalid)
}
