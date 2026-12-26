package mobile_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/mobile"
	"pwnix/internal/store"
)

const m10AppSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestMobilePaths(t *testing.T) {
	good, err := mobile.ValidateRemotePath("android", "/data/data/com.assigned.app/shared_prefs/prefs.xml", []string{"com.assigned.app"})
	require.NoError(t, err)
	require.Equal(t, "/data/data/com.assigned.app/shared_prefs/prefs.xml", good)
	_, err = mobile.ValidateRemotePath("android", "/sdcard/Android/data/com.assigned.app/files/a", nil)
	require.NoError(t, err)
	_, err = mobile.ValidateRemotePath("ios", "/var/mobile/Containers/Data/Application/ABC/Documents/a.db", nil)
	require.NoError(t, err)

	bad := []struct {
		platform string
		path     string
		pkgs     []string
	}{
		{"android", "relative/path", nil},
		{"android", "/data/data/com.assigned.app/../other/x", []string{"com.assigned.app"}},
		{"android", "/data/data/com.assigned.app/*", []string{"com.assigned.app"}},
		{"android", "/data/data/com.assigned.app/", []string{"com.assigned.app"}},
		{"android", "/data/data/com.other.app/x", []string{"com.assigned.app"}},
		{"android", "/etc/passwd", nil},
		{"android", "/data/data/com.assigned.app/a\x00b", []string{"com.assigned.app"}},
		{"ios", "/var/mobile/Containers/Data/Application/../../x", nil},
		{"windows", "/sdcard/Android/data/x", nil},
		{"android", "/data/data/" + string(make([]byte, 1100)), []string{"com.assigned.app"}},
	}
	for _, tc := range bad {
		_, err := mobile.ValidateRemotePath(tc.platform, tc.path, tc.pkgs)
		require.Error(t, err, "%s %q", tc.platform, tc.path)
	}
}

func m10MobileStore(t *testing.T) (*store.Store, context.Context) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "mobile.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-m10", Name: "M10", Client: "Assigned", ContractRef: "C-M10", AuthorizedBy: "operator",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateArtifact(ctx, domain.Artifact{
		ID: "art-ledger-app", Path: "artifacts/app.apk", SHA256: m10AppSHA, Trust: "untrusted", CreatedAt: now,
	}))
	require.NoError(t, st.CreateValidatedAppArtifact(ctx, domain.AppArtifact{
		ID: "app-art-1", EngagementID: "eng-m10", ArtifactID: "art-ledger-app",
		Kind: "apk", TargetKind: domain.AppTargetMobileAndroid, Filename: "app.apk",
		SHA256: m10AppSHA, SizeBytes: 1024, PackageID: "com.assigned.app",
		Trust: string(domain.ArtifactUntrusted), Status: domain.AppArtifactValidated,
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.CreateArtifact(ctx, domain.Artifact{
		ID: "art-ledger-trusted", Path: "artifacts/trusted.apk", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Trust: "trusted", CreatedAt: now,
	}))
	require.NoError(t, st.CreateValidatedAppArtifact(ctx, domain.AppArtifact{
		ID: "app-art-trusted", EngagementID: "eng-m10", ArtifactID: "art-ledger-trusted",
		Kind: "apk", TargetKind: domain.AppTargetMobileAndroid, Filename: "trusted.apk",
		SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SizeBytes: 1024,
		PackageID: "com.assigned.app", Trust: domain.ArtifactTrusted,
		Status: domain.AppArtifactValidated, CreatedAt: now, UpdatedAt: now,
	}))
	return st, ctx
}

func TestMobileAuthorization(t *testing.T) {
	st, ctx := m10MobileStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := &mobile.AuthorizationService{Store: st, Now: func() time.Time { return now }}

	app, err := svc.AuthorizeApp(ctx, mobile.AuthorizeAppInput{
		EngagementID: "eng-m10", ArtifactID: "app-art-1", Platform: "android",
		PackageID: "com.assigned.app", SHA256: m10AppSHA, SourceNote: "provided by operator",
		AuthorizedBy: "operator", AuthorizationNote: "assigned app artifact",
	})
	require.NoError(t, err)
	require.Equal(t, domain.MobileAppAuthorizationActive, app.Status)

	got, err := svc.RequireAuthorizedApp(ctx, "eng-m10", "app-art-1", m10AppSHA)
	require.NoError(t, err)
	require.Equal(t, app.ID, got.ID)

	_, err = svc.RequireAuthorizedApp(ctx, "eng-m10", "app-art-1", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
	require.ErrorIs(t, err, mobile.ErrNotAuthorized)
	_, err = svc.RequireAuthorizedApp(ctx, "eng-other", "app-art-1", m10AppSHA)
	require.ErrorIs(t, err, mobile.ErrNotAuthorized)

	badApp := mobile.AuthorizeAppInput{
		EngagementID: "eng-m10", ArtifactID: "app-art-1", Platform: "android",
		PackageID: "com.assigned.app", SHA256: "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		AuthorizedBy: "operator", AuthorizationNote: "bad",
	}
	_, err = svc.AuthorizeApp(ctx, badApp)
	require.Error(t, err)
	badApp.SHA256 = m10AppSHA
	badApp.Platform = "ios"
	badApp.PackageID = ""
	_, err = svc.AuthorizeApp(ctx, badApp)
	require.Error(t, err)
	badApp.Platform = "windows"
	_, err = svc.AuthorizeApp(ctx, badApp)
	require.Error(t, err)
	badApp.Platform = "android"
	badApp.PackageID = "com.assigned.app"
	badApp.AuthorizedBy = ""
	_, err = svc.AuthorizeApp(ctx, badApp)
	require.Error(t, err)

	// Trusted (non-untrusted) app artifact is rejected (also mismatched sha).
	_, err = svc.AuthorizeApp(ctx, mobile.AuthorizeAppInput{
		EngagementID: "eng-m10", ArtifactID: "app-art-trusted", Platform: "android",
		PackageID: "com.assigned.app", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AuthorizedBy: "operator", AuthorizationNote: "trusted artifact must be rejected",
	})
	require.ErrorIs(t, err, mobile.ErrInvalidAuthorization)

	// App status active -> revoked, no reactivation.
	revoked, err := svc.SetAppStatus(ctx, app.ID, domain.MobileAppAuthorizationRevoked)
	require.NoError(t, err)
	require.Equal(t, domain.MobileAppAuthorizationRevoked, revoked.Status)
	_, err = svc.SetAppStatus(ctx, app.ID, domain.MobileAppAuthorizationActive)
	require.ErrorIs(t, err, mobile.ErrInvalidTransition)
	_, err = svc.RequireAuthorizedApp(ctx, "eng-m10", "app-art-1", m10AppSHA)
	require.ErrorIs(t, err, mobile.ErrNotAuthorized)
}

func TestMobileDeviceAuthorization(t *testing.T) {
	st, ctx := m10MobileStore(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	svc := &mobile.AuthorizationService{Store: st, Now: func() time.Time { return now }}

	dev, err := svc.AuthorizeDevice(ctx, mobile.AuthorizeDeviceInput{
		EngagementID: "eng-m10", Platform: "android", DeviceKind: "physical",
		Endpoint: "10.0.0.5:5555", ADBSerial: "SERIAL-1",
		AuthorizedBy: "operator", AuthorizationNote: "assigned device",
	})
	require.NoError(t, err)
	require.Equal(t, domain.MobileDeviceAuthorized, dev.Status)
	require.Equal(t, "physical", dev.Profile)

	_, err = svc.RequireActiveDevice(ctx, "eng-m10", dev.ID)
	require.ErrorIs(t, err, mobile.ErrNotAuthorized, "authorized device is not active yet")

	active, err := svc.SetDeviceStatus(ctx, dev.ID, domain.MobileDeviceActive)
	require.NoError(t, err)
	require.Equal(t, domain.MobileDeviceActive, active.Status)
	got, err := svc.RequireActiveDevice(ctx, "eng-m10", dev.ID)
	require.NoError(t, err)
	require.Equal(t, dev.ID, got.ID)

	stopped, err := svc.SetDeviceStatus(ctx, dev.ID, domain.MobileDeviceOffline)
	require.NoError(t, err)
	require.Equal(t, domain.MobileDeviceOffline, stopped.Status)
	_, err = svc.RequireActiveDevice(ctx, "eng-m10", dev.ID)
	require.ErrorIs(t, err, mobile.ErrNotAuthorized)
	revoked, err := svc.SetDeviceStatus(ctx, dev.ID, domain.MobileDeviceRevoked)
	require.NoError(t, err)
	require.Equal(t, domain.MobileDeviceRevoked, revoked.Status)
	_, err = svc.SetDeviceStatus(ctx, dev.ID, domain.MobileDeviceActive)
	require.ErrorIs(t, err, mobile.ErrInvalidTransition)

	badInputs := []mobile.AuthorizeDeviceInput{
		{EngagementID: "eng-m10", Platform: "android", DeviceKind: "physical", Endpoint: "10.0.0.5", ADBSerial: "S2", AuthorizedBy: "op", AuthorizationNote: "n"},
		{EngagementID: "eng-m10", Platform: "android", DeviceKind: "physical", Endpoint: "usb://1", ADBSerial: "S2", AuthorizedBy: "op", AuthorizationNote: "n"},
		{EngagementID: "eng-m10", Platform: "android", DeviceKind: "physical", Endpoint: "10.0.0.6:5555", AuthorizedBy: "op", AuthorizationNote: "n"},
		{EngagementID: "eng-m10", Platform: "android", DeviceKind: "physical", Endpoint: "10.0.0.6:5555", ADBSerial: "S3", AuthorizedBy: "", AuthorizationNote: "n"},
		{EngagementID: "eng-m10", Platform: "android", DeviceKind: "lab", Endpoint: "10.0.0.6:5555", ADBSerial: "S3", AuthorizedBy: "op", AuthorizationNote: "n"},
		{EngagementID: "eng-m10", Platform: "android", DeviceKind: "physical", Endpoint: "10.0.0.6:99999", ADBSerial: "S3", AuthorizedBy: "op", AuthorizationNote: "n"},
	}
	for i, in := range badInputs {
		_, err := svc.AuthorizeDevice(ctx, in)
		require.Error(t, err, "bad input %d", i)
	}
}
