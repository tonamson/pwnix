package platformapp

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

func validTestTarget(id, engagementID string) domain.PlatformTarget {
	return domain.PlatformTarget{
		ID:                id,
		EngagementID:      engagementID,
		TargetKind:        domain.AppTargetMobileAndroid,
		Name:              "Android app " + id,
		Platform:          "android",
		PackageID:         "com.example.fixture",
		AuthorizationNote: "owner authorized test",
		AuthorizedBy:      "owner",
		Status:            domain.PlatformTargetAuthorized,
		MetadataJSON:      "{}",
	}
}

func TestPlatformTargetRequiresAuthorization(t *testing.T) {
	ctx, st, _ := newPlatformAppTestStores(t)
	svc := TargetService{Store: st}

	missingNote := validTestTarget("tgt-no-note", "eng-1")
	missingNote.AuthorizationNote = ""
	_, err := svc.Create(ctx, missingNote)
	require.Equal(t, platform.CodeDeviceNotAuthorized, platform.Code(err))

	missingBy := validTestTarget("tgt-no-by", "eng-1")
	missingBy.AuthorizedBy = "   "
	_, err = svc.Create(ctx, missingBy)
	require.Equal(t, platform.CodeDeviceNotAuthorized, platform.Code(err))

	list, err := svc.List(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestPlatformTargetCreateAndList(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	artifactSvc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}
	app, err := artifactSvc.Ingest(ctx, "eng-1", "fixture.apk", "mobile_android", bytes.NewReader(testAPKBytes()), "owner authorized")
	require.NoError(t, err)

	svc := TargetService{Store: st}
	target := validTestTarget("tgt-1", "eng-1")
	target.ArtifactID = app.ID
	target.Status = ""
	target.MetadataJSON = ""
	got, err := svc.Create(ctx, target)
	require.NoError(t, err)
	require.Equal(t, "tgt-1", got.ID)
	require.Equal(t, app.ID, got.ArtifactID)
	require.Equal(t, domain.PlatformTargetAuthorized, got.Status)
	require.Equal(t, "{}", got.MetadataJSON)
	require.False(t, got.CreatedAt.IsZero())
	require.False(t, got.UpdatedAt.IsZero())

	stored, err := st.GetPlatformTarget(ctx, got.ID)
	require.NoError(t, err)
	require.Equal(t, got.ArtifactID, stored.ArtifactID)
	require.Equal(t, got.AuthorizationNote, stored.AuthorizationNote)

	list, err := svc.List(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "tgt-1", list[0].ID)

	// Engagement isolation.
	seedPlatformAppEngagement(t, st, "eng-2")
	other := validTestTarget("tgt-2", "eng-2")
	other.TargetKind = domain.AppTargetDesktopElectron
	other.Platform = "electron"
	other.Name = "Electron app"
	_, err = svc.Create(ctx, other)
	require.NoError(t, err)

	listEng1, err := svc.List(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, listEng1, 1)
	listEng2, err := svc.List(ctx, "eng-2")
	require.NoError(t, err)
	require.Len(t, listEng2, 1)
	require.Equal(t, "tgt-2", listEng2[0].ID)

	// Artifact bindings are validated against the same engagement.
	crossEngagement := validTestTarget("tgt-cross", "eng-2")
	crossEngagement.ArtifactID = app.ID
	crossEngagement.Name = "Cross engagement"
	_, err = svc.Create(ctx, crossEngagement)
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err))

	missingArtifact := validTestTarget("tgt-missing-art", "eng-1")
	missingArtifact.ArtifactID = "app-missing"
	missingArtifact.Name = "Missing artifact"
	_, err = svc.Create(ctx, missingArtifact)
	require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err))
}

func TestPlatformTargetDeviceAuthorization(t *testing.T) {
	ctx, st, _ := newPlatformAppTestStores(t)
	svc := TargetService{Store: st}
	now := time.Date(2026, 12, 20, 9, 10, 0, 0, time.UTC)

	require.NoError(t, st.CreateMobileDevice(ctx, domain.MobileDevice{
		ID:                "dev-1",
		EngagementID:      "eng-1",
		Platform:          "android",
		Profile:           "lab-android-device",
		ADBSerial:         "SERIAL1",
		Status:            domain.MobileDeviceAuthorized,
		AuthorizedBy:      "owner",
		AuthorizationNote: "owner authorized device",
		MetadataJSON:      "{}",
		CreatedAt:         now,
		UpdatedAt:         now,
	}))
	target := validTestTarget("tgt-dev", "eng-1")
	target.DeviceID = "dev-1"
	got, err := svc.Create(ctx, target)
	require.NoError(t, err)
	require.Equal(t, "dev-1", got.DeviceID)

	require.NoError(t, st.UpdateMobileDeviceStatus(ctx, "dev-1", domain.MobileDeviceRevoked))
	revoked := validTestTarget("tgt-dev-revoked", "eng-1")
	revoked.DeviceID = "dev-1"
	revoked.Name = "Revoked device target"
	_, err = svc.Create(ctx, revoked)
	require.Equal(t, platform.CodeDeviceNotAuthorized, platform.Code(err))

	missing := validTestTarget("tgt-dev-missing", "eng-1")
	missing.DeviceID = "dev-missing"
	missing.Name = "Missing device target"
	_, err = svc.Create(ctx, missing)
	require.Equal(t, platform.CodeDeviceNotAuthorized, platform.Code(err))
}

func TestUnsupportedTargetKind(t *testing.T) {
	ctx, st, art := newPlatformAppTestStores(t)
	svc := TargetService{Store: st}

	target := validTestTarget("tgt-bad-kind", "eng-1")
	target.TargetKind = domain.AppTargetKind("windows_phone")
	_, err := svc.Create(ctx, target)
	require.Equal(t, platform.CodeUnsupportedTargetKind, platform.Code(err))

	artifactSvc := ArtifactService{Store: st, Artifacts: art, MaxBytes: 32 << 20}
	_, err = artifactSvc.Ingest(ctx, "eng-1", "fixture.apk", "windows_phone", bytes.NewReader(testAPKBytes()), "owner authorized")
	require.Equal(t, platform.CodeUnsupportedTargetKind, platform.Code(err))
}

func TestPlatformTargetSupportedKinds(t *testing.T) {
	ctx, st, _ := newPlatformAppTestStores(t)
	svc := TargetService{Store: st}
	kinds := []domain.AppTargetKind{
		domain.AppTargetMobileAndroid,
		domain.AppTargetMobileIOS,
		domain.AppTargetDesktopElectron,
		domain.AppTargetDesktopNative,
		domain.AppTargetGameIAP,
	}
	for i, kind := range kinds {
		target := validTestTarget("tgt-kind-"+string(rune('a'+i)), "eng-1")
		target.TargetKind = kind
		target.Name = "Target " + string(kind)
		got, err := svc.Create(ctx, target)
		require.NoError(t, err, string(kind))
		require.Equal(t, kind, got.TargetKind)
	}

	list, err := svc.List(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, list, len(kinds))
}

func TestPlatformTargetListRequiresEngagement(t *testing.T) {
	ctx, st, _ := newPlatformAppTestStores(t)
	svc := TargetService{Store: st}

	_, err := svc.List(ctx, "  ")
	require.Error(t, err)

	list, err := svc.List(ctx, "eng-unknown")
	require.NoError(t, err)
	require.Empty(t, list)
}
