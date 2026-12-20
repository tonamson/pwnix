package domain

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

func v4TestHash(ch byte) string {
	return "sha256:" + strings.Repeat(string(ch), 64)
}

func v4TestUTC() time.Time {
	return time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
}

func TestV4DomainEnums(t *testing.T) {
	for _, c := range []SecretClass{SecretClassOperator, SecretClassTargetEvidence, SecretClassLabSeed} {
		require.True(t, c.Valid(), string(c))
	}
	require.False(t, SecretClass("bogus").Valid())

	for _, k := range []EvidenceKind{
		EvidenceKindPrivateKey, EvidenceKindSeedPhrase, EvidenceKindKeystore,
		EvidenceKindFlag, EvidenceKindDBDump, EvidenceKindSourceDump, EvidenceKindEnvDump,
		EvidenceKindSessionToken, EvidenceKindAuthToken, EvidenceKindPrivateMessage,
		EvidenceKindUserData, EvidenceKindCryptoBalance, EvidenceKindTxProof,
		EvidenceKindReceipt, EvidenceKindLedgerState, EvidenceKindOther,
	} {
		require.True(t, k.Valid(), string(k))
	}
	require.False(t, EvidenceKind("bogus").Valid())

	for _, s := range []CustodyStatus{
		CustodyCaptured, CustodyVerified, CustodyReportIncluded, CustodyRetained, CustodyPurged,
	} {
		require.True(t, s.Valid(), string(s))
	}
	require.False(t, CustodyStatus("bogus").Valid())

	for _, k := range []AppTargetKind{
		AppTargetMobileAndroid, AppTargetMobileIOS, AppTargetDesktopElectron,
		AppTargetDesktopNative, AppTargetGameIAP,
	} {
		require.True(t, k.Valid(), string(k))
	}
	require.False(t, AppTargetKind("bogus").Valid())

	for _, s := range []CapabilityStatus{
		CapabilityAvailable, CapabilityUnavailable, CapabilityLicenseGated,
		CapabilityUnverified, CapabilitySkipped,
	} {
		require.True(t, s.Valid(), string(s))
	}
	require.False(t, CapabilityStatus("bogus").Valid())

	goals := []struct {
		goal      ImpactGoalV4
		anchor    string
		dimension string
	}{
		{GoalPaymentOrEntitlementAbuse, "business_impact", ImpactDimensionBusiness},
		{GoalCurrencyOrItemMinting, "business_impact", ImpactDimensionBusiness},
		{GoalPlayerDataBreach, "data_exfil_db_source_env", ImpactDimensionSecurity},
		{GoalAdminBackofficeTakeover, "account_takeover_admin", ImpactDimensionSecurity},
		{GoalServerRCE, "rce_code_execution", ImpactDimensionSecurity},
		{GoalSourceDBEnvExfil, "data_exfil_db_source_env", ImpactDimensionSecurity},
		{GoalATOUser, "account_takeover_user", ImpactDimensionSecurity},
		{GoalATOAdmin, "account_takeover_admin", ImpactDimensionSecurity},
		{GoalPrivilegeEscalation, "privilege_escalation", ImpactDimensionSecurity},
	}
	for _, tc := range goals {
		require.True(t, tc.goal.Valid(), string(tc.goal))
		require.Equal(t, tc.anchor, tc.goal.Anchor(), string(tc.goal))
		require.Equal(t, tc.dimension, tc.goal.Dimension(), string(tc.goal))
		require.NotEmpty(t, tc.goal.RequiredEvidence(), string(tc.goal))
	}
	require.False(t, ImpactGoalV4("bogus").Valid())
}

func TestV4TargetEvidenceValidate(t *testing.T) {
	now := v4TestUTC()
	valid := TargetEvidence{
		ID:               "ev-1",
		EngagementID:     "eng-1",
		SecretClass:      SecretClassTargetEvidence,
		Kind:             EvidenceKindPrivateKey,
		Encoding:         "raw",
		PlaintextSHA256:  v4TestHash('a'),
		CiphertextSHA256: v4TestHash('b'),
		SizeBytes:        42,
		Custody:          CustodyCaptured,
		AccessPolicy:     "evidence_raw:read",
		Exempt:           true,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	require.NoError(t, valid.Validate())

	operator := valid
	operator.SecretClass = SecretClassOperator
	err := operator.Validate()
	require.Error(t, err)
	require.Equal(t, "operator_secret_detected", platform.Code(err))

	missingBinding := valid
	missingBinding.EngagementID = ""
	err = missingBinding.Validate()
	require.Error(t, err)
	require.Equal(t, "target_evidence_scope_denied", platform.Code(err))

	missingHash := valid
	missingHash.PlaintextSHA256 = ""
	require.Error(t, missingHash.Validate())
	badHash := valid
	badHash.CiphertextSHA256 = "sha256:short"
	require.Error(t, badHash.Validate())

	badKind := valid
	badKind.Kind = "bogus"
	require.Error(t, badKind.Validate())

	badCustody := valid
	badCustody.Custody = "bogus"
	require.Error(t, badCustody.Validate())

	negativeSize := valid
	negativeSize.SizeBytes = -1
	require.Error(t, negativeSize.Validate())

	labSeed := valid
	labSeed.SecretClass = SecretClassLabSeed
	labSeed.AccessPolicy = "masked"
	labSeed.Exempt = false
	require.NoError(t, labSeed.Validate())
	labSeed.Exempt = true
	require.Error(t, labSeed.Validate(), "lab seed is masked by default and cannot be exempt")
}

func TestV4CustodyTransitionsAndImpactGoals(t *testing.T) {
	require.True(t, CustodyCaptured.CanTransitionTo(CustodyVerified))
	require.True(t, CustodyVerified.CanTransitionTo(CustodyReportIncluded))
	require.True(t, CustodyReportIncluded.CanTransitionTo(CustodyRetained))
	require.True(t, CustodyRetained.CanTransitionTo(CustodyPurged))
	require.False(t, CustodyCaptured.CanTransitionTo(CustodyPurged))
	require.False(t, CustodyCaptured.CanTransitionTo(CustodyRetained))
	require.False(t, CustodyPurged.CanTransitionTo(CustodyRetained))
	require.False(t, CustodyCaptured.CanTransitionTo(CustodyCaptured))

	require.True(t, REAAnalysisQueued.CanTransitionTo(REAAnalysisRunning))
	require.True(t, REAAnalysisRunning.CanTransitionTo(REAAnalysisCompleted))
	require.True(t, REAAnalysisRunning.CanTransitionTo(REAAnalysisFailed))
	require.True(t, REAAnalysisRunning.CanTransitionTo(REAAnalysisSkipped))
	require.False(t, REAAnalysisQueued.CanTransitionTo(REAAnalysisCompleted))
	require.False(t, REAAnalysisCompleted.CanTransitionTo(REAAnalysisRunning))

	require.True(t, AppArtifactUploaded.CanTransitionTo(AppArtifactValidated))
	require.True(t, AppArtifactUploaded.CanTransitionTo(AppArtifactRejected))
	require.True(t, AppArtifactUploaded.CanTransitionTo(AppArtifactQuarantined))
	require.False(t, AppArtifactValidated.CanTransitionTo(AppArtifactUploaded))

	require.True(t, ToolProfileDeclared.CanTransitionTo(ToolProfilePulling))
	require.True(t, ToolProfilePulling.CanTransitionTo(ToolProfileVerified))
	require.True(t, ToolProfileVerified.CanTransitionTo(ToolProfileAvailable))
	require.True(t, ToolProfileVerified.CanTransitionTo(ToolProfileUnavailable))
	require.True(t, ToolProfileVerified.CanTransitionTo(ToolProfileLicenseGated))
	require.True(t, ToolProfileVerified.CanTransitionTo(ToolProfileSkipped))
	require.False(t, ToolProfileDeclared.CanTransitionTo(ToolProfileAvailable))
	require.False(t, ToolProfileDeclared.CanTransitionTo(ToolProfileLicenseGated))
	require.False(t, ToolProfileAvailable.CanTransitionTo(ToolProfilePulling))

	require.True(t, ImpactProofDraft.CanTransitionTo(ImpactProofVerified))
	require.True(t, ImpactProofDraft.CanTransitionTo(ImpactProofRejected))
	require.False(t, ImpactProofVerified.CanTransitionTo(ImpactProofDraft))
}

func TestV4PlatformDomainValidators(t *testing.T) {
	now := v4TestUTC()

	provider := REAProvider{
		ID: "rea-1", Name: "rea", Kind: "cli", Version: "7.1.0", NodeVersion: "24.22.1",
		ImageRef: "pwnix-tools-rea:local", ImageDigest: "sha256:" + strings.Repeat("c", 64),
		Status: REAProviderVerified, CapabilitiesJSON: "[]", LicenseJSON: "{}",
		VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, provider.Validate())
	provider.Status = "bogus"
	require.Error(t, provider.Validate())

	analysis := REAAnalysis{
		ID: "an-1", EngagementID: "eng-1", ArtifactID: "art-1", ProviderID: "rea-1",
		TargetKind: AppTargetMobileAndroid, Status: REAAnalysisQueued,
		RequestJSON: "{}", CoverageJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, analysis.Validate())
	analysis.TargetKind = "bogus"
	require.Error(t, analysis.Validate())
	analysis.TargetKind = AppTargetMobileAndroid
	analysis.Status = "bogus"
	require.Error(t, analysis.Validate())

	target := PlatformTarget{
		ID: "tgt-1", EngagementID: "eng-1", TargetKind: AppTargetMobileAndroid,
		Name: "android-app", Platform: "android", PackageID: "com.example.app",
		AuthorizationNote: "owner authorized", AuthorizedBy: "operator-1",
		Status: PlatformTargetAuthorized, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, target.Validate())
	badTarget := target
	badTarget.AuthorizationNote = ""
	err := badTarget.Validate()
	require.Error(t, err)
	require.Equal(t, "device_not_authorized", platform.Code(err))

	device := MobileDevice{
		ID: "dev-1", EngagementID: "eng-1", Platform: "android", Profile: "emulator",
		Status: MobileDeviceAuthorized, AuthorizedBy: "operator-1",
		AuthorizationNote: "owner emulator", MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, device.Validate())
	badDevice := device
	badDevice.AuthorizedBy = ""
	err = badDevice.Validate()
	require.Error(t, err)
	require.Equal(t, "device_not_authorized", platform.Code(err))

	capRow := Capability{
		Name: "android_device", Status: CapabilityUnavailable, Reason: "no adb device",
		DetailJSON: "{}", ProbeHash: strings.Repeat("d", 64), UpdatedAt: now,
	}
	require.NoError(t, capRow.Validate())
	avail := capRow
	avail.Status = CapabilityAvailable
	require.Error(t, avail.Validate(), "available requires verification timestamp and probe hash")
	avail.VerifiedAt = now
	require.NoError(t, avail.Validate())

	tool := ToolProfile{
		Name: "adb_action", TargetKind: AppTargetMobileAndroid, Kind: "dynamic",
		ImageRef: "pwnix-android-tools:local", ImageDigest: "sha256:" + strings.Repeat("e", 64),
		Status: ToolProfileVerified, RequirementsJSON: "{}", CapabilitiesJSON: "[]",
		VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, tool.Validate())
	noDigest := tool
	noDigest.ImageDigest = ""
	require.Error(t, noDigest.Validate(), "verified/available profile requires digest")

	proof := ImpactProof{
		ID: "proof-1", EngagementID: "eng-1", Goal: GoalCurrencyOrItemMinting,
		Kind: "server_ledger", TargetRef: "target-1",
		BeforeJSON: `{"balance":0}`, AfterJSON: `{"balance":100}`,
		ProofSHA256: v4TestHash('f'), EvidenceIDs: []string{"ev-1"},
		ExploitActor: "exploit-agent", Status: ImpactProofDraft, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, proof.Validate())
	proof.Status = ImpactProofVerified
	proof.VerifiedBy = "exploit-agent"
	err = proof.Validate()
	require.Error(t, err, "verifier cannot verify its own exploit output")
	proof.VerifiedBy = "verifier-agent"
	require.NoError(t, proof.Validate())
	proof.Status = ImpactProofDraft
	proof.Kind = "screenshot"
	err = proof.Validate()
	require.Error(t, err)
	require.Equal(t, "evidence_proof_required", platform.Code(err))
}
