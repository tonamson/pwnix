package domain

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestResearchEnumsValid(t *testing.T) {
	for _, k := range []SourceAssetKind{SourceKindRepo, SourceKindArchive} {
		require.True(t, k.Valid(), "kind %q", k)
	}
	for _, k := range []SourceAssetKind{"", "git", "Repo"} {
		require.False(t, k.Valid(), "kind %q", k)
	}

	for _, s := range []SourceAssetStatus{SourceStatusUploaded, SourceStatusIndexed, SourceStatusBuildOK, SourceStatusBuildFailed} {
		require.True(t, s.Valid(), "status %q", s)
	}
	for _, s := range []SourceAssetStatus{"", "ready", "running"} {
		require.False(t, s.Valid(), "status %q", s)
	}

	for _, e := range []FuzzEngine{FuzzEngineLibFuzzer, FuzzEngineAFLPP, FuzzEngineJazzer, FuzzEngineAtheris, FuzzEngineGoFuzz} {
		require.True(t, e.Valid(), "engine %q", e)
	}
	for _, e := range []FuzzEngine{"", "libFuzzer", "afl", "honggfuzz"} {
		require.False(t, e.Valid(), "engine %q", e)
	}

	for _, s := range []FuzzCampaignStatus{
		FuzzCampaignStatusQueued, FuzzCampaignStatusRunning, FuzzCampaignStatusCompleted,
		FuzzCampaignStatusFailed, FuzzCampaignStatusBudgetExceeded, FuzzCampaignStatusUnavailable,
		FuzzCampaignStatusStopped,
	} {
		require.True(t, s.Valid(), "campaign status %q", s)
	}
	for _, s := range []FuzzCampaignStatus{"", "done", "paused"} {
		require.False(t, s.Valid(), "campaign status %q", s)
	}

	terminal := []FuzzCrashStatus{FuzzCrashStatusNew, FuzzCrashStatusTriaged, FuzzCrashStatusDuplicate, FuzzCrashStatusConvertedFinding, FuzzCrashStatusRejected}
	for _, s := range terminal {
		require.True(t, s.Valid(), "crash status %q", s)
		require.True(t, SourceFindingStatus(s).Valid(), "source finding status %q", s)
	}
	for _, s := range []string{"", "triaging", "fixed"} {
		require.False(t, FuzzCrashStatus(s).Valid(), "crash status %q", s)
		require.False(t, SourceFindingStatus(s).Valid(), "source finding status %q", s)
	}

	for _, s := range []OASTStatus{OASTStatusStarting, OASTStatusRunning, OASTStatusStopped, OASTStatusFailed} {
		require.True(t, s.Valid(), "oast status %q", s)
	}
	for _, s := range []OASTStatus{"", "listening", "closed"} {
		require.False(t, s.Valid(), "oast status %q", s)
	}

	for _, tr := range []PatchTrust{PatchTrustUntrusted, PatchTrustCurated, PatchTrustVerified} {
		require.True(t, tr.Valid(), "trust %q", tr)
	}
	for _, tr := range []PatchTrust{"", "trusted", "Untrusted"} {
		require.False(t, tr.Valid(), "trust %q", tr)
	}
	require.Equal(t, PatchTrustUntrusted, DefaultPatchTrust)
	require.Equal(t, PatchTrustUntrusted, PatchTrust("").Effective())
	require.Equal(t, PatchTrustCurated, PatchTrustCurated.Effective())
}

func TestResearchEnumTransitionsFailClosed(t *testing.T) {
	require.True(t, FuzzCampaignStatusQueued.CanTransitionTo(FuzzCampaignStatusRunning))
	require.True(t, FuzzCampaignStatusRunning.CanTransitionTo(FuzzCampaignStatusCompleted))
	require.True(t, FuzzCampaignStatusCompleted.CanTransitionTo(FuzzCampaignStatusCompleted))
	require.False(t, FuzzCampaignStatusCompleted.CanTransitionTo(FuzzCampaignStatusRunning))
	require.False(t, FuzzCampaignStatus("bogus").CanTransitionTo(FuzzCampaignStatusQueued))

	require.True(t, FuzzCrashStatusNew.CanTransitionTo(FuzzCrashStatusTriaged))
	require.True(t, FuzzCrashStatusTriaged.CanTransitionTo(FuzzCrashStatusConvertedFinding))
	require.False(t, FuzzCrashStatusConvertedFinding.CanTransitionTo(FuzzCrashStatusNew))

	require.True(t, SourceFindingStatusNew.CanTransitionTo(SourceFindingStatusTriaged))
	require.False(t, SourceFindingStatusTriaged.CanTransitionTo(SourceFindingStatusNew))

	require.True(t, OASTStatusStarting.CanTransitionTo(OASTStatusRunning))
	require.True(t, OASTStatusRunning.CanTransitionTo(OASTStatusStopped))
	require.False(t, OASTStatusStopped.CanTransitionTo(OASTStatusRunning))
}

func TestResearchDomainValidationAndSanitization(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	asset := SourceAsset{
		ID: "sa-1", EngagementID: "eng-1", Kind: SourceKindArchive,
		Status: SourceStatusUploaded, CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, asset.Validate())
	bad := asset
	bad.Kind = "git"
	require.Error(t, bad.Validate())
	bad = asset
	bad.Status = "done"
	require.Error(t, bad.Validate())
	bad = asset
	bad.ID = ""
	require.Error(t, bad.Validate())

	file := SourceFile{
		ID: "f-1", SourceAssetID: "sa-1", Path: "src/a.c", SHA256: strings.Repeat("a", 64),
		Size: 10, Content: "int main(void) { return 0; }\n", IndexedAt: now,
	}
	require.NoError(t, file.Validate())
	badFile := file
	for _, path := range []string{"", "/etc/passwd", "../escape.c", "a/../../b.c", `a\b.c`, "a/./b.c", "a\x00b.c", "a\nb.c"} {
		badFile = file
		badFile.Path = path
		require.Error(t, badFile.Validate(), "path %q", path)
	}
	for _, sha := range []string{"", strings.Repeat("a", 63), strings.Repeat("g", 64)} {
		badFile = file
		badFile.SHA256 = sha
		require.Error(t, badFile.Validate(), "sha %q", sha)
	}
	badFile = file
	badFile.Content = strings.Repeat("a", MaxSourceContentBytes+1)
	require.Error(t, badFile.Validate())
	badFile = file
	badFile.Size = -1
	require.Error(t, badFile.Validate())

	// Sanitization makes invalid UTF-8 valid, replaces NUL/control characters
	// and caps each line at MaxSourceLineRunes.
	raw := "ok\x00\x07" + string([]byte{0xff, 0xfe}) + "tail\n" + strings.Repeat("x", 450) + "\nshort"
	clean := SanitizeSourceContent(raw)
	require.True(t, len(clean) > 0)
	require.Contains(t, clean, "ok")
	require.NotContains(t, clean, "\x00")
	require.NotContains(t, clean, "\x07")
	require.NotContains(t, clean, "\xff")
	require.NotContains(t, clean, "\xfe")
	lines := strings.Split(clean, "\n")
	require.Len(t, lines, 3)
	require.Len(t, []rune(lines[1]), MaxSourceLineRunes)
	require.Equal(t, "short", lines[2])

	finding := SourceFinding{ID: "sf-1", SourceAssetID: "sa-1", Status: SourceFindingStatusNew}
	require.NoError(t, finding.Validate())
	finding.Status = "fixed"
	require.Error(t, finding.Validate())

	patch := PatchRecord{ID: "p-1", CVEID: "CVE-2026-1000", Trust: PatchTrustCurated, CreatedAt: now, UpdatedAt: now}
	require.NoError(t, patch.Validate())
	patch.Trust = "trusted"
	require.Error(t, patch.Validate())
	patch.Trust = ""
	require.Error(t, patch.Validate())

	campaign := FuzzCampaign{ID: "c-1", EngagementID: "eng-1", Engine: FuzzEngineGoFuzz, Status: FuzzCampaignStatusQueued, CreatedAt: now, UpdatedAt: now}
	require.NoError(t, campaign.Validate())
	campaign.Engine = "afl"
	require.Error(t, campaign.Validate())
	campaign.Engine = FuzzEngineLibFuzzer
	campaign.Status = "paused"
	require.Error(t, campaign.Validate())

	crash := FuzzCrash{ID: "cr-1", CampaignID: "c-1", EngagementID: "eng-1", StackHash: strings.Repeat("b", 64), Status: FuzzCrashStatusNew, CreatedAt: now, UpdatedAt: now}
	require.NoError(t, crash.Validate())
	crash.Status = "triaging"
	require.Error(t, crash.Validate())

	session := OASTSession{ID: "oas-1", EngagementID: "eng-1", Status: OASTStatusStarting, TTLSeconds: 3600, CreatedAt: now, UpdatedAt: now}
	require.NoError(t, session.Validate())
	session.Status = "listening"
	require.Error(t, session.Validate())
	session.Status = OASTStatusStarting
	session.TTLSeconds = -1
	require.Error(t, session.Validate())

	interaction := OASTInteraction{ID: "oi-1", SessionID: "oas-1", CorrelationID: "corr-1", RawSHA256: strings.Repeat("c", 64), CreatedAt: now}
	require.NoError(t, interaction.Validate())
	interaction.SessionID = ""
	require.Error(t, interaction.Validate())

	binding := TargetBinding{ID: "tb-1", EngagementID: "eng-1", CreatedAt: now}
	require.NoError(t, binding.Validate())
	binding.ID = ""
	require.Error(t, binding.Validate())
}
