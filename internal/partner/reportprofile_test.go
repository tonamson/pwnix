package partner

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/anon"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/report"
)

func TestPartnerReportProfile(t *testing.T) {
	require.True(t, domain.ReportProfilePartnerRedteam.Valid())
	en := report.ProfileHeadings(domain.ReportProfilePartnerRedteam, "en")
	vi := report.ProfileHeadings(domain.ReportProfilePartnerRedteam, "vi")
	require.NotEmpty(t, en)
	require.Equal(t, len(en), len(vi))

	exempt := &FlagExemption{
		Registry:     anon.NewExemptionRegistry(),
		BaseRedactor: func(s string) string { return strings.ReplaceAll(s, "bridge-secret", "[REDACTED]") },
	}
	require.NoError(t, exempt.Registry.Add("f1", "flag{KEEP}"))
	out := exempt.RedactExcept("flag{KEEP} bridge-secret")
	require.Contains(t, out, "flag{KEEP}")
	require.NotContains(t, out, "bridge-secret")

	doc := &report.Document{
		Version: report.DocumentVersion, Profile: domain.ReportProfilePartnerRedteam,
		EngagementID: "eng-1", Partner: &report.PartnerSection{
			Anonymity:  report.AnonymitySummary{Status: "passed", ExitFingerprintHash: "abc", Leaks: 0},
			Operations: []report.PartnerOperationSummary{{ID: "op-1", Kind: "impact", Plane: "tor", Status: "completed"}},
			Flags:      []report.PartnerFlagSummary{{Label: "f", RawValue: "flag{KEEP}", RawEncoding: "utf8"}},
			Impact:     report.ImpactSummary{Actions: 1, Restored: true, AttestationHash: "att"},
		},
	}
	rr, err := report.RenderProfile(doc, "en")
	require.NoError(t, err)
	require.Contains(t, rr.Markdown, "flag{KEEP}")
	require.Contains(t, rr.Markdown, "op-1")
	require.Equal(t, en, rr.HeadingOrder)
}

func TestSectionSourcePopulatedFromStore(t *testing.T) {
	env := newPartnerEnv(t)
	_, err := env.svc.Configure(env.ctx, validConfigure(env))
	require.NoError(t, err)
	now := env.now
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, domain.PartnerOperation{
		ID: "op-rp", EngagementID: env.engID, Kind: "collection", Plane: "tor", Status: "running", CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, env.st.UpsertAnonymityProof(env.ctx, domain.AnonymityProof{
		ID: "proof-rp", EngagementID: env.engID, OperationID: "op-rp", Status: "passed",
		ExitFingerprintHash: "fp", LeakChecksJSON: `[{"name":"direct_dial","status":"failed"}]`, CreatedAt: now,
	}))
	require.NoError(t, env.st.CreatePartnerFlag(env.ctx, domain.FlagRecord{
		ID: "flag-rp", EngagementID: env.engID, OperationID: "op-rp", Label: "flag.txt", Path: "/x/flag.txt",
		Filename: "flag.txt", Format: "ctf_flag", SHA256: strings.Repeat("a", 64), RawValue: "flag{SRC}", RawEncoding: "utf8",
		Captured: true, SizeBytes: 9, CreatedAt: now,
	}))
	require.NoError(t, env.st.CreatePartnerSourceTransfer(env.ctx, domain.SourceTransfer{
		ID: "tr-rp", EngagementID: env.engID, OperationID: "op-rp", SessionID: "sess-1",
		RootPath: "/src", ManifestSHA256: "manifest-sha", TotalBytes: 100, Status: "verified", UpdatedAt: now,
	}))
	arts := &artifacts.Store{Records: env.st, Dir: t.TempDir(), Now: func() time.Time { return now }}
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, domain.PartnerOperation{
		ID: "op-rp", EngagementID: env.engID, Kind: "collection", Plane: "tor", Status: "running",
		ImpactDossierArtifactID: "", CreatedAt: now, UpdatedAt: now,
	}))
	src := NewSectionSource(env.st, arts, nil, func() time.Time { return now })
	sec, err := src.PartnerSection(env.ctx, env.engID, "run-1")
	require.NoError(t, err)
	require.Equal(t, "passed", sec.Anonymity.Status)
	require.Equal(t, 1, sec.Anonymity.Leaks)
	require.Len(t, sec.Operations, 1)
	require.Len(t, sec.Flags, 1)
	require.Equal(t, "flag{SRC}", sec.Flags[0].RawValue)
	require.Equal(t, "manifest-sha", sec.Source.ManifestSHA256)
	require.Equal(t, int64(100), sec.Source.Bytes)
	require.NotNil(t, sec.Source.Languages)
}
