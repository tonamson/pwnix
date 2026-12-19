package kb

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func seedKBTestTTP(t *testing.T, svc *Service, trust domain.PlaybookTrust) domain.KB_TTP {
	t.Helper()
	saved, err := svc.Store.UpsertTTPForce(context.Background(), domain.KB_TTP{
		TechniqueID:       "T1046",
		Tactic:            "discovery",
		Platform:          "linux",
		Name:              "Network Service Discovery",
		Description:       "zzttpquery <script>alert(1)</script> enumerate services in the lab.",
		DetectionRefsJSON: `["sigma-network-scan"]`,
		PlaybookIDsJSON:   `["kb-test-playbook"]`,
		Source:            "unit-fixture",
		SourceURL:         "https://example.invalid/attack/T1046",
		SourceVersion:     "1",
		License:           "CC-BY-4.0",
		LicenseNote:       "ATT&CK reference content.",
		Trust:             trust,
		ProvenanceJSON:    `{"source":"unit-fixture","source_version":"1"}`,
	}, true)
	require.NoError(t, err)
	return *saved
}

func TestSearchTTPsSanitizesCitesAndMarksUntrusted(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	svc, st, _ := newKBTestEnv(t, now)
	seedKBTestTTP(t, svc, domain.PlaybookTrustUntrusted)
	_ = st

	for _, q := range []string{
		`"`, `AND`, `NEAR/3`, `*`, `-foo`, "\x00", strings.Repeat("a", 200),
		"zzttpquery", "",
	} {
		res, err := svc.SearchTTPs(ctx, q, 10)
		require.NoError(t, err, "query %q", q)
		require.LessOrEqual(t, len(res.Items), 10)
	}

	res, err := svc.SearchTTPs(ctx, "zzttpquery", 1)
	require.NoError(t, err)
	require.Equal(t, 1, res.Total)
	require.Equal(t, 1, res.Limit)
	item := res.Items[0]
	require.Equal(t, "T1046", item.TechniqueID)
	require.True(t, item.Untrusted)
	require.Equal(t, "untrusted", item.Trust)
	require.NotContains(t, item.Description, "<script>")
	require.NotContains(t, item.Name, "<")
	require.Contains(t, item.Description, "alert(1)")
	require.Equal(t, []string{"sigma-network-scan"}, item.DetectionRefs)
	require.Equal(t, []string{"kb-test-playbook"}, item.PlaybookIDs)
	require.Equal(t, "ttp", item.Citation.Type)
	require.Equal(t, "unit-fixture", item.Citation.Source)
	require.Equal(t, "CC-BY-4.0", item.Citation.License)
	require.Equal(t, "unit-fixture", item.Provenance["source"])
	require.NotEmpty(t, item.ContentHash)
}

func TestPackSearchLimitsAndValidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	svc, _, _ := newKBTestEnv(t, now)
	seedKBTestTTP(t, svc, domain.PlaybookTrustUntrusted)

	res, err := svc.SearchTTPs(ctx, "zzttpquery", 5000)
	require.NoError(t, err)
	require.Equal(t, MaxPackResultLimit, res.Limit)

	res, err = svc.SearchTTPs(ctx, "zzttpquery", -5)
	require.NoError(t, err)
	require.Equal(t, DefaultPackResultLimit, res.Limit)

	tooLong := strings.Repeat("x", MaxPackQueryRunes+1)
	_, err = svc.SearchTTPs(ctx, tooLong, 10)
	require.ErrorIs(t, err, ErrInvalidArgument)

	empty := &Service{}
	_, err = empty.SearchTTPs(ctx, "x", 10)
	require.Error(t, err)
}

func TestSearchDetectionRulesAndPlaybooks(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	svc, st, _ := newKBTestEnv(t, now)

	_, err := st.UpsertDetectionRule(ctx, domain.DetectionRule{
		TechniqueID:    "T1046",
		Source:         "sigma",
		Name:           "Service Scan Detection",
		Description:    "zzrulequery detects network scans.",
		Content:        "title: Service Scan Detection\n<b>selection</b>\n",
		SourceURL:      "https://example.invalid/sigma/scan",
		SourceVersion:  "1",
		License:        "Apache-2.0",
		LicenseNote:    "Detection reference.",
		Trust:          domain.PlaybookTrustUntrusted,
		ProvenanceJSON: `{"source":"unit-fixture"}`,
	})
	require.NoError(t, err)

	rules, err := svc.SearchDetectionRules(ctx, "zzrulequery", 10)
	require.NoError(t, err)
	require.Equal(t, 1, rules.Total)
	require.NotContains(t, rules.Items[0].Content, "<b>")
	require.NotEmpty(t, rules.Items[0].Snippet)
	require.True(t, rules.Items[0].Untrusted)

	_, err = st.UpsertPlaybook(ctx, domain.Playbook{
		ID:             "pb-kb-test",
		Name:           "kb-search-playbook",
		Version:        "1",
		Profile:        domain.PlaybookProfileAPT,
		Description:    "zzbookquery playbook metadata",
		SpecJSON:       `{"name":"kb-search-playbook"}`,
		License:        "Apache-2.0",
		LicenseNote:    "Test playbook.",
		Trust:          domain.PlaybookTrustDerived,
		ProvenanceJSON: `{"source":"unit-fixture"}`,
		ContentHash:    strings.Repeat("b", 64),
		Enabled:        true,
	})
	require.NoError(t, err)

	books, err := svc.SearchPlaybooks(ctx, "zzbookquery", 10)
	require.NoError(t, err)
	require.Equal(t, 1, books.Total)
	require.Equal(t, "kb-search-playbook", books.Items[0].Name)
	require.True(t, books.Items[0].Enabled)
	require.True(t, books.Items[0].Untrusted)
	require.Equal(t, "playbook", books.Items[0].Citation.Type)
}

func TestGetTTPIncludesDetectionRules(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	svc, st, _ := newKBTestEnv(t, now)
	saved := seedKBTestTTP(t, svc, domain.PlaybookTrustVerified)

	_, err := st.UpsertDetectionRule(ctx, domain.DetectionRule{
		TechniqueID: "T1046", Source: "sigma", Name: "TTP Rule",
		Description: "rule", Content: "content", Trust: domain.PlaybookTrustDerived,
	})
	require.NoError(t, err)

	got, err := svc.GetTTP(ctx, saved.ID)
	require.NoError(t, err)
	require.False(t, got.Untrusted)
	require.Equal(t, "verified", got.Trust)
	require.Len(t, got.DetectionRules, 1)
	require.Equal(t, "TTP Rule", got.DetectionRules[0].Name)

	_, err = svc.GetTTP(ctx, "missing")
	require.True(t, errors.Is(err, ErrNotFound))
	_, err = svc.GetTTP(ctx, "")
	require.ErrorIs(t, err, ErrInvalidArgument)
}
