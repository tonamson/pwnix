package inteltools

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/intel"
)

func TestBuiltInSpecsMetadata(t *testing.T) {
	specs := List()
	require.Len(t, specs, 7)
	byName := map[string]Spec{}
	for _, s := range specs {
		byName[s.Name] = s
		require.Equal(t, "cve-research", s.Pack)
		require.NotEmpty(t, s.Description)
		require.NotEmpty(t, s.InputSchema)
		require.Equal(t, "research", s.NetworkMode)
	}
	want := map[string]struct {
		risk  string
		class string
		roles []string
	}{
		ToolTechToCVE:      {"low", ClassIntel, []string{"recon", "analyst", "exploit", "verifier", "vuln_researcher"}},
		ToolCVESearch:      {"low", ClassIntel, []string{"recon", "analyst", "exploit", "verifier", "vuln_researcher"}},
		ToolCVEFresh:       {"low", ClassIntel, []string{"recon", "analyst", "exploit", "verifier", "vuln_researcher"}},
		ToolCVEEnrich:      {"low", ClassIntel, []string{"recon", "analyst", "exploit", "verifier", "vuln_researcher"}},
		ToolAdvisorySearch: {"low", ClassIntel, []string{"recon", "analyst", "exploit", "verifier", "vuln_researcher"}},
		ToolWebSearch:      {"medium", ClassWebResearch, []string{"analyst", "exploit", "recon", "vuln_researcher"}},
		ToolWebFetch:       {"medium", ClassWebResearch, []string{"analyst", "recon", "exploit", "verifier", "vuln_researcher"}},
	}
	for name, w := range want {
		spec, ok := byName[name]
		require.True(t, ok, name)
		require.Equal(t, w.risk, spec.Risk, name)
		require.Equal(t, w.class, spec.Class, name)
		require.ElementsMatch(t, w.roles, spec.AllowedRoles, name)
	}
}

func TestToolSpecsForRole(t *testing.T) {
	names := func(role string) []string {
		var out []string
		for _, s := range ToolSpecsForRole(role) {
			out = append(out, s.Name)
			require.NotEmpty(t, s.Description)
			require.NotEmpty(t, s.InputSchema)
		}
		return out
	}
	require.ElementsMatch(t, []string{
		ToolTechToCVE, ToolCVESearch, ToolCVEFresh, ToolCVEEnrich, ToolAdvisorySearch, ToolWebSearch, ToolWebFetch,
	}, names("recon"))
	require.ElementsMatch(t, []string{
		ToolTechToCVE, ToolCVESearch, ToolCVEFresh, ToolCVEEnrich, ToolAdvisorySearch, ToolWebSearch, ToolWebFetch,
	}, names("analyst"))
	require.ElementsMatch(t, []string{
		ToolTechToCVE, ToolCVESearch, ToolCVEFresh, ToolCVEEnrich, ToolAdvisorySearch, ToolWebSearch, ToolWebFetch,
	}, names("exploit"))
	require.ElementsMatch(t, []string{
		ToolTechToCVE, ToolCVESearch, ToolCVEFresh, ToolCVEEnrich, ToolAdvisorySearch, ToolWebFetch,
	}, names("verifier"))
	require.ElementsMatch(t, []string{
		ToolTechToCVE, ToolCVESearch, ToolCVEFresh, ToolCVEEnrich, ToolAdvisorySearch, ToolWebSearch, ToolWebFetch,
	}, names("vuln_researcher"))
	require.Empty(t, names("reporter"))
	require.Empty(t, names("planner"))
	require.Empty(t, names("supervisor"))
	require.Empty(t, names("curator"))
}

func TestValidateArgs(t *testing.T) {
	valid := []struct {
		name string
		args string
	}{
		{ToolTechToCVE, `{"technologies":[{"name":"apache","version":"2.4.49","vendor":"apache"}]}`},
		{ToolCVESearch, `{"query":"CVE-2021-41773"}`},
		{ToolCVESearch, `{"product":"httpd","severity_min":"HIGH","limit":10}`},
		{ToolCVEFresh, `{}`},
		{ToolCVEFresh, `{"since_days":7,"products":["httpd"],"observed_tech":[{"name":"nginx"}]}`},
		{ToolCVEEnrich, `{"cve_ids":["CVE-2021-41773","cve-2024-0001"]}`},
		{ToolAdvisorySearch, `{"ecosystem":"npm","package":"lodash","version":"4.17.20"}`},
		{ToolAdvisorySearch, `{"query":"ghsa"}`},
		{ToolWebSearch, `{"query":"apache 2.4.49 CVE-2021-41773","recency_days":30,"max_results":5}`},
		{ToolWebFetch, `{"url":"https://nvd.nist.gov/vuln/detail/CVE-2021-41773"}`},
		{ToolWebFetch, `{"url":"https://nvd.nist.gov/x?cve=CVE-2021-41773"}`},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name+"/"+tc.args, func(t *testing.T) {
			got, err := ValidateArgs(tc.name, json.RawMessage(tc.args))
			require.NoError(t, err)
			require.True(t, json.Valid(got))
		})
	}

	invalid := []struct {
		name string
		args string
	}{
		{ToolTechToCVE, `{}`},
		{ToolTechToCVE, `{"technologies":[]}`},
		{ToolTechToCVE, `{"technologies":[{"name":"apache","unknown":true}]}`},
		{ToolTechToCVE, `{"technologies":[{"name":""}]}`},
		{ToolCVESearch, `{}`},
		{ToolCVESearch, `{"query":"x","extra":1}`},
		{ToolCVESearch, `{"query":"x","severity_min":"bogus"}`},
		{ToolCVEFresh, `{"since_days":31}`},
		{ToolCVEFresh, `{"products":"not-array"}`},
		{ToolCVEEnrich, `{"cve_ids":[]}`},
		{ToolCVEEnrich, `{"cve_ids":["NOT-A-CVE"]}`},
		{ToolAdvisorySearch, `{}`},
		{ToolAdvisorySearch, `{"ecosystem":"npm","version":"1.0.0"}`},
		{ToolWebSearch, `{"query":""}`},
		{ToolWebSearch, `{"query":"apache","max_results":11}`},
		{ToolWebSearch, `{"query":"apache","engagement_id":"other"}`},
		{ToolWebFetch, `{"url":"ftp://nvd.nist.gov/x"}`},
		{ToolWebFetch, `{"url":"http://nvd.nist.gov/x"}`},
		{ToolWebFetch, `{"url":"https://nvd.nist.gov/x","engagement_id":"other"}`},
		{ToolWebFetch, `[]`},
		{ToolWebFetch, `{"url":"https://nvd.nist.gov/x"} trailing`},
		{ToolWebFetch, `{"url":`},
		{"unknown_tool", `{}`},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name+"/"+tc.args, func(t *testing.T) {
			_, err := ValidateArgs(tc.name, json.RawMessage(tc.args))
			require.Error(t, err)
		})
	}
}

func TestSanitizeArgsForExecutionAndProposal(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	eng := domain.Engagement{
		ID: "eng-1", Name: "Acme Secret Engagement", Client: "Acme Corp",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
	}
	rules := []domain.ScopeRule{{ID: "s1", EngagementID: "eng-1", Type: domain.ScopeDomain, Value: "target.example.com"}}
	args := json.RawMessage(`{"query":"target.example.com apache 2.4.49 CVE-2021-41773 password=supersecret sk-live-abcdef123456","max_results":3}`)
	out, err := SanitizeArgsForExecution(ToolWebSearch, args, eng, rules, nil)
	require.NoError(t, err)
	require.True(t, json.Valid(out))
	s := string(out)
	require.NotContains(t, s, "target.example.com")
	require.NotContains(t, s, "supersecret")
	require.NotContains(t, s, "sk-live")
	require.Contains(t, s, "apache")
	require.Contains(t, s, "CVE-2021-41773")
	// Idempotent and matches proposal helper.
	out2, err := SanitizeArgsForExecution(ToolWebSearch, out, eng, rules, nil)
	require.NoError(t, err)
	require.JSONEq(t, string(out), string(out2))
	require.JSONEq(t, string(out), string(SanitizeArgsForProposal(ToolWebSearch, args, eng, rules, nil)))

	// A web_search query containing only target/secret material is rejected.
	_, err = SanitizeArgsForExecution(ToolWebSearch, json.RawMessage(`{"query":"target.example.com"}`), eng, rules, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "empty after sanitization")

	// web_fetch URL: sensitive query params, target identifiers and fragment
	// are redacted/removed while preserving a valid https URL and CVE id.
	fetchArgs := json.RawMessage(`{"url":"https://nvd.nist.gov/x?token=abc123secretvalue&target=target.example.com&cve=CVE-2021-41773#frag"}`)
	fetchOut, err := SanitizeArgsForExecution(ToolWebFetch, fetchArgs, eng, rules, nil)
	require.NoError(t, err)
	require.True(t, json.Valid(fetchOut))
	fs := string(fetchOut)
	require.NotContains(t, fs, "abc123secretvalue")
	require.NotContains(t, fs, "target.example.com")
	require.NotContains(t, fs, "#frag")
	require.Contains(t, fs, "CVE-2021-41773")
	var decoded map[string]string
	require.NoError(t, json.Unmarshal(fetchOut, &decoded))
	u, err := url.Parse(decoded["url"])
	require.NoError(t, err)
	require.Equal(t, "https", u.Scheme)
	require.Equal(t, "nvd.nist.gov", u.Host)
	require.Equal(t, "CVE-2021-41773", u.Query().Get("cve"))
	require.Equal(t, "[REDACTED]", u.Query().Get("token"))
	require.Equal(t, "[REDACTED]", u.Query().Get("target"))
	fetchOut2, err := SanitizeArgsForExecution(ToolWebFetch, fetchOut, eng, rules, nil)
	require.NoError(t, err)
	require.JSONEq(t, string(fetchOut), string(fetchOut2))

	// Non-https, userinfo and engagement-scope hosts are rejected by the sanitizer.
	_, err = SanitizeArgsForExecution(ToolWebFetch, json.RawMessage(`{"url":"http://nvd.nist.gov/x"}`), eng, rules, nil)
	require.Error(t, err)
	_, err = SanitizeArgsForExecution(ToolWebFetch, json.RawMessage(`{"url":"https://user:pass@nvd.nist.gov/x"}`), eng, rules, nil)
	require.Error(t, err)
	_, err = SanitizeArgsForExecution(ToolWebFetch, json.RawMessage(`{"url":"https://target.example.com/x"}`), eng, rules, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "engagement scope")

	// Non-web tool string values still get secret values redacted.
	searchArgs := json.RawMessage(`{"query":"apache password=supersecret sk-live-abcdef123456"}`)
	searchOut, err := SanitizeArgsForExecution(ToolCVESearch, searchArgs, eng, rules, nil)
	require.NoError(t, err)
	require.NotContains(t, string(searchOut), "supersecret")
	require.NotContains(t, string(searchOut), "sk-live")
	require.Contains(t, string(searchOut), "apache")
}

func TestSanitizeArgsForExecutionIdempotentAllTools(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	eng := domain.Engagement{
		ID: "eng-1", Name: "Acme Secret Engagement", Client: "Acme Corp",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
	}
	rules := []domain.ScopeRule{
		{ID: "s1", EngagementID: "eng-1", Type: domain.ScopeDomain, Value: "target.example.com"},
		{ID: "s2", EngagementID: "eng-1", Type: domain.ScopeIP, Value: "2001:db8::1"},
	}
	cases := []struct {
		name string
		tool string
		args string
	}{
		{"cve_search unquoted kv", ToolCVESearch, `{"query":"apache password=supersecret token=abc123 secret=s3cr3t"}`},
		{"cve_search quoted kv", ToolCVESearch, `{"query":"apache password: \"two words\" token: 'abc123'"}`},
		{"cve_search json", ToolCVESearch, `{"query":"{\"password\":\"json-one\",\"api_key\":\"json-two\"} apache"}`},
		{"cve_search auth", ToolCVESearch, `{"query":"apache Authorization: Basic dXNlcjpwYXNz"}`},
		{"cve_search bearer", ToolCVESearch, `{"query":"apache Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456"}`},
		{"cve_search cookie", ToolCVESearch, `{"query":"apache Cookie: session=abcdef; other=1"}`},
		{"cve_search tokens", ToolCVESearch, `{"query":"apache sk-live-abcdef123456 ghp_abcdefghijklmnopqrstuvwxyz"}`},
		{"cve_search marker variants", ToolCVESearch, `{"query":"apache password=[REDACTED] token=%5BREDACTED%5D"}`},
		{"cve_fresh keywords", ToolCVEFresh, `{"keywords":["password=supersecret","token=abc123","sk-live-abcdef123456"]}`},
		{"advisory query", ToolAdvisorySearch, `{"query":"apache password=supersecret sk-live-abcdef123456"}`},
		{"tech_to_cve vendor", ToolTechToCVE, `{"technologies":[{"name":"apache","vendor":"password=supersecret","version":"2.4.49"}]}`},
		{"web_search host and kv", ToolWebSearch, `{"query":"target.example.com apache 2.4.49 password=supersecret token=abc123 sk-live-abcdef123456"}`},
		{"web_search marker", ToolWebSearch, `{"query":"apache 2.4.49 password=[REDACTED] token=%5BREDACTED%5D"}`},
		{"web_fetch path kv", ToolWebFetch, `{"url":"https://nvd.nist.gov/password=supersecret/x"}`},
		{"web_fetch query kv", ToolWebFetch, `{"url":"https://nvd.nist.gov/x?token=supersecret&password=abc123&cve=CVE-2021-41773"}`},
		{"web_fetch encoded marker", ToolWebFetch, `{"url":"https://nvd.nist.gov/x?token=%5BREDACTED%5D&password=%5BREDACTED%5D"}`},
		{"web_fetch path marker", ToolWebFetch, `{"url":"https://nvd.nist.gov/password=%5BREDACTED%5D/x"}`},
		{"web_fetch target query", ToolWebFetch, `{"url":"https://nvd.nist.gov/x?host=target.example.com&cve=CVE-2021-41773"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first, err := SanitizeArgsForExecution(tc.tool, json.RawMessage(tc.args), eng, rules, nil)
			require.NoError(t, err)
			require.True(t, json.Valid(first), string(first))
			second, err := SanitizeArgsForExecution(tc.tool, first, eng, rules, nil)
			require.NoError(t, err)
			require.JSONEq(t, string(first), string(second), "first=%s second=%s", first, second)
			require.NotContains(t, string(first), "supersecret")
			require.NotContains(t, string(first), "json-one")
			require.NotContains(t, string(first), "target.example.com")
		})
	}
}

type fakeIntelService struct {
	calls        []any
	err          error
	techResult   intel.TechResult
	searchResult intel.SearchResult
}

func (f *fakeIntelService) TechToCVE(ctx context.Context, req intel.TechRequest) (intel.TechResult, error) {
	f.calls = append(f.calls, req)
	if f.err != nil {
		return intel.TechResult{}, f.err
	}
	return f.techResult, nil
}
func (f *fakeIntelService) CVESearch(ctx context.Context, req intel.SearchRequest) (intel.SearchResult, error) {
	f.calls = append(f.calls, req)
	if f.err != nil {
		return intel.SearchResult{}, f.err
	}
	return f.searchResult, nil
}
func (f *fakeIntelService) CVEFresh(ctx context.Context, req intel.FreshRequest) (intel.FreshResult, error) {
	f.calls = append(f.calls, req)
	if f.err != nil {
		return intel.FreshResult{}, f.err
	}
	return intel.FreshResult{}, nil
}
func (f *fakeIntelService) CVEEnrich(ctx context.Context, ids []string) (intel.EnrichResult, error) {
	f.calls = append(f.calls, ids)
	if f.err != nil {
		return intel.EnrichResult{}, f.err
	}
	return intel.EnrichResult{}, nil
}
func (f *fakeIntelService) AdvisorySearch(ctx context.Context, req intel.AdvisoryRequest) (intel.AdvisoryResult, error) {
	f.calls = append(f.calls, req)
	if f.err != nil {
		return intel.AdvisoryResult{}, f.err
	}
	return intel.AdvisoryResult{}, nil
}

type fakeWebService struct {
	searchInputs []intel.SearchInput
	fetchInputs  []intel.FetchInput
	err          error
	searchOut    intel.SearchOutput
	fetchOut     intel.FetchOutput
}

func (f *fakeWebService) WebSearch(ctx context.Context, in intel.SearchInput) (intel.SearchOutput, error) {
	f.searchInputs = append(f.searchInputs, in)
	if f.err != nil {
		return intel.SearchOutput{}, f.err
	}
	return f.searchOut, nil
}
func (f *fakeWebService) WebFetch(ctx context.Context, in intel.FetchInput) (intel.FetchOutput, error) {
	f.fetchInputs = append(f.fetchInputs, in)
	if f.err != nil {
		return intel.FetchOutput{}, f.err
	}
	return f.fetchOut, nil
}

func TestDefaultExecuteDispatchAndRedaction(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	intelSvc := &fakeIntelService{
		techResult: intel.TechResult{
			Candidates: []intel.CVECandidate{{
				CVEID:       "CVE-2021-41773",
				Confidence:  "high",
				MatchReason: "sk-live-secret123456 matched",
			}},
			Total:     1,
			Stale:     true,
			Citations: []intel.Citation{{Source: "nvd", URL: "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"}},
			QueriedAt: now,
		},
	}
	webSvc := &fakeWebService{
		searchOut: intel.SearchOutput{
			Results:        []intel.SearchResultItem{{Title: "Advisory", URL: "https://example.org/advisory", Snippet: "password=supersecret"}},
			SanitizedQuery: "apache 2.4.49",
			RemovedKinds:   []string{"hostname"},
			Citations:      []intel.Citation{{Source: "search:brave", URL: "https://example.org/advisory", FetchedAt: now, SHA256: "abc"}},
		},
		fetchOut: intel.FetchOutput{
			URL: "https://nvd.nist.gov/x", Title: "NVD", Snippet: "text",
			FetchedAt: now, SHA256: "abc", ArtifactID: "art-1",
			Citation: intel.Citation{Source: "web_fetch", URL: "https://nvd.nist.gov/x", FetchedAt: now, SHA256: "abc"},
		},
	}
	d := &Default{Intel: intelSvc, Web: webSvc}
	require.True(t, d.IsInternalTool(ToolTechToCVE))
	require.False(t, d.IsInternalTool("http_fetch"))

	res, err := d.Execute(context.Background(), Request{
		ToolName: ToolTechToCVE, EngagementID: "eng-1",
		Args: json.RawMessage(`{"technologies":[{"name":"apache","version":"2.4.49"}]}`),
	})
	require.NoError(t, err)
	require.NotContains(t, res.Output, "sk-live-secret123456")
	require.Contains(t, res.Output, "[REDACTED]")
	var tech intel.TechResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &tech))
	require.True(t, tech.Stale)
	require.Len(t, tech.Candidates, 1)
	require.Len(t, tech.Citations, 1)

	res, err = d.Execute(context.Background(), Request{
		ToolName: ToolWebSearch, EngagementID: "eng-1",
		Args: json.RawMessage(`{"query":"apache 2.4.49","max_results":3}`),
	})
	require.NoError(t, err)
	require.Len(t, webSvc.searchInputs, 1)
	require.Equal(t, "eng-1", webSvc.searchInputs[0].EngagementID)
	require.Equal(t, "apache 2.4.49", webSvc.searchInputs[0].Query)
	require.Equal(t, 3, webSvc.searchInputs[0].MaxResults)
	require.NotContains(t, res.Output, "supersecret")
	require.Contains(t, res.Output, "citations")

	res, err = d.Execute(context.Background(), Request{
		ToolName: ToolWebFetch, EngagementID: "eng-1",
		Args: json.RawMessage(`{"url":"https://nvd.nist.gov/x"}`),
	})
	require.NoError(t, err)
	require.Equal(t, []string{"art-1"}, res.ArtifactIDs)
	require.Len(t, webSvc.fetchInputs, 1)
	require.Equal(t, "eng-1", webSvc.fetchInputs[0].EngagementID)
	require.Equal(t, "https://nvd.nist.gov/x", webSvc.fetchInputs[0].URL)

	intelSvc.err = errors.New("intel: source disabled: nvd sk-live-secret123456")
	_, err = d.Execute(context.Background(), Request{
		ToolName: ToolCVESearch, EngagementID: "eng-1",
		Args: json.RawMessage(`{"query":"apache"}`),
	})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "sk-live-secret123456")
	require.Contains(t, err.Error(), "[REDACTED]")

	// Output cap is enforced.
	intelSvc.err = nil
	d.MaxOutputBytes = 64
	res, err = d.Execute(context.Background(), Request{
		ToolName: ToolTechToCVE, EngagementID: "eng-1",
		Args: json.RawMessage(`{"technologies":[{"name":"apache"}]}`),
	})
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(res.Output)), res.Output)
	require.LessOrEqual(t, len(res.Output), 64)
	require.Contains(t, res.Output, `"truncated":true`)
}

func TestRedactAndCapPreservesValidJSONAndUTF8(t *testing.T) {
	in := `{"query":"apache","snippet":"password=supersecret token=abc123"}`
	out := RedactAndCap(in, 0)
	require.True(t, json.Valid([]byte(out)), out)
	require.NotContains(t, out, "supersecret")
	require.NotContains(t, out, "abc123")

	bigJSON := `{"text":"` + strings.Repeat("é", 100) + `"}`
	out = RedactAndCap(bigJSON, 64)
	require.True(t, json.Valid([]byte(out)), out)
	require.True(t, utf8.ValidString(out))
	require.LessOrEqual(t, len(out), 64)
	var wrapper struct {
		Truncated bool   `json:"truncated"`
		Partial   string `json:"partial"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &wrapper))
	require.True(t, wrapper.Truncated)
	require.NotEmpty(t, wrapper.Partial)

	plain := strings.Repeat("é", 100)
	out = RedactAndCap(plain, 51)
	require.True(t, utf8.ValidString(out))
	require.LessOrEqual(t, len(out), 51)
	require.True(t, strings.HasSuffix(out, "...[truncated]"))
}

type testRedactor struct{}

func (testRedactor) RedactString(s string) string {
	return strings.ReplaceAll(s, "CUSTOMSECRET", "[X]")
}
func (testRedactor) RedactBytes(b []byte) []byte {
	return []byte(strings.ReplaceAll(string(b), "CUSTOMSECRET", "[X]"))
}

func TestNewInternalToolsOptions(t *testing.T) {
	intelSvc := &intel.Service{}
	webSvc := &intel.WebResearchService{}
	d := NewInternalTools(intelSvc, webSvc,
		WithRedactor(testRedactor{}),
		WithMaxOutputBytes(128),
		WithExtraSecrets("ENGAGESECRET"),
	)
	require.NotNil(t, d)
	require.NotNil(t, d.Intel)
	require.NotNil(t, d.Web)
	require.NotNil(t, d.Redactor)
	require.Equal(t, 128, d.MaxOutputBytes)
	require.Equal(t, []string{"ENGAGESECRET"}, d.ExtraSecrets)
	require.True(t, d.IsInternalTool(ToolWebSearch))
}
