package agents

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
)

const chainTestFindingsJSON = `[
  {"title":"Open redirect","severity":"low","evidence":"ev-redir","impact":"redirect","remediation":"validate","confidence":"high"},
  {"title":"Stored XSS","severity":"medium","evidence":"ev-xss","impact":"session theft","remediation":"encode","confidence":"high"}
]`

const chainTestValidProposalJSON = `{
  "title":"Open redirect to stored XSS account takeover",
  "member_finding_titles":["Open redirect","Stored XSS"],
  "member_finding_ids":["finding-123"],
  "steps":[
    {"order":1,"finding_id":"finding-123","finding_title":"Open redirect","action":"Use the open redirect to deliver the stored XSS payload to an admin","evidence":"ev-redir"},
    {"order":2,"finding_title":"Stored XSS","action":"Steal the admin session from the triggered payload","evidence":"ev-xss"}
  ],
  "prerequisites":["Admin reviews the reported URL","No CSRF protection on the redirect"],
  "proposed_severity":"high",
  "impact":"Admin account takeover",
  "summary":"Combine the open redirect with stored XSS to reach admin account takeover.",
  "remediation":"Restrict redirect targets and encode stored output."
}`

func chainTestReportRaw(chainJSON string) string {
	return `{"status":"done","summary":"chain proposal test","observations":[],"hypotheses":[],"findings":` +
		chainTestFindingsJSON + `,"artifacts":[],"proposed_next":[],"chains":[` + chainJSON + `]}`
}

func chainTestFindings() []AgentFinding {
	return []AgentFinding{
		{Title: "Open redirect", Severity: "low", Evidence: "ev-redir", Impact: "redirect", Remediation: "validate", Confidence: "high"},
		{Title: "Stored XSS", Severity: "medium", Evidence: "ev-xss", Impact: "session theft", Remediation: "encode", Confidence: "high"},
	}
}

func chainTestProposal() ChainProposal {
	return ChainProposal{
		Title:               "Open redirect to stored XSS account takeover",
		MemberFindingTitles: []string{"Open redirect", "Stored XSS"},
		MemberFindingIDs:    []string{"finding-123"},
		Steps: []ChainStep{
			{
				Order:        1,
				FindingID:    "finding-123",
				FindingTitle: "Open redirect",
				Action:       "Use the open redirect to deliver the stored XSS payload to an admin",
				Evidence:     "ev-redir",
			},
			{
				Order:        2,
				FindingTitle: "Stored XSS",
				Action:       "Steal the admin session from the triggered payload",
				Evidence:     "ev-xss",
			},
		},
		Prerequisites:    []string{"Admin reviews the reported URL", "No CSRF protection on the redirect"},
		ProposedSeverity: "high",
		Impact:           "Admin account takeover",
		Summary:          "Combine the open redirect with stored XSS to reach admin account takeover.",
		Remediation:      "Restrict redirect targets and encode stored output.",
	}
}

func TestWorkerPromptIncludesGadgetChainGuidanceAndProposalParse(t *testing.T) {
	raw := chainTestReportRaw(chainTestValidProposalJSON)
	gw := &fakeGateway{results: []gateway.CallResult{{Text: raw}}}
	set := NewSet(gw)
	req := WorkerRequest{
		Call:            testCallContext(),
		Role:            RoleAnalyst,
		Goal:            "Compose evidence-backed gadget/exploit chains",
		Instructions:    "Combine low/info findings where evidence supports higher impact",
		SuccessCriteria: "Chain proposal parsed and validated",
		Nonce:           "nonce-chain",
		MaxIterations:   2,
	}
	result, err := set.RunWorker(context.Background(), req)
	require.NoError(t, err)
	require.Len(t, gw.calls, 1)

	system := gw.calls[0].Req.System
	lower := strings.ToLower(system)
	for _, want := range []string{
		"always consider combining findings",
		"gadget/exploit chains",
		"maximum demonstrated impact",
		"member finding titles/ids",
		"prerequisites",
		"ordered steps",
		"proposed_severity",
		"only claim chains supported by evidence",
		"verify prerequisites before claiming",
	} {
		assert.Contains(t, lower, want)
	}
	for _, want := range []string{
		`"chains"`,
		"member_finding_titles",
		"member_finding_ids",
		"finding_title",
		"proposed_severity",
		"prerequisites",
	} {
		assert.Contains(t, system, want)
	}
	assert.Empty(t, gw.calls[0].Req.Tools, "chain proposals are part of AgentReport, not a new tool")

	require.Len(t, result.Report.Chains, 1)
	got := result.Report.Chains[0]
	assert.Equal(t, "Open redirect to stored XSS account takeover", got.Title)
	assert.Equal(t, []string{"Open redirect", "Stored XSS"}, got.MemberFindingTitles)
	assert.Equal(t, []string{"finding-123"}, got.MemberFindingIDs)
	assert.Equal(t, "high", got.ProposedSeverity)
	assert.Equal(t, "Admin account takeover", got.Impact)
	assert.Equal(t, "Combine the open redirect with stored XSS to reach admin account takeover.", got.Summary)
	assert.Equal(t, "Restrict redirect targets and encode stored output.", got.Remediation)
	assert.Equal(t, []string{"Admin reviews the reported URL", "No CSRF protection on the redirect"}, got.Prerequisites)
	require.Len(t, got.Steps, 2)
	assert.Equal(t, 1, got.Steps[0].Order)
	assert.Equal(t, "finding-123", got.Steps[0].FindingID)
	assert.Equal(t, "Open redirect", got.Steps[0].FindingTitle)
	assert.Equal(t, "ev-redir", got.Steps[0].Evidence)
	assert.Equal(t, 2, got.Steps[1].Order)
	assert.Equal(t, "Stored XSS", got.Steps[1].FindingTitle)
	assert.Equal(t, "ev-xss", got.Steps[1].Evidence)

	t.Run("invalid severity rejected", func(t *testing.T) {
		bad := strings.Replace(raw, `"proposed_severity":"high"`, `"proposed_severity":"severe"`, 1)
		require.NotEqual(t, raw, bad)
		gw := &fakeGateway{results: []gateway.CallResult{{Text: bad}}}
		_, err := NewSet(gw).RunWorker(context.Background(), req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "worker: invalid report")
		assert.Contains(t, err.Error(), "proposed_severity")
	})

	t.Run("unknown member rejected", func(t *testing.T) {
		bad := strings.Replace(raw, `"member_finding_titles":["Open redirect","Stored XSS"]`, `"member_finding_titles":["Open redirect","Ghost finding"]`, 1)
		require.NotEqual(t, raw, bad)
		gw := &fakeGateway{results: []gateway.CallResult{{Text: bad}}}
		_, err := NewSet(gw).RunWorker(context.Background(), req)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "worker: invalid report")
		assert.Contains(t, err.Error(), "unknown member")
	})
}

func TestWorkerUserMessageIncludesTrustedIdentifiers(t *testing.T) {
	msg := buildWorkerUserMessage(WorkerRequest{
		Role: RoleRecon, EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1", Goal: "g",
	}, "nonce")
	for _, want := range []string{"Engagement ID: eng-1", "Run ID: run-1", "Node ID: node-1", "use these exact values"} {
		assert.Contains(t, msg, want)
	}
}

func TestWorkerReportRepairTurn(t *testing.T) {
	invalid := `{"status":"done","summary":"ok","observations":[],"hypotheses":[],"findings":[],"artifacts":[],"proposed_next":[],"chains":[{"title":"c","member_finding_titles":["f"],"steps":[{"order":1,"action":"a","evidence":"e"}],"prerequisites":[],"proposed_severity":"high","impact":"i","summary":"s"}]}`
	valid := chainTestReportRaw(chainTestValidProposalJSON)
	gw := &fakeGateway{results: []gateway.CallResult{{Text: invalid}, {Text: valid}}}
	set := NewSet(gw)
	req := WorkerRequest{
		Call:              testCallContext(),
		Role:              RoleAnalyst,
		Goal:              "g",
		Instructions:      "i",
		SuccessCriteria:   "s",
		Nonce:             "n",
		MaxIterations:     3,
		AllowReportRepair: true,
	}
	result, err := set.RunWorker(context.Background(), req)
	require.NoError(t, err)
	require.Len(t, gw.calls, 2)
	require.Len(t, result.Report.Findings, 2)
}

func TestValidateChainProposalsWithKnownFindingTitles(t *testing.T) {
	findings := chainTestFindings()
	proposal := chainTestProposal()
	proposal.MemberFindingTitles = []string{"Earlier finding"}
	proposal.MemberFindingIDs = nil
	proposal.Steps = []ChainStep{{Order: 1, FindingTitle: "Earlier finding", Action: "a", Evidence: "e"}}

	err := ValidateChainProposals([]ChainProposal{proposal}, findings)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown member finding title")

	require.NoError(t, ValidateChainProposalsWithKnownFindingTitles([]ChainProposal{proposal}, findings, []string{"Earlier finding"}))
}

func TestChainProposalStrictValidation(t *testing.T) {
	parseAndValidate := func(raw string) error {
		var report AgentReport
		if err := parseStrictJSON(raw, &report); err != nil {
			return err
		}
		return ValidateAgentReport(report)
	}

	t.Run("valid report and backward-compatible report without chains", func(t *testing.T) {
		var report AgentReport
		require.NoError(t, parseStrictJSON(chainTestReportRaw(chainTestValidProposalJSON), &report))
		require.NoError(t, ValidateAgentReport(report))
		require.Len(t, report.Chains, 1)

		var legacy AgentReport
		require.NoError(t, parseStrictJSON(`{"status":"done","summary":"ok","observations":[],"hypotheses":[],"findings":[],"artifacts":[],"proposed_next":[]}`, &legacy))
		require.NoError(t, ValidateAgentReport(legacy))
		assert.Nil(t, legacy.Chains)
	})

	t.Run("unknown fields and trailing JSON rejected", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
			want string
		}{
			{
				name: "unknown chain field",
				raw:  chainTestReportRaw(strings.Replace(chainTestValidProposalJSON, `"impact":`, `"extra":true,"impact":`, 1)),
				want: `unknown field "extra"`,
			},
			{
				name: "unknown step field",
				raw:  chainTestReportRaw(strings.Replace(chainTestValidProposalJSON, `"action":`, `"bogus":1,"action":`, 1)),
				want: `unknown field "bogus"`,
			},
			{
				name: "trailing JSON",
				raw:  chainTestReportRaw(chainTestValidProposalJSON) + ` {"extra":1}`,
				want: "trailing",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := parseAndValidate(tc.raw)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.want)
			})
		}
	})

	findings := chainTestFindings()
	validate := func(mut func(*ChainProposal)) error {
		proposal := chainTestProposal()
		mut(&proposal)
		return ValidateChainProposals([]ChainProposal{proposal}, findings)
	}

	cases := []struct {
		name   string
		mutate func(*ChainProposal)
		want   string
	}{
		{name: "empty title", mutate: func(p *ChainProposal) { p.Title = " \t " }, want: "title is required"},
		{name: "empty summary", mutate: func(p *ChainProposal) { p.Summary = "" }, want: "summary is required"},
		{name: "empty steps", mutate: func(p *ChainProposal) { p.Steps = nil }, want: "steps must not be empty"},
		{name: "invalid severity severe", mutate: func(p *ChainProposal) { p.ProposedSeverity = "severe" }, want: "proposed_severity"},
		{name: "invalid severity info", mutate: func(p *ChainProposal) { p.ProposedSeverity = "info" }, want: "proposed_severity"},
		{name: "empty severity", mutate: func(p *ChainProposal) { p.ProposedSeverity = " " }, want: "proposed_severity"},
		{name: "too many members", mutate: func(p *ChainProposal) {
			p.MemberFindingTitles = nil
			p.MemberFindingIDs = nil
			for i := 0; i < MaxChainMembers+1; i++ {
				p.MemberFindingIDs = append(p.MemberFindingIDs, "finding-"+string(rune('a'+i)))
			}
		}, want: "maximum is 10"},
		{name: "missing member references", mutate: func(p *ChainProposal) {
			p.MemberFindingTitles = nil
			p.MemberFindingIDs = nil
		}, want: "at least one member finding"},
		{name: "blank member title", mutate: func(p *ChainProposal) { p.MemberFindingTitles = append(p.MemberFindingTitles, " ") }, want: "is required"},
		{name: "duplicate member title", mutate: func(p *ChainProposal) { p.MemberFindingTitles = append(p.MemberFindingTitles, "open redirect") }, want: "duplicate member finding title"},
		{name: "duplicate member id", mutate: func(p *ChainProposal) { p.MemberFindingIDs = append(p.MemberFindingIDs, "finding-123") }, want: "duplicate member finding id"},
		{name: "unknown member title", mutate: func(p *ChainProposal) { p.MemberFindingTitles = []string{"Ghost finding"} }, want: "unknown member finding title"},
		{name: "blank member id", mutate: func(p *ChainProposal) { p.MemberFindingIDs = append(p.MemberFindingIDs, " ") }, want: "is required"},
		{name: "blank prerequisite", mutate: func(p *ChainProposal) { p.Prerequisites = append(p.Prerequisites, " ") }, want: "prerequisites[2]"},
		{name: "step order starts at zero", mutate: func(p *ChainProposal) { p.Steps[0].Order = 0 }, want: "order"},
		{name: "step order unordered", mutate: func(p *ChainProposal) { p.Steps[0].Order, p.Steps[1].Order = 2, 1 }, want: "order"},
		{name: "step order duplicate", mutate: func(p *ChainProposal) { p.Steps[1].Order = 1 }, want: "order"},
		{name: "step order gap", mutate: func(p *ChainProposal) { p.Steps[1].Order = 3 }, want: "order"},
		{name: "step missing finding ref", mutate: func(p *ChainProposal) {
			p.Steps[0].FindingID = ""
			p.Steps[0].FindingTitle = ""
		}, want: "finding_id or finding_title is required"},
		{name: "step unknown member title", mutate: func(p *ChainProposal) { p.Steps[0].FindingTitle = "Ghost finding" }, want: "unknown member finding title"},
		{name: "step unknown member id", mutate: func(p *ChainProposal) { p.Steps[0].FindingID = "finding-999" }, want: "unknown member finding_id"},
		{name: "step empty action", mutate: func(p *ChainProposal) { p.Steps[0].Action = " " }, want: "action is required"},
		{name: "step empty evidence", mutate: func(p *ChainProposal) { p.Steps[0].Evidence = "" }, want: "evidence is required"},
		{name: "title too long", mutate: func(p *ChainProposal) { p.Title = strings.Repeat("x", MaxChainTextRunes+1) }, want: "title exceeds 2000"},
		{name: "summary too long", mutate: func(p *ChainProposal) { p.Summary = strings.Repeat("x", MaxChainTextRunes+1) }, want: "summary exceeds 2000"},
		{name: "impact too long", mutate: func(p *ChainProposal) { p.Impact = strings.Repeat("x", MaxChainTextRunes+1) }, want: "impact exceeds 2000"},
		{name: "remediation too long", mutate: func(p *ChainProposal) { p.Remediation = strings.Repeat("x", MaxChainTextRunes+1) }, want: "remediation exceeds 2000"},
		{name: "prerequisite too long", mutate: func(p *ChainProposal) { p.Prerequisites[0] = strings.Repeat("x", MaxChainTextRunes+1) }, want: "prerequisites[0] exceeds 2000"},
		{name: "member title too long", mutate: func(p *ChainProposal) { p.MemberFindingTitles[0] = strings.Repeat("x", MaxChainTextRunes+1) }, want: "exceeds 2000"},
		{name: "member id too long", mutate: func(p *ChainProposal) { p.MemberFindingIDs[0] = strings.Repeat("x", MaxChainTextRunes+1) }, want: "exceeds 2000"},
		{name: "step action too long", mutate: func(p *ChainProposal) { p.Steps[0].Action = strings.Repeat("x", MaxChainTextRunes+1) }, want: "action exceeds 2000"},
		{name: "step evidence too long", mutate: func(p *ChainProposal) { p.Steps[0].Evidence = strings.Repeat("x", MaxChainTextRunes+1) }, want: "evidence exceeds 2000"},
		{name: "step finding title too long", mutate: func(p *ChainProposal) { p.Steps[0].FindingTitle = strings.Repeat("x", MaxChainTextRunes+1) }, want: "finding_title exceeds 2000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validate(tc.mutate)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("step references known finding not listed as member", func(t *testing.T) {
		extra := append(chainTestFindings(), AgentFinding{Title: "Other finding", Severity: "low"})
		proposal := chainTestProposal()
		proposal.Steps[0].FindingTitle = "Other finding"
		err := ValidateChainProposals([]ChainProposal{proposal}, extra)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a listed member")
	})

	t.Run("member cap counts titles and ids together", func(t *testing.T) {
		proposal := chainTestProposal()
		proposal.MemberFindingTitles = nil
		for i := 0; i < MaxChainMembers; i++ {
			proposal.MemberFindingIDs = append(proposal.MemberFindingIDs, "finding-extra-"+string(rune('a'+i)))
		}
		err := ValidateChainProposals([]ChainProposal{proposal}, findings)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "maximum is 10")
	})

	t.Run("multibyte rune limit boundary", func(t *testing.T) {
		atLimit := chainTestProposal()
		atLimit.Summary = strings.Repeat("é", MaxChainTextRunes)
		require.NoError(t, ValidateChainProposals([]ChainProposal{atLimit}, findings))

		overLimit := chainTestProposal()
		overLimit.Summary = strings.Repeat("é", MaxChainTextRunes+1)
		err := ValidateChainProposals([]ChainProposal{overLimit}, findings)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "summary exceeds 2000")
	})
}

func TestReporterPromptIncludesGadgetChainSection(t *testing.T) {
	gw := &fakeGateway{results: []gateway.CallResult{{Text: "Grounded narrative summary."}}}
	req := ReporterRequest{
		Call:              testCallContext(),
		RunID:             "run-rep",
		Goal:              "Assess target",
		EngagementSummary: "Acme engagement",
		Profile:           domain.ReportProfileClientRedteam,
		StructuredDigest:  `{"persistence_not_performed":true}`,
		Language:          "en",
		Nonce:             "rep-chain-nonce",
	}
	res, err := NewSet(gw).Report(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, "Grounded narrative summary.", res.Narrative)
	require.Len(t, gw.calls, 1)
	call := gw.calls[0]
	assert.Equal(t, RoleReporter, call.AgentRole)
	assert.Empty(t, call.Req.Tools)

	system := call.Req.System
	for _, want := range []string{
		"Gadget/Exploit Chains",
		"Exploitation Results — Gadget & Exploit Chains",
		"chain title, severity, status",
		"member findings",
		"evidence",
		"remediation",
		"none identified",
		"Persistence & Evasion",
		"persistence_not_performed",
		"not performed",
	} {
		assert.Contains(t, system, want)
	}
	assert.NotContains(t, system, "Executive Summary")
	assert.NotContains(t, system, "DIGEST_SECRET")

	outline := reporterProfileOutline(domain.ReportProfileClientRedteam)
	assert.Contains(t, outline, "Findings; Exploitation Results — Gadget & Exploit Chains; Persistence & Evasion Timeline")
	for _, heading := range []string{
		"Executive Summary",
		"Scope & Authorization",
		"Methodology",
		"Recon & Attack Surface",
		"Findings",
		"Exploitation Results — Gadget & Exploit Chains",
		"Persistence & Evasion Timeline",
		"Impact, Remediation & Detection",
		"Attack Graph Snapshot",
		"Appendix",
	} {
		assert.Contains(t, outline, heading)
	}
	findingsIdx := strings.Index(outline, "Findings;")
	chainsIdx := strings.Index(outline, "Exploitation Results — Gadget & Exploit Chains")
	persistenceIdx := strings.Index(outline, "Persistence & Evasion Timeline")
	require.GreaterOrEqual(t, findingsIdx, 0)
	require.GreaterOrEqual(t, chainsIdx, 0)
	require.GreaterOrEqual(t, persistenceIdx, 0)
	assert.Less(t, findingsIdx, chainsIdx)
	assert.Less(t, chainsIdx, persistenceIdx)

	user := messageTexts(call.Req.Messages)
	assert.Contains(t, user, outline)
	assert.Contains(t, user, "persistence_not_performed")
	assert.Contains(t, user, "was not performed")
	assert.Equal(t, 2, strings.Count(rawTextMessage(call.Req.Messages), "persistence_not_performed"))
}
