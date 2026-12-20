package report

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestValidateProfileRejectsGroundingTampers(t *testing.T) {
	f := seedProfileFixture(t)
	doc, ledger, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty})
	require.NoError(t, err)
	require.Empty(t, ValidateDocument(doc, ledger, f.red))
	for _, profile := range []domain.ReportProfile{domain.ReportProfileBugBounty, domain.ReportProfileClientRedteam, domain.ReportProfileAPTAttack, domain.ReportProfileTechnicalWriteup} {
		doc.Profile = profile
		for _, lang := range []string{"en", "vi"} {
			rr, err := RenderProfile(doc, lang)
			require.NoError(t, err)
			require.Empty(t, ValidateProfileRendered(rr, doc, ledger, f.red), "%s/%s", profile, lang)
		}
	}
	// Missing redactor is fail-closed.
	require.NotEmpty(t, ValidateDocument(doc, ledger, nil))
	require.Equal(t, ErrRedactorRequired, ValidateDocument(doc, ledger, nil)[0])

	mutateCopy := func(fn func(d *Document)) *Document {
		raw, err := json.Marshal(doc)
		require.NoError(t, err)
		var cp Document
		require.NoError(t, json.Unmarshal(raw, &cp))
		cp.ground = doc.ground
		cp.redactor = doc.redactor
		fn(&cp)
		return &cp
	}
	expectReject := func(name string, fn func(d *Document)) {
		t.Helper()
		cp := mutateCopy(fn)
		require.NotEmpty(t, ValidateDocument(cp, ledger, f.red), name)
	}
	findIdx := func(d *Document, id string) int {
		for i, fd := range d.Findings {
			if fd.ID == id {
				return i
			}
		}
		t.Fatalf("missing finding %s", id)
		return -1
	}
	expectReject("unknown evidence ID", func(d *Document) {
		i := findIdx(d, "f-profile")
		d.Findings[i].Evidence = append(d.Findings[i].Evidence, EvidenceRef{Kind: "artifact", ID: "ev-unknown"})
	})
	expectReject("fabricated citation URL", func(d *Document) {
		d.Appendix.References = append(d.Appendix.References, Citation{ID: "fake-cit", Kind: "kb_source", Title: "fake", URL: "https://evil.example/x", Trust: "untrusted"})
	})
	expectReject("fabricated event seq", func(d *Document) {
		d.Actions = append(d.Actions, ActionRecord{Kind: "tool_invocation", InvocationID: "", EventSeq: 99999, Summary: "x"})
	})
	expectReject("finding status downgraded", func(d *Document) {
		i := findIdx(d, "f-profile")
		d.Findings[i].VerificationStatus = "unverified"
	})
	expectReject("finding status upgraded", func(d *Document) {
		i := findIdx(d, "f-unverified-profile")
		d.Findings[i].VerificationStatus = "verified"
	})
	expectReject("unverified moved to main", func(d *Document) {
		i := findIdx(d, "f-unverified-profile")
		d.Findings[i].AppendixReason = ""
	})
	expectReject("severity inflated", func(d *Document) {
		i := findIdx(d, "f-profile")
		d.Findings[i].Severity = "critical"
	})
	expectReject("CVSS added without stored vector", func(d *Document) {
		i := findIdx(d, "f-profile")
		score := 9.8
		d.Findings[i].CVSSVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		d.Findings[i].CVSSScore = &score
	})
	expectReject("technique not grounded", func(d *Document) {
		i := findIdx(d, "f-profile")
		d.Findings[i].ATTACKTechniques = append(d.Findings[i].ATTACKTechniques, "T9999")
	})
	expectReject("cleanup marked done when stored failed", func(d *Document) {
		if len(d.Cleanup) > 0 {
			d.Cleanup[0].Status = "failed"
		}
		if len(d.Cleanup) == 0 {
			d.Cleanup = append(d.Cleanup, CleanupRecord{ID: "cl-unknown", Status: "done"})
		}
	})
	expectReject("APT env mismatch", func(d *Document) {
		d.Environment = "production"
	})
	expectReject("secret pattern in evidence", func(d *Document) {
		i := findIdx(d, "f-profile")
		if len(d.Findings[i].Evidence) > 0 {
			d.Findings[i].Evidence[0].Excerpt = "Authorization: Bearer sk-SECRETVALUE123456"
		} else {
			d.Findings[i].Summary = "Authorization: Bearer sk-SECRETVALUE123456"
		}
	})
	expectReject("vault exact secret", func(d *Document) {
		i := findIdx(d, "f-profile")
		d.Findings[i].Summary = "leaked Sup3rSecret!"
	})
	expectReject("raw script", func(d *Document) {
		i := findIdx(d, "f-profile")
		d.Findings[i].Title = "<script>alert(1)</script>"
	})

	// Rendered tamper cases.
	doc.Profile = domain.ReportProfileBugBounty
	goodRR, err := RenderProfile(doc, "en")
	require.NoError(t, err)
	copyRR := func() RenderedReport {
		b, _ := json.Marshal(goodRR)
		var rr RenderedReport
		require.NoError(t, json.Unmarshal(b, &rr))
		return rr
	}
	{
		rr := copyRR()
		rr.Markdown += "\n## Injected\n\ntext\n"
		require.NotEmpty(t, ValidateProfileRendered(rr, doc, ledger, f.red), "duplicate/reordered heading")
	}
	{
		rr := copyRR()
		rr.Blocks = append(rr.Blocks, Block{Kind: "weird", Text: "x"})
		require.NotEmpty(t, ValidateProfileRendered(rr, doc, ledger, f.red), "unknown BlockKind")
	}
	{
		rr := copyRR()
		rr.Blocks = append(rr.Blocks, Block{Kind: BlockLink, Href: "data:text/html,<script>", LinkText: "x"})
		require.NotEmpty(t, ValidateProfileRendered(rr, doc, ledger, f.red), "BlockLink data href")
	}
	{
		rr := copyRR()
		rr.Blocks = append(rr.Blocks, Block{Kind: BlockLink, Href: "javascript:alert(1)", LinkText: "x"})
		require.NotEmpty(t, ValidateProfileRendered(rr, doc, ledger, f.red), "BlockLink javascript href")
	}
	{
		rr := copyRR()
		rr.Markdown = strings.Replace(rr.Markdown, "Verified", "Sup3rSecret!", 1)
		require.NotEmpty(t, ValidateProfileRendered(rr, doc, ledger, f.red), "vault secret in rendered")
	}
	// Missing "not performed" phrase in persistence/APT section.
	empty := newCanonicalFixture(t, 1)
	emptyDoc, emptyLedger, err := BuildDocument(empty.ctx, empty.deps, BuildDocumentOptions{EngagementID: empty.engID, RunID: empty.runID, Profile: domain.ReportProfileAPTAttack})
	require.NoError(t, err)
	emptyRR, err := RenderProfile(emptyDoc, "en")
	require.NoError(t, err)
	emptyRR.Markdown = strings.ReplaceAll(emptyRR.Markdown, "not performed", "omitted")
	for i := range emptyRR.Sections {
		for j := range emptyRR.Sections[i].Blocks {
			emptyRR.Sections[i].Blocks[j].Text = strings.ReplaceAll(emptyRR.Sections[i].Blocks[j].Text, "not performed", "omitted")
		}
	}
	require.NotEmpty(t, ValidateProfileRendered(emptyRR, emptyDoc, emptyLedger, empty.red))
}

func TestNarrativeRepairMaxTwoThenDeterministicFallback(t *testing.T) {
	f := seedProfileFixture(t)
	doc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileClientRedteam})
	require.NoError(t, err)
	valid := "One verified finding was recorded. Persistence and evasion activity was not performed."
	// Two bad then valid on third attempt.
	calls := 0
	rr, status, err := RenderWithRepair(context.Background(), doc, "en", func(ctx context.Context, req NarrativeRequest) (NarrativeResult, error) {
		calls++
		require.Equal(t, calls, req.Attempt)
		if calls < 3 {
			require.NotNil(t, req)
			return NarrativeResult{Narrative: "See https://evil.example and CVE-2026-9999 exploit"}, nil
		}
		require.NotEmpty(t, req.ValidationErrors)
		return NarrativeResult{Narrative: valid, Summary: "summary"}, nil
	}, 5) // capped at 2 repairs -> 3 total attempts
	require.NoError(t, err)
	require.Equal(t, 3, calls)
	require.True(t, status.Requested)
	require.True(t, status.Included)
	require.False(t, status.Dropped)
	require.Equal(t, 3, status.Attempts)
	require.Equal(t, 2, rr.RepairAttempts)
	require.Contains(t, rr.Markdown, valid)
	require.Contains(t, rr.Markdown, "not performed")

	// Always bad -> deterministic fallback, invalid text never published.
	bad := "Fabricated T9999 critical severity at https://evil.example"
	rr2, st2, err := RenderWithRepair(context.Background(), doc, "en", func(ctx context.Context, req NarrativeRequest) (NarrativeResult, error) {
		return NarrativeResult{Narrative: bad}, nil
	}, 2)
	require.NoError(t, err)
	require.True(t, st2.Requested)
	require.True(t, st2.Dropped)
	require.False(t, st2.Included)
	require.LessOrEqual(t, st2.Attempts, 3)
	require.NotEmpty(t, st2.Reason)
	require.NotContains(t, rr2.Markdown, bad)
	require.NotContains(t, rr2.Markdown, "https://evil.example")
	require.False(t, rr2.NarrativeDropped == false) // dropped flag set
	foundWarning := false
	for _, w := range doc.Warnings {
		if strings.Contains(w, "narrative dropped:") && strings.Contains(w, "deterministic fallback") {
			foundWarning = true
		}
	}
	require.True(t, foundWarning)

	// Narrator error -> dropped narrator_error deterministic fallback.
	rr3, st3, err := RenderWithRepair(context.Background(), doc, "en", func(ctx context.Context, req NarrativeRequest) (NarrativeResult, error) {
		return NarrativeResult{}, errors.New("narrator down")
	}, 2)
	require.NoError(t, err)
	require.True(t, st3.Dropped)
	require.Equal(t, "narrator_error", st3.Reason)
	require.NotEmpty(t, rr3.Markdown)
	require.NotContains(t, rr3.Markdown, "narrator down")

	// Nil narrator -> deterministic only.
	rr4, st4, err := RenderWithRepair(context.Background(), doc, "en", nil, 2)
	require.NoError(t, err)
	require.False(t, st4.Requested)
	require.False(t, st4.Dropped)
	require.NotEmpty(t, rr4.Markdown)

	// Deterministic validation failure is not repairable.
	badDoc, _, err := BuildDocument(f.ctx, f.deps, BuildDocumentOptions{EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileClientRedteam})
	require.NoError(t, err)
	badDoc.Findings[0].Severity = "critical"
	called := false
	_, _, err = RenderWithRepair(context.Background(), badDoc, "en", func(ctx context.Context, req NarrativeRequest) (NarrativeResult, error) {
		called = true
		return NarrativeResult{Narrative: valid}, nil
	}, 2)
	require.ErrorIs(t, err, ErrReportValidationFailed)
	require.False(t, called)
}
