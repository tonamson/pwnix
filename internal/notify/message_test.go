package notify

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/vault"
)

func TestRenderMessageChainAndFindingSanitized(t *testing.T) {
	ctx := context.Background()
	redactor := vault.NewRedactor()
	redactor.AddSecret("exact-secret-xyz")
	svc := &Service{
		Redactor: redactor,
		Now:      func() time.Time { return time.Date(2026, 12, 22, 18, 0, 0, 0, time.UTC) },
	}
	const token = "123:ABCxyz"

	finding := &domain.Finding{
		ID: "f-1", EngagementID: "eng-1", RunID: "run-1",
		Title:       "SQLi <script>alert(1)</script> alice@example.com password=hunter2 bot" + token,
		Severity:    domain.SeverityCritical,
		Status:      domain.FindingStatusVerified,
		VulnClass:   "sqli",
		Summary:     "leaked token=supersecret exact-secret-xyz bob@corp.example bare 123:456 and " + token,
		Impact:      "Impact: AKIAABCDEFGHIJKLMNOP with carol@example.com and password=demo123",
		Remediation: "Rotate password=hunter2 for dave@example.com <b>now</b>",
	}
	evt := NotifyEvent{
		EventKind:      domain.NotificationEventNewFinding,
		EngagementName: "Acme Corp <prod>",
		Target:         "app.example.test",
		Finding:        finding,
		RunID:          "run-1",
		BaseURL:        "https://pwnix.example/base/",
	}
	msg, err := svc.RenderMessage(ctx, evt)
	require.NoError(t, err)
	require.True(t, utf8.ValidString(msg))
	require.LessOrEqual(t, len(msg), 4096)
	require.LessOrEqual(t, utf8.RuneCountInString(msg), 4096)

	// Deterministic rendering for the same event.
	msg2, err := svc.RenderMessage(ctx, evt)
	require.NoError(t, err)
	require.Equal(t, msg, msg2)

	// Required sections and labels.
	require.Contains(t, msg, "Engagement: Acme Corp")
	require.Contains(t, msg, "Target: app.example.test")
	require.Contains(t, msg, "Severity: critical")
	require.Contains(t, msg, "Status: verified")
	require.Contains(t, msg, "Finding: SQLi")
	require.Contains(t, msg, "Run ID: run-1")
	require.Contains(t, msg, "Link: https://pwnix.example/base/runs/run-1")
	require.Contains(t, msg, "Finding Link: https://pwnix.example/base/findings/f-1")

	// Untrusted secret/email/HTML/token content is redacted/neutralized.
	for _, forbidden := range []string{
		"alice@example.com", "bob@corp.example", "carol@example.com", "dave@example.com",
		"hunter2", "supersecret", "exact-secret-xyz", "demo123", "123:456",
		"AKIAABCDEFGHIJKLMNOP", token, "ABCxyz", "bot123:ABCxyz",
		"<script>", "</script>", "<b>now</b>",
	} {
		require.NotContains(t, msg, forbidden, "message leaked %q", forbidden)
	}
	require.Contains(t, msg, "[REDACTED]")
	require.NotContains(t, strings.ToLower(msg), "parse_mode")

	// Chain rendering lists chain severity/status, steps in seq order, and
	// member finding IDs/titles, while sanitizing untrusted values.
	chain := &domain.FindingChain{
		ID: "chain-1", EngagementID: "eng-1", RunID: "run-1",
		Title:         "Chain alice@example.com token=chaintoken bot" + token,
		Status:        domain.FindingChainStatusCandidate,
		ChainSeverity: domain.SeverityHigh,
		Summary:       "Chain summary secret=chainsecret",
		Impact:        "Chain impact bob@core.example <i>bad</i>",
		Remediation:   "Chain remediation",
	}
	steps := []domain.FindingChainStep{
		{
			ID: "s-2", ChainID: "chain-1", Seq: 2, FindingID: "f-2",
			StepRole: "impact", Description: "IMPACT_STEP_MARKER carol@example.com password=stepsecret",
		},
		{
			ID: "s-1", ChainID: "chain-1", Seq: 1, FindingID: "f-1",
			StepRole: "prerequisite", Description: "PREREQ_STEP_MARKER token=leak <u>x</u>",
		},
	}
	chainEvt := NotifyEvent{
		EventKind:      domain.NotificationEventChainUpgraded,
		EngagementName: "Acme Corp",
		Target:         "app.example.test",
		Chain:          chain,
		Steps:          steps,
		MemberTitles: map[string]string{
			"f-1": "Open redirect dave@example.com token=membertoken",
			"f-2": "Session theft",
		},
		RunID:   "run-1",
		BaseURL: "https://pwnix.example/base",
	}
	chainMsg, err := svc.RenderMessage(ctx, chainEvt)
	require.NoError(t, err)
	require.True(t, utf8.ValidString(chainMsg))
	require.LessOrEqual(t, len(chainMsg), 4096)
	require.Contains(t, chainMsg, "Chain Severity: high")
	require.Contains(t, chainMsg, "Chain Status: candidate")
	require.Contains(t, chainMsg, "Chain ID: chain-1")
	require.Contains(t, chainMsg, "Chain Link: https://pwnix.example/base/chains/chain-1")
	require.Contains(t, chainMsg, "f-1")
	require.Contains(t, chainMsg, "f-2")
	require.Contains(t, chainMsg, "Session theft")
	require.Contains(t, chainMsg, "PREREQ_STEP_MARKER")
	require.Contains(t, chainMsg, "IMPACT_STEP_MARKER")
	require.Less(t, strings.Index(chainMsg, "PREREQ_STEP_MARKER"), strings.Index(chainMsg, "IMPACT_STEP_MARKER"),
		"steps must render in ascending seq order regardless of input order")
	require.Less(t, strings.Index(chainMsg, "f-1"), strings.Index(chainMsg, "f-2"),
		"member/step ordering must be deterministic")
	for _, forbidden := range []string{
		"alice@example.com", "dave@example.com", "carol@example.com", "bob@core.example",
		"chaintoken", "chainsecret", "stepsecret", "membertoken", token, "ABCxyz",
		"<i>bad</i>", "<u>x</u>",
	} {
		require.NotContains(t, chainMsg, forbidden, "chain message leaked %q", forbidden)
	}
	require.Contains(t, chainMsg, "[REDACTED]")
	chainMsg2, err := svc.RenderMessage(ctx, chainEvt)
	require.NoError(t, err)
	require.Equal(t, chainMsg, chainMsg2)

	// Long multi-byte content is truncated to <=4096 bytes without splitting a
	// UTF-8 rune and stays deterministic.
	longFinding := *finding
	longFinding.ID = "f-long"
	longFinding.Title = strings.Repeat("é", 2000) + " alice@example.com"
	longFinding.Summary = strings.Repeat("s", 4000) + " password=longsecret"
	longFinding.Impact = strings.Repeat("🚀", 3000) + " token=supersecret"
	longFinding.Remediation = strings.Repeat("r", 4000)
	longChain := *chain
	longChain.ID = "chain-long"
	longChain.Title = strings.Repeat("界", 2000) + " bob@example.com"
	longChain.Summary = strings.Repeat("c", 4000)
	longChain.Impact = strings.Repeat("i", 4000) + " secret=chainsecretlong"
	longChain.Remediation = strings.Repeat("m", 4000)
	longEvent := NotifyEvent{
		EventKind:      domain.NotificationEventChainUpgraded,
		EngagementName: "Acme",
		Target:         "target",
		Finding:        &longFinding,
		Chain:          &longChain,
		Steps:          steps,
		MemberTitles:   chainEvt.MemberTitles,
		RunID:          "run-long",
		BaseURL:        "https://pwnix.example",
	}
	longMsg, err := svc.RenderMessage(ctx, longEvent)
	require.NoError(t, err)
	require.True(t, utf8.ValidString(longMsg))
	require.LessOrEqual(t, len(longMsg), 4096)
	require.LessOrEqual(t, utf8.RuneCountInString(longMsg), 4096)
	require.Greater(t, len(longMsg), 4000, "combined oversized event should exercise final truncation")
	require.NotContains(t, longMsg, "alice@example.com")
	require.NotContains(t, longMsg, "bob@example.com")
	require.NotContains(t, longMsg, "supersecret")
	require.NotContains(t, longMsg, "longsecret")
	require.NotContains(t, longMsg, "chainsecretlong")
	require.NotContains(t, longMsg, token)
	longMsg2, err := svc.RenderMessage(ctx, longEvent)
	require.NoError(t, err)
	require.Equal(t, longMsg, longMsg2)

	// Unsafe BaseURL values are ignored (no javascript/userinfo/header
	// injection) while rendering still succeeds.
	for _, base := range []string{
		"javascript:alert(1)",
		"https://user:pass@evil.example",
		"https://pwnix.example\nInjected: yes",
		"data:text/plain,hello",
		"//evil.example",
	} {
		out, err := svc.RenderMessage(ctx, NotifyEvent{
			EventKind: domain.NotificationEventNewFinding,
			Finding:   finding,
			RunID:     "run-1",
			BaseURL:   base,
		})
		require.NoError(t, err, base)
		require.NotContains(t, out, "javascript:", base)
		require.NotContains(t, out, "evil.example", base)
		require.NotContains(t, out, "Injected:", base)
		require.NotContains(t, out, "user:pass", base)
		require.NotContains(t, out, "\nInjected", base)
	}

	// Invalid events fail closed.
	_, err = svc.RenderMessage(ctx, NotifyEvent{EventKind: "", Finding: finding})
	require.Error(t, err)
	_, err = svc.RenderMessage(ctx, NotifyEvent{EventKind: domain.NotificationEventNewFinding})
	require.Error(t, err)
	_, err = svc.RenderMessage(ctx, NotifyEvent{EventKind: domain.NotificationEventChainCreated})
	require.Error(t, err)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = svc.RenderMessage(canceled, evt)
	require.Error(t, err)

	// Package-level convenience uses a default redactor.
	pkgMsg, err := RenderMessage(ctx, evt)
	require.NoError(t, err)
	require.NotContains(t, pkgMsg, "alice@example.com")
	require.NotContains(t, pkgMsg, "hunter2")
	require.LessOrEqual(t, len(pkgMsg), 4096)
}

func TestRenderMessageTruncatesByRuneBoundary(t *testing.T) {
	svc := &Service{Redactor: vault.NewRedactor()}
	finding := &domain.Finding{
		ID: "f-utf8", Title: strings.Repeat("界", 1000), Severity: domain.SeverityLow,
		Status: domain.FindingStatusCandidate, Impact: strings.Repeat("🎯", 2000),
	}
	msg, err := svc.RenderMessage(context.Background(), NotifyEvent{
		EventKind: domain.NotificationEventNewFinding, Finding: finding,
	})
	require.NoError(t, err)
	require.LessOrEqual(t, len(msg), 4096)
	require.True(t, utf8.ValidString(msg))
}
