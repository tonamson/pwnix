package notify

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/domain"
)

// V2 U8 Task 2 notification message rendering.
//
// RenderMessage builds deterministic plain-text Telegram messages (no
// parse_mode/HTML), redacts known secrets and secret-shaped content (including
// emails and bot tokens), caps untrusted fields and truncates the final message
// to Telegram's 4096-byte limit on a valid UTF-8 boundary. Optional links are
// only emitted for validated http(s) BaseURL values with escaped IDs.

// NotifyEvent carries the sanitized facts used to render one notification.
type NotifyEvent struct {
	EventKind      string
	EngagementName string
	Target         string
	Finding        *domain.Finding
	Chain          *domain.FindingChain
	Steps          []domain.FindingChainStep
	MemberTitles   map[string]string
	RunID          string
	BaseURL        string
}

var (
	messageEmailPattern            = regexp.MustCompile(`(?i)[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	messageSecretAssignmentPattern = regexp.MustCompile(`(?i)(api[_-]?key|apikey|access[_-]?key|auth[_-]?key|client[_-]?secret|private[_-]?key|passphrase)\s*[:=]\s*("[^"]{3,}"|[^\s,;]{4,})`)
	messagePrivateKeyPattern       = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

const (
	maxMessageIDFieldBytes   = 128
	maxMessageTitleBytes     = 512
	maxMessageLabelBytes     = 512
	maxMessageTextBytes      = 1024
	maxMessageStepBytes      = 512
	maxMessageMemberBytes    = 512
	maxMessageLinkIDBytes    = 128
	maxMessageEventKindBytes = 64
)

// RenderMessage renders an event with a default redactor (package-level
// convenience). Service.RenderMessage uses the service's shared Redactor.
func RenderMessage(ctx context.Context, evt NotifyEvent) (string, error) {
	return (&Service{}).RenderMessage(ctx, evt)
}

// RenderMessage renders a deterministic plain-text notification message.
func (s *Service) RenderMessage(ctx context.Context, evt NotifyEvent) (string, error) {
	if err := checkNotifyContext(ctx); err != nil {
		return "", err
	}
	if evt.BaseURL == "" && s != nil {
		evt.BaseURL = s.PublicBaseURL
	}
	eventKind := strings.TrimSpace(evt.EventKind)
	if eventKind == "" {
		return "", errors.New("notify: event kind is required")
	}
	if evt.Finding == nil && evt.Chain == nil {
		return "", errors.New("notify: event requires finding or chain")
	}
	switch eventKind {
	case domain.NotificationEventNewFinding, domain.NotificationEventFindingVerified:
		if evt.Finding == nil {
			return "", errors.New("notify: finding event requires finding")
		}
	case domain.NotificationEventChainCreated, domain.NotificationEventChainUpgraded:
		if evt.Chain == nil {
			return "", errors.New("notify: chain event requires chain")
		}
	}

	lines := make([]string, 0, 32)
	lines = append(lines, "Pwnix Notification")
	kind := s.sanitizeField(eventKind, maxMessageEventKindBytes)
	if title := eventKindTitle(eventKind); title != "" {
		lines = append(lines, "Event: "+kind+" ("+title+")")
	} else {
		lines = append(lines, "Event: "+kind)
	}
	if evt.EngagementName != "" {
		lines = append(lines, "Engagement: "+s.sanitizeField(evt.EngagementName, maxMessageLabelBytes))
	}
	if evt.Target != "" {
		lines = append(lines, "Target: "+s.sanitizeField(evt.Target, maxMessageLabelBytes))
	}
	if evt.Finding != nil {
		f := evt.Finding
		lines = append(lines, "")
		lines = append(lines, "Finding: "+s.sanitizeField(f.Title, maxMessageTitleBytes))
		lines = append(lines, "Severity: "+sanitizeSeverityLabel(f.Severity))
		lines = append(lines, "Status: "+s.sanitizeField(string(f.Status), 64))
		if f.VulnClass != "" {
			lines = append(lines, "Class: "+s.sanitizeField(f.VulnClass, maxMessageLabelBytes))
		}
		if f.ID != "" {
			lines = append(lines, "Finding ID: "+s.sanitizeField(f.ID, maxMessageIDFieldBytes))
		}
		if f.Summary != "" {
			lines = append(lines, "Summary: "+s.sanitizeField(f.Summary, maxMessageTextBytes))
		}
		if f.Impact != "" {
			lines = append(lines, "Impact: "+s.sanitizeField(f.Impact, maxMessageTextBytes))
		}
		if f.Remediation != "" {
			lines = append(lines, "Remediation: "+s.sanitizeField(f.Remediation, maxMessageTextBytes))
		}
	}
	if evt.Chain != nil {
		c := evt.Chain
		lines = append(lines, "")
		lines = append(lines, "Chain: "+s.sanitizeField(c.Title, maxMessageTitleBytes))
		lines = append(lines, "Chain Severity: "+sanitizeSeverityLabel(c.ChainSeverity))
		lines = append(lines, "Chain Status: "+s.sanitizeField(string(c.Status), 64))
		if c.ProposedSeverity != "" && c.ProposedSeverity != c.ChainSeverity {
			lines = append(lines, "Proposed Severity (advisory): "+sanitizeSeverityLabel(c.ProposedSeverity))
		}
		if c.ID != "" {
			lines = append(lines, "Chain ID: "+s.sanitizeField(c.ID, maxMessageIDFieldBytes))
		}
		if c.Summary != "" {
			lines = append(lines, "Chain Summary: "+s.sanitizeField(c.Summary, maxMessageTextBytes))
		}
		if c.Impact != "" {
			lines = append(lines, "Chain Impact: "+s.sanitizeField(c.Impact, maxMessageTextBytes))
		}
		if c.Remediation != "" {
			lines = append(lines, "Chain Remediation: "+s.sanitizeField(c.Remediation, maxMessageTextBytes))
		}

		steps := append([]domain.FindingChainStep(nil), evt.Steps...)
		sort.SliceStable(steps, func(i, j int) bool {
			if steps[i].Seq != steps[j].Seq {
				return steps[i].Seq < steps[j].Seq
			}
			if steps[i].ID != steps[j].ID {
				return steps[i].ID < steps[j].ID
			}
			return steps[i].FindingID < steps[j].FindingID
		})
		if len(steps) > 0 {
			lines = append(lines, "Steps:")
			for _, step := range steps {
				memberID := s.sanitizeField(step.FindingID, maxMessageIDFieldBytes)
				parts := make([]string, 0, 3)
				if title := strings.TrimSpace(evt.MemberTitles[step.FindingID]); title != "" {
					parts = append(parts, s.sanitizeField(title, maxMessageStepBytes))
				}
				if step.StepRole != "" {
					parts = append(parts, "role="+s.sanitizeField(step.StepRole, 128))
				}
				if step.Description != "" {
					parts = append(parts, s.sanitizeField(step.Description, maxMessageStepBytes))
				}
				line := fmt.Sprintf("%d) [%s]", step.Seq, memberID)
				if len(parts) > 0 {
					line += " " + strings.Join(parts, " | ")
				}
				lines = append(lines, line)
			}
		}

		memberSet := make(map[string]struct{}, len(evt.MemberTitles)+len(steps))
		for id := range evt.MemberTitles {
			if strings.TrimSpace(id) != "" {
				memberSet[id] = struct{}{}
			}
		}
		for _, step := range steps {
			if strings.TrimSpace(step.FindingID) != "" {
				memberSet[step.FindingID] = struct{}{}
			}
		}
		if len(memberSet) > 0 {
			ids := make([]string, 0, len(memberSet))
			for id := range memberSet {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			lines = append(lines, "Members:")
			for _, id := range ids {
				safeID := s.sanitizeField(id, maxMessageIDFieldBytes)
				line := "- [" + safeID + "]"
				if title := strings.TrimSpace(evt.MemberTitles[id]); title != "" {
					line += " " + s.sanitizeField(title, maxMessageMemberBytes)
				}
				lines = append(lines, line)
			}
		}
	}
	if evt.RunID != "" {
		lines = append(lines, "Run ID: "+s.sanitizeField(evt.RunID, maxMessageIDFieldBytes))
	}
	lines = append(lines, buildEventLinkLines(evt)...)

	message := strings.Join(lines, "\n")
	message = strings.ToValidUTF8(message, "\uFFFD")
	return truncateUTF8Bytes(message, MaxTelegramMessageBytes), nil
}

func eventKindTitle(kind string) string {
	switch kind {
	case domain.NotificationEventNewFinding:
		return "New Finding"
	case domain.NotificationEventFindingVerified:
		return "Finding Verified"
	case domain.NotificationEventChainCreated:
		return "Chain Created"
	case domain.NotificationEventChainUpgraded:
		return "Chain Upgraded"
	case EventM12CampaignStarted:
		return "Autonomous Campaign Started"
	case EventM12CampaignCompleted:
		return "Autonomous Campaign Completed"
	case EventM12CampaignStopped:
		return "Autonomous Campaign Stopped"
	case EventM12CampaignFailed:
		return "Autonomous Campaign Failed"
	case EventM12CrashVerified:
		return "Vulnerability Crash Verified"
	case EventM12ReviewRequired:
		return "Operator Review Required"
	default:
		return ""
	}
}

func sanitizeSeverityLabel(sev domain.Severity) string {
	if !sev.Valid() {
		return "unknown"
	}
	return string(sev)
}

func (s *Service) sanitizeField(raw string, maxBytes int) string {
	if raw == "" {
		return ""
	}
	raw = strings.ToValidUTF8(raw, "\uFFFD")
	out := s.redactor().RedactString(raw)
	out = messagePrivateKeyPattern.ReplaceAllString(out, telegramRedactionMarker)
	out = messageSecretAssignmentPattern.ReplaceAllString(out, telegramRedactionMarker)
	out = messageEmailPattern.ReplaceAllString(out, telegramRedactionMarker)
	out = RedactToken(out, "")
	out = collapseMessageWhitespace(out)
	out = html.EscapeString(out)
	if maxBytes > 0 {
		out = truncateUTF8Bytes(out, maxBytes)
	}
	return out
}

func collapseMessageWhitespace(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	pendingSpace := false
	wrote := false
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			if wrote {
				pendingSpace = true
			}
			continue
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
		wrote = true
	}
	return b.String()
}

func truncateUTF8Bytes(v string, maxBytes int) string {
	if maxBytes <= 0 || len(v) <= maxBytes {
		return v
	}
	b := []byte(v[:maxBytes])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

func sanitizeErrorMessage(raw string, maxBytes int) string {
	if raw == "" {
		return ""
	}
	raw = strings.ToValidUTF8(raw, "\uFFFD")
	var b strings.Builder
	b.Grow(len(raw))
	pendingSpace := false
	wrote := false
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if wrote {
				pendingSpace = true
			}
			continue
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
		wrote = true
	}
	out := b.String()
	if maxBytes > 0 {
		out = truncateUTF8Bytes(out, maxBytes)
	}
	return out
}

func buildEventLinkLines(evt NotifyEvent) []string {
	base, ok := validateMessageBaseURL(evt.BaseURL)
	if !ok {
		return nil
	}
	lines := make([]string, 0, 3)
	appendLink := func(label, prefix, id string) {
		safeID, ok := safeMessageLinkID(id)
		if !ok {
			return
		}
		u := *base
		u.Path = strings.TrimRight(base.Path, "/") + prefix + url.PathEscape(safeID)
		u.RawPath = ""
		lines = append(lines, label+": "+u.String())
	}
	if evt.RunID != "" {
		appendLink("Link", "/runs/", evt.RunID)
	}
	if evt.Finding != nil {
		appendLink("Finding Link", "/findings/", evt.Finding.ID)
	}
	if evt.Chain != nil {
		appendLink("Chain Link", "/chains/", evt.Chain.ID)
	}
	return lines
}

func validateMessageBaseURL(raw string) (*url.URL, bool) {
	if strings.TrimSpace(raw) == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n") {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme == "" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || u.Opaque != "" {
		return nil, false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, false
	}
	if strings.Contains(u.Path, "..") || strings.ContainsAny(u.Path, "\\\r\n\t") {
		return nil, false
	}
	clean := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return clean, true
}

func safeMessageLinkID(id string) (string, bool) {
	if id == "" || len(id) > maxMessageLinkIDBytes || strings.TrimSpace(id) != id ||
		!utf8.ValidString(id) || hasNotifyControlRune(id) || id == "." || id == ".." {
		return "", false
	}
	if strings.ContainsAny(id, "/\\?#% \t\r\n") {
		return "", false
	}
	return id, true
}
