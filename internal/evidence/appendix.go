package evidence

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// maxAppendixBytes bounds the rendered report evidence appendix.
	maxAppendixBytes    = int64(8) << 20
	maxAppendixItems    = 1024
	appendixReaderActor = "report_appendix"
)

// AppendixSource builds the report evidence appendix with raw target proof,
// hashes, custody and provenance. Target proof values remain readable while
// operator secrets in metadata/report text are redacted by the base redactor.
type AppendixSource struct {
	Reader *Store
	Exempt Exemptor
	Base   *vault.Redactor
}

func (a *AppendixSource) ready() error {
	if a == nil || a.Reader == nil || a.Reader.Records == nil || a.Reader.Sealer == nil ||
		strings.TrimSpace(a.Reader.Dir) == "" {
		return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "evidence appendix source is not configured")
	}
	if a.Exempt == nil {
		return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "evidence exemptor is not configured")
	}
	if a.Base == nil {
		return platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "base redactor is not configured")
	}
	return nil
}

// Build renders the evidence appendix for ids bound to engagementID. Missing
// ids, ids outside the engagement and unavailable redaction fail closed.
func (a *AppendixSource) Build(ctx context.Context, engagementID string, ids []string) (string, error) {
	if err := a.ready(); err != nil {
		return "", err
	}
	if err := validateScopeID("engagement_id", engagementID); err != nil {
		return "", err
	}
	if len(ids) == 0 {
		return "", platform.Errorf(platform.CodeTargetEvidenceMissing, "evidence appendix requires at least one evidence id")
	}
	if len(ids) > maxAppendixItems {
		return "", platform.Errorf(platform.CodeTargetEvidenceTooLarge, "evidence appendix exceeds %d items", maxAppendixItems)
	}
	uniqueIDs := make([]string, 0, len(ids))
	seen := map[string]struct{}{}
	for _, id := range ids {
		if strings.TrimSpace(id) == "" {
			return "", platform.Errorf(platform.CodeTargetEvidenceMissing, "evidence appendix id is required")
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		uniqueIDs = append(uniqueIDs, id)
	}

	header := a.Base.RedactString(fmt.Sprintf("# Authorized Target Evidence Appendix\n\nEngagement: %s\n", engagementID))
	var out strings.Builder
	out.WriteString(header)
	if int64(out.Len()) > maxAppendixBytes {
		return "", platform.Errorf(platform.CodeTargetEvidenceTooLarge, "evidence appendix exceeds size limit")
	}

	for _, id := range uniqueIDs {
		ev, err := a.Reader.Records.GetTargetEvidence(ctx, id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return "", platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence %q was not found", id)
			}
			return "", err
		}
		if ev.EngagementID != engagementID {
			return "", platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "target evidence %q is outside engagement %q", id, engagementID)
		}
		if ev.SecretClass == domain.SecretClassOperator {
			return "", platform.Errorf(platform.CodeOperatorSecretDetected, "operator secrets are not reportable evidence")
		}
		if ev.SecretClass != domain.SecretClassTargetEvidence && ev.SecretClass != domain.SecretClassLabSeed {
			return "", platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "unsupported evidence secret class %q", ev.SecretClass)
		}

		meta := formatEvidenceMetadata(*ev)
		safeMeta := a.Base.RedactString(meta)

		var rawText string
		switch {
		case ev.SecretClass == domain.SecretClassLabSeed:
			rawText = "[MASKED: lab_seed evidence is not reportable raw]"
		case ev.Custody == domain.CustodyPurged || strings.TrimSpace(ev.StorageRef) == "" || strings.TrimSpace(ev.KeyVersion) == "":
			rawText = "[PURGED: raw ciphertext removed; SHA-256 retained]"
		default:
			if ev.SizeBytes < 0 || ev.SizeBytes > maxAppendixBytes {
				return "", platform.Errorf(platform.CodeTargetEvidenceTooLarge, "target evidence %q exceeds appendix size limit", id)
			}
			if int64(len(safeMeta))+ev.SizeBytes+128 > maxAppendixBytes {
				return "", platform.Errorf(platform.CodeTargetEvidenceTooLarge, "evidence appendix exceeds size limit")
			}
			rc, _, err := a.Reader.OpenRaw(ctx, id, appendixReaderActor)
			if err != nil {
				return "", err
			}
			raw, readErr := io.ReadAll(io.LimitReader(rc, maxAppendixBytes+1))
			closeErr := rc.Close()
			if readErr != nil {
				return "", fmt.Errorf("evidence appendix: read raw target evidence: %w", readErr)
			}
			if closeErr != nil {
				return "", fmt.Errorf("evidence appendix: close raw target evidence: %w", closeErr)
			}
			if int64(len(raw)) != ev.SizeBytes {
				return "", platform.Errorf(platform.CodeTargetEvidenceMissing, "target evidence %q raw size mismatch", id)
			}
			if int64(len(raw)) > maxAppendixBytes {
				return "", platform.Errorf(platform.CodeTargetEvidenceTooLarge, "target evidence %q exceeds appendix size limit", id)
			}
			if a.containsOperatorSecret(raw) {
				return "", platform.Errorf(platform.CodeOperatorSecretDetected, "target evidence %q contains a known operator secret", id)
			}
			if !a.Exempt.Has(engagementID, ev.ID) {
				if err := a.Exempt.AddScoped(engagementID, ev.ID, raw); err != nil {
					return "", err
				}
			}
			if utf8.Valid(raw) && !bytes.ContainsRune(raw, 0) {
				rawText = string(raw)
			} else {
				rawText = fmt.Sprintf("[binary target proof omitted from text appendix: %d bytes; plaintext_sha256=%s]", len(raw), ev.PlaintextSHA256)
			}
		}

		var block strings.Builder
		fmt.Fprintf(&block, "\n## Evidence %s\n%s\nRaw proof:\n%s\n", ev.ID, safeMeta, rawText)
		if int64(out.Len()+block.Len()) > maxAppendixBytes {
			return "", platform.Errorf(platform.CodeTargetEvidenceTooLarge, "evidence appendix exceeds size limit")
		}
		out.WriteString(block.String())
	}

	// Final scoped pass preserves the exact target proof values registered
	// above while redacting operator sentinels anywhere in the appendix text.
	rendered := a.Exempt.RedactExcept(engagementID, out.String())
	if int64(len(rendered)) > maxAppendixBytes {
		return "", platform.Errorf(platform.CodeTargetEvidenceTooLarge, "evidence appendix exceeds size limit")
	}
	return rendered, nil
}

func (a *AppendixSource) containsOperatorSecret(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	if a.Base != nil && a.Base.ContainsExactSecret(string(raw)) {
		return true
	}
	if a.Reader != nil && a.Reader.containsOperatorSecret(raw) {
		return true
	}
	if se, ok := a.Exempt.(*ScopedExemptor); ok && se != nil && se.base != nil &&
		se.base.ContainsExactSecret(string(raw)) {
		return true
	}
	return false
}

func formatEvidenceMetadata(ev domain.TargetEvidence) string {
	var b strings.Builder
	formatTimeField := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339Nano)
	}
	fmt.Fprintf(&b, "- Secret class: %s\n", ev.SecretClass)
	fmt.Fprintf(&b, "- Kind: %s\n", ev.Kind)
	fmt.Fprintf(&b, "- Encoding: %s\n", ev.Encoding)
	fmt.Fprintf(&b, "- Custody: %s\n", ev.Custody)
	fmt.Fprintf(&b, "- Capture source: %s\n", ev.CaptureSource)
	fmt.Fprintf(&b, "- Run ID: %s\n", ev.RunID)
	fmt.Fprintf(&b, "- Node ID: %s\n", ev.NodeID)
	fmt.Fprintf(&b, "- Finding ID: %s\n", ev.FindingID)
	fmt.Fprintf(&b, "- Artifact ID: %s\n", ev.ArtifactID)
	fmt.Fprintf(&b, "- Size bytes: %d\n", ev.SizeBytes)
	fmt.Fprintf(&b, "- Plaintext SHA-256: %s\n", ev.PlaintextSHA256)
	fmt.Fprintf(&b, "- Ciphertext SHA-256: %s\n", ev.CiphertextSHA256)
	fmt.Fprintf(&b, "- Key version: %s\n", ev.KeyVersion)
	fmt.Fprintf(&b, "- Exempt: %t\n", ev.Exempt)
	fmt.Fprintf(&b, "- Captured at: %s\n", formatTimeField(ev.CreatedAt))
	fmt.Fprintf(&b, "- Updated at: %s\n", formatTimeField(ev.UpdatedAt))
	fmt.Fprintf(&b, "- Retention until: %s\n", formatTimeField(ev.RetentionUntil))
	return strings.TrimRight(b.String(), "\n")
}
