package report

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Evidence bundle integration for report ZIP exports (Priority 1, ATEC).
//
// Authorized target evidence (SecretClassTargetEvidence) is included raw in
// the ZIP evidence/ folder only when an active scoped report or export
// exemption matches the capture artifact and plaintext hash. Lab seeds remain
// masked unless promoted (promoted captures have class target_evidence with
// origin_class lab_seed). Operator-class rows are never included. Exact known
// operator secrets are rejected fail-closed; target proof values are not
// pattern-scrubbed so authorized raw evidence survives export.

type evidenceBundleItem struct {
	capture domain.EvidenceCapture
	role    string
	purpose evidence.Purpose
	data    []byte
}

type evidenceBundleResult struct {
	items   []evidenceBundleItem
	skipped []ExportSkipped
}

func evidenceExportRedactor(deps Deps) *vault.Redactor {
	if deps.Redactor != nil {
		return deps.Redactor
	}
	if deps.Evidence != nil {
		return deps.Evidence.Redactor
	}
	return nil
}

func collectEvidenceBundle(ctx context.Context, deps Deps, engagementID, runID string, limits exportLimits, remaining int64) (evidenceBundleResult, error) {
	var result evidenceBundleResult
	if deps.Evidence == nil || deps.Store == nil || strings.TrimSpace(engagementID) == "" {
		return result, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	captures, err := deps.Store.ListEvidenceCaptures(ctx, engagementID)
	if err != nil {
		return result, err
	}
	var runFindingIDs map[string]bool
	if strings.TrimSpace(runID) != "" {
		findings, err := deps.Store.ListFindingsByRun(ctx, runID)
		if err != nil {
			return result, err
		}
		runFindingIDs = make(map[string]bool, len(findings))
		for _, f := range findings {
			runFindingIDs[f.ID] = true
		}
	}
	sort.SliceStable(captures, func(i, j int) bool { return captures[i].ID < captures[j].ID })
	skip := func(id, reason string) {
		result.skipped = append(result.skipped, ExportSkipped{ArtifactID: id, Reason: reason})
	}
	red := evidenceExportRedactor(deps)
	now := deps.now()
	if remaining < 0 {
		remaining = 0
	}
	for _, cap := range captures {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if runFindingIDs != nil {
			if cap.RunID != runID && !(cap.FindingID != "" && runFindingIDs[cap.FindingID]) {
				continue
			}
		}
		switch cap.Class {
		case domain.SecretClassOperator:
			skip(cap.ID, ExportSkipOperatorClass)
			continue
		case domain.SecretClassLabSeed:
			skip(cap.ID, ExportSkipLabSeedMasked)
			continue
		case domain.SecretClassTargetEvidence:
		default:
			skip(cap.ID, ExportSkipOperatorClass)
			continue
		}
		if !cap.RawReadable || !cap.PurgedAt.IsZero() || cap.Custody == domain.CustodyPurged {
			skip(cap.ID, ExportSkipCaptureUnavailable)
			continue
		}
		purpose := evidence.Purpose("")
		if _, exErr := deps.Store.GetActiveEvidenceExemption(ctx, cap.ID, domain.EvidenceScopeExport, cap.PlaintextSHA256, now); exErr == nil {
			purpose = evidence.PurposeExport
		} else if errors.Is(exErr, store.ErrNotFound) {
			if _, rErr := deps.Store.GetActiveEvidenceExemption(ctx, cap.ID, domain.EvidenceScopeReport, cap.PlaintextSHA256, now); rErr == nil {
				purpose = evidence.PurposeReport
			} else if !errors.Is(rErr, store.ErrNotFound) {
				return result, rErr
			}
		} else {
			return result, exErr
		}
		if purpose == "" {
			skip(cap.ID, ExportSkipScopeRequired)
			continue
		}
		if red == nil {
			return result, ErrRedactorRequired
		}
		raw, openErr := deps.Evidence.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "report_export"}, purpose)
		if openErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return result, ctxErr
			}
			switch {
			case errors.Is(openErr, evidence.ErrEvidenceHashMismatch):
				skip(cap.ID, ExportSkipIntegrityMismatch)
			case errors.Is(openErr, evidence.ErrEvidenceScopeRequired):
				skip(cap.ID, ExportSkipScopeRequired)
			case errors.Is(openErr, evidence.ErrEvidencePurged):
				skip(cap.ID, ExportSkipCaptureUnavailable)
			default:
				skip(cap.ID, ExportSkipUnreadable)
			}
			continue
		}
		sum := sha256.Sum256(raw)
		shaHex := hex.EncodeToString(sum[:])
		if "sha256:"+shaHex != cap.PlaintextSHA256 || int64(len(raw)) != cap.SizeBytes {
			skip(cap.ID, ExportSkipIntegrityMismatch)
			continue
		}
		if red.ContainsExactSecret(string(raw)) {
			return result, ErrRedactionLeak
		}
		if int64(len(raw)) > limits.maxArtifactBytes {
			skip(cap.ID, ExportSkipTooLarge)
			continue
		}
		if int64(len(raw)) > remaining {
			skip(cap.ID, ExportSkipTotalCapReached)
			continue
		}
		remaining -= int64(len(raw))
		role := evidence.TrafficRoleForCapture(cap)
		if role == "" {
			role = sanitizeExportNamePart(cap.SourceRef)
		}
		if role == "" {
			role = "capture"
		}
		result.items = append(result.items, evidenceBundleItem{
			capture: cap, role: role, purpose: purpose, data: raw,
		})
	}
	return result, nil
}

func evidenceExportMaskedPreview(cap domain.EvidenceCapture, red *vault.Redactor) string {
	preview := strings.TrimSpace(cap.MaskedPreview)
	if preview == "" {
		preview = "[MASKED:" + string(cap.Kind) + "]"
	}
	if red != nil {
		preview = red.RedactString(preview)
	}
	return sanitizeInline(preview, 256)
}

func (b evidenceBundleResult) appendToManifest(
	manifest *ExportManifest,
	entries map[string]exportEntry,
	usedPaths map[string]bool,
	addContent func(path, kind, trust, provenance string, data []byte, targetEvidence bool),
	redactor *vault.Redactor,
) {
	for _, item := range b.items {
		cap := item.capture
		base := buildExportBaseName(ExportKindEvidence, cap.ID, item.role)
		path := uniqueExportPath("evidence/", base, usedPaths)
		provenance := "evidence_capture:" + cap.ID
		addContent(path, ExportKindEvidenceFile, "derived", provenance, item.data, true)
		manifest.Evidence = append(manifest.Evidence, ExportEvidenceRef{
			CaptureID:     cap.ID,
			FindingID:     cap.FindingID,
			ArtifactID:    cap.ArtifactID,
			Role:          item.role,
			Class:         string(cap.Class),
			Kind:          string(cap.Kind),
			Path:          path,
			SHA256:        strings.TrimPrefix(cap.PlaintextSHA256, "sha256:"),
			SizeBytes:     cap.SizeBytes,
			MaskedPreview: evidenceExportMaskedPreview(cap, redactor),
			Purpose:       string(item.purpose),
		})
		entries[path] = exportEntry{name: path, data: append([]byte(nil), item.data...), targetEvidence: true}
	}
	manifest.Skipped = append(manifest.Skipped, b.skipped...)
}
