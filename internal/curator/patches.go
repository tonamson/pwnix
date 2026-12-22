package curator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"pwnix/internal/domain"
	"pwnix/internal/research"
	"pwnix/internal/store"
)

// PatchPackImporter ingests one offline patch pack directory. The production
// implementation is *research.PatchPackService; tests may substitute a stub.
type PatchPackImporter interface {
	IngestPack(ctx context.Context, packDir string) (research.PatchPackResult, error)
}

var (
	// ErrPatchRefreshFailed aggregates sanitized per-directory refresh errors.
	ErrPatchRefreshFailed = errors.New("curator: patch refresh failed")
)

// PatchDirResult is the sanitized per-directory refresh outcome.
type PatchDirResult struct {
	Dir      string                      `json:"dir"`
	Imported int                         `json:"imported"`
	Existing int                         `json:"existing"`
	Failed   int                         `json:"failed"`
	CVEs     []string                    `json:"cves"`
	Failures []research.PatchPackFailure `json:"failures,omitempty"`
}

// PatchDirError is one sanitized refresh error (reason code only).
type PatchDirError struct {
	Dir    string `json:"dir,omitempty"`
	Reason string `json:"reason"`
}

// PatchRefreshResult aggregates offline patch pack refresh outcomes.
type PatchRefreshResult struct {
	Imported int              `json:"imported"`
	Existing int              `json:"existing"`
	Failed   int              `json:"failed"`
	CVEs     []string         `json:"cves"`
	Dirs     []PatchDirResult `json:"dirs"`
	Errors   []PatchDirError  `json:"errors,omitempty"`
}

// PatchCurator ingests operator-configured offline patch pack directories into
// kb_patches. PackDirs comes only from config (never from job/API payloads);
// no network fetch is ever performed.
type PatchCurator struct {
	Store    *store.Store
	Importer PatchPackImporter
	PackDirs []string
	Now      func() time.Time
}

func (p *PatchCurator) nowUTC() time.Time {
	if p != nil && p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func sanitizeCuratorDir(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) > 512 {
		out = out[:512]
	}
	return out
}

func normalizePatchCVEs(list []string) []string {
	seen := map[string]struct{}{}
	for _, raw := range list {
		cve := strings.ToUpper(strings.TrimSpace(raw))
		if cve == "" {
			continue
		}
		seen[cve] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for cve := range seen {
		out = append(out, cve)
	}
	sort.Strings(out)
	return out
}

// validatePatchPackDir validates one operator-configured offline pack dir:
// absolute, no traversal segments, exists as a regular directory (not symlink)
// and readable. It returns a sanitized reason code on failure.
func validatePatchPackDir(raw string) (string, string) {
	dir := strings.TrimSpace(raw)
	if dir == "" {
		return "", "empty_dir"
	}
	for _, r := range dir {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return "", "invalid_dir"
		}
	}
	if !filepath.IsAbs(dir) {
		return "", "dir_not_absolute"
	}
	slash := filepath.ToSlash(dir)
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return "", "dir_traversal"
		}
	}
	clean := filepath.Clean(dir)
	info, err := os.Lstat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return "", "dir_not_found"
		}
		return "", "dir_unavailable"
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", "dir_symlink"
	}
	if !info.IsDir() {
		return "", "dir_not_directory"
	}
	f, err := os.Open(clean)
	if err != nil {
		return "", "dir_unreadable"
	}
	_ = f.Close()
	return clean, ""
}

func patchPackIngestFailureReason(err error) string {
	switch {
	case errors.Is(err, research.ErrPatchPackTooLarge):
		return "pack_too_large"
	case errors.Is(err, research.ErrPatchPackInvalid):
		return "invalid_pack"
	default:
		return "ingest_failed"
	}
}

type patchSyncEventPayload struct {
	Dir      string   `json:"dir"`
	Imported int      `json:"imported"`
	Existing int      `json:"existing"`
	Failed   int      `json:"failed"`
	CVEs     []string `json:"cves"`
}

// Refresh ingests every configured offline pack directory. Invalid dirs and
// importer errors are recorded per directory without masking other dirs; all
// errors are returned aggregated with sanitized reason codes. Refresh rebuilds
// kb_patches FTS via store.RebuildPatchFTS and cross-checks FindPatchByCVE for
// imported/existing CVEs. Events carry counts/IDs only.
func (p *PatchCurator) Refresh(ctx context.Context) (PatchRefreshResult, error) {
	res := PatchRefreshResult{CVEs: []string{}, Dirs: []PatchDirResult{}, Errors: []PatchDirError{}}
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil || p.Store == nil {
		return res, fmt.Errorf("%w: store_not_configured", ErrPatchRefreshFailed)
	}
	if len(p.PackDirs) == 0 {
		return res, nil
	}
	if p.Importer == nil {
		for _, raw := range p.PackDirs {
			dir := sanitizeCuratorDir(raw)
			res.Errors = append(res.Errors, PatchDirError{Dir: dir, Reason: "importer_not_configured"})
		}
		return res, fmt.Errorf("%w: importer_not_configured", ErrPatchRefreshFailed)
	}
	now := p.nowUTC()
	cveSet := map[string]struct{}{}
	for _, rawDir := range p.PackDirs {
		dir, reason := validatePatchPackDir(rawDir)
		if reason != "" {
			res.Errors = append(res.Errors, PatchDirError{Dir: sanitizeCuratorDir(rawDir), Reason: reason})
			continue
		}
		result, err := p.Importer.IngestPack(ctx, dir)
		if err != nil {
			res.Errors = append(res.Errors, PatchDirError{Dir: dir, Reason: patchPackIngestFailureReason(err)})
			continue
		}
		cves := normalizePatchCVEs(result.CVEIDs)
		dirRes := PatchDirResult{
			Dir: dir, Imported: result.Imported, Existing: result.Existing,
			Failed: result.Failed, CVEs: cves, Failures: result.Failures,
		}
		res.Dirs = append(res.Dirs, dirRes)
		res.Imported += result.Imported
		res.Existing += result.Existing
		res.Failed += result.Failed
		for _, cve := range cves {
			cveSet[cve] = struct{}{}
			if _, err := p.Store.FindPatchByCVE(ctx, cve); err != nil {
				res.Errors = append(res.Errors, PatchDirError{Dir: dir, Reason: "patch_not_found_for_cve"})
			}
		}
		payloadBytes, err := json.Marshal(patchSyncEventPayload{
			Dir: dir, Imported: result.Imported, Existing: result.Existing,
			Failed: result.Failed, CVEs: cves,
		})
		if err != nil {
			res.Errors = append(res.Errors, PatchDirError{Dir: dir, Reason: "event_encode_failed"})
			continue
		}
		if _, err := p.Store.AppendEvent(ctx, domain.Event{
			Ts:          now,
			Kind:        "research_patch_sync",
			ActorType:   domain.EventActorSystem,
			ActorID:     "curator",
			PayloadJSON: string(payloadBytes),
		}); err != nil {
			res.Errors = append(res.Errors, PatchDirError{Dir: dir, Reason: "event_persist_failed"})
		}
	}
	res.CVEs = make([]string, 0, len(cveSet))
	for cve := range cveSet {
		res.CVEs = append(res.CVEs, cve)
	}
	sort.Strings(res.CVEs)
	if err := p.Store.RebuildPatchFTS(ctx); err != nil {
		res.Errors = append(res.Errors, PatchDirError{Reason: "fts_rebuild_failed"})
	}
	if len(res.Errors) > 0 {
		reasons := make([]string, 0, len(res.Errors))
		seen := map[string]struct{}{}
		for _, e := range res.Errors {
			if _, ok := seen[e.Reason]; ok {
				continue
			}
			seen[e.Reason] = struct{}{}
			reasons = append(reasons, e.Reason)
		}
		return res, fmt.Errorf("%w: %s", ErrPatchRefreshFailed, strings.Join(reasons, ","))
	}
	return res, nil
}
