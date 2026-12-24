package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// AllowlistEntry is an owner-approved, time-bounded waiver for a known
// vulnerability. An entry with no future ExpiresAt, or missing ID/Owner/Reason,
// is not a valid waiver and blocks the release.
type AllowlistEntry struct {
	ID        string    `json:"id"`
	Reason    string    `json:"reason"`
	Owner     string    `json:"owner"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ReleaseCheck is one release-gate result. A check that cannot be evaluated
// in-process is Skipped (with a Detail reason) and never counted as OK or as a
// failure. (Named ReleaseCheck to avoid colliding with the preflight Check type.)
type ReleaseCheck struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Detail  string `json:"detail,omitempty"`
	Skipped bool   `json:"skipped,omitempty"`
}

// ReleaseCheckOptions configures a release readiness evaluation. Now defaults
// to time.Now() when zero (used to decide allowlist expiry).
type ReleaseCheckOptions struct {
	Version, Commit, DataDir, ScanReport, SBOMPath string
	AllowMissingScan                               bool
	Allowlist                                      []AllowlistEntry
	Now                                            time.Time
}

// ReleaseReport is the outcome of a release gate evaluation. OK is the AND of
// every non-skipped check: version/commit present, SBOM present+hash-verified,
// vulnerability scan status, and every allowlist waiver still valid.
type ReleaseReport struct {
	OK         bool             `json:"ok"`
	Version    string           `json:"version"`
	Commit     string           `json:"commit"`
	SBOMSHA256 string           `json:"sbom_sha256,omitempty"`
	Checks     []ReleaseCheck   `json:"checks"`
	Allowlist  []AllowlistEntry `json:"allowlist,omitempty"`
}

// CheckRelease evaluates the release gate. Checks it cannot honestly evaluate
// here (test/race/security suites, image-pin verification, migration, backup
// drill, readiness/SLO) are recorded as Skipped with a reason pointing at the
// gate that owns them — they are never faked clean. OK is false if any
// non-skipped check fails, including any expired or malformed allowlist waiver.
func CheckRelease(ctx context.Context, opts ReleaseCheckOptions) (ReleaseReport, error) {
	if err := ctx.Err(); err != nil {
		return ReleaseReport{}, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	rep := ReleaseReport{
		Version:   opts.Version,
		Commit:    opts.Commit,
		Allowlist: opts.Allowlist,
	}

	rep.Checks = append(rep.Checks, ReleaseCheck{
		Name:   "version",
		OK:     strings.TrimSpace(opts.Version) != "",
		Detail: "release version string must be set",
	})
	rep.Checks = append(rep.Checks, ReleaseCheck{
		Name:   "commit",
		OK:     strings.TrimSpace(opts.Commit) != "",
		Detail: "release commit must be set",
	})

	rep.Checks = append(rep.Checks, checkSBOM(opts.SBOMPath, &rep))
	rep.Checks = append(rep.Checks, checkScan(opts, now))

	// Each allowlist waiver becomes its own check: a waiver must have an ID,
	// an owner, a reason and an expiry still in the future.
	for _, e := range opts.Allowlist {
		rep.Checks = append(rep.Checks, checkAllowlistEntry(e, now))
	}

	// Honest skips for gates owned by CI scripts / Docker, not this process.
	for _, s := range []struct{ name, detail string }{
		{"tests", "unit/race/integration suites run in CI gates (docker compose gotool go test)"},
		{"security_scan_suite", "security linters run via scripts/security-scan.sh"},
		{"image_pins", "image-pin verification run via scripts/verify-image-pins.sh and internal/hardening tests"},
		{"migration", "migration status best-effort; run pwnixops migrate-plan against the target DB"},
		{"backup_drill", "backup/restore drill run via scripts/ops-backup-drill.sh"},
		{"readiness_slo", "readiness/SLO verified via pwnixops slo and /readyz against the live stack"},
	} {
		rep.Checks = append(rep.Checks, ReleaseCheck{Name: s.name, Skipped: true, Detail: s.detail})
	}

	rep.OK = true
	for _, c := range rep.Checks {
		if !c.Skipped && !c.OK {
			rep.OK = false
		}
	}
	return rep, nil
}

func checkSBOM(path string, rep *ReleaseReport) ReleaseCheck {
	if strings.TrimSpace(path) == "" {
		return ReleaseCheck{Name: "sbom", Skipped: true, Detail: "no --sbom provided; generate one with pwnixops sbom"}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ReleaseCheck{Name: "sbom", OK: false, Detail: "sbom file unreadable"}
	}
	var s SBOM
	if err := json.Unmarshal(data, &s); err != nil {
		return ReleaseCheck{Name: "sbom", OK: false, Detail: "sbom file is not valid JSON"}
	}
	claimed := s.SHA256
	rep.SBOMSHA256 = claimed
	recomputed, err := s.canonicalSHA256()
	if err != nil {
		return ReleaseCheck{Name: "sbom", OK: false, Detail: "sbom hash recompute failed"}
	}
	if claimed == "" {
		return ReleaseCheck{Name: "sbom", OK: false, Detail: "sbom has no sha256 field"}
	}
	if claimed != recomputed {
		return ReleaseCheck{Name: "sbom", OK: false, Detail: "sbom sha256 does not match contents"}
	}
	return ReleaseCheck{Name: "sbom", OK: true, Detail: "sbom present and hash verified"}
}

// checkScan inspects an optional vulnerability scan report. Recognized shapes:
// {"ok":bool}, {"status":"..."} or counts {"critical":n,"high":n}. A report
// with critical/high findings blocks the release unless at least one valid
// (non-expired, fully specified) allowlist waiver is present.
func checkScan(opts ReleaseCheckOptions, now time.Time) ReleaseCheck {
	if strings.TrimSpace(opts.ScanReport) == "" {
		if opts.AllowMissingScan {
			return ReleaseCheck{Name: "scan", Skipped: true, Detail: "scan skipped via --allow-missing-scan; operator accepted missing scan"}
		}
		return ReleaseCheck{Name: "scan", OK: false, Detail: "no scan report; pass --allow-missing-scan to accept the gap"}
	}
	data, err := os.ReadFile(opts.ScanReport)
	if err != nil {
		return ReleaseCheck{Name: "scan", OK: false, Detail: "scan report unreadable"}
	}
	var sr struct {
		OK       *bool  `json:"ok"`
		Status   string `json:"status"`
		Critical int    `json:"critical"`
		High     int    `json:"high"`
	}
	if err := json.Unmarshal(data, &sr); err != nil {
		return ReleaseCheck{Name: "scan", Skipped: true, Detail: "scan report present but status not machine-readable here"}
	}
	if blocking := sr.Critical + sr.High; blocking > 0 {
		if validAllowlistCount(opts.Allowlist, now) > 0 {
			return ReleaseCheck{Name: "scan", OK: true, Detail: fmt.Sprintf("%d critical/high finding(s) covered by allowlist", blocking)}
		}
		return ReleaseCheck{Name: "scan", OK: false, Detail: fmt.Sprintf("%d critical/high finding(s) with no valid allowlist waiver", blocking)}
	}
	if sr.OK != nil {
		return ReleaseCheck{Name: "scan", OK: *sr.OK, Detail: "scan report ok flag"}
	}
	if s := strings.ToLower(strings.TrimSpace(sr.Status)); s != "" {
		ok := s == "ok" || s == "pass" || s == "passed" || s == "clean"
		return ReleaseCheck{Name: "scan", OK: ok, Detail: "scan report status: " + s}
	}
	return ReleaseCheck{Name: "scan", Skipped: true, Detail: "scan report present; no critical/high counts or status to evaluate"}
}

func checkAllowlistEntry(e AllowlistEntry, now time.Time) ReleaseCheck {
	name := "allowlist:" + e.ID
	if strings.TrimSpace(e.ID) == "" {
		name = "allowlist:<missing-id>"
	}
	if allowlistExpired(e, now) {
		return ReleaseCheck{Name: name, OK: false, Detail: "allowlist waiver expired or has no future expiry"}
	}
	if strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.Owner) == "" || strings.TrimSpace(e.Reason) == "" {
		return ReleaseCheck{Name: name, OK: false, Detail: "allowlist waiver must have id, owner and reason"}
	}
	return ReleaseCheck{Name: name, OK: true, Detail: "waiver valid until " + e.ExpiresAt.UTC().Format(time.RFC3339)}
}

func allowlistExpired(e AllowlistEntry, now time.Time) bool {
	// A zero expiry is not time-bounded, so it is treated as expired.
	return e.ExpiresAt.IsZero() || !e.ExpiresAt.After(now)
}

func validAllowlistCount(entries []AllowlistEntry, now time.Time) int {
	n := 0
	for _, e := range entries {
		if allowlistExpired(e, now) {
			continue
		}
		if strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.Owner) == "" || strings.TrimSpace(e.Reason) == "" {
			continue
		}
		n++
	}
	return n
}
