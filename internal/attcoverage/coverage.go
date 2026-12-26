package attcoverage

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

type CoverageStatus string

const (
	CoverageExecutable CoverageStatus = "executable"
	CoverageMapped     CoverageStatus = "mapped"
	CoverageSkipped    CoverageStatus = "skipped"
	CoverageExcluded   CoverageStatus = "excluded"
	CoverageUnmapped   CoverageStatus = "unmapped"
)

func CoverageStatusOf(s TechniqueStatus) CoverageStatus {
	switch s {
	case TechniqueExecutable:
		return CoverageExecutable
	case TechniqueMapped:
		return CoverageMapped
	case TechniqueSkipped:
		return CoverageSkipped
	case TechniqueExcluded:
		return CoverageExcluded
	default:
		return CoverageUnmapped
	}
}

type CoverageRef struct {
	TechniqueID string `json:"technique_id"`
	SourceKind  string `json:"source_kind"`
	SourceName  string `json:"source_name"`
	Executable  bool   `json:"executable"`
	Verified    bool   `json:"verified"`
}

type TechniqueCoverage struct {
	TechniqueID string         `json:"technique_id"`
	Name        string         `json:"name"`
	TacticID    string         `json:"tactic_id"`
	TacticName  string         `json:"tactic_name"`
	Platform    Platform       `json:"platform"`
	Status      CoverageStatus `json:"status"`
	Refs        []CoverageRef  `json:"refs"`
}

type TacticCoverage struct {
	TacticID        string  `json:"tactic_id"`
	TacticName      string  `json:"tactic_name"`
	TotalTechniques int     `json:"total_techniques"`
	Executable      int     `json:"executable"`
	Mapped          int     `json:"mapped"`
	Skipped         int     `json:"skipped"`
	Excluded        int     `json:"excluded"`
	Unmapped        int     `json:"unmapped"`
	ExecutablePct   float64 `json:"executable_pct"`
	MappedPct       float64 `json:"mapped_pct"`
	SkippedPct      float64 `json:"skipped_pct"`
}

type TacticSnapshot struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Techniques []string `json:"techniques"`
}

type MatrixSnapshot struct {
	Tactics []TacticSnapshot `json:"tactics"`
}

type AttackSnapshot struct {
	Version   string                    `json:"version"`
	FetchedAt string                    `json:"fetched_at"`
	Matrices  map[string]MatrixSnapshot `json:"matrices"`
}

type CoverageInput struct {
	Matrix        Platform
	AttackVersion string
	GeneratedAt   time.Time
	Techniques    []PlatformTechnique
	Refs          []CoverageRef
	Skips         []PlatformSkip
	Snapshot      AttackSnapshot
}

type CoverageReport struct {
	Matrix        Platform            `json:"matrix"`
	AttackVersion string              `json:"attack_version"`
	GeneratedAt   time.Time           `json:"generated_at"`
	Tactics       []TacticCoverage    `json:"tactics"`
	Techniques    []TechniqueCoverage `json:"techniques"`
	Sources       []string            `json:"sources"`
	Skips         []PlatformSkip      `json:"skips"`
}

var (
	ErrAttackSnapshotMissing = errors.New("attcoverage: attack snapshot missing")
	ErrUnknownTechnique      = errors.New("attcoverage: unknown technique")
)

func roundPct(n, total int) float64 {
	if total <= 0 {
		return 0
	}
	return math.Round(float64(n)/float64(total)*100*100) / 100
}

// BuildCoverage computes a platform-aware coverage report driven by the
// authoritative ATT&CK snapshot tactical denominators. Mapped never counts as
// covered and skipped never becomes executable.
func BuildCoverage(in CoverageInput) (CoverageReport, error) {
	var out CoverageReport
	plat := in.Matrix
	matrixKey := string(plat)
	snap, ok := in.Snapshot.Matrices[matrixKey]
	if !ok {
		// Accept "enterprise"/"mobile" keys regardless of Platform casing.
		for k, v := range in.Snapshot.Matrices {
			if strings.EqualFold(k, matrixKey) {
				snap, ok = v, true
				break
			}
		}
	}
	if !ok || len(snap.Tactics) == 0 {
		return out, fmt.Errorf("%w: matrix %q", ErrAttackSnapshotMissing, plat)
	}
	snapTactic := map[string]TacticSnapshot{}
	snapIDsByTactic := map[string]map[string]bool{}
	allSnapIDs := map[string]bool{}
	for _, t := range snap.Tactics {
		if strings.TrimSpace(t.ID) == "" {
			return out, fmt.Errorf("%w: tactic snapshot id missing", ErrAttackSnapshotMissing)
		}
		snapTactic[t.ID] = t
		ids := map[string]bool{}
		for _, id := range t.Techniques {
			id = strings.ToUpper(strings.TrimSpace(id))
			ids[id] = true
			allSnapIDs[id] = true
		}
		snapIDsByTactic[t.ID] = ids
	}
	tactics := Tactics(plat)
	if len(tactics) == 0 {
		return out, fmt.Errorf("%w: matrix %q has no tactics", ErrAttackSnapshotMissing, plat)
	}
	for _, tac := range tactics {
		if _, ok := snapTactic[tac.ID]; !ok {
			return out, fmt.Errorf("%w: tactic %s", ErrAttackSnapshotMissing, tac.ID)
		}
	}

	// Registry rows by (ID,TacticID) for this platform.
	regRows := map[string]PlatformTechnique{}
	for _, row := range in.Techniques {
		if row.Platform != plat {
			continue
		}
		id := strings.ToUpper(strings.TrimSpace(row.ID))
		if !allSnapIDs[id] {
			return out, fmt.Errorf("%w: %s", ErrUnknownTechnique, id)
		}
		key := id + "|" + row.TacticID
		if _, exists := regRows[key]; !exists {
			regRows[key] = row
		}
	}
	// Refs by technique ID.
	refsByID := map[string][]CoverageRef{}
	sources := map[string]bool{}
	for _, ref := range in.Refs {
		id := strings.ToUpper(strings.TrimSpace(ref.TechniqueID))
		if !allSnapIDs[id] {
			return out, fmt.Errorf("%w: %s", ErrUnknownTechnique, id)
		}
		refsByID[id] = append(refsByID[id], ref)
		if strings.TrimSpace(ref.SourceName) != "" {
			sources[strings.TrimSpace(ref.SourceName)] = true
		}
	}
	for _, refs := range refsByID {
		sort.SliceStable(refs, func(i, j int) bool {
			if refs[i].SourceKind != refs[j].SourceKind {
				return refs[i].SourceKind < refs[j].SourceKind
			}
			return refs[i].SourceName < refs[j].SourceName
		})
	}
	// Skips by technique ID / name.
	skipsByID := map[string][]PlatformSkip{}
	for _, skip := range in.Skips {
		if strings.EqualFold(string(skip.Platform), string(plat)) || skip.Platform == "" {
			id := strings.ToUpper(strings.TrimSpace(skip.TechniqueID))
			if id != "" {
				if !allSnapIDs[id] {
					return out, fmt.Errorf("%w: %s", ErrUnknownTechnique, id)
				}
				skipsByID[id] = append(skipsByID[id], skip)
			}
		}
	}

	report := CoverageReport{
		Matrix: plat, AttackVersion: in.AttackVersion, GeneratedAt: in.GeneratedAt,
		Skips: append([]PlatformSkip(nil), in.Skips...),
	}
	sort.SliceStable(report.Skips, func(i, j int) bool { return report.Skips[i].Name < report.Skips[j].Name })

	for _, tac := range tactics {
		ts := snapTactic[tac.ID]
		ids := make([]string, 0, len(snapIDsByTactic[tac.ID]))
		for id := range snapIDsByTactic[tac.ID] {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		tc := TacticCoverage{TacticID: tac.ID, TacticName: tac.Name, TotalTechniques: len(ts.Techniques)}
		if len(ids) != len(ts.Techniques) {
			// Duplicate snapshot IDs collapse; denominator is unique IDs.
			tc.TotalTechniques = len(ids)
		}
		for _, id := range ids {
			key := id + "|" + tac.ID
			row, hasRow := regRows[key]
			refs := append([]CoverageRef(nil), refsByID[id]...)
			skipMatches := skipsByID[id]
			status := CoverageUnmapped
			if hasRow && CoverageStatusOf(row.Status) == CoverageExcluded {
				status = CoverageExcluded
			} else if (hasRow && row.Status == TechniqueSkipped) || len(skipMatches) > 0 {
				status = CoverageSkipped
			} else {
				for _, r := range refs {
					if r.Executable && r.Verified {
						status = CoverageExecutable
						break
					}
				}
				if status != CoverageExecutable && (hasRow || len(refs) > 0) {
					status = CoverageMapped
				}
			}
			name := ""
			if hasRow {
				name = row.Name
			} else if len(refs) > 0 {
				name = id
			} else if id != "" {
				name = id
			}
			report.Techniques = append(report.Techniques, TechniqueCoverage{
				TechniqueID: id, Name: name, TacticID: tac.ID, TacticName: tac.Name,
				Platform: plat, Status: status, Refs: refs,
			})
			switch status {
			case CoverageExecutable:
				tc.Executable++
			case CoverageMapped:
				tc.Mapped++
			case CoverageSkipped:
				tc.Skipped++
			case CoverageExcluded:
				tc.Excluded++
			default:
				tc.Unmapped++
			}
		}
		tc.ExecutablePct = roundPct(tc.Executable, tc.TotalTechniques)
		tc.MappedPct = roundPct(tc.Mapped, tc.TotalTechniques)
		tc.SkippedPct = roundPct(tc.Skipped, tc.TotalTechniques)
		report.Tactics = append(report.Tactics, tc)
	}
	for src := range sources {
		report.Sources = append(report.Sources, src)
	}
	sort.Strings(report.Sources)
	if report.Techniques == nil {
		report.Techniques = []TechniqueCoverage{}
	}
	if report.Tactics == nil {
		report.Tactics = []TacticCoverage{}
	}
	if report.Sources == nil {
		report.Sources = []string{}
	}
	if report.Skips == nil {
		report.Skips = []PlatformSkip{}
	}
	return report, nil
}
