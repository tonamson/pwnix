package coveragetools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pwnix/internal/attcoverage"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
	"pwnix/internal/toolcatalog"
)

const ToolName = "attack_coverage_report"
const maxOutputBytes = 64 * 1024

const schemaJSON = `{"type":"object","additionalProperties":false,"required":["matrix","format"],"properties":{"matrix":{"type":"string","enum":["enterprise","mobile"]},"format":{"type":"string","enum":["json","markdown","navigator"]}}}`

func snapshotCandidates() []string {
	return []string{
		filepath.Join("internal", "attcoverage", "testdata", "attack_v20.json"),
		filepath.Join("..", "..", "internal", "attcoverage", "testdata", "attack_v20.json"),
		filepath.Join("..", "..", "..", "internal", "attcoverage", "testdata", "attack_v20.json"),
	}
}

func loadSnapshot() (attcoverage.AttackSnapshot, error) {
	for _, p := range snapshotCandidates() {
		if _, err := os.Stat(p); err == nil {
			return attcoverage.LoadAttackSnapshot(p)
		}
	}
	return attcoverage.AttackSnapshot{}, fmt.Errorf("%w: attack_v20.json not generated", attcoverage.ErrAttackSnapshotMissing)
}

func decode(raw json.RawMessage) (matrix, format string, err error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", "", errors.New("attack_coverage_report args required")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var in struct {
		Matrix string `json:"matrix"`
		Format string `json:"format"`
	}
	if err := dec.Decode(&in); err != nil {
		return "", "", err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", "", errors.New("unexpected trailing content")
	}
	matrix = strings.TrimSpace(in.Matrix)
	format = strings.TrimSpace(in.Format)
	if matrix != attcoverage.EnterpriseMatrix && matrix != attcoverage.MobileMatrix {
		return "", "", errors.New("attack_coverage_report: matrix must be enterprise|mobile")
	}
	switch format {
	case "json", "markdown", "navigator":
	default:
		return "", "", errors.New("attack_coverage_report: format must be json|markdown|navigator")
	}
	return matrix, format, nil
}

func refsFromManifests() []attcoverage.CoverageRef {
	manifests, err := toolcatalog.Load()
	if err != nil {
		return nil
	}
	refs := []attcoverage.CoverageRef{}
	for _, m := range manifests {
		for _, id := range m.AttackTechniqueIDs {
			refs = append(refs, attcoverage.CoverageRef{
				TechniqueID: id, SourceKind: "manifest", SourceName: m.Name,
				Executable: m.RequiresApproval, Verified: true,
			})
		}
	}
	return refs
}

func Spec() engine.InternalToolSpec {
	return engine.InternalToolSpec{
		Name: ToolName, Description: "Generate a deterministic platform-aware ATT&CK coverage report (json/markdown/navigator) from the pinned snapshot and registry.",
		Roles: []string{"analyst", "verifier"}, AllowedRoles: []string{"analyst", "verifier"},
		Schema: json.RawMessage(schemaJSON), AdditionalProperties: false, RequiresApproval: false,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{Name: ToolName, Risk: "low", Pack: policy.PackCoverage, Class: policy.ClassKB, NetworkMode: "none", ApprovalClass: "kb"}, nil
		},
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			matrix, format, err := decode(raw)
			if err != nil {
				return nil, err
			}
			encoded, err := json.Marshal(map[string]any{"matrix": matrix, "format": format})
			return json.RawMessage(encoded), err
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			if _, _, err := decode(canonical); err != nil {
				return nil, err
			}
			return canonical, nil
		},
		Execute: func(_ context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
			matrix, format, err := decode(json.RawMessage(req.CanonicalArgs))
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			snap, err := loadSnapshot()
			if err != nil {
				if errors.Is(err, attcoverage.ErrAttackSnapshotMissing) {
					return engine.InternalToolResult{}, fmt.Errorf("attack_snapshot_missing: %w", err)
				}
				return engine.InternalToolResult{}, err
			}
			var plat attcoverage.Platform
			if matrix == attcoverage.MobileMatrix {
				plat = attcoverage.PlatformMobile
			} else {
				plat = attcoverage.PlatformEnterprise
			}
			rep, err := attcoverage.BuildCoverage(attcoverage.CoverageInput{
				Matrix: plat, AttackVersion: snap.Version, GeneratedAt: time.Unix(0, 0).UTC(),
				Techniques: attcoverage.PlatformTechniques(), Refs: refsFromManifests(),
				Skips: attcoverage.AllDocumentedSkips(), Snapshot: snap,
			})
			if err != nil {
				if errors.Is(err, attcoverage.ErrUnknownTechnique) {
					return engine.InternalToolResult{}, fmt.Errorf("unknown_technique: %w", err)
				}
				return engine.InternalToolResult{}, err
			}
			var out string
			switch format {
			case "json":
				raw, merr := json.Marshal(rep)
				if merr != nil {
					return engine.InternalToolResult{}, merr
				}
				out = string(raw)
			case "markdown":
				out = renderMarkdown(rep)
			case "navigator":
				raw, nerr := rep.NavigatorLayer()
				if nerr != nil {
					return engine.InternalToolResult{}, nerr
				}
				out = string(raw)
			}
			if len(out) > maxOutputBytes {
				return engine.InternalToolResult{}, errors.New("attack_coverage_report: output exceeds 64 KiB")
			}
			return engine.InternalToolResult{Output: out}, nil
		},
		License: "MIT", LicenseNote: "in-repo platform coverage report helper",
		GateMode: engine.GateModeReadonlyLocal, NetworkMode: "none", PlannerSelectable: true,
	}
}

func renderMarkdown(rep attcoverage.CoverageReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# ATT&CK coverage — %s (%s)\n\n", rep.Matrix, rep.AttackVersion)
	b.WriteString("| Tactic | Total | Executable | Mapped | Skipped | Excluded | Unmapped | Exec % | Mapped % | Skipped % |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|\n")
	for _, t := range rep.Tactics {
		fmt.Fprintf(&b, "| %s %s | %d | %d | %d | %d | %d | %d | %.2f | %.2f | %.2f |\n",
			t.TacticID, t.TacticName, t.TotalTechniques, t.Executable, t.Mapped, t.Skipped, t.Excluded, t.Unmapped,
			t.ExecutablePct, t.MappedPct, t.SkippedPct)
	}
	return b.String()
}

func Register() error { return engine.RegisterInternalTool(Spec()) }
