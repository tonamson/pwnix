package attcoverage

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

type Platform string

const (
	PlatformEnterprise Platform = "enterprise"
	PlatformMobile     Platform = "mobile"
)

type TechniqueStatus string

const (
	TechniqueExecutable TechniqueStatus = "executable"
	TechniqueMapped     TechniqueStatus = "mapped"
	TechniqueSkipped    TechniqueStatus = "skipped"
	TechniqueExcluded   TechniqueStatus = "excluded"
)

type MatrixTactic struct {
	ID       string
	Name     string
	Platform Platform
}

type PlatformTechnique struct {
	ID         string
	Name       string
	TacticID   string
	TacticName string
	Platform   Platform
	Workstream string
	Status     TechniqueStatus
	Mechanism  string
	Note       string
}

type PlatformSkip struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Reason      string   `json:"reason"`
	PlanOrigin  string   `json:"plan_origin"`
	Platform    Platform `json:"platform"`
	TechniqueID string   `json:"technique_id"`
}

var enterpriseTactics = []MatrixTactic{
	{"TA0043", "Reconnaissance", PlatformEnterprise},
	{"TA0042", "Resource Development", PlatformEnterprise},
	{"TA0001", "Initial Access", PlatformEnterprise},
	{"TA0002", "Execution", PlatformEnterprise},
	{"TA0003", "Persistence", PlatformEnterprise},
	{"TA0004", "Privilege Escalation", PlatformEnterprise},
	{"TA0005", "Stealth", PlatformEnterprise},
	{"TA0112", "Defense Impairment", PlatformEnterprise},
	{"TA0006", "Credential Access", PlatformEnterprise},
	{"TA0007", "Discovery", PlatformEnterprise},
	{"TA0008", "Lateral Movement", PlatformEnterprise},
	{"TA0009", "Collection", PlatformEnterprise},
	{"TA0011", "Command and Control", PlatformEnterprise},
	{"TA0010", "Exfiltration", PlatformEnterprise},
	{"TA0040", "Impact", PlatformEnterprise},
}

var mobileTactics = []MatrixTactic{
	{"TA0027", "Initial Access", PlatformMobile},
	{"TA0041", "Execution", PlatformMobile},
	{"TA0028", "Persistence", PlatformMobile},
	{"TA0029", "Privilege Escalation", PlatformMobile},
	{"TA0030", "Defense Evasion", PlatformMobile},
	{"TA0031", "Credential Access", PlatformMobile},
	{"TA0032", "Discovery", PlatformMobile},
	{"TA0033", "Lateral Movement", PlatformMobile},
	{"TA0035", "Collection", PlatformMobile},
	{"TA0037", "Command and Control", PlatformMobile},
	{"TA0036", "Exfiltration", PlatformMobile},
	{"TA0034", "Impact", PlatformMobile},
}

func Tactics(p Platform) []MatrixTactic {
	var src []MatrixTactic
	switch p {
	case PlatformEnterprise:
		src = enterpriseTactics
	case PlatformMobile:
		src = mobileTactics
	default:
		return nil
	}
	return append([]MatrixTactic(nil), src...)
}

var (
	m10Mu       sync.RWMutex
	m10TechRows = map[string]PlatformTechnique{}
	m10Skips    = map[string]PlatformSkip{}
)

func platformTechKey(t PlatformTechnique) string {
	return string(t.Platform) + "|" + t.TacticID + "|" + strings.ToUpper(strings.TrimSpace(t.ID)) + "|" + strings.TrimSpace(t.Workstream)
}

func ValidatePlatformTechnique(t PlatformTechnique) error {
	if t.Platform != PlatformEnterprise && t.Platform != PlatformMobile {
		return fmt.Errorf("attcoverage: invalid platform %q", t.Platform)
	}
	if err := ValidateTechniqueID(strings.ToUpper(strings.TrimSpace(t.ID))); err != nil {
		return err
	}
	if strings.TrimSpace(t.Name) == "" || strings.TrimSpace(t.TacticID) == "" || strings.TrimSpace(t.TacticName) == "" {
		return errors.New("attcoverage: platform technique requires id, name, tactic id and tactic name")
	}
	switch t.Status {
	case TechniqueExecutable, TechniqueMapped, TechniqueSkipped, TechniqueExcluded:
	default:
		return fmt.Errorf("attcoverage: invalid technique status %q", t.Status)
	}
	if strings.TrimSpace(t.Mechanism) == "" && t.Status != TechniqueExcluded {
		return errors.New("attcoverage: platform technique requires mechanism")
	}
	return nil
}

func RegisterPlatformTechniques(rows ...PlatformTechnique) error {
	m10Mu.Lock()
	defer m10Mu.Unlock()
	seen := map[string]bool{}
	for _, row := range rows {
		if err := ValidatePlatformTechnique(row); err != nil {
			return err
		}
		row.ID = strings.ToUpper(strings.TrimSpace(row.ID))
		key := platformTechKey(row)
		if seen[key] {
			return fmt.Errorf("attcoverage: duplicate platform technique %s", key)
		}
		seen[key] = true
		if _, exists := m10TechRows[key]; exists {
			return fmt.Errorf("attcoverage: duplicate platform technique %s", key)
		}
		m10TechRows[key] = row
	}
	return nil
}

func PlatformTechniques() []PlatformTechnique {
	m10Mu.RLock()
	out := make([]PlatformTechnique, 0, len(m10TechRows))
	for _, row := range m10TechRows {
		out = append(out, row)
	}
	m10Mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Platform != out[j].Platform {
			return out[i].Platform < out[j].Platform
		}
		if out[i].TacticID != out[j].TacticID {
			return out[i].TacticID < out[j].TacticID
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func TechniquesForPlatform(p Platform) []PlatformTechnique {
	all := PlatformTechniques()
	out := make([]PlatformTechnique, 0)
	for _, row := range all {
		if row.Platform == p {
			out = append(out, row)
		}
	}
	return out
}

func RegisterPlatformSkip(skip PlatformSkip) error {
	if strings.TrimSpace(skip.Name) == "" || strings.TrimSpace(skip.Kind) == "" || strings.TrimSpace(skip.Reason) == "" || strings.TrimSpace(skip.PlanOrigin) == "" {
		return errors.New("attcoverage: platform skip requires name, kind, reason and plan origin")
	}
	if skip.Platform != PlatformEnterprise && skip.Platform != PlatformMobile {
		return fmt.Errorf("attcoverage: invalid skip platform %q", skip.Platform)
	}
	m10Mu.Lock()
	defer m10Mu.Unlock()
	if _, exists := m10Skips[skip.Name]; exists {
		return fmt.Errorf("attcoverage: duplicate platform skip %q", skip.Name)
	}
	m10Skips[skip.Name] = skip
	return nil
}

func PlatformSkips() []PlatformSkip {
	m10Mu.RLock()
	out := make([]PlatformSkip, 0, len(m10Skips))
	for _, skip := range m10Skips {
		out = append(out, skip)
	}
	m10Mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func AllDocumentedSkips() []PlatformSkip {
	out := make([]PlatformSkip, 0)
	for _, s := range DocumentedSkips() {
		out = append(out, PlatformSkip{
			Name: s.Name, Kind: s.Kind, Reason: s.Reason, PlanOrigin: s.PlanOrigin,
			Platform: PlatformEnterprise,
		})
	}
	out = append(out, PlatformSkips()...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
