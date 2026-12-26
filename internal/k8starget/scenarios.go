package k8starget

import (
	"embed"
	"fmt"
	"sort"
)

const maxScenarioManifestBytes = 64 * 1024

//go:embed manifests/*.yaml
var scenarioFS embed.FS

// Scenario describes one fixed, in-repo Kubernetes scenario manifest. No
// agent-supplied YAML is ever accepted.
type Scenario struct {
	ID           string
	Name         string
	Description  string
	ManifestFile string
	TechniqueIDs []string
	Risk         string
	Cleanup      bool
}

var scenarios = []Scenario{
	{ID: "rbac_overpermissive", Name: "Over-permissive RBAC", Description: "Namespaced Role/RoleBinding granting broad verbs to a test service account; cleaned in finally.", ManifestFile: "manifests/rbac_overpermissive.yaml", TechniqueIDs: []string{"T1613"}, Risk: "high", Cleanup: true},
	{ID: "sa_token_automount", Name: "Service account token automount", Description: "Workload with automounted service-account token in the assigned namespace.", ManifestFile: "manifests/sa_token_automount.yaml", TechniqueIDs: []string{"T1552.007"}, Risk: "medium", Cleanup: true},
	{ID: "api_exposure", Name: "API exposure probe", Description: "ConfigMap/marker workload used to observe assigned API server exposure only.", ManifestFile: "manifests/api_exposure.yaml", TechniqueIDs: []string{"T1613", "T1526"}, Risk: "medium", Cleanup: true},
	{ID: "kubelet_exposure", Name: "Kubelet exposure observation", Description: "Read-only observation marker; skipped when the assigned cluster does not expose kubelet.", ManifestFile: "manifests/kubelet_exposure.yaml", TechniqueIDs: []string{"T1613"}, Risk: "medium", Cleanup: false},
	{ID: "admission_bypass", Name: "Admission control bypass probe", Description: "Pod with allowlisted privileged-adjacent settings to observe admission policy on the assigned cluster.", ManifestFile: "manifests/admission_bypass.yaml", TechniqueIDs: []string{"T1610"}, Risk: "high", Cleanup: true},
	{ID: "secret_exposure", Name: "Secret exposure probe", Description: "Marker Secret in the assigned namespace to verify secret retrieval boundaries; cleaned in finally.", ManifestFile: "manifests/secret_exposure.yaml", TechniqueIDs: []string{"T1552.007"}, Risk: "high", Cleanup: true},
	{ID: "privileged_escape", Name: "Privileged container escape scenario", Description: "Privileged test pod in the assigned namespace to exercise container escape and cleanup.", ManifestFile: "manifests/privileged_escape.yaml", TechniqueIDs: []string{"T1610", "T1611"}, Risk: "high", Cleanup: true},
}

func Scenarios() []Scenario {
	out := make([]Scenario, len(scenarios))
	for i, s := range scenarios {
		out[i] = s
		out[i].TechniqueIDs = append([]string(nil), s.TechniqueIDs...)
	}
	return out
}

func Lookup(id string) (Scenario, bool) {
	for _, s := range scenarios {
		if s.ID == id {
			return s, true
		}
	}
	return Scenario{}, false
}

// Manifest returns the bounded embedded YAML for an allowlisted scenario ID.
func Manifest(id string) ([]byte, error) {
	s, ok := Lookup(id)
	if !ok {
		return nil, fmt.Errorf("k8starget: unknown scenario %q", id)
	}
	raw, err := scenarioFS.ReadFile(s.ManifestFile)
	if err != nil {
		return nil, fmt.Errorf("k8starget: read scenario %q: %w", id, err)
	}
	if len(raw) == 0 || len(raw) > maxScenarioManifestBytes {
		return nil, fmt.Errorf("k8starget: scenario %q manifest size out of bounds", id)
	}
	return raw, nil
}

// ScenarioIDs returns sorted allowlisted scenario IDs.
func ScenarioIDs() []string {
	out := make([]string, 0, len(scenarios))
	for _, s := range scenarios {
		out = append(out, s.ID)
	}
	sort.Strings(out)
	return out
}
