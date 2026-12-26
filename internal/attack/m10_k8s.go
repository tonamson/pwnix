package attack

// Kubernetes M10 step mappings registered from init(). delete_resource and
// mapped/skipped rows emit no ATT&CK step.
func init() {
	mappings := []M10StepMapping{
		{Tool: "kubectl_action", Action: "get_pods", TechniqueIDs: []string{"T1613"}},
		{Tool: "kubectl_action", Action: "describe", TechniqueIDs: []string{"T1613"}},
		{Tool: "kubectl_action", Action: "auth_can_i", TechniqueIDs: []string{"T1613"}},
		{Tool: "kubectl_action", Action: "logs", TechniqueIDs: []string{"T1613"}},
		{Tool: "kubectl_action", Action: "get_resources", TechniqueIDs: []string{"T1613", "T1526"}},
		{Tool: "kubectl_action", Action: "get_secrets", TechniqueIDs: []string{"T1552.007"}},
		{Tool: "kubectl_action", Action: "exec_pod", TechniqueIDs: []string{"T1609"}},
		{Tool: "kubectl_action", Action: "apply_scenario", TechniqueIDs: []string{"T1610"}},
		{Tool: "kubectl_action", Action: "apply_scenario", Scenario: "privileged_escape", TechniqueIDs: []string{"T1610", "T1611"}},
		{Tool: "trivy_k8s_scan", Action: "", TechniqueIDs: []string{"T1613", "T1526"}},
		{Tool: "kube_bench_scan", Action: "", TechniqueIDs: []string{"T1613"}},
	}
	for _, m := range mappings {
		if err := RegisterM10StepMapping(m); err != nil {
			panic(err)
		}
	}
}
