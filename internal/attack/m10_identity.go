package attack

// Identity M10 step mappings registered from init(). Only executable identity
// actions are mapped; mapped/skipped identity rows emit no attack step.
func init() {
	mappings := []M10StepMapping{
		{Tool: "identity_action", Action: "token_devicecode", TechniqueIDs: []string{"T1078.004", "T1528"}},
		{Tool: "identity_action", Action: "token_client_credentials", TechniqueIDs: []string{"T1078.004", "T1550.001"}},
		{Tool: "identity_action", Action: "graph_users", TechniqueIDs: []string{"T1087.004"}},
		{Tool: "identity_action", Action: "google_directory_users", TechniqueIDs: []string{"T1087.004"}},
		{Tool: "identity_action", Action: "graph_apps", TechniqueIDs: []string{"T1526"}},
		{Tool: "identity_action", Action: "consent_grant", TechniqueIDs: []string{"T1550.001", "T1098.003"}},
		{Tool: "identity_action", Action: "prt_issue", TechniqueIDs: []string{"T1550.001"}},
		{Tool: "identity_action", Action: "oauth_app_register", TechniqueIDs: []string{"T1098.001", "T1098.003"}},
		{Tool: "identity_action", Action: "okta_authn", TechniqueIDs: []string{"T1078.004", "T1087.004"}},
	}
	for _, m := range mappings {
		if err := RegisterM10StepMapping(m); err != nil {
			panic(err)
		}
	}
}
