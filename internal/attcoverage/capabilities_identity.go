package attcoverage

// Identity capability skips registered in init() for unpinned conditional
// identity tools (Task 8 pin verification failed for these: no pinned binary
// digest/verified upstream license in the U6 image pin manifest).
func init() {
	for _, skip := range []PlatformSkip{
		{
			Name: "roadtools_dump", Kind: "identity_tool", Platform: PlatformEnterprise,
			Reason:     "RoadTools binary is not pinned in the U6 image pin manifest with a verified upstream license; manifest omitted",
			PlanOrigin: "M10 Task 8",
		},
		{
			Name: "azurehound_collect", Kind: "identity_tool", Platform: PlatformEnterprise,
			Reason:     "AzureHound binary is not pinned in the U6 image pin manifest with a verified upstream license; manifest omitted",
			PlanOrigin: "M10 Task 8",
		},
		{
			Name: "aadinternals_action", Kind: "identity_tool", Platform: PlatformEnterprise,
			Reason:     "AADInternals PowerShell module is not digest-pinned/licensed in the U6 pin manifest; manifest omitted",
			PlanOrigin: "M10 Task 8",
		},
		{
			Name: "graphrunner_action", Kind: "identity_tool", Platform: PlatformEnterprise,
			Reason:     "GraphRunner PowerShell module is not digest-pinned/licensed in the U6 pin manifest; manifest omitted",
			PlanOrigin: "M10 Task 8",
		},
	} {
		if err := RegisterPlatformSkip(skip); err != nil {
			panic(err)
		}
	}
}
