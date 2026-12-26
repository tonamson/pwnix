package attcoverage

// Endpoint capability skips registered in init().
func init() {
	for _, skip := range []PlatformSkip{
		{
			Name: "macos_dynamic", Kind: "macos_dynamic", Platform: PlatformEnterprise,
			Reason:     "no dynamic macOS host lab is assumed; static Mach-O/plist artifact analysis only (never the operator host)",
			PlanOrigin: "M10 Task 11",
		},
	} {
		if err := RegisterPlatformSkip(skip); err != nil {
			panic(err)
		}
	}
}
