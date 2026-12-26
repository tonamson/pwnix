package attcoverage

// Mobile capability skips registered in init(). Each skip names the exact
// reason no executable M10 mobile capability exists for it.
func init() {
	for _, skip := range []PlatformSkip{
		{
			Name: "mobile_ios_dynamic", Kind: "ios_dynamic", Platform: PlatformMobile,
			Reason:     "iOS dynamic instrumentation requires macOS/device tooling not assumed by M10; static IPA analysis only",
			PlanOrigin: "M10 Task 4/6",
		},
		{
			Name: "mobsf_scan", Kind: "mobile_tool", Platform: PlatformMobile,
			Reason:     "no deployed MobSF service in M10; no lab compose service; manifest omitted",
			PlanOrigin: "M10 Task 4/5",
		},
		{
			Name: "drozer_action", Kind: "mobile_tool", Platform: PlatformMobile,
			Reason:     "drozer binary is not pinned in the U6 image pin manifest and no verified proxy/device smoke exists; manifest omitted",
			PlanOrigin: "M10 Task 5",
		},
	} {
		if err := RegisterPlatformSkip(skip); err != nil {
			panic(err)
		}
	}
}
