package attcoverage

// Kubernetes capability skips registered in init(). Exact reasons only; no
// manifest exists for any skipped tool.
func init() {
	for _, skip := range []PlatformSkip{
		{
			Name: "kubelet_exposure_unavailable", Kind: "k8s_observation", Platform: PlatformEnterprise,
			Reason:     "kubelet exposure is observation-only and unavailable unless the assigned cluster exposes kubelet",
			PlanOrigin: "M10 Task 9/10",
		},
		{
			Name: "peirates_action", Kind: "k8s_tool", Platform: PlatformEnterprise,
			Reason:     "interactive tool mode is not supported by the fixed-argv M10 wrapper; no manifest exists",
			PlanOrigin: "M10 Task 9/10",
		},
		{
			Name: "kube_hunter_scan", Kind: "k8s_tool", Platform: PlatformEnterprise,
			Reason:     "kube-hunter binary is not pinned with a verified HTTPS/proxy-compatible mode in the U6 pin manifest; manifest omitted",
			PlanOrigin: "M10 Task 9/10",
		},
		{
			Name: "cdk_action", Kind: "k8s_tool", Platform: PlatformEnterprise,
			Reason:     "cdk binary is not pinned/licensed for proxy-compatible fixed actions in the U6 pin manifest; manifest omitted",
			PlanOrigin: "M10 Task 9/10",
		},
		{
			Name: "etcd_unauth_exposure", Kind: "k8s_observation", Platform: PlatformEnterprise,
			Reason:     "no etcd service is deployed by M10; unauthenticated etcd exposure is only assessable if present on the assigned target",
			PlanOrigin: "M10 Task 9/10",
		},
	} {
		if err := RegisterPlatformSkip(skip); err != nil {
			panic(err)
		}
	}
}
