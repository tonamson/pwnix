package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"pwnix/internal/k8starget"
)

func init() {
	for _, tool := range []string{"kubectl_action", "trivy_k8s_scan", "kube_bench_scan"} {
		if err := RegisterInputPreparer(tool, k8sInputPreparer{}); err != nil {
			panic(err)
		}
	}
}

type k8sInputPreparer struct{}

// PrepareToolInput resolves the active assigned Kubernetes target, validates
// target + kubeconfig fingerprint, stages the validated kubeconfig into
// CredentialFiles (0400) and zeroes the resolved plaintext.
func (k8sInputPreparer) PrepareToolInput(ctx context.Context, req PrepareRequest) (PrepareResult, error) {
	if req.ToolName != "kubectl_action" && req.ToolName != "trivy_k8s_scan" && req.ToolName != "kube_bench_scan" {
		return PrepareResult{}, fmt.Errorf("k8sinputs: unexpected tool %q", req.ToolName)
	}
	obj, err := req.Manifest.ValidateArgs(req.Args)
	if err != nil {
		return PrepareResult{}, err
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return PrepareResult{}, err
	}
	var in struct {
		Action        string `json:"action"`
		TargetMode    string `json:"target_mode"`
		CredentialRef string `json:"credential_ref"`
		Namespace     string `json:"namespace"`
		Scenario      string `json:"scenario"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return PrepareResult{}, err
	}
	if in.TargetMode != "assigned_sandbox" {
		return PrepareResult{}, errors.New("kubectl_action requires target_mode assigned_sandbox")
	}
	if req.Deps.PlatformTargets == nil {
		return PrepareResult{}, errors.New("kubectl_action: platform target resolver is not configured")
	}
	target, err := req.Deps.PlatformTargets.RequireActive(ctx, req.EngagementID, "kubernetes")
	if err != nil {
		return PrepareResult{}, fmt.Errorf("kubectl_action: resolve assigned kubernetes target: %w", err)
	}
	if err := k8starget.ValidateKubernetesTarget(*target, req.Engagement); err != nil {
		return PrepareResult{}, err
	}
	if strings.TrimSpace(in.CredentialRef) != target.CredentialRef {
		return PrepareResult{}, errors.New("kubectl_action: credential_ref is not the assigned target credential")
	}
	if req.ToolName == "kubectl_action" {
		if strings.TrimSpace(in.Namespace) == "" {
			return PrepareResult{}, errors.New("kubectl_action: namespace is required")
		}
		allowedNS := false
		for _, ns := range target.NamespaceAllowlist {
			if ns == strings.TrimSpace(in.Namespace) {
				allowedNS = true
				break
			}
		}
		if !allowedNS {
			return PrepareResult{}, fmt.Errorf("kubectl_action: namespace %q is not in the target allowlist", in.Namespace)
		}
	}
	if in.Action == "apply_scenario" {
		if _, ok := k8starget.Lookup(strings.TrimSpace(in.Scenario)); !ok {
			return PrepareResult{}, errors.New("kubectl_action: scenario is not in the allowlisted M10 scenario set")
		}
	}
	if req.Deps.Vault == nil {
		return PrepareResult{}, errors.New("kubectl_action: vault is not configured for kubeconfig resolution")
	}
	kubeconfig, err := req.Deps.Vault.Resolve(ctx, target.CredentialRef, req.EngagementID)
	if err != nil {
		return PrepareResult{}, fmt.Errorf("kubectl_action: resolve kubeconfig: %w", err)
	}
	if err := k8starget.ValidateKubeconfig(*target, kubeconfig); err != nil {
		zeroBytes(kubeconfig)
		return PrepareResult{}, err
	}
	staged := append([]byte(nil), kubeconfig...)
	zeroBytes(kubeconfig)
	u, err := url.Parse(strings.TrimSpace(target.Endpoint))
	if err != nil || u.Hostname() == "" {
		zeroBytes(staged)
		return PrepareResult{}, errors.New("kubectl_action: assigned endpoint has no host")
	}
	port := 443
	if p := u.Port(); p != "" {
		if _, err := fmt.Sscanf(p, "%d", &port); err != nil {
			port = 443
		}
	}
	res := PrepareResult{
		CredentialFiles: map[string][]byte{"/work/creds/kubeconfig": staged},
		Targets:         []PreparedTarget{{Host: u.Hostname(), Port: port, Protocol: "tcp", Role: "kubernetes"}},
		Env: map[string]string{
			"PWNIX_K8S_TARGET_MODE":         "assigned_sandbox",
			"PWNIX_K8S_NAMESPACE_ALLOWLIST": strings.Join(target.NamespaceAllowlist, ","),
			"PWNIX_K8S_RATE_RPM":            "60",
			"PWNIX_K8S_RATE_BURST":          "5",
			"PWNIX_K8S_MAX_RETRIES":         "3",
		},
		PreparedFields: map[string]string{
			"target_id":           target.ID,
			"endpoint":            target.Endpoint,
			"cluster_fingerprint": target.ClusterFingerprint,
			"namespace_allowlist": strings.Join(target.NamespaceAllowlist, ","),
			"credential_ref":      target.CredentialRef,
			"cleanup_plan":        "delete -l rt.engagement=<engagement>",
		},
	}
	if in.Action == "get_secrets" || in.Action == "exec_pod" {
		res.CredentialOutFiles = []string{"/work/secret-out/secrets.jsonl"}
	}
	if in.Action == "apply_scenario" || in.Action == "delete_resource" {
		res.CollectFiles = []string{"/work/out/attestation.json"}
	}
	return res, nil
}
