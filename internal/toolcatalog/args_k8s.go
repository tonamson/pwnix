package toolcatalog

import (
	"fmt"
	"strings"
)

func init() {
	for name, fn := range map[string]ArgBuilder{
		"kubectl_action":  buildKubectlActionArgs,
		"trivy_k8s_scan":  buildTrivyK8sScanArgs,
		"kube_bench_scan": buildKubeBenchScanArgs,
	} {
		if err := RegisterArgBuilder(name, fn); err != nil {
			panic(fmt.Sprintf("toolcatalog: register %s arg builder: %v", name, err))
		}
	}
}

func safeK8sToken(name, v string, max int) error {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > max || strings.ContainsAny(v, " \t\r\n/\\\"'$`;&|<>(){}[]*?") || strings.Contains(v, "..") {
		return fmt.Errorf("kubectl_action: invalid %s", name)
	}
	return nil
}

// buildKubectlActionArgs builds fixed kubectl argv. No --server/--token/--raw/
// --as/--proxy-url/-o go-template or port-forward exist.
func buildKubectlActionArgs(m Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
	if m.Name != "kubectl_action" {
		return nil, fmt.Errorf("kubectl_action builder called for manifest %q", m.Name)
	}
	action, _ := args["action"].(string)
	if mode, _ := args["target_mode"].(string); strings.TrimSpace(mode) != "assigned_sandbox" {
		return nil, fmt.Errorf("kubectl_action: target_mode must be assigned_sandbox")
	}
	namespace, _ := args["namespace"].(string)
	if err := safeK8sToken("namespace", namespace, 63); err != nil {
		return nil, err
	}
	resource, _ := args["resource"].(string)
	name, _ := args["name"].(string)
	command, _ := args["command"].(string)
	scenario, _ := args["scenario"].(string)
	argv := []string{m.Binary, "--kubeconfig", "/work/creds/kubeconfig", "-n", strings.TrimSpace(namespace)}
	switch action {
	case "get_pods":
		argv = append(argv, "get", "pods", "-o", "json")
	case "get_resources":
		if err := safeK8sToken("resource", resource, 128); err != nil {
			return nil, err
		}
		argv = append(argv, "get", strings.TrimSpace(resource), "-o", "json")
	case "get_secrets":
		argv = append(argv, "get", "secrets", "-o", "json")
	case "describe":
		if err := safeK8sToken("resource", resource, 128); err != nil {
			return nil, err
		}
		if err := safeK8sToken("name", name, 253); err != nil {
			return nil, err
		}
		argv = append(argv, "describe", strings.TrimSpace(resource), strings.TrimSpace(name))
	case "auth_can_i":
		argv = append(argv, "auth", "can-i", "--list")
	case "exec_pod":
		if err := safeK8sToken("name", name, 253); err != nil {
			return nil, err
		}
		var cmdArgs []string
		switch command {
		case "id":
			cmdArgs = []string{"id"}
		case "cat /var/run/secrets/kubernetes.io/serviceaccount/token":
			cmdArgs = []string{"cat", "/var/run/secrets/kubernetes.io/serviceaccount/token"}
		case "ls":
			cmdArgs = []string{"ls"}
		case "env":
			cmdArgs = []string{"env"}
		default:
			return nil, fmt.Errorf("kubectl_action: command not allowlisted")
		}
		argv = append(argv, "exec", strings.TrimSpace(name), "--")
		argv = append(argv, cmdArgs...)
	case "logs":
		if err := safeK8sToken("name", name, 253); err != nil {
			return nil, err
		}
		argv = append(argv, "logs", strings.TrimSpace(name))
	case "apply_scenario":
		if err := safeK8sToken("scenario", scenario, 128); err != nil {
			return nil, err
		}
		argv = append(argv, "apply", "--scenario", strings.TrimSpace(scenario))
	case "delete_resource":
		if err := safeK8sToken("resource", resource, 128); err != nil {
			return nil, err
		}
		if err := safeK8sToken("name", name, 253); err != nil {
			return nil, err
		}
		argv = append(argv, "delete", strings.TrimSpace(resource), strings.TrimSpace(name))
	default:
		return nil, fmt.Errorf("kubectl_action: unsupported action %q", action)
	}
	return argv, nil
}

func buildTrivyK8sScanArgs(m Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
	if m.Name != "trivy_k8s_scan" {
		return nil, fmt.Errorf("trivy_k8s_scan builder called for manifest %q", m.Name)
	}
	if mode, _ := args["target_mode"].(string); strings.TrimSpace(mode) != "assigned_sandbox" {
		return nil, fmt.Errorf("trivy_k8s_scan: target_mode must be assigned_sandbox")
	}
	return []string{m.Binary, "k8s", "--kubeconfig", "/work/creds/kubeconfig", "--report", "summary", "cluster"}, nil
}

func buildKubeBenchScanArgs(m Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
	if m.Name != "kube_bench_scan" {
		return nil, fmt.Errorf("kube_bench_scan builder called for manifest %q", m.Name)
	}
	if mode, _ := args["target_mode"].(string); strings.TrimSpace(mode) != "assigned_sandbox" {
		return nil, fmt.Errorf("kube_bench_scan: target_mode must be assigned_sandbox")
	}
	return []string{m.Binary, "--kubeconfig", "/work/creds/kubeconfig", "apply", "--scenario", "kube-bench-job", "--job-manifest", "/opt/rt-k8s/kube-bench-job.yaml"}, nil
}
