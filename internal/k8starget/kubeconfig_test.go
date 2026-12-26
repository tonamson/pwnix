package k8starget_test

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/k8starget"
)

func validKubeconfig(server string, ca []byte, contextName string) (string, string) {
	caB64 := base64.StdEncoding.EncodeToString(ca)
	certB64 := base64.StdEncoding.EncodeToString([]byte("client-certificate-data"))
	keyB64 := base64.StdEncoding.EncodeToString([]byte("client-key-data"))
	fp := k8starget.ClusterFingerprint(server, ca, contextName)
	doc := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: %s
clusters:
  - name: assigned-cluster
    cluster:
      server: %s
      certificate-authority-data: %s
contexts:
  - name: %s
    context:
      cluster: assigned-cluster
      user: assigned-user
      namespace: rt-assigned
users:
  - name: assigned-user
    user:
      client-certificate-data: %s
      client-key-data: %s
`, contextName, server, caB64, contextName, certB64, keyB64)
	return doc, fp
}

func TestKubeconfigFingerprint(t *testing.T) {
	a := k8starget.ClusterFingerprint("https://k8s.assigned.example:6443", []byte("ca"), "assigned")
	b := k8starget.ClusterFingerprint("https://k8s.assigned.example:6443", []byte("ca"), "assigned")
	require.Equal(t, a, b)
	require.NotEqual(t, a, k8starget.ClusterFingerprint("https://k8s.assigned.example:6443", []byte("other"), "assigned"))
	require.NotEqual(t, a, k8starget.ClusterFingerprint("https://other.assigned.example:6443", []byte("ca"), "assigned"))
	require.True(t, strings.HasPrefix(a, "sha256:"))
	require.Len(t, a, len("sha256:")+64)
}

func TestKubeconfigAcceptAndRejections(t *testing.T) {
	target := validK8sTarget()
	server := target.Endpoint
	cfg, fp := validKubeconfig(server, []byte("assigned-ca"), "assigned-context")
	target.ClusterFingerprint = fp
	require.NoError(t, k8starget.ValidateKubeconfig(target, []byte(cfg)))

	// Wrong server endpoint.
	badTarget := target
	badTarget.Endpoint = "https://other.assigned.example:6443"
	badTarget.AllowedHosts = []string{"other.assigned.example"}
	require.Error(t, k8starget.ValidateKubeconfig(badTarget, []byte(cfg)))

	// Wrong pinned fingerprint.
	badTarget = target
	badTarget.ClusterFingerprint = "sha256:" + strings.Repeat("0", 64)
	require.Error(t, k8starget.ValidateKubeconfig(badTarget, []byte(cfg)))

	// Second cluster is rejected.
	multi := cfg + "  - name: second\n    cluster:\n      server: " + server + "\n"
	require.Error(t, k8starget.ValidateKubeconfig(target, []byte(multi)))

	// Path-based client-certificate is rejected.
	pathCert := strings.Replace(cfg, "client-certificate-data:", "client-certificate: /etc/passwd\n      client-certificate-data:", 1)
	require.Error(t, k8starget.ValidateKubeconfig(target, []byte(pathCert)))

	// tokenFile rejected.
	tokenFile := strings.Replace(cfg, "client-key-data:", "tokenFile: /var/run/token\n      client-key-data:", 1)
	require.Error(t, k8starget.ValidateKubeconfig(target, []byte(tokenFile)))

	// exec auth plugin rejected.
	execCfg := strings.Replace(cfg, "client-key-data:", "exec:\n        command: /bin/sh\n      client-key-data:", 1)
	require.Error(t, k8starget.ValidateKubeconfig(target, []byte(execCfg)))

	// insecure-skip-tls-verify rejected.
	insecure := strings.Replace(cfg, "certificate-authority-data:", "insecure-skip-tls-verify: true\n      certificate-authority-data:", 1)
	require.Error(t, k8starget.ValidateKubeconfig(target, []byte(insecure)))

	// proxy-url rejected.
	proxy := strings.Replace(cfg, "certificate-authority-data:", "proxy-url: https://evil.example\n      certificate-authority-data:", 1)
	require.Error(t, k8starget.ValidateKubeconfig(target, []byte(proxy)))

	// Path-based CA rejected.
	pathCA := strings.Replace(cfg, "certificate-authority-data:", "certificate-authority: /etc/ca.crt\n      certificate-authority-data:", 1)
	require.Error(t, k8starget.ValidateKubeconfig(target, []byte(pathCA)))

	// Oversized kubeconfig rejected.
	big := cfg + strings.Repeat("#", 257*1024)
	require.Error(t, k8starget.ValidateKubeconfig(target, []byte(big)))

	// Empty rejected.
	require.Error(t, k8starget.ValidateKubeconfig(target, nil))
}
