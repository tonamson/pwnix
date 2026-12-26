package k8starget

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"

	"pwnix/internal/domain"
)

const maxKubeconfigBytes = 256 * 1024

var ErrInvalidKubeconfig = errors.New("k8starget: invalid kubeconfig")

// ClusterFingerprint returns the canonical sha256 over server + sha256(caData)
// + context name.
func ClusterFingerprint(server string, caData []byte, contextName string) string {
	caSum := sha256.Sum256(caData)
	canonical := strings.TrimSpace(server) + "\n" + hex.EncodeToString(caSum[:]) + "\n" + strings.TrimSpace(contextName)
	sum := sha256.Sum256([]byte(canonical))
	return "sha256:" + hex.EncodeToString(sum[:])
}

type kubeconfigDoc struct {
	Kind           string `yaml:"kind"`
	CurrentContext string `yaml:"current-context"`
	Clusters       []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server                   string `yaml:"server"`
			CertificateAuthorityData string `yaml:"certificate-authority-data"`
			CertificateAuthority     string `yaml:"certificate-authority"`
			InsecureSkipTLSVerify    *bool  `yaml:"insecure-skip-tls-verify"`
			ProxyURL                 string `yaml:"proxy-url"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster   string `yaml:"cluster"`
			User      string `yaml:"user"`
			Namespace string `yaml:"namespace"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	Users []struct {
		Name string `yaml:"name"`
		User struct {
			Token                 string         `yaml:"token"`
			TokenFile             string         `yaml:"token-file"`
			TokenFileCamel        string         `yaml:"tokenFile"`
			Username              string         `yaml:"username"`
			Password              string         `yaml:"password"`
			ClientCertificate     string         `yaml:"client-certificate"`
			ClientCertificateData string         `yaml:"client-certificate-data"`
			ClientKey             string         `yaml:"client-key"`
			ClientKeyData         string         `yaml:"client-key-data"`
			Exec                  map[string]any `yaml:"exec"`
			AuthProvider          map[string]any `yaml:"auth-provider"`
		} `yaml:"user"`
	} `yaml:"users"`
}

// ValidateKubeconfig enforces the single-cluster embedded-credential contract:
// exactly one cluster/context/user, server == target endpoint, matching pinned
// fingerprint, no exec/auth-provider plugins, no path-based token/cert/key
// files, no insecure TLS, no proxy override.
func ValidateKubeconfig(t domain.AssignedPlatformTarget, kubeconfig []byte) error {
	if len(kubeconfig) == 0 {
		return fmt.Errorf("%w: empty kubeconfig", ErrInvalidKubeconfig)
	}
	if len(kubeconfig) > maxKubeconfigBytes {
		return fmt.Errorf("%w: kubeconfig exceeds %d bytes", ErrInvalidKubeconfig, maxKubeconfigBytes)
	}
	var doc kubeconfigDoc
	dec := yaml.NewDecoder(bytes.NewReader(kubeconfig))
	dec.KnownFields(false)
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("%w: parse: %v", ErrInvalidKubeconfig, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: multiple YAML documents", ErrInvalidKubeconfig)
	}
	if len(doc.Clusters) != 1 || len(doc.Contexts) != 1 || len(doc.Users) != 1 {
		return fmt.Errorf("%w: exactly one cluster, context and user are required", ErrInvalidKubeconfig)
	}
	cluster := doc.Clusters[0]
	context := doc.Contexts[0]
	user := doc.Users[0]
	if strings.TrimSpace(cluster.Name) == "" || strings.TrimSpace(context.Name) == "" || strings.TrimSpace(user.Name) == "" {
		return fmt.Errorf("%w: cluster/context/user names are required", ErrInvalidKubeconfig)
	}
	if context.Context.Cluster != cluster.Name {
		return fmt.Errorf("%w: context cluster name does not match pinned cluster", ErrInvalidKubeconfig)
	}
	if context.Context.User != user.Name {
		return fmt.Errorf("%w: context user name mismatch", ErrInvalidKubeconfig)
	}
	if strings.TrimSpace(doc.CurrentContext) != "" && doc.CurrentContext != context.Name {
		return fmt.Errorf("%w: current-context does not match single context", ErrInvalidKubeconfig)
	}
	if strings.TrimSpace(cluster.Cluster.Server) != strings.TrimSpace(t.Endpoint) {
		return fmt.Errorf("%w: kubeconfig server does not match assigned endpoint", ErrInvalidKubeconfig)
	}
	if strings.TrimSpace(cluster.Cluster.CertificateAuthority) != "" {
		return fmt.Errorf("%w: path-based certificate-authority is not allowed", ErrInvalidKubeconfig)
	}
	if cluster.Cluster.InsecureSkipTLSVerify != nil && *cluster.Cluster.InsecureSkipTLSVerify {
		return fmt.Errorf("%w: insecure-skip-tls-verify is not allowed", ErrInvalidKubeconfig)
	}
	if strings.TrimSpace(cluster.Cluster.ProxyURL) != "" {
		return fmt.Errorf("%w: proxy-url override is not allowed", ErrInvalidKubeconfig)
	}
	if strings.TrimSpace(cluster.Cluster.CertificateAuthorityData) == "" {
		return fmt.Errorf("%w: embedded certificate-authority-data is required", ErrInvalidKubeconfig)
	}
	caData, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cluster.Cluster.CertificateAuthorityData))
	if err != nil || len(caData) == 0 {
		return fmt.Errorf("%w: certificate-authority-data must be valid base64", ErrInvalidKubeconfig)
	}
	if user.User.Exec != nil || user.User.AuthProvider != nil {
		return fmt.Errorf("%w: exec/auth-provider plugins are not allowed", ErrInvalidKubeconfig)
	}
	for name, value := range map[string]string{
		"token-file":         user.User.TokenFile + user.User.TokenFileCamel,
		"client-certificate": user.User.ClientCertificate,
		"client-key":         user.User.ClientKey,
	} {
		if strings.TrimSpace(value) != "" {
			return fmt.Errorf("%w: path-based %s is not allowed", ErrInvalidKubeconfig, name)
		}
	}
	if strings.TrimSpace(user.User.ClientCertificateData) == "" || strings.TrimSpace(user.User.ClientKeyData) == "" {
		return fmt.Errorf("%w: embedded client certificate/key data is required", ErrInvalidKubeconfig)
	}
	if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(user.User.ClientCertificateData)); err != nil {
		return fmt.Errorf("%w: invalid embedded client-certificate-data", ErrInvalidKubeconfig)
	}
	if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(user.User.ClientKeyData)); err != nil {
		return fmt.Errorf("%w: invalid embedded client-key-data", ErrInvalidKubeconfig)
	}
	got := ClusterFingerprint(cluster.Cluster.Server, caData, context.Name)
	if got != strings.TrimSpace(t.ClusterFingerprint) {
		return fmt.Errorf("%w: cluster fingerprint mismatch", ErrInvalidKubeconfig)
	}
	return nil
}
