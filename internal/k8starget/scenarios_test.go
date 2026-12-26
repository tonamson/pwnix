package k8starget_test

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"pwnix/internal/k8starget"
)

func TestK8sScenarios(t *testing.T) {
	scenarios := k8starget.Scenarios()
	require.Len(t, scenarios, 7)
	ids := map[string]bool{}
	for _, s := range scenarios {
		require.NotEmpty(t, s.ID)
		require.NotEmpty(t, s.Name)
		require.NotEmpty(t, s.Description)
		require.NotEmpty(t, s.TechniqueIDs)
		require.NotEmpty(t, s.Risk)
		require.False(t, ids[s.ID], "duplicate scenario %s", s.ID)
		ids[s.ID] = true
		raw, err := k8starget.Manifest(s.ID)
		require.NoError(t, err)
		require.NotEmpty(t, raw)
		require.LessOrEqual(t, len(raw), 64*1024)
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		docs := 0
		for {
			var doc map[string]any
			err := dec.Decode(&doc)
			if err == io.EOF {
				break
			}
			require.NoError(t, err, s.ID)
			apiVersion := mapString(doc, "apiVersion")
			require.True(t, apiVersion == "v1" || strings.HasSuffix(apiVersion, "/v1"), "%s apiVersion %q", s.ID, apiVersion)
			meta, ok := doc["metadata"].(map[string]any)
			require.True(t, ok, s.ID)
			ns, _ := meta["namespace"].(string)
			require.True(t, strings.HasPrefix(ns, k8starget.NamespacePrefix), "%s namespace %q", s.ID, ns)
			labels, ok := meta["labels"].(map[string]any)
			require.True(t, ok, s.ID)
			_, hasLabel := labels[k8starget.ScenariosLabelKey]
			require.True(t, hasLabel, s.ID)
			docs++
		}
		require.GreaterOrEqual(t, docs, 1, s.ID)
	}
	for _, want := range []string{"rbac_overpermissive", "sa_token_automount", "api_exposure", "kubelet_exposure", "admission_bypass", "secret_exposure", "privileged_escape"} {
		require.True(t, ids[want], want)
	}
	_, err := k8starget.Manifest("unknown")
	require.Error(t, err)
	_, ok := k8starget.Lookup("unknown")
	require.False(t, ok)
}

func mapString(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}
