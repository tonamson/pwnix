package research

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func labComposeStringList(t *testing.T, svc map[string]any, key string) []string {
	t.Helper()
	raw, ok := svc[key]
	if !ok {
		return nil
	}
	list, ok := raw.([]any)
	require.True(t, ok, "%s must be a list", key)
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		require.True(t, ok, "%s entries must be strings", key)
		out = append(out, s)
	}
	return out
}

func labComposeNetworkKeys(svc map[string]any) []string {
	nets, ok := svc["networks"].(map[string]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(nets))
	for key := range nets {
		out = append(out, key)
	}
	return out
}

func TestU5LabWebScriptForbiddenNetworksAreProjectPrefixed(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "scripts", "pwnix-lab-web.sh"))
	require.NoError(t, err)
	text := string(raw)
	require.Contains(t, text, "network_is_forbidden")
	require.Contains(t, text, `"${COMPOSE_PROJECT_NAME}_control"`)
	require.Contains(t, text, `"${COMPOSE_PROJECT_NAME}_dind-net"`)
	require.Contains(t, text, `grep -Fq "\"${forbidden}\":"`)
	require.Contains(t, text, "PWNIX_LAB_WEB_HELPERS_ONLY")
	require.NotContains(t, text, `grep -q '"dind-net"\|"control"'`)
}

func TestU5LabSmokeScriptPartialStartCleanupAndProbeRetries(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "scripts", "lab-research-smoke.sh"))
	require.NoError(t, err)
	text := string(raw)
	require.Contains(t, text, "started_research=1\n  if ! docker compose --profile lab-research up")
	require.Contains(t, text, "started_web=1\n  if ! docker compose --profile lab-web up")
	require.Contains(t, text, "for attempt in $(seq 1 30)")
	require.Contains(t, text, "for attempt in $(seq 1 60)")
	require.Contains(t, text, "trap cleanup EXIT INT TERM")
}

func TestU5LabComposeScriptsAndPinnedDockerfileContract(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "compose.yaml"))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	services, ok := doc["services"].(map[string]any)
	require.True(t, ok)
	service := func(name string) map[string]any {
		t.Helper()
		s, ok := services[name].(map[string]any)
		require.True(t, ok, "compose service %s missing", name)
		return s
	}
	require.Contains(t, labComposeStringList(t, service("lab"), "profiles"), "lab-web")
	require.Contains(t, labComposeStringList(t, service("lab-webgoat"), "profiles"), "lab-web")
	webGoatNets := labComposeNetworkKeys(service("lab-webgoat"))
	require.ElementsMatch(t, []string{"lab-net", "lab-web-net"}, webGoatNets, "existing webgoat is reused across both networks (no duplicate service)")

	for _, name := range []string{"lab-web-owasp-benchmark", "lab-web-dvwa"} {
		svc := service(name)
		require.Equal(t, []string{"lab-web"}, labComposeStringList(t, svc, "profiles"), name)
		require.NotContains(t, svc, "ports", "%s must not publish host ports", name)
		require.Equal(t, []string{"lab-web-net"}, labComposeNetworkKeys(svc), name)
		require.NotEmpty(t, labComposeStringList(t, svc, "expose"), name)
		require.NotEmpty(t, svc["build"], "%s must build from a pinned Dockerfile wrapper", name)
	}

	for _, name := range []string{"lab-research-c", "lab-research-go", "lab-research-py", "lab-research-fuzz"} {
		svc := service(name)
		require.Equal(t, []string{"lab-research"}, labComposeStringList(t, svc, "profiles"), name)
		require.NotContains(t, svc, "ports", "%s must not publish host ports", name)
		require.Equal(t, []string{"lab-research-net"}, labComposeNetworkKeys(svc), name)
		build, ok := svc["build"].(map[string]any)
		require.True(t, ok, "%s build config", name)
		require.Equal(t, "docker/lab-research-fixtures.Dockerfile", build["dockerfile"], name)
	}

	networks, ok := doc["networks"].(map[string]any)
	require.True(t, ok)
	for _, name := range []string{"lab-web-net", "lab-research-net"} {
		net, ok := networks[name].(map[string]any)
		require.True(t, ok, "network %s missing", name)
		require.Equal(t, true, net["internal"], "network %s must be internal", name)
	}
	// Existing U2 lab-apt services stay owned/unmodified in the canonical compose.
	require.Equal(t, []string{"lab-apt"}, labComposeStringList(t, service("samba-ad"), "profiles"))
	require.Equal(t, []string{"lab-apt"}, labComposeStringList(t, service("member"), "profiles"))

	pins := map[string]string{
		"docker/lab-webgoat.Dockerfile":           "webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a",
		"docker/lab-owasp-benchmark.Dockerfile":   "owasp/benchmark@sha256:a05b4659d3b489222cc1552c58497171819cc541a22568895c9134cfbf725908",
		"docker/lab-web-dvwa.Dockerfile":          "vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7",
		"docker/lab-research-fixtures.Dockerfile": "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
	}
	for file, pin := range pins {
		df, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
		require.NoError(t, err)
		text := string(df)
		require.Contains(t, text, "FROM "+pin, "%s must pin the verified base digest", file)
		require.NotRegexp(t, regexp.MustCompile(`(?m)^FROM\s+\S+:latest`), text, "%s must not use :latest", file)
	}

	webScript, err := os.ReadFile(filepath.Join(root, "scripts", "pwnix-lab-web.sh"))
	require.NoError(t, err)
	webText := string(webScript)
	require.True(t, strings.HasPrefix(webText, "#!/usr/bin/env bash"))
	require.Contains(t, webText, "COMPOSE_PROJECT_NAME")
	require.Contains(t, webText, "lab-web-net")
	for _, cmd := range []string{"up|lab-up", "down|lab-down", "status|lab-status", "attach-dind", "detach-dind", "help"} {
		require.Contains(t, webText, cmd, "pwnix-lab-web.sh documents %s", cmd)
	}
	require.NotRegexp(t, regexp.MustCompile(`(?m)^\s*docker compose down\b`), webText)

	smoke, err := os.ReadFile(filepath.Join(root, "scripts", "lab-research-smoke.sh"))
	require.NoError(t, err)
	smokeText := string(smoke)
	require.True(t, strings.HasPrefix(smokeText, "#!/usr/bin/env bash"))
	require.Contains(t, smokeText, "bash -n")
	require.Contains(t, smokeText, "docker compose --profile lab-web --profile lab-research config >/dev/null")
	require.Contains(t, smokeText, "PWNIX_LAB_RESEARCH")
	require.Contains(t, smokeText, "PWNIX_LAB_WEB")
	require.Contains(t, smokeText, "SKIP")
	require.Contains(t, smokeText, "PWNIX_KEEP_LAB_RESEARCH")
	require.NotRegexp(t, regexp.MustCompile(`(?m)^\s*docker compose down\b`), smokeText)
}
