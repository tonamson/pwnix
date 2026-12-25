package recon_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRaceProfileContracts pins the race-detector test profile: the
// profile-gated `gotool-race` compose service, its cgo-enabled pinned image,
// and the `scripts/race-tests.sh` runner. It parses the files as text (no
// Docker CLI/socket inside the gotool Go test container) and asserts the actual
// shipped contract.
//
// Reconciliation note: the race runner, the `gotool-race` compose service and
// `docker/gotool-race.Dockerfile` were already delivered by an earlier wave.
// The project deliberately uses an ephemeral in-container GOCACHE
// (/tmp/go-build-race) rather than a persistent `go-build-race` volume because
// a persistent go-build volume grew to ~24GB inside the Docker VM and filled
// its root disk (see the comment on the `gotool` service in compose.yaml).
// This test asserts the real implementation, not the pre-reconciliation plan
// draft that named a persistent volume.
func TestRaceProfileContracts(t *testing.T) {
	root := repoRoot(t)

	compose := mustRead(t, filepath.Join(root, "compose.yaml"))
	raceIdx := strings.Index(compose, "gotool-race:")
	if raceIdx < 0 {
		t.Fatal("compose.yaml missing gotool-race service")
	}
	// Scope assertions to the gotool-race service block (up to the next
	// top-level service, i.e. the next line that is two-space indented and
	// ends with a colon after gotool-race).
	rest := compose[raceIdx+len("gotool-race:"):]
	end := len(rest)
	for _, marker := range []string{"\n  gotool-dind:", "\n  rtd:", "\n  rtw:", "\n  web:", "\nvolumes:", "\nnetworks:"} {
		if i := strings.Index(rest, marker); i >= 0 && i < end {
			end = i
		}
	}
	block := rest[:end]
	for _, needle := range []string{
		"docker/gotool-race.Dockerfile",
		`profiles: ["race"]`,
		`CGO_ENABLED: "1"`,
		"working_dir: /src",
	} {
		if !strings.Contains(block, needle) {
			t.Errorf("gotool-race service missing %q", needle)
		}
	}
	// Race runner must not mount the host Docker socket.
	if strings.Contains(block, "/var/run/docker.sock") {
		t.Error("gotool-race must not mount the host Docker socket")
	}

	// Race Dockerfile: pinned base digest + cgo C toolchain.
	df := mustRead(t, filepath.Join(root, "docker", "gotool-race.Dockerfile"))
	for _, needle := range []string{
		"FROM golang:",
		"@sha256:",
		"gcc=",
		"musl-dev=",
		"ENV CGO_ENABLED=1",
	} {
		if !strings.Contains(df, needle) {
			t.Errorf("gotool-race.Dockerfile missing %q", needle)
		}
	}

	// Runner script contract.
	rel := "scripts/race-tests.sh"
	info, err := os.Stat(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("%s must exist: %v", rel, err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("%s must be executable", rel)
	}
	script := mustRead(t, filepath.Join(root, rel))
	for _, needle := range []string{
		"set -eu",
		"docker compose --profile race run --rm gotool-race",
		"go test -race",
		"-count=",
	} {
		if !strings.Contains(script, needle) {
			t.Errorf("%s missing %q", rel, needle)
		}
	}
	// Default focused set: fast concurrency-relevant packages that fit an inline
	// CI budget. The migration-heavy giants (store/api/engine) take >30m each
	// under -race (engine >60m), so they are DELIBERATELY excluded from the
	// default DEFAULT_PACKAGES line and covered instead by --full / explicit
	// args. Assert against the DEFAULT_PACKAGES assignment itself, not the whole
	// script text (which names the giants in explanatory comments).
	defLine := ""
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "DEFAULT_PACKAGES=") {
			defLine = line
			break
		}
	}
	if defLine == "" {
		t.Fatalf("%s missing DEFAULT_PACKAGES assignment", rel)
	}
	for _, pkg := range []string{"./internal/queue", "./internal/recon"} {
		if !strings.Contains(defLine, pkg) {
			t.Errorf("%s default set missing fast package %q", rel, pkg)
		}
	}
	for _, giant := range []string{"./internal/store", "./internal/api", "./internal/engine", "./internal/toolexec"} {
		if strings.Contains(defLine, giant) {
			t.Errorf("%s default set must exclude slow giant %q (reachable via --full)", rel, giant)
		}
	}
	// --full must run the whole module so the excluded giants stay reachable.
	if !strings.Contains(script, "./...") {
		t.Errorf("%s --full must run ./... to keep the giants reachable", rel)
	}
	// No host Go/Node toolchain in the runner.
	for _, forbidden := range []string{"\ngo test", "npm ", "node "} {
		if strings.Contains(script, forbidden) {
			t.Errorf("%s must not invoke host %q", rel, strings.TrimSpace(forbidden))
		}
	}
}
