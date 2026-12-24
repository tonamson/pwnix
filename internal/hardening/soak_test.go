package hardening

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func soakHardeningIterations(t *testing.T, defQuick, defFull, maxQuick, maxFull int) int {
	t.Helper()
	full := strings.TrimSpace(os.Getenv("PWNIX_SOAK_FULL")) == "1"
	def, max := defQuick, maxQuick
	if full {
		def, max = defFull, maxFull
	}
	if raw := strings.TrimSpace(os.Getenv("PWNIX_SOAK_ITER")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > max {
				n = max
			}
			return n
		}
	}
	return def
}

func TestSoakHardeningDeterministicPinsScanManifest(t *testing.T) {
	iter := soakHardeningIterations(t, 3, 10, 10, 30)
	repoRoot := filepath.Join("..", "..")
	vs, err := CheckImagePins(repoRoot)
	require.NoError(t, err)
	require.Empty(t, vs, "repository image pins/manifest must have zero violations:%s", formatViolations(vs))

	jsonA, err := PinManifestJSON()
	require.NoError(t, err)
	jsonB, err := PinManifestJSON()
	require.NoError(t, err)
	require.True(t, bytes.Equal(jsonA, jsonB), "PinManifestJSON must be deterministic")
	var manifestDoc map[string]any
	require.NoError(t, json.Unmarshal(jsonA, &manifestDoc))
	for _, key := range []string{"Images", "Dockerfiles", "Embedded", "Canonical", "Skips"} {
		require.Contains(t, manifestDoc, key)
	}
	require.NotEmpty(t, DefaultPinManifest.Images)
	require.NotEmpty(t, DefaultPinManifest.PackagePins)

	for i := 0; i < iter; i++ {
		alpineDigest := fixtureDigest(fmt.Sprintf("soak-alpine-%d", i))
		appDigest := fixtureDigest(fmt.Sprintf("soak-app-%d", i))
		basePin := fixturePin("alpine", "3.22", alpineDigest)
		appPin := fixturePin("unknown.example/app", "v1", appDigest)
		dockerfile := "FROM alpine:3.22@" + alpineDigest + "\nRUN echo soak\n"
		script := "#!/bin/sh\ndocker run --rm --network none unknown.example/app:v1@" + appDigest + " true\n"
		compose := "services:\n  web:\n    image: alpine:3.22@" + alpineDigest + "\n"
		goSource := "package sandbox\n\nconst soakBaseImage = \"alpine:3.22@" + alpineDigest + "\"\n"
		manifest := PinManifest{
			Dockerfiles: []string{"docker/a.Dockerfile"},
			Images:      []ImagePin{basePin, appPin},
			Embedded: []EmbeddedConstant{{
				Name: "soakBaseImage", File: "internal/sandbox/soak.go", Kind: "image", Digest: alpineDigest,
			}},
		}
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile":      dockerfile,
			"scripts/probe.sh":         script,
			"compose.yaml":             compose,
			"internal/sandbox/soak.go": goSource,
		})
		first, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, first, "iteration %d valid fixture:%s", i, formatViolations(first))
		second, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Equal(t, first, second, "scan must be deterministic")

		// Mutate the fixture to an unpinned Dockerfile; the scan must fail closed
		// with a deterministic violation rather than silently passing.
		require.NoError(t, os.WriteFile(filepath.Join(root, "docker", "a.Dockerfile"), []byte("FROM alpine:3.22\n"), 0o644))
		mutated, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.NotEmpty(t, mutated)
		foundUnpinned := false
		for _, v := range mutated {
			if strings.Contains(v.Reason, "unpinned FROM alpine:3.22") {
				foundUnpinned = true
			}
		}
		require.True(t, foundUnpinned, "iteration %d mutation not detected:%s", i, formatViolations(mutated))
	}

	// Same repository/tag with conflicting digests and hostile script flags
	// must remain fail-closed across repeated scans.
	d1 := fixtureDigest("conflict-one")
	d2 := fixtureDigest("conflict-two")
	root := writeFixtureFiles(t, map[string]string{
		"docker/a.Dockerfile": "FROM alpine:3.22@" + d1 + "\n",
		"docker/b.Dockerfile": "FROM alpine:3.22@" + d2 + "\n",
		"scripts/probe.sh":    "#!/bin/sh\ndocker run --rm --unknown-flag value alpine:3.22@" + d1 + " true\n",
	})
	manifest := PinManifest{
		Dockerfiles: []string{"docker/a.Dockerfile", "docker/b.Dockerfile"},
		Images:      []ImagePin{fixturePin("alpine", "3.22", d1)},
	}
	for i := 0; i < 2; i++ {
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		joined := formatViolations(vs)
		require.Contains(t, joined, "same repository/tag alpine:3.22 uses multiple digests")
		require.Contains(t, joined, "unknown Docker flag --unknown-flag")
	}
}
