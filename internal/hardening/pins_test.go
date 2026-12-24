package hardening

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func fixtureDigest(label string) string {
	sum := sha256.Sum256([]byte("hardening-fixture:" + label))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func fixturePin(name, tag, digest string) ImagePin {
	return ImagePin{Name: name, Tag: tag, Digest: digest, VerifiedAt: "2026-12-23", Source: "fixture"}
}

func writeFixtureFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(body), 0o644))
	}
	return root
}

func formatViolations(vs []PinViolation) string {
	var b strings.Builder
	for _, v := range vs {
		fmt.Fprintf(&b, "\n  %s:%d ref=%q: %s", v.Path, v.Line, v.Ref, v.Reason)
	}
	return b.String()
}

func TestCheckImagePinsFromRules(t *testing.T) {
	digest := fixtureDigest("alpine:3.22")
	basePin := fixturePin("alpine", "3.22", digest)

	t.Run("unpinned FROM violation", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": "FROM alpine:3.22\n",
		})
		manifest := PinManifest{Dockerfiles: []string{"docker/a.Dockerfile"}}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.NotEmpty(t, vs)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "unpinned FROM alpine:3.22") {
				found = true
			}
		}
		require.True(t, found, "expected unpinned FROM violation, got %s", formatViolations(vs))
	})

	t.Run("digest-pinned FROM allowed", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": "FROM alpine:3.22@" + digest + "\n",
		})
		manifest := PinManifest{
			Dockerfiles: []string{"docker/a.Dockerfile"},
			Images:      []ImagePin{basePin},
		}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "pinned FROM must pass: %s", formatViolations(vs))
	})

	t.Run("scratch allowed", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": "FROM scratch\nCOPY x /x\n",
		})
		manifest := PinManifest{Dockerfiles: []string{"docker/a.Dockerfile"}}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "FROM scratch must pass: %s", formatViolations(vs))
	})

	t.Run("stage alias allowed", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": "FROM alpine:3.22@" + digest + " AS builder\nFROM builder AS final\n",
		})
		manifest := PinManifest{
			Dockerfiles: []string{"docker/a.Dockerfile"},
			Images:      []ImagePin{basePin},
		}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "stage alias reference must pass: %s", formatViolations(vs))
	})

	t.Run("dangling stage alias violation", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": "FROM final AS package\n",
		})
		manifest := PinManifest{Dockerfiles: []string{"docker/a.Dockerfile"}}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "dangling stage alias") {
				found = true
			}
		}
		require.True(t, found, "expected dangling stage alias violation, got %s", formatViolations(vs))
	})
}

func TestCheckImagePinsComposeRules(t *testing.T) {
	digest := fixtureDigest("node:24-alpine")
	baseDigest := fixtureDigest("alpine:3.22")

	t.Run("unpinned compose image violation", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"compose.yaml": "services:\n  web:\n    image: node:24-alpine\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "compose external image node:24-alpine must be pinned") {
				found = true
			}
		}
		require.True(t, found, "expected unpinned compose image violation, got %s", formatViolations(vs))
	})

	t.Run("pinned compose image ok", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"compose.yaml": "services:\n  web:\n    image: node:24-alpine@" + digest + "\n",
		})
		manifest := PinManifest{Images: []ImagePin{fixturePin("node", "24-alpine", digest)}}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "pinned compose image must pass: %s", formatViolations(vs))
	})

	t.Run("built service exempt without image and with local tag", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": "FROM alpine:3.22@" + baseDigest + "\n",
			"compose.yaml": "services:\n  gotool:\n    build:\n      context: .\n      dockerfile: docker/a.Dockerfile\n" +
				"  local:\n    image: pwnix-test:local\n    build:\n      context: .\n      dockerfile: docker/a.Dockerfile\n",
		})
		manifest := PinManifest{
			Dockerfiles: []string{"docker/a.Dockerfile"},
			Images:      []ImagePin{fixturePin("alpine", "3.22", baseDigest)},
		}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "build services must be exempt from external image rule: %s", formatViolations(vs))
	})
}

func TestCheckImagePinsSameTagDifferentDigests(t *testing.T) {
	d1 := fixtureDigest("alpine:3.22:one")
	d2 := fixtureDigest("alpine:3.22:two")
	root := writeFixtureFiles(t, map[string]string{
		"docker/a.Dockerfile": "FROM alpine:3.22@" + d1 + "\n",
		"docker/b.Dockerfile": "FROM alpine:3.22@" + d2 + "\n",
	})
	manifest := PinManifest{
		Dockerfiles: []string{"docker/a.Dockerfile", "docker/b.Dockerfile"},
		Images:      []ImagePin{fixturePin("alpine", "3.22", d1)},
	}
	vs, err := checkImagePinsWithManifest(root, manifest)
	require.NoError(t, err)
	found := false
	for _, v := range vs {
		if strings.Contains(v.Reason, "same repository/tag alpine:3.22 uses multiple digests") {
			found = true
		}
	}
	require.True(t, found, "expected same repository/tag different digest violation, got %s", formatViolations(vs))
	require.NotEmpty(t, vs)
}

func TestCheckImagePinsEmbeddedDockerfileSync(t *testing.T) {
	digest := fixtureDigest("alpine:3.22")
	const goSource = `package sandbox

const toolBaseImageRef = "alpine:3.22@` + "DIGEST" + `"

const toolDockerfile = ` + "`" + `FROM alpine:3.22@` + "DIGEST" + `
RUN echo hi
` + "`" + `
`
	goSourceExpanded := strings.ReplaceAll(goSource, "DIGEST", digest)
	dockerfile := "FROM alpine:3.22@" + digest + "\nRUN echo hi\n"

	manifest := PinManifest{
		Dockerfiles: []string{"docker/tool.Dockerfile"},
		Images:      []ImagePin{fixturePin("alpine", "3.22", digest)},
		Embedded: []EmbeddedConstant{
			{Name: "toolBaseImageRef", File: "internal/sandbox/tools.go", Kind: "base", Digest: digest},
			{Name: "toolDockerfile", File: "internal/sandbox/tools.go", Kind: "dockerfile", RepoDockerfile: "docker/tool.Dockerfile", BaseDigests: []string{digest}},
		},
	}

	t.Run("synced embedded Dockerfile and base constant ok", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/tool.Dockerfile":    dockerfile,
			"internal/sandbox/tools.go": goSourceExpanded,
		})
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "synced embedded constants must pass: %s", formatViolations(vs))
	})

	t.Run("embedded Dockerfile mismatch violation", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/tool.Dockerfile":    dockerfile + "RUN echo other\n",
			"internal/sandbox/tools.go": goSourceExpanded,
		})
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "is out of sync with docker/tool.Dockerfile") {
				found = true
			}
		}
		require.True(t, found, "expected embedded Dockerfile sync violation, got %s", formatViolations(vs))
	})

	t.Run("embedded constant absent from manifest violation", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/tool.Dockerfile":    dockerfile,
			"internal/sandbox/tools.go": goSourceExpanded,
		})
		missing := manifest
		missing.Embedded = []EmbeddedConstant{manifest.Embedded[0]}
		vs, err := checkImagePinsWithManifest(root, missing)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "embedded dockerfile constant toolDockerfile is not registered in the pin manifest") {
				found = true
			}
		}
		require.True(t, found, "expected unregistered embedded constant violation, got %s", formatViolations(vs))
	})

	t.Run("repo Dockerfile absent from manifest violation", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/tool.Dockerfile":    dockerfile,
			"internal/sandbox/tools.go": goSourceExpanded,
		})
		missing := manifest
		missing.Dockerfiles = nil
		vs, err := checkImagePinsWithManifest(root, missing)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "discovered Dockerfile docker/tool.Dockerfile is missing from the pin manifest") {
				found = true
			}
		}
		require.True(t, found, "expected missing repo Dockerfile manifest violation, got %s", formatViolations(vs))
	})
}

func TestCheckImagePinsManifestCompleteness(t *testing.T) {
	digest := fixtureDigest("alpine:3.22")

	t.Run("discovered Dockerfile ref without verified pin", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": "FROM alpine:3.22@" + digest + "\n",
		})
		manifest := PinManifest{Dockerfiles: []string{"docker/a.Dockerfile"}}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "has no matching verified pin in the pin manifest") {
				found = true
			}
		}
		require.True(t, found, "expected missing pin violation, got %s", formatViolations(vs))
	})

	t.Run("manifest entry for nonexistent Dockerfile", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{})
		manifest := PinManifest{Dockerfiles: []string{"docker/missing.Dockerfile"}}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "does not exist or is not a discovered") {
				found = true
			}
		}
		require.True(t, found, "expected nonexistent Dockerfile manifest violation, got %s", formatViolations(vs))
	})

	t.Run("manifest pin for nonexistent image", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{})
		manifest := PinManifest{Images: []ImagePin{fixturePin("alpine", "3.22", digest)}}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "is not referenced by any Dockerfile") {
				found = true
			}
		}
		require.True(t, found, "expected unused pin violation, got %s", formatViolations(vs))
	})

	t.Run("manifest skip entry without reason", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{})
		manifest := PinManifest{Skips: []SkipEntry{{Name: "pwnix-tools-browser:local", CapabilityTest: "TestX"}}}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "lacks a concrete reason") {
				found = true
			}
		}
		require.True(t, found, "expected skip without reason violation, got %s", formatViolations(vs))
	})

	t.Run("canonical tool image absent from manifest", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"internal/toolcatalog/manifests/tool.json": `{"image":"pwnix-tools-web2:local"}`,
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "catalog manifest references canonical image pwnix-tools-web2:local absent") {
				found = true
			}
		}
		require.True(t, found, "expected missing canonical image violation, got %s", formatViolations(vs))
	})

	t.Run("canonical skipped image missing reason and capability test", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"internal/toolcatalog/manifests/tool.json": `{"image":"pwnix-tools-web2:local"}`,
			"docker/web2.Dockerfile":                   "FROM scratch\n",
		})
		manifest := PinManifest{
			Dockerfiles: []string{"docker/web2.Dockerfile"},
			Canonical: []CanonicalImage{{
				ImageRef: "pwnix-tools-web2:local", Dockerfile: "docker/web2.Dockerfile", BuildStatus: "skipped",
			}},
		}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		var reasons []string
		for _, v := range vs {
			reasons = append(reasons, v.Reason)
		}
		joined := strings.Join(reasons, "\n")
		require.Contains(t, joined, "is skipped without a concrete reason")
		require.Contains(t, joined, "skip lacks a capability test")
		require.Contains(t, joined, "skip is absent from the pin manifest skip table")
	})

	t.Run("unknown capability test fails and existing test accepted", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"internal/sandbox/probe.go": "package sandbox\n\nconst probeImage = \"pwnix-test:local\"\n",
		})
		manifest := PinManifest{
			Canonical: []CanonicalImage{{
				ImageRef: "pwnix-test:local", BuildStatus: "skipped",
				SkipReason: "documented skip for fixture", CapabilityTest: "TestMissingCapability",
			}},
			Skips: []SkipEntry{{
				Name: "pwnix-test:local", Reason: "documented skip for fixture", CapabilityTest: "TestMissingCapability",
			}},
		}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		joined := formatViolations(vs)
		require.Contains(t, joined, "capability test TestMissingCapability referenced by canonical image pwnix-test:local does not exist in repo tests")

		root = writeFixtureFiles(t, map[string]string{
			"internal/sandbox/probe.go":      "package sandbox\n\nconst probeImage = \"pwnix-test:local\"\n",
			"internal/sandbox/probe_test.go": "package sandbox\n\nimport \"testing\"\n\nfunc TestExistingCapability(t *testing.T) {}\n",
		})
		manifest.Canonical[0].CapabilityTest = "TestExistingCapability"
		manifest.Skips[0].CapabilityTest = "TestExistingCapability"
		vs, err = checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "existing capability test must pass: %s", formatViolations(vs))
	})

	t.Run("manifest embedded registry entry nonexistent", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{})
		manifest := PinManifest{Embedded: []EmbeddedConstant{{Name: "missingDockerfile", File: "internal/sandbox/missing.go", Kind: "dockerfile"}}}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "does not exist") || strings.Contains(v.Reason, "does not exist in") || strings.Contains(v.Reason, "not found") {
				found = true
			}
		}
		require.True(t, found, "expected nonexistent embedded manifest violation, got %s", formatViolations(vs))
	})
}

func TestCheckImagePinsExclusions(t *testing.T) {
	root := writeFixtureFiles(t, map[string]string{
		"docs/example.md":                      "FROM alpine:3.22\n",
		"web/node_modules/pkg/Dockerfile":      "FROM alpine:3.22\nRUN apk add --no-cache ${EXTRA_PKGS}\n",
		"web/node_modules/pkg/scripts/fake.sh": "docker run --rm ubuntu:24.04 true\n",
		"web/.next/cache/Dockerfile":           "FROM alpine:3.22\n",
		"web/out/index.txt":                    "FROM alpine:3.22\n",
		".superpowers/note.md":                 "FROM alpine:3.22\n",
		".commandcode/taste/taste.md":          "FROM alpine:3.22\n",
		"docs/scripts/fake.sh":                 "docker run --rm alpine:3.22 true\n",
		"internal/sandbox/fixture_test.go":     "package sandbox\nconst testDockerfile = `FROM alpine:3.22\n`\nconst testImage = \"ubuntu:24.04\"\nconst packageExtra = \"${EXTRA_PKGS}\"\n",
		"internal/runtime/fixture_test.go":     "package runtime\nconst testDockerfile = `FROM alpine:3.22\n`\nconst testPinned = \"unknown.example/x:1@sha256:" + strings.Repeat("a", 64) + "\"\n",
		"scripts/comment-only.sh":              "#!/bin/sh\n# docker run --rm ubuntu:24.04 true\n# probeImage=\"alpine:3.22\"\n# apk add --no-cache ${EXTRA_PKGS}\necho ok\n",
	})
	vs, err := checkImagePinsWithManifest(root, PinManifest{})
	require.NoError(t, err)
	require.Empty(t, vs, "excluded paths/test fixtures must not be scanned: %s", formatViolations(vs))
}

func TestImagePins(t *testing.T) {
	root := filepath.Join("..", "..")
	vs, err := CheckImagePins(root)
	require.NoError(t, err)
	require.Empty(t, vs, "repository image pins/manifest must have zero violations:%s", formatViolations(vs))
}

func TestEmbeddedDockerfileSync(t *testing.T) {
	root := filepath.Join("..", "..")
	synced := 0
	for _, entry := range DefaultPinManifest.Embedded {
		if entry.Kind != "dockerfile" || entry.RepoDockerfile == "" {
			continue
		}
		synced++
		embedded, err := ExtractEmbeddedString(root, entry.File, entry.Name)
		require.NoError(t, err, "extract %s from %s", entry.Name, entry.File)
		repoBytes, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(entry.RepoDockerfile)))
		require.NoError(t, err, "read %s", entry.RepoDockerfile)
		require.Equal(t, string(repoBytes), embedded,
			"%s (%s) must stay byte-equal to %s", entry.Name, entry.File, entry.RepoDockerfile)
	}
	require.NotZero(t, synced, "expected at least one synced embedded Dockerfile")
	vs, err := CheckImagePins(root)
	require.NoError(t, err)
	for _, v := range vs {
		require.NotContains(t, v.Reason, "out of sync", "embedded Dockerfile sync violation: %+v", v)
	}
}

func TestPinManifestDigestAndMetadataShape(t *testing.T) {
	require.NotEmpty(t, DefaultPinManifest.Images)
	require.NotEmpty(t, DefaultPinManifest.Dockerfiles)
	require.NotEmpty(t, DefaultPinManifest.Embedded)
	require.NotEmpty(t, DefaultPinManifest.Canonical)
	require.NotEmpty(t, DefaultPinManifest.Skips)
	seen := map[string]bool{}
	for _, pin := range DefaultPinManifest.Images {
		require.Regexp(t, digestRE, pin.Digest, "pin %s", pin.Name)
		require.NotEmpty(t, pin.VerifiedAt, "pin %s", pin.Name)
		require.NotEmpty(t, pin.Source, "pin %s", pin.Name)
		require.Contains(t, pin.Source, "@"+pin.Digest, "pin source must be digest-qualified")
		require.Contains(t, pin.Source, "docker buildx imagetools inspect ")
		key := pin.Name + ":" + pin.Tag + "@" + pin.Digest
		require.False(t, seen[key], "duplicate pin %s", key)
		seen[key] = true
	}
	for _, skip := range DefaultPinManifest.Skips {
		require.NotEmpty(t, skip.Name)
		require.NotEmpty(t, skip.Reason)
		require.NotEmpty(t, skip.CapabilityTest)
	}
}

func TestCheckImagePinsScriptsGenericImageRefs(t *testing.T) {
	digest := fixtureDigest("unknown-example-app:v1")

	t.Run("unpinned ubuntu docker run violation", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"scripts/probe-unknown.sh": "#!/bin/sh\ndocker run --rm ubuntu:24.04 true\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "script image reference ubuntu:24.04 is not digest-pinned") {
				found = true
			}
		}
		require.True(t, found, "expected generic ubuntu:24.04 violation, got %s", formatViolations(vs))
	})

	t.Run("alpine probe fails", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"scripts/probe-unknown.sh": "docker run --rm alpine:3.22 true\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "script image reference alpine:3.22 is not digest-pinned") {
				found = true
			}
		}
		require.True(t, found, "expected alpine probe violation, got %s", formatViolations(vs))
	})

	t.Run("pinned unknown repo requires manifest pin and checked when present", func(t *testing.T) {
		ref := "unknown.example/team/app:v1@" + digest
		root := writeFixtureFiles(t, map[string]string{
			"scripts/probe-pinned.sh": "#!/bin/sh\ndocker run --rm --network none " + ref + " true\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "has no matching verified pin in the pin manifest") {
				found = true
			}
		}
		require.True(t, found, "pinned unknown repo without manifest pin must fail, got %s", formatViolations(vs))

		manifest := PinManifest{Images: []ImagePin{fixturePin("unknown.example/team/app", "v1", digest)}}
		vs, err = checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "pinned unknown repo registered in manifest must pass: %s", formatViolations(vs))
	})

	t.Run("--image flag generic checks", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"scripts/probe-image-flag.sh": "docker run --rm --image=ubuntu:24.04 true\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		require.NotEmpty(t, vs)
		pinnedRef := "unknown.example/team/app:v1@" + digest
		root = writeFixtureFiles(t, map[string]string{
			"scripts/probe-image-flag.sh": "#!/bin/sh\nIMAGE_REF=" + pinnedRef + "\ndocker run --rm --image \"$IMAGE_REF\" true\n",
		})
		vs, err = checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "has no matching verified pin") {
				found = true
			}
		}
		require.True(t, found, "pinned unknown --image ref without manifest pin must fail, got %s", formatViolations(vs))
		manifest := PinManifest{Images: []ImagePin{fixturePin("unknown.example/team/app", "v1", digest)}}
		vs, err = checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "pinned unknown --image ref registered must pass: %s", formatViolations(vs))
	})

	t.Run("shell variable literal resolved", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"scripts/probe-var.sh": "#!/bin/sh\nIMG=ubuntu:24.04\ndocker run --rm \"$IMG\" true\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "script image reference ubuntu:24.04 is not digest-pinned") {
				found = true
			}
		}
		require.True(t, found, "expected shell variable-resolved ubuntu:24.04 violation, got %s", formatViolations(vs))
	})

	t.Run("bare busybox image name violation", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"scripts/probe.sh": "docker run --rm busybox true\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "script image reference busybox is not digest-pinned") {
				found = true
			}
		}
		require.True(t, found, "expected bare busybox violation, got %s", formatViolations(vs))
	})

	t.Run("value-taking flags skipped including health-start-period", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"scripts/probe.sh": "docker run --rm --health-start-period 5s --health-cmd \"check\" ubuntu:24.04 true\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		foundUbuntu := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "script image reference ubuntu:24.04 is not digest-pinned") {
				foundUbuntu = true
			}
			require.NotContains(t, v.Ref, "5s", "value flag must not be treated as image")
			require.NotContains(t, v.Ref, "check", "value flag must not be treated as image")
		}
		require.True(t, foundUbuntu, "expected ubuntu:24.04 after --health-start-period 5s, got %s", formatViolations(vs))
	})

	t.Run("flag=value and boolean forms", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"scripts/probe.sh": "docker run --rm=true --health-start-period=5s ubuntu:24.04 true\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "script image reference ubuntu:24.04 is not digest-pinned") {
				found = true
			}
		}
		require.True(t, found, "expected ubuntu:24.04 with --flag=value forms, got %s", formatViolations(vs))
	})

	t.Run("docker pull and create bare names fail", func(t *testing.T) {
		for _, line := range []string{"docker pull busybox\n", "docker create --name x ubuntu true\n"} {
			root := writeFixtureFiles(t, map[string]string{"scripts/probe.sh": line})
			vs, err := checkImagePinsWithManifest(root, PinManifest{})
			require.NoError(t, err)
			found := false
			for _, v := range vs {
				if strings.Contains(v.Reason, "is not digest-pinned") && strings.Contains(v.Reason, "script image reference") {
					found = true
				}
			}
			require.True(t, found, "expected bare image violation for %q, got %s", line, formatViolations(vs))
		}
	})

	t.Run("variable indirection through value flag", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"scripts/probe.sh": "IMG=busybox\ndocker run --rm --health-start-period 5s \"$IMG\" true\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "script image reference busybox is not digest-pinned") {
				found = true
			}
		}
		require.True(t, found, "expected variable-indirected busybox violation, got %s", formatViolations(vs))
	})

	t.Run("unknown docker flag fails closed", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"scripts/probe.sh": "docker run --rm --definitely-unknown-flag value busybox true\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "unknown Docker flag --definitely-unknown-flag") {
				found = true
			}
		}
		require.True(t, found, "expected fail-closed unknown flag violation, got %s", formatViolations(vs))
	})
}

func TestCheckImagePinsEmbeddedImageConstants(t *testing.T) {
	digest := fixtureDigest("unknown.example/tool:v1")

	t.Run("unregistered bare known base const fails", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"internal/sandbox/probe.go": "package sandbox\n\nconst probeImage = \"alpine:3.22\"\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		var joined strings.Builder
		for _, v := range vs {
			joined.WriteString(v.Reason)
			joined.WriteString("\n")
		}
		require.Contains(t, joined.String(), "embedded image constant probeImage is not registered in the pin manifest")
		require.Contains(t, joined.String(), "embedded Go image reference alpine:3.22")
		require.Contains(t, joined.String(), "is not digest-pinned")
	})

	t.Run("pinned unknown repo const requires manifest pin and registration", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"internal/sandbox/probe.go": "package sandbox\n\nconst probeImage = \"unknown.example/tool:v1@" + digest + "\"\n",
		})
		vs, err := checkImagePinsWithManifest(root, PinManifest{})
		require.NoError(t, err)
		require.NotEmpty(t, vs)
		joined := formatViolations(vs)
		require.Contains(t, joined, "has no matching verified pin in the pin manifest")
		require.Contains(t, joined, "embedded image constant probeImage is not registered")

		manifest := PinManifest{
			Images: []ImagePin{fixturePin("unknown.example/tool", "v1", digest)},
			Embedded: []EmbeddedConstant{{
				Name: "probeImage", File: "internal/sandbox/probe.go", Kind: "image", Digest: digest,
			}},
		}
		vs, err = checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "registered pinned unknown repo const must pass: %s", formatViolations(vs))
	})

	t.Run("registered bare known base const still rejected", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"internal/sandbox/probe.go": "package sandbox\n\nconst probeImage = \"alpine:3.22\"\n",
		})
		alpineDigest := fixtureDigest("alpine:3.22")
		manifest := PinManifest{
			Images: []ImagePin{fixturePin("alpine", "3.22", alpineDigest)},
			Embedded: []EmbeddedConstant{{
				Name: "probeImage", File: "internal/sandbox/probe.go", Kind: "image", Digest: alpineDigest,
			}},
		}
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "embedded Go image reference alpine:3.22") && strings.Contains(v.Reason, "is not digest-pinned") {
				found = true
			}
		}
		require.True(t, found, "registered bare const must still be rejected as unpinned: %s", formatViolations(vs))
	})

	t.Run("desktop browser image constant registered in manifest", func(t *testing.T) {
		found := false
		for _, entry := range DefaultPinManifest.Embedded {
			if entry.Kind == "image" && entry.Name == "DesktopToolsBrowserImageRef" &&
				entry.File == "internal/sandbox/desktoptools.go" && entry.Digest == digestPlaywright {
				found = true
			}
		}
		require.True(t, found, "DesktopToolsBrowserImageRef must be registered in Embedded manifest")
	})
}

func TestCheckImagePinsApkPackageRules(t *testing.T) {
	digest := fixtureDigest("apk-alpine")
	base := "FROM alpine:3.22@" + digest + "\n"
	manifestFor := func(lims ...PackageLimitation) PinManifest {
		return PinManifest{
			Dockerfiles:        []string{"docker/a.Dockerfile"},
			Images:             []ImagePin{fixturePin("alpine", "3.22", digest)},
			PackageLimitations: lims,
		}
	}

	t.Run("exact pinned package allowed", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": base + "RUN apk add --no-cache bash=5.2.37-r0\n",
		})
		vs, err := checkImagePinsWithManifest(root, manifestFor())
		require.NoError(t, err)
		require.Empty(t, vs, "pinned apk package must pass: %s", formatViolations(vs))
	})

	t.Run("gotool style shell expansion violation", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": base + "RUN apk add --no-cache ${EXTRA_PKGS}\n",
		})
		vs, err := checkImagePinsWithManifest(root, manifestFor())
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "unpinned apk shell expansion ${EXTRA_PKGS}") {
				found = true
			}
		}
		require.True(t, found, "expected shell expansion violation, got %s", formatViolations(vs))
	})

	t.Run("dollar variable expansion violation", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": base + "RUN apk add --no-cache $EXTRA_PKGS\n",
		})
		vs, err := checkImagePinsWithManifest(root, manifestFor())
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "unpinned apk shell expansion $EXTRA_PKGS") {
				found = true
			}
		}
		require.True(t, found, "expected dollar expansion violation, got %s", formatViolations(vs))
	})

	t.Run("literal unpinned package rejected even with limitation waiver", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": base + "RUN apk add --no-cache jq\n",
		})
		manifest := manifestFor(PackageLimitation{
			Path:   "docker/a.Dockerfile",
			Reason: "blanket waiver mentioning jq and ${EXTRA_PKGS}",
		})
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "unpinned literal apk package jq") {
				found = true
			}
		}
		require.True(t, found, "literal unpinned jq must fail despite blanket limitation, got %s", formatViolations(vs))
	})

	t.Run("honest expansion limitation allowed", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": base + "RUN apk add --no-cache ${EXTRA_PKGS}\n",
		})
		manifest := manifestFor(PackageLimitation{
			Path:   "docker/a.Dockerfile",
			Reason: "optional EXTRA_PKGS expansion is operator-provided; base image is digest-pinned",
		})
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		require.Empty(t, vs, "honest limitation naming actual expansion token must pass: %s", formatViolations(vs))
	})

	t.Run("stale limitation without unpinned apk tokens rejected", func(t *testing.T) {
		root := writeFixtureFiles(t, map[string]string{
			"docker/a.Dockerfile": base + "RUN apk add --no-cache bash=5.2.37-r0\n",
		})
		manifest := manifestFor(PackageLimitation{Path: "docker/a.Dockerfile", Reason: "stale blanket waiver"})
		vs, err := checkImagePinsWithManifest(root, manifest)
		require.NoError(t, err)
		found := false
		for _, v := range vs {
			if strings.Contains(v.Reason, "has no unpinned apk tokens to document") {
				found = true
			}
		}
		require.True(t, found, "expected stale limitation violation, got %s", formatViolations(vs))
	})
}

func TestSecurityScanScriptContract(t *testing.T) {
	root := filepath.Join("..", "..")
	scriptPath := filepath.Join(root, "scripts", "security-scan.sh")
	info, err := os.Stat(scriptPath)
	require.NoError(t, err)
	require.NotZero(t, info.Mode().Perm()&0o111, "security-scan.sh must be executable")
	data, err := os.ReadFile(scriptPath)
	require.NoError(t, err)
	script := string(data)
	require.True(t, strings.HasPrefix(script, "#!/usr/bin/env bash\n"))
	require.Contains(t, script, "set -euo pipefail")
	for _, needle := range []string{
		"go list -m -e all",
		"go list -m all",
		"npm ls --all --json --package-lock-only",
		"<repo>/web:/src/web:ro",
		"--network none",
		"inventory_method",
		"verify-image-pins.sh",
		"security-reports",
		"inventory_failed",
		"--vuln",
		"PWNIX_ENABLE_VULN_SCAN=1",
		"skipped",
		"residual_risk",
	} {
		require.Contains(t, script, needle, "security-scan.sh contract missing %q", needle)
	}
	require.NotContains(t, script, "|| true", "security-scan.sh must not swallow failures")
	require.NotContains(t, script, "set +e", "security-scan.sh must keep strict mode")
	// Web inventory must be lockfile-only and self-contained: no ad-hoc
	// node_modules volume or compose web path dependency.
	for _, forbidden := range []string{
		"u6-web-node-modules",
		"web-node-modules",
		"PWNIX_SCAN_NODE_MODULES_VOLUME",
		"PWNIX_SCAN_WEB_USE_COMPOSE",
	} {
		require.NotContains(t, script, forbidden, "security-scan.sh must not depend on %q", forbidden)
	}
	// Any literal image reference in the script must be a verified pin from
	// the manifest (currently the pinned node image used for offline lockfile inventory).
	for _, match := range goPinnedRefRE.FindAllString(script, -1) {
		name, tag, digest, ok := parseImageRef(match)
		require.True(t, ok, "invalid pinned ref in security-scan.sh: %s", match)
		found := false
		for _, pin := range DefaultPinManifest.Images {
			if pin.Name == name && pin.Digest == digest && (tag == "" || pin.Tag == tag) {
				found = true
				break
			}
		}
		require.True(t, found, "security-scan.sh image reference %s is not in the verified pin manifest", match)
	}
	// No scanner service is claimed unless a digest-pinned one is verified.
	composePath := filepath.Join(root, "compose.yaml")
	composeData, err := os.ReadFile(composePath)
	require.NoError(t, err)
	compose := string(composeData)
	if strings.Contains(compose, "scanner:") {
		require.Regexp(t, `image:\s+\S+@sha256:[0-9a-f]{64}`, compose)
	}
}

func TestGotoolDockerfilePinsBashAndToolchain(t *testing.T) {
	root := filepath.Join("..", "..")
	data, err := os.ReadFile(filepath.Join(root, "docker", "gotool.Dockerfile"))
	require.NoError(t, err)
	body := string(data)
	require.Contains(t, body, "FROM golang:1.26-alpine@"+digestGolang126)
	var bashPin *PackagePin
	for i := range DefaultPinManifest.PackagePins {
		if DefaultPinManifest.PackagePins[i].Image == "docker/gotool.Dockerfile" && DefaultPinManifest.PackagePins[i].Package == "bash" {
			bashPin = &DefaultPinManifest.PackagePins[i]
		}
	}
	require.NotNil(t, bashPin, "gotool Dockerfile must have a verified bash PackagePin")
	require.Contains(t, body, "bash="+bashPin.Version)
	require.Contains(t, body, "python3="+packageVersionFor(t, "docker/gotool.Dockerfile", "python3"))
	// Race detector dev-only C toolchain: exact verified pins are required,
	// while normal builds keep CGO disabled by default.
	require.Contains(t, body, "gcc="+packageVersionFor(t, "docker/gotool.Dockerfile", "gcc"))
	require.Contains(t, body, "musl-dev="+packageVersionFor(t, "docker/gotool.Dockerfile", "musl-dev"))
	require.Contains(t, body, "ENV CGO_ENABLED=0")
}

func TestCertificationAndSoakRunnerScriptsContract(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(rel string) string {
		t.Helper()
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
		require.NoError(t, err)
		require.NotZero(t, info.Mode().Perm()&0o111, "%s must be executable", rel)
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		require.NoError(t, err)
		script := string(data)
		require.True(t, strings.HasPrefix(script, "#!/usr/bin/env bash\n"), "%s shebang", rel)
		require.Contains(t, script, "set -euo pipefail", "%s strict mode", rel)
		return script
	}

	soak := read("scripts/soak-suite.sh")
	for _, needle := range []string{
		"--profile", "--json", "quick", "full", "PWNIX_SOAK_FULL",
		"TestSoak|TestChaos", "-count=1", "-timeout",
		"./internal/store", "./internal/queue", "./internal/engine",
		"./internal/ratelimit", "./internal/api", "./internal/backup",
		"./internal/retention", "./internal/metrics", "./internal/hardening",
		"COMPOSE_PROJECT_NAME", "gotool",
	} {
		require.Contains(t, soak, needle, "soak-suite.sh contract missing %q", needle)
	}
	for _, forbidden := range []string{
		"GOCACHE=/tmp/go-build", "npm ", "npx ",
	} {
		require.NotContains(t, soak, forbidden, "soak-suite.sh must remain Docker-only")
	}

	cert := read("scripts/run-certification.sh")
	for _, needle := range []string{
		"--quick", "--full", "--out", "--skip-web-build", "--skip-race", "--with-vuln-scan",
		"verify-image-pins.sh", "repro-build-check.sh", "--web",
		"docker compose build rtd rtw", "gofmt -l .", "go vet ./...",
		"go test ./... -count=1 -timeout 20m",
		"CGO_ENABLED=1", "-race", "internal/store", "internal/hardening",
		"npm test", "npm run build", "docker compose build rtd",
		"soak-suite.sh", "security-scan.sh", "PWNIX_ENABLE_VULN_SCAN=1", "--vuln",
		"rtbackup", "TestBackup|TestDrill|TestRestore", "pwnix-backup.sh",
		"PWNIX_CERT_LIVE_LAB", "PWNIX_CERT_LIVE_LAB not set",
		"lab-apt-validate.sh", "lab-cloud-smoke.sh", "lab-research-smoke.sh", "lab-smoke.sh",
		"summary.json", "tsconfig.json", "next-env.d.ts", "tsconfig.tsbuildinfo",
		"web/out", "web/.next",
		"TestU3", "TestU4", "TestPOC", "TestBenchmark", "TestPlaybookE2E",
		"TestM6Engine", "TestM7CloudE2E",
		"pwnix-certification-v1", "canonicalize_out_path", "dir_is_prior_certification",
		"summary_has_schema_marker", "umask 077", "pwd -P",
		"must not be an ancestor", "not a prior pwnix-certification-v1 directory",
	} {
		require.Contains(t, cert, needle, "run-certification.sh contract missing %q", needle)
	}
	for _, forbidden := range []string{
		"GOCACHE=/tmp/go-build", "git push", "git commit", "npm audit fix",
		`chmod 700 "$OUT_DIR"`, `rm -rf "$OUT_DIR"`,
	} {
		require.NotContains(t, cert, forbidden, "run-certification.sh must not contain %q", forbidden)
	}

	dockerScript := read("scripts/pwnix-docker.sh")
	for _, needle := range []string{
		"certify [args]", "cmd_certify()", `certify) cmd_certify "$@" ;;`,
		`"$ROOT/scripts/run-certification.sh" "$@"`,
	} {
		require.Contains(t, dockerScript, needle, "pwnix-docker.sh contract missing %q", needle)
	}
}

func runCertificationScriptForTest(t *testing.T, root, script string, env []string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(script, args...)
	cmd.Dir = root
	cmd.Env = env
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), stderr.String(), 0
	}
	exitErr, ok := err.(*exec.ExitError)
	require.True(t, ok, "unexpected script error: %v", err)
	return stdout.String(), stderr.String(), exitErr.ExitCode()
}

func fakeDockerCertificationEnv(t *testing.T) []string {
	t.Helper()
	binDir := t.TempDir()
	dockerPath := filepath.Join(binDir, "docker")
	require.NoError(t, os.WriteFile(dockerPath, []byte("#!/bin/sh\necho 'fake docker invoked' >&2\nexit 1\n"), 0o755))
	env := make([]string, 0, len(os.Environ())+2)
	for _, entry := range os.Environ() {
		key := entry
		if i := strings.IndexByte(entry, '='); i >= 0 {
			key = entry[:i]
		}
		switch key {
		case "PATH", "PWNIX_CERT_OUT", "PWNIX_CERT_LIVE_LAB", "PWNIX_GOTOOL_IMAGE", "PWNIX_SKIP_COMPOSE_BUILD":
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	env = append(env, "COMPOSE_PROJECT_NAME=pwnix")
	return env
}

func TestCertificationRunnerOutputDirSafety(t *testing.T) {
	root := filepath.Join("..", "..")
	rootAbs, err := filepath.Abs(root)
	require.NoError(t, err)
	scriptPath := filepath.Join(rootAbs, "scripts", "run-certification.sh")
	env := fakeDockerCertificationEnv(t)
	const schemaMarker = `"schema": "pwnix-certification-v1"`

	t.Run("rejects traversal root and ancestor paths", func(t *testing.T) {
		for _, args := range [][]string{
			{"--out", "/tmp/.."},
			{"--out=.."},
			{"--out", ".."},
			{"--out", "/"},
			{"--out", filepath.Dir(rootAbs)},
			{"--out", ""},
			{"--out="},
		} {
			stdout, stderr, code := runCertificationScriptForTest(t, rootAbs, scriptPath, env, args...)
			require.Equal(t, 2, code, "args=%v stdout=%s stderr=%s", args, stdout, stderr)
			require.Empty(t, stdout)
			require.Contains(t, stderr, "ERROR", "args=%v", args)
		}
	})

	t.Run("rejects inside worktree and non-directory file", func(t *testing.T) {
		inside := filepath.Join(rootAbs, ".cert-out-inside-test-must-not-exist")
		_, stderr, code := runCertificationScriptForTest(t, rootAbs, scriptPath, env, "--out", inside)
		require.Equal(t, 2, code, stderr)
		_, statErr := os.Lstat(inside)
		require.True(t, os.IsNotExist(statErr), "inside-repo path must not be created")

		base := t.TempDir()
		filePath := filepath.Join(base, "not-a-dir")
		require.NoError(t, os.WriteFile(filePath, []byte("keep-file"), 0o644))
		_, stderr, code = runCertificationScriptForTest(t, rootAbs, scriptPath, env, "--out", filePath)
		require.Equal(t, 2, code, stderr)
		data, readErr := os.ReadFile(filePath)
		require.NoError(t, readErr)
		require.Equal(t, "keep-file", string(data))
		info, statErr := os.Stat(filePath)
		require.NoError(t, statErr)
		require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	})

	t.Run("preserves unrelated non-empty directory sentinel and mode", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o755))
		sentinelPath := filepath.Join(dir, "summary.json")
		sentinel := []byte(`{"sentinel":"keep"}`)
		require.NoError(t, os.WriteFile(sentinelPath, sentinel, 0o644))
		other := filepath.Join(dir, "notes.txt")
		require.NoError(t, os.WriteFile(other, []byte("keep"), 0o644))
		_, stderr, code := runCertificationScriptForTest(t, rootAbs, scriptPath, env, "--out", dir)
		require.Equal(t, 2, code, stderr)
		require.Contains(t, stderr, "non-empty")
		data, readErr := os.ReadFile(sentinelPath)
		require.NoError(t, readErr)
		require.Equal(t, sentinel, data)
		info, statErr := os.Stat(dir)
		require.NoError(t, statErr)
		require.Equal(t, os.FileMode(0o755), info.Mode().Perm())
		_, statErr = os.Stat(filepath.Join(dir, "step-1-verify-image-pins.log"))
		require.True(t, os.IsNotExist(statErr))
	})

	t.Run("rejects marker summary with unrelated files without touching it", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o755))
		summaryPath := filepath.Join(dir, "summary.json")
		require.NoError(t, os.WriteFile(summaryPath, []byte(`{"schema":"pwnix-certification-v1","steps":[]}`+"\n"), 0o644))
		extra := filepath.Join(dir, "keep.txt")
		require.NoError(t, os.WriteFile(extra, []byte("unrelated"), 0o644))
		_, stderr, code := runCertificationScriptForTest(t, rootAbs, scriptPath, env, "--out", dir)
		require.Equal(t, 2, code, stderr)
		data, readErr := os.ReadFile(extra)
		require.NoError(t, readErr)
		require.Equal(t, "unrelated", string(data))
		summaryData, readErr := os.ReadFile(summaryPath)
		require.NoError(t, readErr)
		require.Contains(t, string(summaryData), "pwnix-certification-v1")
		info, statErr := os.Stat(dir)
		require.NoError(t, statErr)
		require.Equal(t, os.FileMode(0o755), info.Mode().Perm())
	})

	t.Run("rejects malformed prior summary without modifying it", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o755))
		summaryPath := filepath.Join(dir, "summary.json")
		bad := []byte("{\"schema\":\"pwnix-certification-v1\",")
		require.NoError(t, os.WriteFile(summaryPath, bad, 0o644))
		_, stderr, code := runCertificationScriptForTest(t, rootAbs, scriptPath, env, "--out", dir)
		require.Equal(t, 2, code, stderr)
		data, readErr := os.ReadFile(summaryPath)
		require.NoError(t, readErr)
		require.Equal(t, bad, data)
		info, statErr := os.Stat(dir)
		require.NoError(t, statErr)
		require.Equal(t, os.FileMode(0o755), info.Mode().Perm())
	})

	t.Run("allows existing empty dir without chmod and writes failure summary", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o755))
		_, stderr, code := runCertificationScriptForTest(t, rootAbs, scriptPath, env, "--out", dir)
		require.Equal(t, 1, code, stderr)
		info, statErr := os.Stat(dir)
		require.NoError(t, statErr)
		require.Equal(t, os.FileMode(0o755), info.Mode().Perm(), "pre-existing output dir mode must not be changed")
		summaryData, readErr := os.ReadFile(filepath.Join(dir, "summary.json"))
		require.NoError(t, readErr)
		summary := string(summaryData)
		require.Contains(t, summary, schemaMarker)
		require.Contains(t, summary, `"ok": false`)
		_, statErr = os.Stat(filepath.Join(dir, "step-1-verify-image-pins.log"))
		require.NoError(t, statErr, "failure path must still record step log")
	})

	t.Run("fresh dir is created 0700 and records failure summary", func(t *testing.T) {
		base := t.TempDir()
		out := filepath.Join(base, "fresh-parent", "cert")
		_, stderr, code := runCertificationScriptForTest(t, rootAbs, scriptPath, env, "--out", out)
		require.Equal(t, 1, code, stderr)
		info, statErr := os.Stat(out)
		require.NoError(t, statErr)
		require.True(t, info.IsDir())
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
		summaryData, readErr := os.ReadFile(filepath.Join(out, "summary.json"))
		require.NoError(t, readErr)
		summary := string(summaryData)
		require.Contains(t, summary, schemaMarker)
		require.Contains(t, summary, `"ok": false`)
		_, statErr = os.Stat(filepath.Join(out, "step-1-verify-image-pins.log"))
		require.NoError(t, statErr)
	})

	t.Run("reuses valid prior certification dir and only cleans known files", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "summary.json"),
			[]byte(`{"schema":"pwnix-certification-v1","mode":"quick","steps":[]}`+"\n"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "step-99-old.log"), []byte("old"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "summary.json.tmp"), []byte("tmp"), 0o644))
		_, stderr, code := runCertificationScriptForTest(t, rootAbs, scriptPath, env, "--out", dir)
		require.Equal(t, 1, code, stderr)
		info, statErr := os.Stat(dir)
		require.NoError(t, statErr)
		require.Equal(t, os.FileMode(0o755), info.Mode().Perm(), "pre-existing cert dir mode must not be changed")
		_, statErr = os.Stat(filepath.Join(dir, "step-99-old.log"))
		require.True(t, os.IsNotExist(statErr), "known prior log must be cleaned")
		_, statErr = os.Stat(filepath.Join(dir, "summary.json.tmp"))
		require.True(t, os.IsNotExist(statErr), "known prior tmp summary must be cleaned")
		summaryData, readErr := os.ReadFile(filepath.Join(dir, "summary.json"))
		require.NoError(t, readErr)
		summary := string(summaryData)
		require.Contains(t, summary, schemaMarker)
		require.Contains(t, summary, `"ok": false`)
		_, statErr = os.Stat(filepath.Join(dir, "step-1-verify-image-pins.log"))
		require.NoError(t, statErr)
	})

	t.Run("help exits zero without docker", func(t *testing.T) {
		noDockerEnv := make([]string, 0, len(os.Environ()))
		for _, entry := range os.Environ() {
			if strings.HasPrefix(entry, "PATH=") {
				continue
			}
			noDockerEnv = append(noDockerEnv, entry)
		}
		noDockerEnv = append(noDockerEnv, "PATH=/usr/bin:/bin")
		stdout, stderr, code := runCertificationScriptForTest(t, rootAbs, scriptPath, noDockerEnv, "--help")
		require.Equal(t, 0, code, stderr)
		require.Contains(t, stdout, "Usage: scripts/run-certification.sh")
		require.Contains(t, stdout, "pwnix-certification-v1")
	})
}

func packageVersionFor(t *testing.T, image, pkg string) string {
	t.Helper()
	for _, pp := range DefaultPinManifest.PackagePins {
		if pp.Image == image && pp.Package == pkg {
			return pp.Version
		}
	}
	t.Fatalf("missing package pin %s in %s", pkg, image)
	return ""
}

func TestReconImagesInPinManifest(t *testing.T) {
	required := map[string]string{
		"pwnix-tools-web:local":     "docker/recon-web.Dockerfile",
		"pwnix-tools-web-gpl:local": "docker/recon-web-gpl.Dockerfile",
		"pwnix-tools-pcap:local":    "docker/recon-pcap.Dockerfile",
	}
	found := map[string]CanonicalImage{}
	for _, c := range DefaultPinManifest.Canonical {
		found[c.ImageRef] = c
	}
	for ref, df := range required {
		c, ok := found[ref]
		require.True(t, ok, "canonical image %s missing from pin manifest", ref)
		require.Equal(t, df, c.Dockerfile)
		require.Equal(t, "verified", c.BuildStatus)
		require.NotEmpty(t, c.BuildSource)
		require.NotEmpty(t, c.VerifiedAt)
		require.NotEmpty(t, c.EmbeddedConst)
		require.Equal(t, "TestReconImagesEmbeddedSyncAndPins", c.CapabilityTest)
		require.Contains(t, DefaultPinManifest.Dockerfiles, df)
	}
}
