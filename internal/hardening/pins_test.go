package hardening

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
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
		"docs/example.md":                  "FROM alpine:3.22\n",
		"web/node_modules/pkg/Dockerfile":  "FROM alpine:3.22\n",
		"web/.next/cache/Dockerfile":       "FROM alpine:3.22\n",
		"web/out/index.txt":                "FROM alpine:3.22\n",
		".superpowers/note.md":             "FROM alpine:3.22\n",
		".commandcode/taste/taste.md":      "FROM alpine:3.22\n",
		"internal/sandbox/fixture_test.go": "package sandbox\nconst testDockerfile = `FROM alpine:3.22\n`\n",
		"internal/runtime/fixture_test.go": "package runtime\nconst testDockerfile = `FROM alpine:3.22\n`\n",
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
