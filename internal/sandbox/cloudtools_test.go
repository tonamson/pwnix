package sandbox

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCloudToolImagesPinsLicensesAndSkips(t *testing.T) {
	versions := CloudToolVersions()
	require.Equal(t, map[string]string{
		"prowler":          "5.55.0",
		"pacu":             "1.7.0",
		"stratus-red-team": "2.39.0",
		"cloud_enum":       "0.9",
		"scoutsuite":       "5.14.0",
	}, versions)
	licenses := CloudToolLicenses()
	require.Equal(t, "Apache-2.0", licenses["prowler"])
	require.Equal(t, "BSD-3-Clause", licenses["pacu"])
	require.Equal(t, "Apache-2.0", licenses["stratus-red-team"])
	require.Equal(t, "MIT", licenses["cloud_enum"])
	require.Equal(t, "GPL-2.0-only", licenses["scoutsuite"])
	for _, skip := range CloudToolCapabilitySkips() {
		require.NotEmpty(t, skip.Reason, "skip entries must carry exact documented reason")
	}
	// Embedded build context equality with repo Dockerfiles.
	require.Equal(t, string(m7RepoFile(t, "docker/cloud-tools.Dockerfile")), cloudToolsDockerfile)
	require.Equal(t, string(m7RepoFile(t, "docker/cloud-scoutsuite.Dockerfile")), cloudScoutsuiteDockerfile)
	require.True(t, strings.HasPrefix(cloudToolsBaseImageRef, "alpine:3.22@sha256:"))
	require.True(t, strings.HasPrefix(cloudScoutsuiteBaseImageRef, "alpine:3.22@sha256:"))
	_, ok := LookupToolImage(cloudToolsImage)
	require.True(t, ok)
	_, ok = LookupToolImage(cloudScoutsuiteImage)
	require.True(t, ok)
}
