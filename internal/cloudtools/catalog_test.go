package cloudtools

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCloudResearchHostAllowlistExact(t *testing.T) {
	want := []string{
		"s3.amazonaws.com",
		"*.s3.amazonaws.com",
		"blob.core.windows.net",
		"*.blob.core.windows.net",
		"storage.googleapis.com",
		"*.storage.googleapis.com",
		"digitaloceanspaces.com",
		"*.digitaloceanspaces.com",
		"cloudflarestorage.com",
		"*.cloudflarestorage.com",
	}
	got := ResearchCloudStorageHosts()
	require.Equal(t, want, got)
	// Callers cannot mutate the catalog.
	got[0] = "evil.example.com"
	require.Equal(t, want, ResearchCloudStorageHosts())
}

func TestCloudMatchResearchStorageHostAllowed(t *testing.T) {
	allowed := []string{
		"s3.amazonaws.com",
		"bucket.s3.amazonaws.com",
		"my-bucket.s3.amazonaws.com",
		"a.b.s3.amazonaws.com",
		"blob.core.windows.net",
		"acct.blob.core.windows.net",
		"storage.googleapis.com",
		"bucket.storage.googleapis.com",
		"digitaloceanspaces.com",
		"bucket.digitaloceanspaces.com",
		"cloudflarestorage.com",
		"bucket.cloudflarestorage.com",
		"S3.AMAZONAWS.COM",
	}
	for _, host := range allowed {
		require.True(t, MatchResearchCloudStorageHost(host), host)
		require.NoError(t, ValidateResearchCloudStorageHost(host), host)
	}
}

func TestCloudMatchResearchStorageHostDenied(t *testing.T) {
	denied := []string{
		"",
		"evil.example.com",
		"s3.amazonaws.com.evil.com",
		"evil-s3.amazonaws.com",
		"buckets3.amazonaws.com",
		"s3.amazonaws.com:443",
		"bucket.s3.amazonaws.com:443",
		"https://s3.amazonaws.com",
		"https://bucket.s3.amazonaws.com",
		"bucket.s3.amazonaws.com/path",
		"*.s3.amazonaws.com",
		"*",
		"169.254.169.254",
		"metadata.google.internal",
		"localhost",
		"127.0.0.1",
		"user@bucket.s3.amazonaws.com",
		"bucket.s3.amazonaws.com\u0000.evil",
		" bucket.s3.amazonaws.com",
		"bucket.s3.amazonaws.com ",
		"-bad.s3.amazonaws.com",
		"bucket-.s3.amazonaws.com",
		"foo..s3.amazonaws.com",
		".s3.amazonaws.com",
		"s3.amazonaws.com.",
		strings.Repeat("a", 64) + ".s3.amazonaws.com",
	}
	for _, host := range denied {
		require.False(t, MatchResearchCloudStorageHost(host), host)
		require.Error(t, ValidateResearchCloudStorageHost(host), host)
	}
}

func TestCloudProwlerCatalogBounds(t *testing.T) {
	services := ProwlerServices()
	require.Len(t, services, ProwlerMaxServices)
	require.Equal(t, 30, ProwlerMaxServices)
	seen := map[string]bool{}
	for _, service := range services {
		require.True(t, ValidProwlerService(service), service)
		require.False(t, seen[service], "duplicate service %q", service)
		seen[service] = true
	}
	require.False(t, ValidProwlerService("not-a-service"))
	require.False(t, ValidProwlerService("s3 "))

	require.NoError(t, ValidateProwlerSelection([]string{"iam", "s3"}, []string{"iam_root_mfa", "s3-bucket_public"}))
	for _, bad := range []string{"", "IAM", "has space", "has.dot", "--flag", strings.Repeat("a", 65)} {
		require.False(t, ValidProwlerCheck(bad), bad)
		require.Error(t, ValidateProwlerSelection(nil, []string{bad}), bad)
	}
	require.Error(t, ValidateProwlerSelection([]string{"s3", "s3"}, nil))
	require.Error(t, ValidateProwlerSelection([]string{"unknown"}, nil))
	require.Error(t, ValidateProwlerSelection(nil, []string{"a", "a"}))

	tooManyServices := make([]string, ProwlerMaxServices+1)
	for i := range tooManyServices {
		tooManyServices[i] = services[i%len(services)]
	}
	require.Error(t, ValidateProwlerSelection(tooManyServices, nil))
	tooManyChecks := make([]string, ProwlerMaxChecks+1)
	for i := range tooManyChecks {
		tooManyChecks[i] = "check_" + strings.Repeat("x", i%4) + string(rune('a'+i%26))
	}
	require.Error(t, ValidateProwlerSelection(nil, tooManyChecks))

	require.Equal(t, []string{"critical", "high", "medium", "low", "informational"}, ProwlerSeverities())
	for _, sev := range ProwlerSeverities() {
		require.True(t, ValidProwlerSeverity(sev), sev)
	}
	for _, sev := range []string{"", "HIGH", "unknown", "info"} {
		require.False(t, ValidProwlerSeverity(sev), sev)
	}
}

func TestCloudRegionAllowlist(t *testing.T) {
	for _, region := range []string{
		"us-east-1", "eu-west-2", "ap-southeast-1", "us-central1", "europe-west1",
		"asia-east1", "australia-southeast1", "northamerica-northeast1",
		"eastus", "westeurope", "centralindia", "southeastasia",
	} {
		require.True(t, ValidRegion(region), region)
	}
	for _, region := range []string{
		"", "us", "us-east-1;rm -rf /", "us-east-1 ", "US-EAST-1", "mars-east-1",
		"global", "us-east-99", "--region", "eastus.evil.com", "us-east-1\n",
	} {
		require.False(t, ValidRegion(region), region)
	}
}

func TestCloudPacuActionCatalogDeterministic(t *testing.T) {
	names := PacuActionNames()
	require.Len(t, names, len(PacuReadActions())+len(PacuMutatingActions()))
	require.NotEmpty(t, PacuReadActions())
	require.NotEmpty(t, PacuMutatingActions())
	seen := map[string]bool{}
	for _, name := range names {
		require.False(t, seen[name], name)
		seen[name] = true
		spec, ok := LookupPacuAction(name)
		require.True(t, ok, name)
		require.Equal(t, name, spec.Action)
		require.NotEmpty(t, spec.Argv)
		require.Equal(t, "--module", spec.Argv[0])
		require.Contains(t, spec.Argv, "--session")
		again, ok := LookupPacuAction(name)
		require.True(t, ok)
		require.Equal(t, spec, again)
		require.Equal(t, spec.Mutating, IsPacuMutating(name))

		// Mutating actions map to distinct module names and are flagged.
		if spec.Mutating {
			require.Contains(t, PacuMutatingActions(), name)
			require.NotEqual(t, name, spec.Argv[1])
		} else {
			require.Contains(t, PacuReadActions(), name)
			require.Equal(t, name, spec.Argv[1])
		}
	}
	require.True(t, IsPacuMutating("iam_backdoor_users_keys"))
	require.False(t, IsPacuMutating("whoami"))

	for _, bad := range []string{
		"", "--exec", "-c", "whoami --debug", "whoami;id", "whoami$(id)",
		"whoami\nrm", "unknown_action", "iam__backdoor_users_keys",
	} {
		_, ok := LookupPacuAction(bad)
		require.False(t, ok, bad)
		require.False(t, IsPacuMutating(bad), bad)
	}
}

func TestCloudStratusTechniqueCatalogDeterministic(t *testing.T) {
	ids := StratusTechniqueIDs()
	require.NotEmpty(t, ids)
	seen := map[string]bool{}
	for _, id := range ids {
		require.False(t, seen[id], id)
		seen[id] = true
		tech, ok := LookupStratusTechnique(id)
		require.True(t, ok, id)
		require.Equal(t, id, tech.ID)
		require.Contains(t, []string{"aws", "azure", "gcp"}, tech.Provider)
		require.True(t, strings.HasPrefix(id, tech.Provider+"."), id)
		require.Equal(t, []string{"--technique", id, "--detonate", "--cleanup"}, tech.Argv)
		provider, ok := StratusProviderForTechnique(id)
		require.True(t, ok)
		require.Equal(t, tech.Provider, provider)
		require.NoError(t, ValidateStratusTechniqueProvider(id, tech.Provider))
		require.Contains(t, StratusTechniquesForProvider(tech.Provider), id)

		other := "azure"
		if tech.Provider == "azure" {
			other = "aws"
		}
		require.Error(t, ValidateStratusTechniqueProvider(id, other))
	}
	for _, provider := range []string{"aws", "azure", "gcp"} {
		require.NotEmpty(t, StratusTechniquesForProvider(provider), provider)
	}
	require.Empty(t, StratusTechniquesForProvider("oracle"))

	for _, bad := range []string{
		"", "--technique", "aws.unknown.technique", "aws.defense-evasion.cloudtrail-stop --cleanup",
		"aws.defense-evasion.cloudtrail-stop;id", "unknown",
	} {
		_, ok := LookupStratusTechnique(bad)
		require.False(t, ok, bad)
		require.Error(t, ValidateStratusTechniqueProvider(bad, "aws"), bad)
	}
}
