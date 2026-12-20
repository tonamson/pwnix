package toolcatalog

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDataCatalogPinnedVerifiedChecksums(t *testing.T) {
	require.NoError(t, ValidateDataCatalog())
	sets := ListDataSets()
	require.Len(t, sets, 6)

	expected := map[string]struct {
		path   string
		sha256 string
		commit string
		source string
		max    int64
	}{
		"dir-small":       {"seclists/dir-small.txt", "47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a", SecListsCommit, "SecLists", 256 * 1024},
		"dir-medium":      {"seclists/dir-medium.txt", "2cd8c7b89a9981abeb9edae42e7aff923fb43f626d4887fe1689b2dc7e92950f", SecListsCommit, "SecLists", 2 * 1024 * 1024},
		"dns-small":       {"seclists/dns-small.txt", "e331367c140298cb179114fdeefa78f58f696219f0dec017a28bb79487cfcf19", SecListsCommit, "SecLists", 128 * 1024},
		"users-small":     {"seclists/users-small.txt", "8aa737d5cdf42c19b11afe1deb392ae15d3bd8f90d2608b5b63860f28c2c7c6e", SecListsCommit, "SecLists", 256 * 1024},
		"passwords-small": {"seclists/passwords-small.txt", "c63d5e4ccc31344d662583cc39ca4bd5bd20517ff1d24501f0c4e0c22d9b722a", SecListsCommit, "SecLists", 512 * 1024},
		"payloads-index":  {"payloads/payloads-index.json", "88752c53579ac4d6765446a8aa6f46514190bfa4a996b4b35dd9144a9c239588", PayloadsAllTheThingsCommit, "PayloadsAllTheThings", 2 * 1024 * 1024},
	}
	require.Equal(t, "5f007371eecc99c4a2c335b806f78cf5fc03cf57", SecListsCommit)
	require.Equal(t, "40ec65b3d4b2d48f7879791ef5066b4e481f42cb", PayloadsAllTheThingsCommit)

	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex40 := regexp.MustCompile(`^[0-9a-f]{40}$`)
	var totalMax int64
	seen := map[string]bool{}
	for _, ds := range sets {
		want, ok := expected[ds.ID]
		require.True(t, ok, "unexpected dataset ID %q", ds.ID)
		require.False(t, seen[ds.ID], "duplicate dataset ID %q", ds.ID)
		seen[ds.ID] = true
		require.Equal(t, want.path, ds.Path)
		require.Equal(t, want.sha256, ds.SHA256)
		require.Regexp(t, hex64, ds.SHA256, "dataset %q sha256 must be pinned 64-hex", ds.ID)
		require.Equal(t, want.commit, ds.SourceCommit)
		require.Regexp(t, hex40, ds.SourceCommit)
		require.Equal(t, want.source, ds.Source)
		require.Equal(t, "MIT", ds.License)
		require.Equal(t, want.max, ds.MaxBytes)
		require.True(t, ValidDataCategory(ds.Category))
		totalMax += ds.MaxBytes
		got, ok := GetDataSet(ds.ID)
		require.True(t, ok)
		require.Equal(t, ds, got)
	}
	require.LessOrEqual(t, totalMax, MaxTotalDataBytes)
	for id := range expected {
		require.True(t, seen[id], "missing dataset %q", id)
	}

	// Real pinned values are present in the data-pack Dockerfile and helper
	// script so build-time verification and catalog values stay in sync.
	df, err := os.ReadFile(filepath.Join("..", "..", "docker", "data-pack.Dockerfile"))
	require.NoError(t, err)
	dockerfile := string(df)
	for _, want := range []string{
		"alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
		SecListsCommit,
		PayloadsAllTheThingsCommit,
		"4dbaf5eaac0a06963cb0ddc66b841d654f97adf2efed526598f0f7a4ab4f1b20",
		"391e1a9b69b7cd84384470f4ab8cc044090261024988449a8f7f10fb75a072ec",
		"sha256sum -c -",
		"/opt/pwnix-data/manifest.json",
		"USER 65532:65532",
	} {
		require.Contains(t, dockerfile, want)
	}
	for _, ds := range sets {
		require.Contains(t, dockerfile, ds.SHA256, "dataset %q sha256 must be verified in Dockerfile", ds.ID)
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "docker", "payloads-index.py"))
	require.NoError(t, err)
	for _, want := range []string{SecListsCommit, PayloadsAllTheThingsCommit, "MAX_PAYLOAD_BYTES = 8 * 1024 * 1024", "MAX_INDEX_BYTES = 2 * 1024 * 1024"} {
		require.Contains(t, string(script), want)
	}
	// Every allowlisted payload category has at least one staged file.
	for _, category := range DataCategories() {
		require.Contains(t, string(script), `"`+category+`"`)
	}
	require.NotContains(t, strings.ToLower(dockerfile), "curl")
}

func TestDataCatalogRejectsInvalidPinnedMetadata(t *testing.T) {
	original := append([]DataSet(nil), dataSets...)
	t.Cleanup(func() { dataSets = original })

	withMutated := func(mutate func(*DataSet)) error {
		dataSets = append([]DataSet(nil), original...)
		mutate(&dataSets[0])
		return ValidateDataCatalog()
	}
	require.Error(t, withMutated(func(ds *DataSet) { ds.SHA256 = "" }), "empty sha256 must be rejected")
	require.Error(t, withMutated(func(ds *DataSet) { ds.SHA256 = strings.Repeat("A", 64) }), "uppercase sha256 must be rejected")
	require.Error(t, withMutated(func(ds *DataSet) { ds.SHA256 = "not-a-checksum" }))
	require.Error(t, withMutated(func(ds *DataSet) { ds.SourceCommit = "" }))
	require.Error(t, withMutated(func(ds *DataSet) { ds.SourceCommit = "deadbeef" }))
	require.Error(t, withMutated(func(ds *DataSet) { ds.Path = "../etc/passwd" }))
	require.Error(t, withMutated(func(ds *DataSet) { ds.MaxBytes = MaxDataSetBytes + 1 }))
	dataSets = append([]DataSet(nil), original...)
}

func TestDataCategoriesFixedOrder(t *testing.T) {
	want := []string{
		"xss", "sqli", "ssrf", "command-injection",
		"file-inclusion", "directory-traversal", "ssti", "graphql-api",
	}
	got := DataCategories()
	require.Equal(t, want, got)
	got[0] = "tampered"
	require.Equal(t, want, DataCategories(), "DataCategories must return a copy")
	for _, category := range want {
		require.True(t, ValidDataCategory(category))
	}
	require.False(t, ValidDataCategory(""))
	require.False(t, ValidDataCategory("other"))
	id, err := ValidateDatasetID("payloads-index")
	require.NoError(t, err)
	require.Equal(t, "payloads-index", id)
	_, err = ValidateDatasetID("../etc/passwd")
	require.Error(t, err)
}
