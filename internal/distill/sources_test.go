package distill

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
)

func TestSourceBundleCapsDedupAndMissingSources(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()

	refs := make([]string, 15)
	for i := range refs {
		refs[i] = fmt.Sprintf("https://example.test/reference/%02d", i)
	}
	h.seedCVE("CVE-2025-2000", refs)
	metadataOnly, err := h.svc.BuildSourceBundle(ctx, "CVE-2025-2000")
	require.NoError(t, err)
	require.Empty(t, metadataOnly.Sources)
	require.NotEmpty(t, metadataOnly.LicenseNote)
	require.Len(t, metadataOnly.SourceHash, 64)
	require.Len(t, metadataOnly.References, distillReferenceCount)
	require.Contains(t, strings.Join(metadataOnly.Warnings, "; "), "metadata-only")
	metadataHash := metadataOnly.SourceHash
	again, err := h.svc.BuildSourceBundle(ctx, "CVE-2025-2000")
	require.NoError(t, err)
	require.Equal(t, metadataHash, again.SourceHash)

	h.seedCVE("CVE-2025-2001", refs)
	bigText := strings.Repeat("A", 20*1024)
	big := h.seedSource("CVE-2025-2001", "src_00_big", "HTTPS://Example.TEST/advisory/", "Big advisory", "advisory", bigText)
	h.seedSource("CVE-2025-2001", "src_01_dup_url", "https://example.test/advisory", "Duplicate URL", "advisory", "duplicate")
	_, err = h.st.UpsertKBSource(ctx, domain.KBSource{
		ID: "src_02_dup_artifact", CVEID: "CVE-2025-2001", Kind: "advisory",
		URL: "https://example.test/artifact-duplicate", Title: "Duplicate artifact",
		ArtifactID: big.ArtifactID, SHA256: big.SHA256, FetchedAt: h.now.Add(-time.Hour),
		LicenseNote: "CC-BY-4.0", Trust: domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	_, err = h.st.UpsertKBSource(ctx, domain.KBSource{
		ID: "src_03_missing", CVEID: "CVE-2025-2001", Kind: "advisory",
		URL: "https://example.test/missing-artifact", Title: "Missing artifact",
		ArtifactID: "art_missing", FetchedAt: h.now.Add(-time.Hour),
		LicenseNote: "CC-BY-4.0", Trust: domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	for i := 0; i < 25; i++ {
		h.seedSource("CVE-2025-2001", fmt.Sprintf("src_%02d_unique", i), fmt.Sprintf("https://example.test/unique/%02d", i), "Unique", "advisory", "")
	}

	bundle, err := h.svc.BuildSourceBundle(ctx, "CVE-2025-2001")
	require.NoError(t, err)
	require.LessOrEqual(t, len(bundle.Sources), distillSourceCount)
	seenURL := map[string]bool{}
	seenArtifact := map[string]bool{}
	totalText := 0
	var bigTextSeen string
	var bigArtifactSeen bool
	for _, src := range bundle.Sources {
		require.False(t, seenURL[src.URL], "duplicate URL %s", src.URL)
		seenURL[src.URL] = true
		if src.ArtifactID != "" {
			require.False(t, seenArtifact[src.ArtifactID], "duplicate artifact %s", src.ArtifactID)
			seenArtifact[src.ArtifactID] = true
		}
		require.LessOrEqual(t, len(src.Text), distillSourceBytes)
		totalText += len(src.Text)
		if src.ArtifactID == big.ArtifactID {
			bigTextSeen = src.Text
			bigArtifactSeen = true
		}
	}
	require.LessOrEqual(t, totalText, distillSourceTotal)
	require.True(t, bigArtifactSeen)
	require.Len(t, bigTextSeen, distillSourceBytes)
	require.Len(t, bundle.References, distillReferenceCount)
	joinedWarnings := strings.Join(bundle.Warnings, "; ")
	require.Contains(t, joinedWarnings, "truncated")
	require.Contains(t, joinedWarnings, "unreadable")
	require.Contains(t, joinedWarnings, "source cap")

	// Per-source PoC cap and writeup cap.
	h.seedCVE("CVE-2025-2002", nil)
	h.seedPOC("CVE-2025-2002", "poc_big", "https://example.test/poc/big", strings.Repeat("P", 20*1024))
	pocBundle, err := h.svc.BuildSourceBundle(ctx, "CVE-2025-2002")
	require.NoError(t, err)
	require.Len(t, pocBundle.Sources, 1)
	require.Contains(t, pocBundle.Sources[0].Kind, "poc")
	require.LessOrEqual(t, len(pocBundle.Sources[0].Text), distillPOCBytes)
	require.Equal(t, distillPOCBytes, len(pocBundle.Sources[0].Text))

	h.seedCVE("CVE-2025-2003", nil)
	source := h.seedSource("CVE-2025-2003", "src_writeup", "", "Writeup source", "advisory", "summary")
	h.seedWriteup("CVE-2025-2003", "writeup_big", source, strings.Repeat("W", 20*1024))
	writeupBundle, err := h.svc.BuildSourceBundle(ctx, "CVE-2025-2003")
	require.NoError(t, err)
	var writeupLen int
	for _, src := range writeupBundle.Sources {
		if src.Kind == "kb_writeup" {
			writeupLen = len(src.Text)
		}
	}
	require.Equal(t, distillSourceBytes, writeupLen)

	// The 64 KiB total cap holds across multiple maximum-size sources.
	h.seedCVE("CVE-2025-2004", nil)
	for i := 0; i < 5; i++ {
		h.seedSource("CVE-2025-2004", fmt.Sprintf("src_total_%d", i), fmt.Sprintf("https://example.test/total/%d", i), "Total", "advisory", strings.Repeat(string(rune('A'+i)), 16*1024))
	}
	totalBundle, err := h.svc.BuildSourceBundle(ctx, "CVE-2025-2004")
	require.NoError(t, err)
	total := 0
	for _, src := range totalBundle.Sources {
		total += len(src.Text)
	}
	require.LessOrEqual(t, total, distillSourceTotal)
	require.Contains(t, strings.Join(totalBundle.Warnings, "; "), "total source text cap")

	// A title change must change the source hash.
	changed := big
	changed.Title = "Changed advisory title"
	_, err = h.st.UpsertKBSource(ctx, changed)
	require.NoError(t, err)
	changedBundle, err := h.svc.BuildSourceBundle(ctx, "CVE-2025-2001")
	require.NoError(t, err)
	require.NotEqual(t, bundle.SourceHash, changedBundle.SourceHash)

	_, err = h.svc.BuildSourceBundle(ctx, "CVE-2099-0000")
	require.ErrorIs(t, err, ErrDistillCVENotFound)
}

func TestSourceBundleDedupesSameURLSourceAndWriteup(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedCVE("CVE-2025-2025", nil)
	source := h.seedSource("CVE-2025-2025", "src_same", "https://example.test/same", "Same source", "advisory", "source body")
	h.seedWriteup("CVE-2025-2025", "writeup_same", source, "writeup body")
	bundle, err := h.svc.BuildSourceBundle(ctx, "CVE-2025-2025")
	require.NoError(t, err)
	require.Len(t, bundle.Sources, 1, "URL dedupe applies across source and writeup")
	require.Equal(t, "https://example.test/same", bundle.Sources[0].URL)
	require.Equal(t, "kb_source:advisory", bundle.Sources[0].Kind)
}

func TestSourceBundleMetadataCap(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedCVE("CVE-2025-2050", nil)
	versions := make([]string, 10)
	for i := range versions {
		versions[i] = strings.Repeat("v", 200)
	}
	versionsJSON, err := json.Marshal(versions)
	require.NoError(t, err)
	for i := 0; i < 30; i++ {
		_, err := h.st.UpsertKBProduct(ctx, domain.KBProduct{
			ID: fmt.Sprintf("prod_%02d", i), CVEID: "CVE-2025-2050",
			Vendor: "Vendor", Product: fmt.Sprintf("Product %02d", i),
			VersionsJSON: string(versionsJSON), CPEEntriesJSON: string(versionsJSON),
			Source: "test",
		})
		require.NoError(t, err)
	}
	bundle, err := h.svc.BuildSourceBundle(ctx, "CVE-2025-2050")
	require.NoError(t, err)
	require.LessOrEqual(t, len(bundle.CVEData), distillMetadataBytes)
	require.Contains(t, strings.Join(bundle.Warnings, "; "), "CVE metadata truncated")
}

func TestSourceBundleNoArtifactStoreStillWarns(t *testing.T) {
	h := newCompileHarness(t)
	h.seedCVE("CVE-2025-2100", nil)
	h.seedSource("CVE-2025-2100", "src_1", "https://example.test/one", "One", "advisory", "text")
	h.svc.Artifacts = nil
	h.svc.KB.Artifacts = nil
	bundle, err := h.svc.BuildSourceBundle(context.Background(), "CVE-2025-2100")
	require.NoError(t, err)
	require.Len(t, bundle.Sources, 1)
	require.Empty(t, bundle.Sources[0].Text)
	require.Contains(t, strings.Join(bundle.Warnings, "; "), "unreadable")
}

func TestSourceBundleUsesLocalCatalogs(t *testing.T) {
	h := newCompileHarness(t)
	h.seedCVE("CVE-2025-2200", nil)
	bundle, err := h.svc.BuildSourceBundle(context.Background(), "CVE-2025-2200")
	require.NoError(t, err)
	require.Len(t, bundle.TechniqueCatalog, 2)
	require.Equal(t, "T1059", bundle.TechniqueCatalog[0].ID)
	require.Equal(t, "T1190", bundle.TechniqueCatalog[1].ID)
	require.Equal(t, []string{"http_probe", "web_fetch"}, bundle.ProbeTools)
}

func TestSourceBundleSkipsEmptyCandidateAndInvalidURL(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedCVE("CVE-2025-2300", nil)
	_, err := h.st.UpsertKBSource(ctx, domain.KBSource{
		ID: "src_empty", CVEID: "CVE-2025-2300", Kind: "advisory",
		FetchedAt: h.now, Trust: domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	_, err = h.st.UpsertKBSource(ctx, domain.KBSource{
		ID: "src_invalid", CVEID: "CVE-2025-2300", Kind: "advisory",
		URL: "not a url", FetchedAt: h.now, Trust: domain.ArtifactUntrusted,
	})
	require.NoError(t, err)
	bundle, err := h.svc.BuildSourceBundle(ctx, "CVE-2025-2300")
	require.NoError(t, err)
	require.Empty(t, bundle.Sources)
	joined := strings.Join(bundle.Warnings, "; ")
	require.Contains(t, joined, "no URL or artifact")
	require.Contains(t, joined, "invalid URL")
}
