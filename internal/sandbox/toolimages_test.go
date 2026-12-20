package sandbox

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

var toolImageTestSeq atomic.Int64

func testToolImageRef(prefix string) string {
	return fmt.Sprintf("rt-test-%s-%d:local", prefix, toolImageTestSeq.Add(1))
}

func clearFakeFailure(fe *fakeEngine, op string) {
	fe.mu.Lock()
	delete(fe.failures, op)
	fe.mu.Unlock()
}

func TestToolImageRegistryRegisterLookupValidation(t *testing.T) {
	require.Error(t, RegisterToolImage(ToolImageSpec{}))
	ref := testToolImageRef("empty")
	require.Error(t, RegisterToolImage(ToolImageSpec{ImageRef: ref}))
	require.Error(t, RegisterToolImage(ToolImageSpec{ImageRef: "  ", BaseImageRef: "alpine:3.22", Dockerfile: "FROM alpine:3.22\n"}))
	require.Error(t, RegisterToolImage(ToolImageSpec{ImageRef: ref, BaseImageRef: "alpine:3.22", Dockerfile: "  "}))
	require.Error(t, RegisterToolImage(ToolImageSpec{
		ImageRef: ref, BaseImageRef: "alpine:3.22", Dockerfile: "FROM alpine:3.22\n",
		BuildFiles: map[string][]byte{"../evil": []byte("x")},
	}))
	require.Error(t, RegisterToolImage(ToolImageSpec{
		ImageRef: ref, BaseImageRef: "alpine:3.22", Dockerfile: "FROM alpine:3.22\n",
		BuildFiles: map[string][]byte{"/abs": []byte("x")},
	}))
	require.Error(t, RegisterToolImage(ToolImageSpec{
		ImageRef: ref, BaseImageRef: "alpine:3.22", Dockerfile: "FROM alpine:3.22\n",
		BuildFiles: map[string][]byte{"Dockerfile": []byte("x")},
	}))
	require.Error(t, RegisterToolImage(ToolImageSpec{
		ImageRef: ref, BaseImageRef: "alpine:3.22", Dockerfile: "FROM alpine:3.22\n",
		Checksum: "not-a-checksum",
	}))

	spec := ToolImageSpec{
		ImageRef:     ref,
		BaseImageRef: "alpine:3.22",
		Dockerfile:   "FROM alpine:3.22\nCOPY helper /usr/local/bin/helper\n",
		BuildFiles:   map[string][]byte{"helper": []byte("helper-binary")},
		Checksum:     "sha256:" + strings.Repeat("a", 64),
	}
	require.NoError(t, RegisterToolImage(spec))
	require.Error(t, RegisterToolImage(spec), "duplicate image ref must be rejected")

	got, ok := LookupToolImage(ref)
	require.True(t, ok)
	require.Equal(t, spec.Dockerfile, got.Dockerfile)
	require.Equal(t, spec.BuildFiles["helper"], got.BuildFiles["helper"])

	// Lookup returns copies that cannot mutate registry state.
	got.BuildFiles["helper"][0] = 'X'
	got.Dockerfile = "tampered"
	again, ok := LookupToolImage(ref)
	require.True(t, ok)
	require.Equal(t, "helper-binary", string(again.BuildFiles["helper"]))
	require.Equal(t, spec.Dockerfile, again.Dockerfile)

	_, ok = LookupToolImage("unknown:local")
	require.False(t, ok)
	_, ok = LookupToolImage(ref + "-missing")
	require.False(t, ok)
}

func TestToolImageLazyBuildContextAndNoStartupBuild(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	m := NewManager(fe.client(t), t.TempDir())

	// Startup never builds registered tool images.
	ref := testToolImageRef("lazy")
	spec := ToolImageSpec{
		ImageRef:     ref,
		BaseImageRef: "alpine:3.22",
		Dockerfile:   "FROM alpine:3.22\nCOPY helper /usr/local/bin/helper\n",
		BuildFiles: map[string][]byte{
			"helper":     []byte("helper-binary"),
			"z-note.txt": []byte("note"),
		},
	}
	require.NoError(t, RegisterToolImage(spec))
	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent(ref))
	require.Empty(t, fe.buildCalls())
	require.Empty(t, fe.pullCalls())

	// First use builds lazily from the registry spec.
	require.NoError(t, m.EnsureToolImage(context.Background(), ref))
	require.True(t, fe.imagePresent(ref))
	builds := fe.buildCalls()
	require.Len(t, builds, 1)
	require.Equal(t, ref, builds[0].Tag)
	entries := tarEntriesMap(t, builds[0].Tar)
	require.ElementsMatch(t, []string{"Dockerfile", "helper", "z-note.txt"}, tarEntryNames(entries))
	require.Equal(t, spec.Dockerfile, string(entries["Dockerfile"].Data))
	require.Equal(t, int64(0o644), entries["Dockerfile"].Mode)
	require.Equal(t, "helper-binary", string(entries["helper"].Data))
	require.Equal(t, "note", string(entries["z-note.txt"].Data))

	pulls := fe.pullCalls()
	require.Len(t, pulls, 1)
	require.Equal(t, "alpine", pulls[0].FromImage)
	require.Equal(t, "3.22", pulls[0].Tag)

	// Subsequent use is a no-op.
	require.NoError(t, m.EnsureToolImage(context.Background(), ref))
	require.Len(t, fe.buildCalls(), 1)
}

func TestToolImageLazyBuildConcurrentAndFailureIsolation(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	m := NewManager(fe.client(t), t.TempDir())
	ref := testToolImageRef("concurrent")
	require.NoError(t, RegisterToolImage(ToolImageSpec{
		ImageRef: ref, BaseImageRef: "alpine:3.22",
		Dockerfile: "FROM alpine:3.22\n",
	}))
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = m.EnsureToolImage(context.Background(), ref)
		}(i)
	}
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	require.Len(t, fe.buildCalls(), 1, "per-image lock must serialize concurrent builds")

	// Missing spec fails clearly.
	err := m.EnsureToolImage(context.Background(), "unregistered-tool:local")
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "no lazy builder")

	// A failed build for one tool image does not break other image specs.
	badRef := testToolImageRef("bad")
	goodRef := testToolImageRef("good")
	require.NoError(t, RegisterToolImage(ToolImageSpec{
		ImageRef: badRef, BaseImageRef: "alpine:3.22", Dockerfile: "FROM alpine:3.22\n",
	}))
	require.NoError(t, RegisterToolImage(ToolImageSpec{
		ImageRef: goodRef, BaseImageRef: "alpine:3.22", Dockerfile: "FROM alpine:3.22\n",
	}))
	fe.fail("image-build", http.StatusInternalServerError)
	err = m.EnsureToolImage(context.Background(), badRef)
	require.Error(t, err)
	require.Contains(t, err.Error(), "build failed")
	attempted := false
	for _, req := range fe.requestsFor("image-build") {
		if req.Query.Get("t") == badRef {
			attempted = true
		}
	}
	require.True(t, attempted)
	clearFakeFailure(fe, "image-build")
	require.NoError(t, m.EnsureToolImage(context.Background(), goodRef))
	require.True(t, fe.imagePresent(goodRef))
	require.False(t, fe.imagePresent(badRef))
}

func TestToolImageIntelToolsMigrationAndStartupRegression(t *testing.T) {
	spec, ok := LookupToolImage("pwnix-intel-tools:local")
	require.True(t, ok, "existing intel tools image must be registered in generic registry")
	require.Equal(t, intelToolsBaseImageRef, spec.BaseImageRef)
	require.Equal(t, intelToolsDockerfile, spec.Dockerfile)

	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	fe.markImage(intelToolsBaseImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent("pwnix-intel-tools:local"))
	require.Empty(t, fe.buildCalls())
	require.NoError(t, m.EnsureIntelToolsImage(context.Background()))
	require.True(t, fe.imagePresent("pwnix-intel-tools:local"))
	require.Len(t, fe.buildCalls(), 1)
	entries := tarEntriesMap(t, fe.buildCalls()[0].Tar)
	require.ElementsMatch(t, []string{"Dockerfile"}, tarEntryNames(entries))
	require.Equal(t, intelToolsDockerfile, string(entries["Dockerfile"].Data))
}

func TestToolImageCustomIntelToolsImageBuildsRequestedRef(t *testing.T) {
	fe := newFakeEngine(t)
	fe.markImage("rtguard:local")
	fe.markImage("pwnix-sandbox-web:local")
	fe.markImage(intelToolsBaseImageRef)
	m := NewManager(fe.client(t), t.TempDir())
	customRef := testToolImageRef("custom-intel")
	m.IntelToolsImage = customRef

	require.NoError(t, m.EnsureImages(context.Background()))
	require.False(t, fe.imagePresent(customRef))
	require.Empty(t, fe.buildCalls())

	require.NoError(t, m.EnsureIntelToolsImage(context.Background()))
	require.True(t, fe.imagePresent(customRef), "requested custom ref must exist after build")
	require.False(t, fe.imagePresent("pwnix-intel-tools:local"), "default ref must not be built for custom ref")
	builds := fe.buildCalls()
	require.Len(t, builds, 1)
	require.Equal(t, customRef, builds[0].Tag)
	entries := tarEntriesMap(t, builds[0].Tar)
	require.ElementsMatch(t, []string{"Dockerfile"}, tarEntryNames(entries))
	require.Equal(t, intelToolsDockerfile, string(entries["Dockerfile"].Data))

	// Inspect requests must target the custom ref (pre-build and post-build
	// verification), not the legacy default ref.
	customPath := "/images/" + url.PathEscape(customRef) + "/json"
	var customInspects int
	for _, req := range fe.requestsFor("image-inspect") {
		require.NotEqual(t, "/images/pwnix-intel-tools:local/json", req.Path)
		if req.Path == customPath {
			customInspects++
		}
	}
	require.GreaterOrEqual(t, customInspects, 2, "must inspect requested ref before and after build")

	// Subsequent call is a no-op.
	require.NoError(t, m.EnsureIntelToolsImage(context.Background()))
	require.Len(t, fe.buildCalls(), 1)
}
