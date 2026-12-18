package labservice

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/phase3"
	"rtresearch/internal/sandbox"
)

// TestDescriptorImageAvailabilitySyncWithLabToolsRegistry ensures every image
// referenced by a Phase 3 service descriptor is either registered in the
// sandbox lazy image registry (verified pinned build) or explicitly recorded
// in the documented image capability skip list (fail-closed unavailable).
func TestDescriptorImageAvailabilitySyncWithLabToolsRegistry(t *testing.T) {
	refs := DescriptorImageRefs()
	require.NotEmpty(t, refs)
	for _, ref := range refs {
		spec, registered := sandbox.LookupToolImage(ref)
		skip, skipped := sandbox.LabImageSkipFor(ref)
		if registered {
			require.False(t, skipped, "image %s cannot be both registered and skipped", ref)
			require.Equal(t, ref, spec.ImageRef)
			require.NotEmpty(t, spec.BaseImageRef)
			require.NotEmpty(t, spec.Dockerfile)
			require.Regexp(t, `^sha256:[0-9a-f]{64}$`, spec.Checksum)
			continue
		}
		require.True(t, skipped, "descriptor image %s must be registered or documented as skipped", ref)
		require.NotEmpty(t, skip.Reason)
		require.NotEmpty(t, skip.Tool)
	}
	for _, ref := range []string{phase3.ImageLabTools, phase3.ImageSliver, phase3.ImagePivot} {
		require.Contains(t, refs, ref)
		_, registered := sandbox.LookupToolImage(ref)
		require.True(t, registered, "verified descriptor image %s must be registered", ref)
	}
	for _, ref := range []string{phase3.ImageCaldera, phase3.ImageMythic, phase3.ImageEmpire} {
		require.Contains(t, refs, ref)
		skip, skipped := sandbox.LabImageSkipFor(ref)
		require.True(t, skipped, "unverified optional descriptor image %s must be in skip list", ref)
		require.True(t, strings.TrimSpace(skip.Reason) != "")
		_, registered := sandbox.LookupToolImage(ref)
		require.False(t, registered, "skipped descriptor image %s must not be registered", ref)
	}
	// Verified service descriptors use versions matching the pinned images.
	sliver, ok := LookupDescriptor("sliver")
	require.True(t, ok)
	require.Equal(t, phase3.SliverPinnedVersion, sliver.Version)
	responder, ok := LookupDescriptor("responder")
	require.True(t, ok)
	require.Equal(t, phase3.ResponderPinnedVersion, responder.Version)
	chisel, ok := LookupDescriptor("chisel")
	require.True(t, ok)
	require.Equal(t, phase3.PivotChiselVersion, chisel.Version)
	ligolo, ok := LookupDescriptor("ligolo-ng")
	require.True(t, ok)
	require.Equal(t, phase3.PivotLigoloVersion, ligolo.Version)
}
