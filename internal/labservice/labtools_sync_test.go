package labservice

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/phase3"
	"pwnix/internal/sandbox"
	"pwnix/internal/toolcatalog"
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
	require.Empty(t, sliver.UnavailableReason)
	chisel, ok := LookupDescriptor("chisel")
	require.True(t, ok)
	require.Equal(t, phase3.PivotChiselVersion, chisel.Version)
	ligolo, ok := LookupDescriptor("ligolo-ng")
	require.True(t, ok)
	require.Equal(t, phase3.PivotLigoloVersion, ligolo.Version)

	// Skipped descriptors fail closed with metadata aligned to phase3 skip
	// reasons; Responder is omitted from the tools image/wrapper and marked
	// unavailable with its verified license.
	responder, ok := LookupDescriptor("responder")
	require.True(t, ok)
	require.Equal(t, phase3.ResponderPinnedVersion, responder.Version)
	require.Equal(t, "GPL-3.0-only", responder.License)
	require.Equal(t, phase3.ResponderUnavailableReason, responder.UnavailableReason)
	require.Contains(t, responder.UnavailableReason, "root")
	for name, want := range map[string]string{
		"caldera": phase3.CalderaUnavailableReason,
		"mythic":  phase3.MythicUnavailableReason,
		"empire":  phase3.EmpireUnavailableReason,
	} {
		d, ok := LookupDescriptor(name)
		require.True(t, ok, name)
		require.Equal(t, want, d.UnavailableReason, name)
		skip, skipped := sandbox.LabImageSkipFor(d.Image)
		require.True(t, skipped, name)
		require.Equal(t, skip.Reason, d.UnavailableReason, name)
	}
	// U3 extended the canonical tools image with the bounded Responder wrapper
	// while the legacy M7 descriptor remains unavailable for its own adapter.
	toolsSpec, ok := sandbox.LookupToolImage(phase3.ImageLabTools)
	require.True(t, ok)
	require.Contains(t, toolsSpec.BuildFiles, "lab-tools/rt-responder")
	_, manifestPresent := toolcatalog.Get("responder_action")
	require.False(t, manifestPresent, "Responder must not be registered as a manifest")
}
