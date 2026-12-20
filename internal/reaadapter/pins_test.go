package reaadapter

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

func TestREAPins(t *testing.T) {
	require.Equal(t, "7.1.0", REAPins.Version)
	require.Equal(t, "24.22.1", REAPins.NodeVersion)
	require.Equal(t, "pwnix-tools-rea:local", REAPins.ImageRef)
	require.Equal(t, "sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg==", REAPins.NPMIntegrity)
	require.Regexp(t, regexp.MustCompile(`^sha512-[A-Za-z0-9+/]{86}==$`), REAPins.NPMIntegrity)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), REAPins.ImageDigest)
	require.NotEmpty(t, REAPins.ImageDigest)
	require.NoError(t, ValidatePins(REAPins))

	valid := REAPins
	cases := []struct {
		name string
		edit func(*Pins)
		code string
	}{
		{"rea latest", func(p *Pins) { p.Version = "latest" }, platform.CodeREAVersionUnverified},
		{"rea empty", func(p *Pins) { p.Version = "" }, platform.CodeREAVersionUnverified},
		{"rea mismatch", func(p *Pins) { p.Version = "7.0.0" }, platform.CodeREAVersionUnverified},
		{"node latest", func(p *Pins) { p.NodeVersion = "latest" }, platform.CodeREANodeUnsupported},
		{"node empty", func(p *Pins) { p.NodeVersion = "" }, platform.CodeREANodeUnsupported},
		{"node mismatch", func(p *Pins) { p.NodeVersion = "22.23.4" }, platform.CodeREANodeUnsupported},
		{"image latest", func(p *Pins) { p.ImageRef = "pwnix-tools-rea:latest" }, platform.CodeREAVersionUnverified},
		{"image empty", func(p *Pins) { p.ImageRef = "" }, platform.CodeREAVersionUnverified},
		{"image mismatch", func(p *Pins) { p.ImageRef = "other:local" }, platform.CodeREAVersionUnverified},
		{"integrity latest", func(p *Pins) { p.NPMIntegrity = "latest" }, platform.CodeREAIntegrityMismatch},
		{"integrity empty", func(p *Pins) { p.NPMIntegrity = "" }, platform.CodeREAIntegrityMismatch},
		{"integrity bad format", func(p *Pins) { p.NPMIntegrity = "sha512-short==" }, platform.CodeREAIntegrityMismatch},
		{"integrity mismatch", func(p *Pins) { p.NPMIntegrity = "sha512-" + strings.Repeat("A", 86) + "==" }, platform.CodeREAIntegrityMismatch},
		{"digest empty", func(p *Pins) { p.ImageDigest = "" }, platform.CodeREAVersionUnverified},
		{"digest latest", func(p *Pins) { p.ImageDigest = "latest" }, platform.CodeREAVersionUnverified},
		{"digest malformed", func(p *Pins) { p.ImageDigest = "sha256:abc" }, platform.CodeREAVersionUnverified},
		{"digest mismatch", func(p *Pins) { p.ImageDigest = "sha256:" + strings.Repeat("f", 64) }, platform.CodeREAVersionUnverified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pins := valid
			tc.edit(&pins)
			err := ValidatePins(pins)
			require.Error(t, err)
			require.Equal(t, tc.code, platform.Code(err), err.Error())
		})
	}

	// The canonical image digest must equal the verified local image pin and
	// the Dockerfile base pin must remain the verified Node 24.22.1 digest.
	require.Equal(t, PinnedImageDigest, REAPins.ImageDigest)
	require.Equal(t, "node:24.22.1-bookworm-slim@"+PinnedBaseImageDigest, PinnedBaseImageRef)
}
