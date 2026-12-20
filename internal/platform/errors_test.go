package platform_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
	"pwnix/internal/v4contract"
)

func TestPlatformCodeReadsV4ContractError(t *testing.T) {
	err := v4contract.ValidatePins(v4contract.Pins{REAVersion: "latest"})
	require.Error(t, err)
	require.Equal(t, platform.CodeREAVersionUnverified, platform.Code(err))
	require.True(t, platform.IsCode(err, platform.CodeREAVersionUnverified))
	require.Equal(t, platform.CodeREAVersionUnverified, platform.Code(fmt.Errorf("wrapped: %w", err)))

	nodeErr := v4contract.ValidatePins(v4contract.Pins{
		REAVersion: "7.1.0", NodeVersion: "latest", ImageRef: "pwnix-tools-rea:local",
	})
	require.Error(t, nodeErr)
	require.Equal(t, platform.CodeREANodeUnsupported, platform.Code(nodeErr))
}

func TestPlatformErrorCodeExtraction(t *testing.T) {
	err := platform.Errorf(platform.CodeOperatorSecretDetected, "rejected")
	require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(err))
	require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(platform.Wrap(platform.CodeOperatorSecretDetected, err, "outer")))
	require.True(t, platform.IsCode(err, platform.CodeOperatorSecretDetected))
	require.False(t, platform.IsCode(err, platform.CodeScopeDenied))
	require.Empty(t, platform.Code(nil))
	require.Empty(t, platform.Code(fmt.Errorf("plain error")))
}
