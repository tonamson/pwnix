package notify

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestM12EventKindsStableAndTitled(t *testing.T) {
	kinds := M12EventKinds()
	require.Len(t, kinds, 6)
	seen := map[string]bool{}
	for _, k := range kinds {
		require.False(t, seen[k])
		seen[k] = true
		title := eventKindTitle(k)
		require.NotEmpty(t, title)
		require.NotEqual(t, strings.ToLower(k), title)
	}
	kinds[0] = "mutated"
	require.Equal(t, EventM12CampaignStarted, M12EventKinds()[0], "slice must be fresh")
}
