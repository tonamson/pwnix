package artifacts_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
)

func TestArtifactsSanitizerAppliedOnPut(t *testing.T) {
	ctx := context.Background()
	records := newRecordsStore(t)
	s := &artifacts.Store{
		Records: records,
		Dir:     t.TempDir(),
		Sanitizer: func(v string) string {
			return strings.ReplaceAll(v, "192.0.2.55", "[REDACTED-IP]")
		},
	}
	rec, err := s.Put(ctx, "run-1", "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", []byte("ip=192.0.2.55 visible M11-VISIBLE-SENTINEL"))
	require.NoError(t, err)
	data, err := os.ReadFile(rec.Path)
	require.NoError(t, err)
	require.NotContains(t, string(data), "192.0.2.55")
	require.Contains(t, string(data), "[REDACTED-IP]")
	require.Contains(t, string(data), "M11-VISIBLE-SENTINEL")
	require.Equal(t, int64(len(data)), rec.Size)

	rec2, err := s.PutOrReuse(ctx, "run-1", "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", []byte("again 192.0.2.55"))
	require.NoError(t, err)
	data2, err := os.ReadFile(rec2.Path)
	require.NoError(t, err)
	require.NotContains(t, string(data2), "192.0.2.55")
}
