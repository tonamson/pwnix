package sandbox

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRunToolOptionalCollectFiles(t *testing.T) {
	requiredArchive := packTarBytes(t, []packedTarHeader{{
		Name: "required.txt", Mode: 0o644, Data: []byte("required-data"),
	}})
	optionalArchive := packTarBytes(t, []packedTarHeader{{
		Name: "optional.txt", Mode: 0o644, Data: []byte("optional-data"),
	}})

	t.Run("missing optional skipped mandatory collected", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.setCopiedArchiveForPath("/work/out/required.txt", requiredArchive)
		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.CollectFiles = []string{"/work/out/required.txt"}
		spec.OptionalCollectFiles = []string{"/work/out/optional.txt"}
		res, err := m.RunTool(context.Background(), spec)
		require.NoError(t, err)
		require.Len(t, res.CollectedFiles, 1)
		require.Equal(t, "/work/out/required.txt", res.CollectedFiles[0].Path)
		require.Equal(t, []byte("required-data"), res.CollectedFiles[0].Data)
	})

	t.Run("present optional collected", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.setCopiedArchiveForPath("/work/out/optional.txt", optionalArchive)
		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.OptionalCollectFiles = []string{"/work/out/optional.txt"}
		res, err := m.RunTool(context.Background(), spec)
		require.NoError(t, err)
		require.Len(t, res.CollectedFiles, 1)
		require.Equal(t, "/work/out/optional.txt", res.CollectedFiles[0].Path)
		require.Equal(t, []byte("optional-data"), res.CollectedFiles[0].Data)
	})

	t.Run("missing mandatory fails closed", func(t *testing.T) {
		fe := newFakeEngine(t)
		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.CollectFiles = []string{"/work/out/required.txt"}
		_, err := m.RunTool(context.Background(), spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "collect file")
	})

	t.Run("optional non-404 error fails closed", func(t *testing.T) {
		fe := newFakeEngine(t)
		fe.fail("container-archive-get", http.StatusInternalServerError)
		m := NewManager(fe.client(t), t.TempDir())
		spec := validToolSpec()
		spec.OptionalCollectFiles = []string{"/work/out/optional.txt"}
		_, err := m.RunTool(context.Background(), spec)
		require.Error(t, err)
		require.Contains(t, err.Error(), "collect file")
	})

	t.Run("validation rejects unsafe duplicate overlap and limits", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*ToolRunSpec)
			want   string
		}{
			{"unsafe optional", func(s *ToolRunSpec) {
				s.OptionalCollectFiles = []string{"/work/out/../escape"}
			}, "collect path"},
			{"duplicate optional", func(s *ToolRunSpec) {
				s.OptionalCollectFiles = []string{"/work/out/a", "/work/out/a"}
			}, "duplicate collect"},
			{"overlap mandatory optional", func(s *ToolRunSpec) {
				s.CollectFiles = []string{"/work/out/a"}
				s.OptionalCollectFiles = []string{"/work/out/a"}
			}, "duplicate collect"},
			{"too many combined", func(s *ToolRunSpec) {
				s.CollectFiles = []string{"/work/out/a", "/work/out/b", "/work/out/c", "/work/out/d"}
				s.OptionalCollectFiles = []string{"/work/out/e", "/work/out/f", "/work/out/g", "/work/out/h", "/work/out/i"}
			}, "too many collect files"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fe := newFakeEngine(t)
				m := NewManager(fe.client(t), t.TempDir())
				spec := validToolSpec()
				tc.mutate(&spec)
				_, err := m.RunTool(context.Background(), spec)
				require.Error(t, err)
				require.True(t, strings.Contains(err.Error(), tc.want), "error %q missing %q", err.Error(), tc.want)
				require.Empty(t, fe.requestsFor("container-create"))
			})
		}
	})
}
