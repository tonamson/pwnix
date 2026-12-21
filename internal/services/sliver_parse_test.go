package services

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseSliverSessions(t *testing.T) {
	t.Run("header and first data row", func(t *testing.T) {
		table := "ID\tName\tSession\tTransport\n" +
			"abc-123\tsliver-1\tsession-1\tmtls\n" +
			"def-456\tsliver-2\tsession-2\thttp\n"
		rows := parseSliverSessions(table)
		require.Len(t, rows, 2)
		first, ok := rows[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "abc-123", first["id"])
		require.Equal(t, "sliver-1", first["name"])
		require.Equal(t, "session-1", first["session"])
		require.Equal(t, "mtls", first["transport"])
		second, ok := rows[1].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "session-2", second["session"])
	})

	t.Run("headerless first data row is preserved", func(t *testing.T) {
		rows := parseSliverSessions("abc-123 session-1 mtls\n")
		require.Len(t, rows, 1)
		row, ok := rows[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "abc-123", row["value"])
		require.NotContains(t, row, "id")
	})

	t.Run("json array bounded at 256", func(t *testing.T) {
		raw, err := json.Marshal(make([]int, 300))
		require.NoError(t, err)
		rows := parseSliverSessions(string(raw))
		require.Len(t, rows, 256)
	})

	t.Run("json sessions map bounded at 256", func(t *testing.T) {
		raw, err := json.Marshal(map[string]any{"sessions": make([]int, 300)})
		require.NoError(t, err)
		rows := parseSliverSessions(string(raw))
		require.Len(t, rows, 256)
	})

	t.Run("malformed input rejected as empty", func(t *testing.T) {
		for _, output := range []string{
			"", "   ", "[{bad", "{\"sessions\":[", "{not-json}",
			"ID\tName\n", "|\t|\t|\n", "\n\t\n",
		} {
			rows := parseSliverSessions(output)
			require.NotNil(t, rows, output)
			require.Empty(t, rows, output)
		}
		rows := parseSliverSessions(strings.Repeat("1\n", 300))
		require.Len(t, rows, 256)
	})
}
