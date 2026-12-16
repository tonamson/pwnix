package logging

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewJSONLoggerHonorsLevel(t *testing.T) {
	var buf bytes.Buffer
	log := New("warn", &buf)
	log.Info("suppressed")
	log.Warn("kept", "run_id", "r1")
	require.NotContains(t, buf.String(), "suppressed")
	var line map[string]any
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &line))
	require.Equal(t, "WARN", line["level"])
	require.Equal(t, "kept", line["msg"])
	require.Equal(t, "r1", line["run_id"])
}
