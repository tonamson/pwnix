package toolexec

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExecuteBlocksDamagingTargetPayload(t *testing.T) {
	h := newHarness(t)
	for tool, args := range map[string]string{
		"http_request": `{"url":"http://v/","method":"POST","body":"1'; DROP TABLE users--"}`,
		"gated_bash":   `{"command":"curl http://v/?q=1%27%3Bdrop%20table%20users"}`,
	} {
		_, err := h.ex.Execute(context.Background(), ExecuteRequest{ToolName: tool, Args: json.RawMessage(args)})
		require.ErrorIs(t, err, ErrDenied, tool)
		require.ErrorContains(t, err, `rule "drop table"`, tool)
	}
}
