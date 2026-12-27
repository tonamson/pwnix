package implant

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestM12ImplantE2EEnrollReconnectChunkAndRestart exercises the full
// in-process implant lifecycle against a fake C2 server: enrollment, heartbeat,
// command/result, chunk transfer, resume/reconnect, process restart (fresh
// agent/transport) and uninstall cleanup, with no secret leakage.
func TestM12ImplantE2EEnrollReconnectChunkAndRestart(t *testing.T) {
	ctx := context.Background()
	cfg := validConfig()
	token, err := NewEnrollmentToken()
	require.NoError(t, err)
	srv := newFakeServer(t, token)
	var logs []string
	agent, err := NewAgent(cfg, srv, nil, func(line string) { logs = append(logs, line) })
	require.NoError(t, err)
	require.NoError(t, agent.Enroll(ctx, token))
	require.NoError(t, agent.Heartbeat(ctx))
	res, err := agent.SendCommand(ctx, CommandPayload{CommandID: "e2e-cmd", Action: "ping"})
	require.NoError(t, err)
	require.Equal(t, "ok", res.Status)
	payload := bytes.Repeat([]byte("M12-E2E-EXFIL-PLAINTEXT-"), 256)
	require.NoError(t, agent.SendChunks(ctx, "e2e-transfer", payload, 2048))
	reassembled, err := ReassembleChunks(srv.chunks, 1<<20)
	require.NoError(t, err)
	require.Equal(t, payload, reassembled)
	require.NoError(t, agent.Resume(ctx))
	require.NoError(t, agent.Heartbeat(ctx))
	_, err = agent.DispatchCommand(CommandPayload{CommandID: "e2e-uninstall", Action: "uninstall"})
	require.NoError(t, err)
	require.Equal(t, StateUninstalled, agent.State())
	require.Error(t, agent.Heartbeat(ctx))
	// Secret/plaintext never in logs or transport plaintext argument.
	joined := strings.Join(logs, "\n")
	require.NotContains(t, joined, token)
	require.NotContains(t, strings.Join(srv.plainSeen, "\n"), token)
	require.NotContains(t, joined, string(payload[:48]))

	// Simulate a target/container restart with a fresh agent and enrollment
	// session; the new process must enroll and operate normally.
	token2, err := NewEnrollmentToken()
	require.NoError(t, err)
	srv2 := newFakeServer(t, token2)
	agent2, err := NewAgent(cfg, srv2, nil, nil)
	require.NoError(t, err)
	require.NoError(t, agent2.Enroll(ctx, token2))
	require.NoError(t, agent2.Heartbeat(ctx))
	raw, err := json.Marshal(CommandPayload{CommandID: "e2e-cmd-2", Action: "ping"})
	require.NoError(t, err)
	require.NotContains(t, string(raw), token2)
	require.NotEqual(t, agent.SessionID(), agent2.SessionID())
}

func TestM12LiveSmokeImplantEnvGated(t *testing.T) {
	if strings.TrimSpace(getenvOrEmpty("PWNIX_M12_LIVE")) != "1" {
		t.Skip("SKIP: PWNIX_M12_LIVE is not 1; live assigned-target implant smoke not executed in this environment")
	}
	if strings.TrimSpace(getenvOrEmpty("PWNIX_M12_TARGET_ID")) == "" {
		t.Fatal("PWNIX_M12_LIVE=1 requires PWNIX_M12_TARGET_ID and an assigned target")
	}
	t.Skip("SKIP: live assigned-target implant smoke requires an operator-provisioned target and C2 relay; not available in unit test")
}

func envLookup(key string) string { return os.Getenv(key) }

func getenvOrEmpty(key string) string {
	// Keep test helper local and explicit so tests never read secrets from
	// unexpected variable names.
	switch key {
	case "PWNIX_M12_LIVE":
		return envLookup(key)
	case "PWNIX_M12_TARGET_ID":
		return envLookup(key)
	}
	return ""
}
