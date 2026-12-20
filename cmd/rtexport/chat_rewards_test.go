package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// Chat trajectories carry no rewards until export: rtexport syncs operator
// feedback into chat rewards, then pairs a liked reply with a disliked one.
// A run trajectory in the same engagement/profile must never be paired with a
// chat trajectory.
func TestExportDPOPairsChatTrajectoriesFromOperatorFeedback(t *testing.T) {
	h := newExportHarness(t)
	ctx := context.Background()
	engID := "eng-chat-dpo"
	t0 := mustTime(t, testBaseTime)
	h.ensureEngagement(engID, domain.EngagementProfileWeb, domain.EnvironmentLab, domain.TraceCaptureFull, t0)
	h.seedCaptured(trajectorySeed{engID: engID, runID: "run-chat-neg", profile: domain.EngagementProfileWeb, createdAt: t0, response: "run negative", reward: -5})

	for i, th := range []struct{ thread, reply string }{{"sup-good", "reply-good"}, {"sup-bad", "reply-bad"}} {
		at := t0.Add(time.Duration(i+1) * time.Minute)
		require.NoError(t, h.st.CreateSupervisorThread(ctx, domain.SupervisorThread{ID: th.thread, EngagementID: engID, CreatedAt: at, UpdatedAt: at}))
		require.NoError(t, h.st.AppendSupervisorMessage(ctx, domain.SupervisorMessage{ID: th.reply, ThreadID: th.thread, Role: domain.SupervisorRoleSupervisor, ContentJSON: `{"text":"x"}`, CreatedAt: at}))
		require.NoError(t, h.st.CreateTrajectory(ctx, domain.Trajectory{ID: "tr-" + th.thread, EngagementID: engID, ThreadID: th.thread, Status: "active", CreatedAt: at, UpdatedAt: at}))
	}
	_, err := h.st.SetChatFeedback(ctx, store.ChatFeedback{MessageID: "reply-good", Source: store.ChatSourceSupervisor, ThreadID: "sup-good", Rating: 1})
	require.NoError(t, err)
	_, err = h.st.SetChatFeedback(ctx, store.ChatFeedback{MessageID: "reply-bad", Source: store.ChatSourceSupervisor, ThreadID: "sup-bad", Rating: -1})
	require.NoError(t, err)

	code, _, stderr := h.run("-out", "chat-dpo", "-format", "dpo")
	require.Equal(t, 0, code, stderr)
	out := h.readOutput("chat-dpo")
	h.verifyManifestAndExport(out, domain.DatasetKindDPO, 1)
	require.Equal(t, "dpo-tr-sup-good-tr-sup-bad", out.rows[0]["id"])
	require.Equal(t, 1.0, out.rows[0]["chosen_reward"])
	require.Equal(t, -1.0, out.rows[0]["rejected_reward"])

	code, _, stderr = h.run("-out", "chat-rl", "-format", "rl")
	require.Equal(t, 0, code, stderr)
	rl := h.readOutput("chat-rl")
	var metrics []string
	for _, row := range rl.rows {
		spec := row["reward_spec"].(map[string]any)
		ms, _ := spec["metrics"].([]any)
		for _, m := range ms {
			metrics = append(metrics, m.(map[string]any)["metric"].(string))
		}
	}
	require.Contains(t, metrics, "operator_thumbs_up")
	require.Contains(t, metrics, "operator_thumbs_down")
}
