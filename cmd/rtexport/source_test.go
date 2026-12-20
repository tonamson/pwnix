package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
)

func (h *exportHarness) seedChat(source domain.TrajectorySource, threadID, engID, user string) domain.Trajectory {
	h.t.Helper()
	ctx := context.Background()
	h.capture.Now = func() time.Time { return h.now }
	require.NoError(h.t, h.capture.CaptureCall(ctx, gateway.CallCapture{
		ThreadSource: source,
		ThreadID:     threadID,
		EngagementID: engID,
		AgentRole:    string(source),
		Model:        "deepseek-v4.1-flash",
		System:       "chat system",
		Messages: []providers.Message{
			{Role: providers.RoleUser, Content: []providers.ContentPart{{Type: "text", Text: user}}},
			{Role: providers.RoleTool, Content: []providers.ContentPart{{Type: "tool_result", ToolName: "list_runs", ToolCallID: "c1", Output: "tool said Sup3rChatSecret"}}},
		},
		ResponseText: "chat answer",
		StopReason:   "stop",
	}))
	tr, err := h.st.GetChatTrajectory(ctx, source, threadID)
	require.NoError(h.t, err)
	return *tr
}

func TestExportSourceFilterIncludesChatTrajectories(t *testing.T) {
	h := newExportHarness(t)
	h.capture.Redactor.AddSecret("Sup3rChatSecret")
	run := h.seedCaptured(trajectorySeed{engID: "eng-src", runID: "run-src", response: "run answer"})
	sup := h.seedChat(domain.TrajectorySourceSupervisor, "sup-thread", "eng-src", "plan the campaign")
	require.NoError(t, h.st.PutSetting(context.Background(), domain.AssistantTraceCaptureModeSetting, "full", h.now))
	asst := h.seedChat(domain.TrajectorySourceAssistant, "asst-thread", "", "summarize all campaigns")

	export := func(name, format string, extra ...string) exportOutput {
		args := append([]string{"-out", name, "-format", format}, extra...)
		code, _, stderr := h.run(args...)
		require.Equal(t, 0, code, "%s: %s", name, stderr)
		return h.readOutput(name)
	}
	bySource := func(out exportOutput) map[string]map[string]any {
		got := map[string]map[string]any{}
		for _, row := range out.rows {
			md := row["metadata"].(map[string]any)
			got[md["source"].(string)] = row
		}
		return got
	}

	out := export("src-all", "sft")
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 3)
	require.Equal(t, []string{"run", "supervisor", "assistant"}, out.manifest.Filters.Sources)
	rows := bySource(out)
	require.Equal(t, run.ID, rows["run"]["id"])
	require.Equal(t, sup.ID, rows["supervisor"]["id"])
	require.Equal(t, asst.ID, rows["assistant"]["id"])
	asstMD := rows["assistant"]["metadata"].(map[string]any)
	require.Equal(t, "", asstMD["engagement_id"])
	require.Equal(t, "asst-thread", asstMD["thread_id"])
	require.Equal(t, splitForTrajectory(asst), asstMD["split"])
	supMD := rows["supervisor"]["metadata"].(map[string]any)
	require.Equal(t, "eng-src", supMD["engagement_id"])
	require.Equal(t, splitForEngagement("eng-src"), supMD["split"])
	// Chat rows use the same SFT message format as runs.
	msgs := rows["assistant"]["messages"].([]any)
	require.NotEmpty(t, msgs)
	require.Equal(t, "assistant", msgs[len(msgs)-1].(map[string]any)["role"])
	assertNoForbidden(t, out.jsonlBytes, []string{"Sup3rChatSecret"}, "sft jsonl")

	out = export("src-chat", "sft", "-source", "assistant, supervisor")
	h.verifyManifestAndExport(out, domain.DatasetKindSFT, 2)
	require.Equal(t, []string{"supervisor", "assistant"}, out.manifest.Filters.Sources)
	require.NotContains(t, bySource(out), "run")

	out = export("src-run", "raw", "-source", "run")
	h.verifyManifestAndExport(out, domain.DatasetKindRaw, 1)
	require.Equal(t, "run", out.rows[0]["trajectory"].(map[string]any)["source"])

	out = export("src-rl", "rl", "-source", "assistant")
	h.verifyManifestAndExport(out, domain.DatasetKindRL, 1)

	code, _, stderr := h.run("-out", "src-bad", "-format", "sft", "-source", "run,chat")
	require.Equal(t, 1, code)
	require.Contains(t, stderr, "invalid -source")
}
