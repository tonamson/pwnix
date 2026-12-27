package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/providers"
)

func TestListRunWorkersReturnsLiveCountsAndMessages(t *testing.T) {
	ts, st, token := newTestEnv(t, nil)
	eng := seedActiveEngagement(t, st)
	run := seedRunRecord(t, st, eng.ID, func(r *domain.Run) {
		r.Status = domain.RunRunning
	})
	now := time.Now().UTC()
	node := domain.Node{
		ID: uuid.NewString(), RunID: run.ID, Type: domain.NodeAgent,
		AgentRole: "recon", Status: domain.NodeRunning, Title: "Recon worker",
		InputJSON:  `{"instructions":"Check login","success_criteria":"done"}`,
		OutputJSON: `{"status":"running","summary":"Probing login"}`, Attempts: 1,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateNode(t.Context(), node))
	thread := domain.AgentThread{
		ID: uuid.NewString(), RunID: run.ID, NodeID: node.ID,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateAgentThread(t.Context(), thread))

	assistantRaw, err := json.Marshal(providers.Message{
		Role: providers.RoleAssistant,
		Content: []providers.ContentPart{
			{Type: "text", Text: "Checking login flow next."},
			{Type: "tool_call", ToolCallID: "c1", ToolName: "http_fetch", Arguments: `{"url":"http://172.36.240.10:3000/rest/user/login"}`},
		},
	})
	require.NoError(t, err)
	require.NoError(t, st.AppendAgentMessage(t.Context(), domain.AgentMessage{
		ID: uuid.NewString(), ThreadID: thread.ID, Role: "assistant",
		ContentJSON: string(assistantRaw), CreatedAt: now,
	}))
	toolRaw, err := json.Marshal(providers.Message{
		Role: providers.RoleTool,
		Content: []providers.ContentPart{
			{Type: "tool_result", ToolCallID: "c1", ToolName: "http_fetch", Output: "[tool_result_envelope] {\"status\":\"done\"}\nbody"},
		},
	})
	require.NoError(t, err)
	require.NoError(t, st.AppendAgentMessage(t.Context(), domain.AgentMessage{
		ID: uuid.NewString(), ThreadID: thread.ID, Role: "tool",
		ContentJSON: string(toolRaw), CreatedAt: now.Add(time.Millisecond),
	}))

	resp, data := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/"+run.ID+"/workers", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var body runWorkersResponse
	require.NoError(t, json.Unmarshal(data, &body))
	require.Equal(t, 1, body.Summary.Total)
	require.Equal(t, 1, body.Summary.Running)
	require.Equal(t, 1, body.Summary.Active)
	require.Len(t, body.Workers, 1)
	worker := body.Workers[0]
	require.Equal(t, node.ID, worker.NodeID)
	require.Equal(t, "recon", worker.AgentRole)
	require.Equal(t, 2, worker.MessageCount)
	inputMap, ok := worker.Input.(map[string]any)
	require.True(t, ok)
	require.Equal(t, "Check login", inputMap["instructions"])
	outputMap, ok := worker.Output.(map[string]any)
	require.True(t, ok)
	require.Equal(t, "Probing login", outputMap["summary"])
	require.Equal(t, "assistant", worker.LastActivity.Kind)
	require.Contains(t, worker.LastActivity.Text, "Checking login flow")
	require.Len(t, worker.Messages, 2)
	require.Equal(t, "http_fetch", worker.Messages[0].ToolCalls[0].ToolName)
	require.Equal(t, "done", worker.Messages[1].ToolResults[0].Status)
}

func TestListRunWorkersRequiresAuthAndMissingRun(t *testing.T) {
	ts, _, token := newTestEnv(t, nil)
	resp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/missing/workers", token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/runs/missing/workers", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}
