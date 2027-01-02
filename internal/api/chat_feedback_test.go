package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

func seedAssistantChatMessage(t *testing.T, st *store.Store, threadID, role string) string {
	t.Helper()
	id := uuid.NewString()
	require.NoError(t, st.AppendAssistantMessage(context.Background(), domain.AssistantMessage{
		ID: id, ThreadID: threadID, Role: role, ContentJSON: `{"text":"hi"}`, ContextJSON: "{}", CreatedAt: time.Now().UTC(),
	}))
	return id
}

func seedSupervisorChat(t *testing.T, st *store.Store, engagementID string) (threadID, operatorMsg, supervisorMsg string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	threadID = uuid.NewString()
	require.NoError(t, st.CreateSupervisorThread(ctx, domain.SupervisorThread{ID: threadID, EngagementID: engagementID, CreatedAt: now, UpdatedAt: now}))
	operatorMsg, supervisorMsg = uuid.NewString(), uuid.NewString()
	require.NoError(t, st.AppendSupervisorMessage(ctx, domain.SupervisorMessage{ID: operatorMsg, ThreadID: threadID, Role: domain.SupervisorRoleOperator, ContentJSON: `{"text":"q"}`, CreatedAt: now}))
	require.NoError(t, st.AppendSupervisorMessage(ctx, domain.SupervisorMessage{ID: supervisorMsg, ThreadID: threadID, Role: domain.SupervisorRoleSupervisor, ContentJSON: `{"text":"a"}`, CreatedAt: now.Add(time.Second)}))
	return threadID, operatorMsg, supervisorMsg
}

// seedChatTrajectoryRow stands in for chat capture: one trajectory per thread.
func seedChatTrajectoryRow(t *testing.T, st *store.Store, engagementID, threadID string) string {
	t.Helper()
	id := "tr-" + threadID
	now := time.Now().UTC()
	require.NoError(t, st.CreateTrajectory(context.Background(), domain.Trajectory{
		ID: id, EngagementID: engagementID, ThreadID: threadID, Status: "active", CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

func chatRewardMetrics(t *testing.T, st *store.Store, trajectoryID string) map[string]float64 {
	t.Helper()
	rewards, err := st.ListTrajectoryRewards(context.Background(), trajectoryID)
	require.NoError(t, err)
	out := map[string]float64{}
	for _, r := range rewards {
		out[r.Metric] += r.Value * r.Weight
	}
	return out
}

func breakTrajectoryRewardWrites(t *testing.T, st *store.Store) {
	t.Helper()
	_, err := st.DB().Exec(`CREATE TRIGGER fail_rewards BEFORE INSERT ON trajectory_rewards BEGIN SELECT RAISE(ABORT, 'reward write failed'); END`)
	require.NoError(t, err)
}

func feedbackURL(base, kind, threadID, messageID string) string {
	if kind == "assistant" {
		return base + "/api/v1/assistant/threads/" + threadID + "/messages/" + messageID + "/feedback"
	}
	return base + "/api/v1/supervisor/threads/" + threadID + "/messages/" + messageID + "/feedback"
}

func TestChatFeedbackAssistantValidationUpsertClearAndReward(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	eng := seedActiveEngagement(t, st)
	threadID := assistantTestThread(t, st)
	otherThread := assistantTestThread(t, st)
	reply := seedAssistantChatMessage(t, st, threadID, domain.AssistantRoleAssistant)
	question := seedAssistantChatMessage(t, st, threadID, domain.AssistantRoleOperator)
	trID := seedChatTrajectoryRow(t, st, eng.ID, threadID)
	url := feedbackURL(ts.URL, "assistant", threadID, reply)

	resp, _ := doJSON(t, http.MethodPut, url, "", map[string]any{"rating": 1})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "operator token required")
	resp, _ = doJSON(t, http.MethodPut, url, "wrong-token", map[string]any{"rating": 1})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	for _, tc := range []struct {
		name   string
		url    string
		body   any
		status int
	}{
		{"zero rating", url, map[string]any{"rating": 0}, http.StatusBadRequest},
		{"bad rating", url, map[string]any{"rating": 2}, http.StatusBadRequest},
		{"unknown field", url, map[string]any{"rating": 1, "extra": true}, http.StatusBadRequest},
		{"long reason", url, map[string]any{"rating": -1, "reason": strings.Repeat("x", 301)}, http.StatusBadRequest},
		{"operator message", feedbackURL(ts.URL, "assistant", threadID, question), map[string]any{"rating": 1}, http.StatusBadRequest},
		{"wrong thread", feedbackURL(ts.URL, "assistant", otherThread, reply), map[string]any{"rating": 1}, http.StatusNotFound},
		{"missing message", feedbackURL(ts.URL, "assistant", threadID, "missing"), map[string]any{"rating": 1}, http.StatusNotFound},
		{"missing thread", feedbackURL(ts.URL, "assistant", "missing", reply), map[string]any{"rating": 1}, http.StatusNotFound},
		{"supervisor route for assistant message", feedbackURL(ts.URL, "supervisor", threadID, reply), map[string]any{"rating": 1}, http.StatusNotFound},
	} {
		resp, data := doJSON(t, http.MethodPut, tc.url, token, tc.body)
		require.Equal(t, tc.status, resp.StatusCode, "%s: %s", tc.name, data)
	}
	ratings, err := st.ChatFeedbackRatings(context.Background(), store.ChatSourceAssistant, threadID)
	require.NoError(t, err)
	require.Empty(t, ratings, "rejected requests store nothing")

	resp, data := doJSON(t, http.MethodPut, url, token, map[string]any{"rating": 1, "reason": " helpful "})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var fb chatFeedbackResponse
	require.NoError(t, json.Unmarshal(data, &fb))
	require.Equal(t, 1, fb.Rating)
	require.Equal(t, "helpful", fb.Reason)
	require.Equal(t, map[string]float64{"operator_thumbs_up": 1}, chatRewardMetrics(t, st, trID))

	resp, data = doJSON(t, http.MethodPut, url, token, map[string]any{"rating": -1})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, map[string]float64{"operator_thumbs_down": -1}, chatRewardMetrics(t, st, trID), "upsert replaces the reward")

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/messages", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var list struct {
		Data []assistantMessageResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	byID := map[string]int{}
	for _, m := range list.Data {
		byID[m.ID] = m.FeedbackRating
	}
	require.Equal(t, map[string]int{reply: -1, question: 0}, byID)

	resp, data = doJSON(t, http.MethodDelete, url, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	require.Empty(t, chatRewardMetrics(t, st, trID))
	resp, _ = doJSON(t, http.MethodDelete, url, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "clear is idempotent")
	resp, _ = doJSON(t, http.MethodDelete, feedbackURL(ts.URL, "assistant", otherThread, reply), token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestChatFeedbackSupervisorValidationAndReward(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	eng := seedActiveEngagement(t, st)
	threadID, operatorMsg, supervisorMsg := seedSupervisorChat(t, st, eng.ID)
	otherThread, _, _ := seedSupervisorChat(t, st, eng.ID)
	trID := seedChatTrajectoryRow(t, st, eng.ID, threadID)

	resp, _ := doJSON(t, http.MethodPut, feedbackURL(ts.URL, "supervisor", threadID, supervisorMsg), "", map[string]any{"rating": 1})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	resp, data := doJSON(t, http.MethodPut, feedbackURL(ts.URL, "supervisor", threadID, operatorMsg), token, map[string]any{"rating": 1})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPut, feedbackURL(ts.URL, "supervisor", otherThread, supervisorMsg), token, map[string]any{"rating": 1})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = doJSON(t, http.MethodPut, feedbackURL(ts.URL, "assistant", threadID, supervisorMsg), token, map[string]any{"rating": 1})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodPut, feedbackURL(ts.URL, "supervisor", threadID, supervisorMsg), token, map[string]any{"rating": -1})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, map[string]float64{"operator_thumbs_down": -1}, chatRewardMetrics(t, st, trID))

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/supervisor/threads/"+threadID+"/messages", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Contains(t, string(data), `"feedback_rating":-1`)

	resp, _ = doJSON(t, http.MethodDelete, feedbackURL(ts.URL, "supervisor", threadID, supervisorMsg), token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.Empty(t, chatRewardMetrics(t, st, trID))
}

func TestChatRewardsFromAssistantActionOutcomes(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	eng := seedActiveEngagement(t, st)
	threadID := assistantTestThread(t, st)
	trID := seedChatTrajectoryRow(t, st, eng.ID, threadID)

	confirmed := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
		"engagement:new:a", domain.AssistantEngagementCreatePayload{Name: "Reward draft A", Environment: domain.EnvironmentLab})
	resp, data := confirmActionAPI(t, ts, token, confirmed.ID, threadID, confirmed.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, map[string]float64{"action_confirmed": 0.5}, chatRewardMetrics(t, st, trID))

	rejected := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
		"engagement:new:b", domain.AssistantEngagementCreatePayload{Name: "Reward draft B"})
	resp, data = rejectActionAPI(t, ts, token, rejected.ID, threadID, "not now")
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, -0.5, chatRewardMetrics(t, st, trID)["action_rejected"])

	now := time.Now().UTC()
	expired := seedTypedAssistantActionAt(t, st, threadID, domain.AssistantActionEngagementCreate,
		"engagement:new:c", domain.AssistantEngagementCreatePayload{Name: "Reward draft C"},
		now.Add(-20*time.Minute), now.Add(-10*time.Minute))
	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/assistant/threads/"+threadID+"/actions", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, domain.AssistantActionExpired, storedAction(t, st, expired.ID).Status)
	require.Equal(t, map[string]float64{"action_confirmed": 0.5, "action_rejected": -0.5, "action_expired": -0.25}, chatRewardMetrics(t, st, trID))
}

func TestChatRewardWriteFailureNeverFailsOperatorAction(t *testing.T) {
	ts, st, token := newM3Env(t, &fakeRunController{})
	eng := seedActiveEngagement(t, st)
	threadID := assistantTestThread(t, st)
	trID := seedChatTrajectoryRow(t, st, eng.ID, threadID)
	reply := seedAssistantChatMessage(t, st, threadID, domain.AssistantRoleAssistant)
	breakTrajectoryRewardWrites(t, st)

	resp, data := doJSON(t, http.MethodPut, feedbackURL(ts.URL, "assistant", threadID, reply), token, map[string]any{"rating": 1})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	ratings, err := st.ChatFeedbackRatings(context.Background(), store.ChatSourceAssistant, threadID)
	require.NoError(t, err)
	require.Equal(t, 1, ratings[reply], "rating is durable even when reward derivation fails")

	confirmed := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
		"engagement:new:x", domain.AssistantEngagementCreatePayload{Name: "Broken reward draft", Environment: domain.EnvironmentLab})
	resp, data = confirmActionAPI(t, ts, token, confirmed.ID, threadID, confirmed.PayloadHash)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, domain.AssistantActionSucceeded, storedAction(t, st, confirmed.ID).Status)

	rejected := seedTypedAssistantAction(t, st, threadID, domain.AssistantActionEngagementCreate,
		"engagement:new:y", domain.AssistantEngagementCreatePayload{Name: "Broken reward draft 2"})
	resp, data = rejectActionAPI(t, ts, token, rejected.ID, threadID, "")
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))

	resp, data = doJSON(t, http.MethodDelete, feedbackURL(ts.URL, "assistant", threadID, reply), token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode, string(data))
	require.Empty(t, chatRewardMetrics(t, st, trID))
}
