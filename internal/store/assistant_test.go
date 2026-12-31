package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

const assistantTestSummary = `{"complete":true,"target":{"kind":"engagement","label":"Acme"},"fields":[],"consequences":[]}`

func newAssistantTestThread(t *testing.T, st *Store, id string, at time.Time) {
	t.Helper()
	require.NoError(t, st.CreateAssistantThread(context.Background(), domain.AssistantThread{
		ID: id, Title: "Thread " + id, ContextJSON: `{"locale":"en"}`, CreatedAt: at, UpdatedAt: at,
	}))
}

func newAssistantTestAction(id, threadID, requestMessageID, actionType, targetKey, payload string) domain.AssistantAction {
	return domain.AssistantAction{
		ID: id, ThreadID: threadID, RequestMessageID: requestMessageID, ContextJSON: `{}`,
		ActionType: actionType, TargetKey: targetKey,
		PayloadJSON: payload, PayloadHash: domain.HashAssistantActionPayload([]byte(payload)),
		SummaryJSON: assistantTestSummary,
	}
}

func TestAssistantThreadEngagementBind(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	newAssistantTestThread(t, st, "th-eng", mustAssistantTime())

	// Unbound: no thread resolves for the engagement, and the thread's id is empty.
	_, err := st.GetAssistantThreadByEngagement(ctx, "eng-1")
	require.ErrorIs(t, err, ErrNotFound)
	got, err := st.GetAssistantThread(ctx, "th-eng")
	require.NoError(t, err)
	require.Empty(t, got.EngagementID)

	// Bind, then resolve it in both directions.
	require.NoError(t, st.SetAssistantThreadEngagement(ctx, "th-eng", "eng-1"))
	bound, err := st.GetAssistantThreadByEngagement(ctx, "eng-1")
	require.NoError(t, err)
	require.Equal(t, "th-eng", bound.ID)
	require.Equal(t, "eng-1", bound.EngagementID)
	got, err = st.GetAssistantThread(ctx, "th-eng")
	require.NoError(t, err)
	require.Equal(t, "eng-1", got.EngagementID)
}

func TestAssistantThreadCRUDAndCursor(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()

	for _, id := range []string{"th-c", "th-b", "th-a"} {
		newAssistantTestThread(t, st, id, base)
	}
	got, err := st.GetAssistantThread(ctx, "th-b")
	require.NoError(t, err)
	require.Equal(t, "th-b", got.ID)
	require.Equal(t, `{"locale":"en"}`, got.ContextJSON)
	_, err = st.GetAssistantThread(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	page1, next, err := st.ListAssistantThreads(ctx, 2, nil)
	require.NoError(t, err)
	require.Len(t, page1, 2)
	require.Equal(t, []string{"th-c", "th-b"}, []string{page1[0].ID, page1[1].ID})
	require.NotNil(t, next)

	page2, next2, err := st.ListAssistantThreads(ctx, 2, next)
	require.NoError(t, err)
	require.Len(t, page2, 1)
	require.Equal(t, "th-a", page2[0].ID)
	require.Nil(t, next2)

	page, _, err := st.ListAssistantThreads(ctx, 10, &domain.AssistantCursor{CreatedAt: base, ID: "th-b"})
	require.NoError(t, err)
	require.Equal(t, []string{"th-a"}, []string{page[0].ID})

	require.NoError(t, st.UpdateAssistantThreadTitle(ctx, "th-a", "  New title  ", base.Add(time.Minute)))
	updated, err := st.GetAssistantThread(ctx, "th-a")
	require.NoError(t, err)
	require.Equal(t, "New title", updated.Title)
	require.True(t, updated.UpdatedAt.Equal(base.Add(time.Minute)))
	require.NoError(t, st.UpdateAssistantThreadTitle(ctx, "th-a", "Older", base.Add(-time.Minute)))
	updated, err = st.GetAssistantThread(ctx, "th-a")
	require.NoError(t, err)
	require.True(t, updated.UpdatedAt.Equal(base.Add(time.Minute)), "updated_at must not move backwards")
	require.Error(t, st.UpdateAssistantThreadTitle(ctx, "missing", "x", base))
	_, err = domain.ValidateAssistantTitle("bad\nname")
	require.Error(t, err)
}

func TestAssistantMessagesChronologicalPaginationAndBump(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()
	newAssistantTestThread(t, st, "th-1", base)

	appendMessage := func(id, role string, at time.Time) {
		require.NoError(t, st.AppendAssistantMessage(ctx, domain.AssistantMessage{
			ID: id, ThreadID: "th-1", Role: role, ContentJSON: `{"text":"` + id + `"}`,
			ContextJSON: `{}`, CreatedAt: at,
		}))
	}
	appendMessage("msg-1", domain.AssistantRoleOperator, base.Add(time.Minute))
	appendMessage("msg-2", domain.AssistantRoleAssistant, base.Add(2*time.Minute))
	appendMessage("msg-3", domain.AssistantRoleOperator, base.Add(3*time.Minute))

	thread, err := st.GetAssistantThread(ctx, "th-1")
	require.NoError(t, err)
	require.True(t, thread.UpdatedAt.Equal(base.Add(3*time.Minute)))

	page1, before, err := st.ListAssistantMessages(ctx, "th-1", 2, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"msg-2", "msg-3"}, []string{page1[0].ID, page1[1].ID}, "latest page is chronological")
	require.NotNil(t, before)
	page2, before2, err := st.ListAssistantMessages(ctx, "th-1", 2, before)
	require.NoError(t, err)
	require.Equal(t, []string{"msg-1"}, []string{page2[0].ID})
	require.Nil(t, before2)
	count, err := st.CountAssistantMessages(ctx, "th-1")
	require.NoError(t, err)
	require.Equal(t, 3, count)

	require.Error(t, st.AppendAssistantMessage(ctx, domain.AssistantMessage{
		ID: "msg-bad", ThreadID: "th-1", Role: "system", ContentJSON: `{}`, ContextJSON: `{}`,
	}))
	require.ErrorIs(t, st.AppendAssistantMessage(ctx, domain.AssistantMessage{
		ID: "msg-missing", ThreadID: "missing", Role: domain.AssistantRoleOperator,
		ContentJSON: `{}`, ContextJSON: `{}`,
	}), ErrNotFound)

	require.NoError(t, st.UpdateAssistantThreadTitle(ctx, "th-1", "kept", base.Add(-time.Hour)))
	thread, err = st.GetAssistantThread(ctx, "th-1")
	require.NoError(t, err)
	require.True(t, thread.UpdatedAt.Equal(base.Add(3*time.Minute)))

	_, err = st.DB().ExecContext(ctx, `DELETE FROM assistant_threads WHERE id='th-1'`)
	require.NoError(t, err)
	count, err = st.CountAssistantMessages(ctx, "th-1")
	require.NoError(t, err)
	require.Zero(t, count)
}

func TestAssistantActionCreateDedupeSupersedeAndExpiry(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()
	newAssistantTestThread(t, st, "th-1", base)

	payloadA := `{"engagement_id":"eng-1","name":"Acme"}`
	first := newAssistantTestAction("act-1", "th-1", "msg-1", domain.AssistantActionEngagementUpdate, "engagement:eng-1", payloadA)
	first.CreatedAt = base
	createdAction, created, err := st.CreateAssistantAction(ctx, first)
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, "act-1", createdAction.ID)
	require.Equal(t, domain.AssistantActionPending, createdAction.Status)
	require.True(t, createdAction.ExpiresAt.Equal(base.Add(domain.AssistantActionTTL)))

	replay := newAssistantTestAction("act-2", "th-1", "msg-2", domain.AssistantActionEngagementUpdate, "other-target", payloadA)
	replay.CreatedAt = base
	deduped, created, err := st.CreateAssistantAction(ctx, replay)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, "act-1", deduped.ID)

	second := newAssistantTestAction("act-3", "th-1", "msg-3", domain.AssistantActionEngagementUpdate, "engagement:eng-1", `{"engagement_id":"eng-1","name":"Acme 2"}`)
	second.CreatedAt = base.Add(time.Second)
	fresh, created, err := st.CreateAssistantAction(ctx, second)
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, "act-3", fresh.ID)
	old, err := st.GetAssistantAction(ctx, "act-1")
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionSuperseded, old.Status)

	later := newAssistantTestAction("act-4", "th-1", "msg-4", domain.AssistantActionEngagementUpdate, "engagement:eng-1", `{"engagement_id":"eng-1","name":"Acme 3"}`)
	later.CreatedAt = base.Add(16 * time.Minute)
	reproposed, created, err := st.CreateAssistantAction(ctx, later)
	require.NoError(t, err)
	require.True(t, created, "expired pending row must not be deduped")
	require.Equal(t, "act-4", reproposed.ID)
	expired, err := st.GetAssistantAction(ctx, "act-3")
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionExpired, expired.Status)
}

func TestAssistantActionCreateRejectsHashMismatchAndLongTTL(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()
	newAssistantTestThread(t, st, "th-1", base)
	countActions := func() int {
		var count int
		require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM assistant_actions`).Scan(&count))
		return count
	}

	badHash := newAssistantTestAction("act-bad-hash", "th-1", "msg-1", domain.AssistantActionRunStart, "run:new:eng-bad", `{"engagement_id":"eng-bad","goal":"recon"}`)
	badHash.CreatedAt = base
	badHash.PayloadHash = "deadbeef"
	_, _, err := st.CreateAssistantAction(ctx, badHash)
	require.ErrorIs(t, err, ErrConflict)
	require.Zero(t, countActions())

	longTTL := newAssistantTestAction("act-long-ttl", "th-1", "msg-1", domain.AssistantActionRunStart, "run:new:eng-long", `{"engagement_id":"eng-long","goal":"recon"}`)
	longTTL.CreatedAt = base
	longTTL.ExpiresAt = base.Add(domain.AssistantActionTTL + time.Minute)
	_, _, err = st.CreateAssistantAction(ctx, longTTL)
	require.ErrorIs(t, err, ErrConflict)
	require.Zero(t, countActions())

	exactTTL := newAssistantTestAction("act-exact-ttl", "th-1", "msg-1", domain.AssistantActionRunStart, "run:new:eng-exact", `{"engagement_id":"eng-exact","goal":"recon"}`)
	exactTTL.CreatedAt = base
	exactTTL.ExpiresAt = base.Add(domain.AssistantActionTTL)
	created, ok, err := st.CreateAssistantAction(ctx, exactTTL)
	require.NoError(t, err)
	require.True(t, ok)
	require.True(t, created.ExpiresAt.Equal(base.Add(domain.AssistantActionTTL)))

	noHash := newAssistantTestAction("act-computed", "th-1", "msg-1", domain.AssistantActionEngagementUpdate, "engagement:eng-computed", `{"engagement_id":"eng-computed","name":"Computed"}`)
	noHash.CreatedAt = base
	noHash.PayloadHash = ""
	created, ok, err = st.CreateAssistantAction(ctx, noHash)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, domain.HashAssistantActionPayload([]byte(noHash.PayloadJSON)), created.PayloadHash)
}

func TestAssistantActionSummaryCanonicalized(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()
	newAssistantTestThread(t, st, "th-1", base)

	action := newAssistantTestAction("act-canonical", "th-1", "msg-1", domain.AssistantActionRunStart, "run:new:eng-1", `{"engagement_id":"eng-1","goal":"recon"}`)
	action.CreatedAt = base
	action.SummaryJSON = strings.Repeat(" ", 20*1024) + `{"complete":true,"target":{"kind":"run","label":"Recon"}}`
	created, ok, err := st.CreateAssistantAction(ctx, action)
	require.NoError(t, err)
	require.True(t, ok)
	require.Less(t, len(created.SummaryJSON), 200, "summary must be canonical, not raw whitespace-padded input")
	require.Contains(t, created.SummaryJSON, `"fields":[]`)
	require.Contains(t, created.SummaryJSON, `"consequences":[]`)
	require.JSONEq(t, `{"complete":true,"target":{"kind":"run","label":"Recon"},"fields":[],"consequences":[]}`, created.SummaryJSON)

	stored, err := st.GetAssistantAction(ctx, "act-canonical")
	require.NoError(t, err)
	require.Equal(t, created.SummaryJSON, stored.SummaryJSON)
}

func TestAssistantActionClaimFinishRejectAndRecovery(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()
	newAssistantTestThread(t, st, "th-1", base)

	payload := `{"engagement_id":"eng-1","name":"Acme"}`
	action := newAssistantTestAction("act-1", "th-1", "msg-1", domain.AssistantActionEngagementUpdate, "engagement:eng-1", payload)
	action.CreatedAt = base
	_, _, err := st.CreateAssistantAction(ctx, action)
	require.NoError(t, err)

	claimed, err := st.ClaimAssistantAction(ctx, "act-1", action.PayloadHash, base.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionExecuting, claimed.Status)
	require.Equal(t, "operator", claimed.ConfirmedBy)
	require.True(t, claimed.ConfirmedAt.Equal(base.Add(time.Minute)))

	_, err = st.ClaimAssistantAction(ctx, "act-1", action.PayloadHash, base.Add(2*time.Minute))
	require.ErrorIs(t, err, ErrAssistantActionNotPending)

	require.NoError(t, st.FinishAssistantAction(ctx, "act-1", domain.AssistantActionSucceeded, `{"ok":true}`, "", "", base.Add(2*time.Minute)))
	finished, err := st.GetAssistantAction(ctx, "act-1")
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionSucceeded, finished.Status)
	require.JSONEq(t, `{"ok":true}`, finished.ResultJSON)
	require.True(t, finished.ExecutedAt.Equal(base.Add(2*time.Minute)))

	replayed, err := st.ClaimAssistantAction(ctx, "act-1", action.PayloadHash, base.Add(3*time.Minute))
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionSucceeded, replayed.Status)
	require.ErrorIs(t, st.FinishAssistantAction(ctx, "act-1", domain.AssistantActionSucceeded, `{}`, "", "", base.Add(3*time.Minute)), ErrConflict)
	_, err = st.ClaimAssistantAction(ctx, "missing", action.PayloadHash, base)
	require.ErrorIs(t, err, ErrNotFound)

	wrongHashAction := newAssistantTestAction("act-2", "th-1", "msg-2", domain.AssistantActionRunStart, "run:new:eng-1", `{"engagement_id":"eng-1","goal":"recon"}`)
	wrongHashAction.CreatedAt = base
	_, _, err = st.CreateAssistantAction(ctx, wrongHashAction)
	require.NoError(t, err)
	_, err = st.ClaimAssistantAction(ctx, "act-2", "deadbeef", base.Add(time.Minute))
	require.ErrorIs(t, err, ErrAssistantActionStale)
	still, err := st.GetAssistantAction(ctx, "act-2")
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionPending, still.Status)

	_, err = st.DB().ExecContext(ctx, `UPDATE assistant_actions SET payload_json='{"engagement_id":"eng-1","goal":"changed"}' WHERE id='act-2'`)
	require.NoError(t, err)
	_, err = st.ClaimAssistantAction(ctx, "act-2", wrongHashAction.PayloadHash, base.Add(2*time.Minute))
	require.ErrorIs(t, err, ErrAssistantActionStale)
	still, err = st.GetAssistantAction(ctx, "act-2")
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionPending, still.Status, "stale claim must not side-effect")
	require.True(t, still.ConfirmedAt.IsZero())

	expiredAction := newAssistantTestAction("act-3", "th-1", "msg-3", domain.AssistantActionRunStart, "run:new:eng-2", `{"engagement_id":"eng-2","goal":"recon"}`)
	expiredAction.CreatedAt = base
	expiredAction.ExpiresAt = base.Add(time.Minute)
	_, _, err = st.CreateAssistantAction(ctx, expiredAction)
	require.NoError(t, err)
	_, err = st.ClaimAssistantAction(ctx, "act-3", expiredAction.PayloadHash, base.Add(2*time.Minute))
	require.ErrorIs(t, err, ErrAssistantActionExpired)
	expiredRow, err := st.GetAssistantAction(ctx, "act-3")
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionExpired, expiredRow.Status)

	rejectAction := newAssistantTestAction("act-4", "th-1", "msg-4", domain.AssistantActionRunStart, "run:new:eng-3", `{"engagement_id":"eng-3","goal":"recon"}`)
	rejectAction.CreatedAt = base
	_, _, err = st.CreateAssistantAction(ctx, rejectAction)
	require.NoError(t, err)
	require.NoError(t, st.RejectAssistantAction(ctx, "act-4", "not authorized", base.Add(time.Minute)))
	rejected, err := st.GetAssistantAction(ctx, "act-4")
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionRejected, rejected.Status)
	require.Equal(t, "not authorized", rejected.ErrorMessage)
	require.ErrorIs(t, st.RejectAssistantAction(ctx, "act-4", "again", base), ErrAssistantActionNotPending)
	require.ErrorIs(t, st.RejectAssistantAction(ctx, "missing", "x", base), ErrNotFound)

	recoverAction := newAssistantTestAction("act-5", "th-1", "msg-5", domain.AssistantActionRunStart, "run:new:eng-4", `{"engagement_id":"eng-4","goal":"recon"}`)
	recoverAction.CreatedAt = base
	_, _, err = st.CreateAssistantAction(ctx, recoverAction)
	require.NoError(t, err)
	expiring := newAssistantTestAction("act-6", "th-1", "msg-6", domain.AssistantActionRunStart, "run:new:eng-5", `{"engagement_id":"eng-5","goal":"recon"}`)
	expiring.CreatedAt = base
	expiring.ExpiresAt = base.Add(time.Minute)
	_, _, err = st.CreateAssistantAction(ctx, expiring)
	require.NoError(t, err)
	_, err = st.ClaimAssistantAction(ctx, "act-5", recoverAction.PayloadHash, base.Add(time.Minute))
	require.NoError(t, err)
	require.NoError(t, st.ExpireAssistantActions(ctx, "th-1", base.Add(10*time.Minute)))
	recovered, err := st.GetAssistantAction(ctx, "act-5")
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionFailed, recovered.Status)
	require.Equal(t, "interrupted", recovered.ErrorCode)
	expiredPending, err := st.GetAssistantAction(ctx, "act-6")
	require.NoError(t, err)
	require.Equal(t, domain.AssistantActionExpired, expiredPending.Status, "pending expiry and executing recovery must both apply")
}

func TestAssistantActionSummaryIncompleteCreatesNoRow(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()
	newAssistantTestThread(t, st, "th-1", base)

	action := newAssistantTestAction("act-1", "th-1", "msg-1", domain.AssistantActionRunStart, "run:new:eng-1", `{"engagement_id":"eng-1","goal":"recon"}`)
	action.CreatedAt = base
	action.SummaryJSON = `{"complete":false,"target":{"kind":"run","label":"Run"},"fields":[],"consequences":[]}`
	_, _, err := st.CreateAssistantAction(ctx, action)
	require.ErrorIs(t, err, domain.ErrAssistantSummaryInvalid)
	require.Contains(t, err.Error(), "summary_incomplete")
	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM assistant_actions`).Scan(&count))
	require.Zero(t, count)

	action.SummaryJSON = `{"complete":true,"target":{"kind":"run","label":"Run"},"fields":[` +
		`{"key":"goal","value":"` + fmt.Sprintf("%02049d", 0) + `"}],"consequences":[]}`
	_, _, err = st.CreateAssistantAction(ctx, action)
	require.ErrorIs(t, err, domain.ErrAssistantSummaryInvalid)
}

func TestAssistantActionListOrderingPendingFirst(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()
	newAssistantTestThread(t, st, "th-1", base)

	pending := newAssistantTestAction("act-pending", "th-1", "msg-1", domain.AssistantActionRunStart, "run:new:eng-1", `{"engagement_id":"eng-1","goal":"recon"}`)
	pending.CreatedAt = base
	_, _, err := st.CreateAssistantAction(ctx, pending)
	require.NoError(t, err)
	executingPayload := `{"engagement_id":"eng-1","goal":"recon-executing"}`
	executingAt := base.Add(30 * time.Minute)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO assistant_actions
		(id, thread_id, request_message_id, context_json, action_type, target_key, status,
		 payload_json, payload_hash, summary_json, created_at, updated_at, expires_at, confirmed_at, confirmed_by)
		VALUES ('act-executing', 'th-1', 'msg-1', '{}', 'run.start', 'run:new:eng-executing', 'executing',
		 ?, ?, ?, ?, ?, ?, ?, 'operator')`,
		executingPayload, domain.HashAssistantActionPayload([]byte(executingPayload)),
		assistantTestSummary, formatTime(executingAt), formatTime(executingAt), formatTime(executingAt.Add(time.Hour)), formatTime(executingAt))
	require.NoError(t, err)
	for i := 0; i < 25; i++ {
		id := fmt.Sprintf("act-terminal-%02d", i)
		payload := fmt.Sprintf(`{"engagement_id":"eng-1","goal":"recon-%d"}`, i)
		at := base.Add(time.Duration(i+1) * time.Minute)
		_, err := st.DB().ExecContext(ctx, `INSERT INTO assistant_actions
			(id, thread_id, request_message_id, context_json, action_type, target_key, status,
			 payload_json, payload_hash, summary_json, created_at, updated_at, expires_at, executed_at)
			VALUES (?, 'th-1', 'msg-1', '{}', 'run.start', ?, 'succeeded', ?, ?, ?, ?, ?, ?, ?)`,
			id, fmt.Sprintf("run:done:%d", i), payload, domain.HashAssistantActionPayload([]byte(payload)),
			assistantTestSummary, formatTime(at), formatTime(at), formatTime(at.Add(time.Hour)), formatTime(at))
		require.NoError(t, err)
	}

	actions, err := st.ListAssistantActionsByThread(ctx, "th-1", nil, 10)
	require.NoError(t, err)
	require.Len(t, actions, 10)
	require.Equal(t, "act-pending", actions[0].ID)
	require.Equal(t, "act-executing", actions[1].ID)
	require.Equal(t, "act-terminal-24", actions[2].ID)
	require.Equal(t, "act-terminal-23", actions[3].ID)

	filtered, err := st.ListAssistantActionsByThread(ctx, "th-1", []string{domain.AssistantActionPending}, 10)
	require.NoError(t, err)
	require.Len(t, filtered, 1)
	require.Equal(t, "act-pending", filtered[0].ID)
	filtered, err = st.ListAssistantActionsByThread(ctx, "th-1", []string{domain.AssistantActionExecuting}, 10)
	require.NoError(t, err)
	require.Len(t, filtered, 1)
	require.Equal(t, "act-executing", filtered[0].ID)
	_, err = st.ListAssistantActionsByThread(ctx, "th-1", []string{"confirmed"}, 10)
	require.Error(t, err)
}

func TestAssistantAttachActionsToReply(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()
	newAssistantTestThread(t, st, "th-1", base)

	action := newAssistantTestAction("act-1", "th-1", "msg-1", domain.AssistantActionRunStart, "run:new:eng-1", `{"engagement_id":"eng-1","goal":"recon"}`)
	action.CreatedAt = base
	_, _, err := st.CreateAssistantAction(ctx, action)
	require.NoError(t, err)
	require.NoError(t, st.AttachAssistantActionsToReply(ctx, "th-1", "msg-1", "reply-1"))
	got, err := st.GetAssistantAction(ctx, "act-1")
	require.NoError(t, err)
	require.Equal(t, "reply-1", got.ReplyMessageID)
	require.NoError(t, st.AttachAssistantActionsToReply(ctx, "th-1", "msg-1", "reply-2"))
	got, err = st.GetAssistantAction(ctx, "act-1")
	require.NoError(t, err)
	require.Equal(t, "reply-1", got.ReplyMessageID, "first reply attachment wins")
}

func TestAssistantBoundedReadsFiltersAndCounts(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()

	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-a", Name: "A", Status: domain.EngagementActive, CreatedAt: base, UpdatedAt: base,
	}))
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-b", Name: "B", Status: domain.EngagementDraft, CreatedAt: base, UpdatedAt: base,
	}))
	run := func(id, engagementID string, status domain.RunStatus, at time.Time) {
		require.NoError(t, st.CreateRun(ctx, domain.Run{
			ID: id, EngagementID: engagementID, Goal: "goal " + id, Status: status, CreatedAt: at,
		}))
	}
	run("run-1", "eng-a", domain.RunRunning, base.Add(time.Minute))
	run("run-2", "eng-a", domain.RunCompleted, base.Add(2*time.Minute))
	run("run-3", "eng-b", domain.RunFailed, base.Add(3*time.Minute))

	finding := func(id, engagementID, runID string, severity domain.Severity, status domain.FindingStatus, at time.Time) {
		require.NoError(t, st.CreateFinding(ctx, domain.Finding{
			ID: id, EngagementID: engagementID, RunID: runID, Title: "finding " + id,
			Severity: severity, VulnClass: "web", Status: status,
			CWEIDsJSON: "[]", CVEIDsJSON: "[]", AttackTechniqueIDsJSON: "[]",
			AffectedAssetIDsJSON: "[]", VerificationRecordJSON: "{}", MetadataJSON: "{}",
			CreatedAt: at, UpdatedAt: at,
		}))
	}
	finding("find-1", "eng-a", "run-1", domain.SeverityHigh, domain.FindingStatusVerified, base.Add(time.Minute))
	finding("find-2", "eng-a", "run-2", domain.SeverityLow, domain.FindingStatusCandidate, base.Add(2*time.Minute))
	finding("find-3", "eng-b", "run-3", domain.SeverityCritical, domain.FindingStatusVerified, base.Add(3*time.Minute))

	caseItem := func(id, runID string, kind domain.CaseKind, provenance string, content string, at time.Time) {
		require.NoError(t, st.CreateCaseItem(ctx, domain.CaseItem{
			ID: id, RunID: runID, Kind: kind, Trust: domain.CaseTrustDerived,
			Status: domain.CaseStatusOpen, Title: "case " + id, ContentJSON: content,
			ProvenanceAgent: provenance, ProvenanceSource: provenance,
			ArtifactRefsJSON: "[]", CreatedAt: at, UpdatedAt: at,
		}))
	}
	caseItem("case-1", "run-1", domain.CaseObservation, "analyst", `{"note":"ok"}`, base.Add(time.Minute))
	caseItem("case-2", "run-1", domain.CaseNote, "reporter", `{"Report_Kind":"report"}`, base.Add(2*time.Minute))
	caseItem("case-3", "run-2", domain.CaseFinding, "analyst", `{"note":"finding"}`, base.Add(3*time.Minute))
	caseItem("case-4", "run-2", domain.CaseNote, "reporter", `{"report_kind":"report"}`, base.Add(4*time.Minute))

	approval := func(id, engagementID, runID string, status domain.ApprovalStatus, at time.Time) {
		require.NoError(t, st.RequestApproval(ctx, domain.Approval{
			ID: id, EngagementID: engagementID, RunID: runID, Description: "approval " + id,
			Status: status, RequestedAt: at, ExpiresAt: at.Add(time.Hour),
		}))
	}
	approval("appr-1", "eng-a", "run-1", domain.ApprovalPending, base.Add(time.Minute))
	approval("appr-2", "eng-b", "run-3", domain.ApprovalApproved, base.Add(2*time.Minute))
	approval("appr-3", "eng-a", "run-2", domain.ApprovalPending, base.Add(3*time.Minute))

	for i, engagementID := range []string{"eng-a", "eng-b"} {
		id := fmt.Sprintf("cred-%d", i+1)
		require.NoError(t, st.CreateCredential(ctx, domain.Credential{
			ID: id, EngagementID: engagementID, Kind: domain.CredentialPassword,
			Principal: "alice", SecretEncrypted: []byte{1, 2, 3}, MetadataJSON: "{}",
			Status: domain.CredentialStatusActive, CreatedAt: base.Add(time.Duration(i+1) * time.Minute),
			UpdatedAt: base.Add(time.Duration(i+1) * time.Minute),
		}))
	}
	for i, engagementID := range []string{"eng-a", "eng-a", "eng-b"} {
		id := fmt.Sprintf("loot-%d", i+1)
		require.NoError(t, st.CreateLootItem(ctx, domain.LootItem{
			ID: id, EngagementID: engagementID, Kind: "file", Title: "loot " + id,
			MetadataJSON: "{}", CreatedAt: base.Add(time.Duration(i+1) * time.Minute),
			UpdatedAt: base.Add(time.Duration(i+1) * time.Minute),
		}))
	}
	session := func(id, engagementID, runID string, at time.Time) {
		require.NoError(t, st.CreateSession(ctx, domain.Session{
			ID: id, EngagementID: engagementID, RunID: runID, Provider: domain.SessionProviderDind,
			Kind: domain.SessionKindShell, Status: domain.SessionStatusRunning, ImageRef: "img",
			CleanupSpecJSON: "{}", MetadataJSON: "{}", CreatedAt: at, UpdatedAt: at,
		}))
	}
	session("sess-1", "eng-a", "run-1", base.Add(time.Minute))
	session("sess-2", "eng-a", "run-2", base.Add(2*time.Minute))
	session("sess-3", "eng-b", "run-3", base.Add(3*time.Minute))

	require.NoError(t, st.CreateCloudAccount(ctx, domain.CloudAccount{
		ID: "cloud-1", EngagementID: "eng-a", Provider: domain.CloudProviderAWS,
		AccountID: "123456789012", Enabled: true, CreatedAt: base, UpdatedAt: base,
	}))
	require.NoError(t, st.CreateCloudCredential(ctx, domain.CloudCredential{
		ID: "cloudcred-1", EngagementID: "eng-a", CloudAccountID: "cloud-1",
		Provider: domain.CloudProviderAWS, CredentialType: "role", SecretEncrypted: []byte{1},
		CreatedAt: base, UpdatedAt: base,
	}))

	ts := formatTime(base)
	_, err := st.DB().ExecContext(ctx, `INSERT INTO playbooks
		(id, name, version, profile, spec_json, enabled, created_at, updated_at)
		VALUES ('pb-1','one','v1','web','{}',1,?,?), ('pb-2','two','v1','web','{}',0,?,?)`, ts, ts, ts, ts)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO lab_services
		(id, engagement_id, service_name, image_ref, status, created_at, updated_at)
		VALUES ('lab-1','eng-a','svc','img','running',?,?)`, ts, ts)
	require.NoError(t, err)
	_, err = st.DB().ExecContext(ctx, `INSERT INTO kb_cves
		(id, cve_id, status, updated_at) VALUES ('kb-1','CVE-2024-1111','ready',?), ('kb-2','CVE-2024-2222','pending',?)`, ts, ts)
	require.NoError(t, err)

	runs, err := st.ListRunsForAssistant(ctx, "eng-a", "running", 10)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	require.Equal(t, "run-1", runs[0].ID)
	allRuns, err := st.ListRunsForAssistant(ctx, "", "", 2)
	require.NoError(t, err)
	require.Len(t, allRuns, 2)
	require.Equal(t, []string{"run-3", "run-2"}, []string{allRuns[0].ID, allRuns[1].ID})

	findings, err := st.ListFindingsForAssistant(ctx, "eng-a", "run-1", "high", "verified", 10)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	require.Equal(t, "find-1", findings[0].ID)
	findings, err = st.ListFindingsForAssistant(ctx, "eng-a", "", "", "candidate", 10)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	require.Equal(t, "find-2", findings[0].ID)
	findings, err = st.ListFindingsForAssistant(ctx, "", "", "", "", 1)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	require.Equal(t, "find-3", findings[0].ID)

	cases, err := st.ListCaseItemsByRunLimited(ctx, "run-1", "observation", 10)
	require.NoError(t, err)
	require.Len(t, cases, 1)
	require.Equal(t, "case-1", cases[0].ID)
	cases, err = st.ListCaseItemsByRunLimited(ctx, "run-2", "", 1)
	require.NoError(t, err)
	require.Len(t, cases, 1)
	require.Equal(t, "case-4", cases[0].ID, "newest first")

	reports, err := st.ListReportCaseItemsByRunLimited(ctx, "run-1", 10)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	require.Equal(t, "case-2", reports[0].ID)
	reports, err = st.ListReportCaseItemsLimited(ctx, "eng-a", 1)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	require.Equal(t, "case-4", reports[0].ID)

	approvals, err := st.ListApprovalsLimited(ctx, domain.ApprovalPending, "eng-a", "", 10)
	require.NoError(t, err)
	require.Len(t, approvals, 2)
	require.Equal(t, []string{"appr-3", "appr-1"}, []string{approvals[0].ID, approvals[1].ID})
	approvals, err = st.ListApprovalsLimited(ctx, "", "", "run-1", 10)
	require.NoError(t, err)
	require.Len(t, approvals, 1)
	require.Equal(t, "appr-1", approvals[0].ID)

	creds, err := st.ListCredentialsByEngagementLimited(ctx, "eng-a", 1)
	require.NoError(t, err)
	require.Len(t, creds, 1)
	require.Equal(t, "cred-1", creds[0].ID)
	loot, err := st.ListLootItemsByEngagementLimited(ctx, "eng-a", "loot-1", 10)
	require.NoError(t, err)
	require.Len(t, loot, 1)
	require.Equal(t, "loot-1", loot[0].ID)
	loot, err = st.ListLootItemsByEngagementLimited(ctx, "eng-a", "", 1)
	require.NoError(t, err)
	require.Len(t, loot, 1)
	require.Equal(t, "loot-2", loot[0].ID)

	sessions, err := st.ListSessionsByEngagementLimited(ctx, "eng-a", "", 1)
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	require.Equal(t, "sess-2", sessions[0].ID)
	sessions, err = st.ListSessionsByEngagementLimited(ctx, "", "run-1", 10)
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	require.Equal(t, "sess-1", sessions[0].ID)

	accounts, err := st.ListCloudAccountsByEngagementLimited(ctx, "eng-a", 10)
	require.NoError(t, err)
	require.Len(t, accounts, 1)
	require.Equal(t, "cloud-1", accounts[0].ID)
	cloudCreds, err := st.ListCloudCredentialsByEngagementLimited(ctx, "eng-a", 10)
	require.NoError(t, err)
	require.Len(t, cloudCreds, 1)
	require.Equal(t, "cloudcred-1", cloudCreds[0].ID)

	counts, err := st.AssistantSiteCounts(ctx)
	require.NoError(t, err)
	require.Equal(t, int64(2), counts.EngagementsTotal)
	require.Equal(t, int64(1), counts.EngagementsActive)
	require.Equal(t, int64(3), counts.RunsTotal)
	require.Equal(t, int64(3), counts.FindingsTotal)
	require.Equal(t, int64(2), counts.ReportsTotal)
	require.Equal(t, int64(2), counts.ApprovalsPending)
	require.Equal(t, int64(2), counts.PlaybooksTotal)
	require.Equal(t, int64(1), counts.PlaybooksEnabled)
	require.Equal(t, int64(3), counts.SessionsActive)
	require.Equal(t, int64(2), counts.CredentialsTotal)
	require.Equal(t, int64(3), counts.LootTotal)
	require.Equal(t, int64(1), counts.LabServicesRunning)
	require.Equal(t, int64(2), counts.KBTotal)
	require.Equal(t, int64(1), counts.KBReady)
}

func TestDeleteAssistantMessage(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := mustAssistantTime()
	newAssistantTestThread(t, st, "th-del", base)

	appendMsg := func(id, role string, at time.Time) {
		require.NoError(t, st.AppendAssistantMessage(ctx, domain.AssistantMessage{
			ID: id, ThreadID: "th-del", Role: role, ContentJSON: `{"text":"` + id + `"}`,
			ContextJSON: `{}`, CreatedAt: at,
		}))
	}
	appendMsg("op-1", domain.AssistantRoleOperator, base.Add(time.Minute))
	appendMsg("as-1", domain.AssistantRoleAssistant, base.Add(2*time.Minute))
	// Feedback on the assistant reply must be removed with the message.
	_, err := st.SetChatFeedback(ctx, ChatFeedback{
		MessageID: "as-1", Source: ChatSourceAssistant, ThreadID: "th-del", Rating: 1, UpdatedAt: base.Add(3 * time.Minute),
	})
	require.NoError(t, err)

	// Blank ids are rejected before touching the database.
	require.Error(t, st.DeleteAssistantMessage(ctx, "", "op-1"))
	require.Error(t, st.DeleteAssistantMessage(ctx, "th-del", " "))

	// A message in another (or missing) thread is not found.
	require.ErrorIs(t, st.DeleteAssistantMessage(ctx, "other", "op-1"), ErrNotFound)
	require.ErrorIs(t, st.DeleteAssistantMessage(ctx, "th-del", "nope"), ErrNotFound)

	// Delete the assistant reply: the row and its feedback are both gone.
	require.NoError(t, st.DeleteAssistantMessage(ctx, "th-del", "as-1"))
	_, err = st.GetAssistantMessage(ctx, "as-1")
	require.ErrorIs(t, err, ErrNotFound)
	fb, err := st.GetChatFeedback(ctx, "as-1")
	require.ErrorIs(t, err, ErrNotFound)
	require.Nil(t, fb)

	// The operator message survives; delete it too.
	require.NoError(t, st.DeleteAssistantMessage(ctx, "th-del", "op-1"))
	count, err := st.CountAssistantMessages(ctx, "th-del")
	require.NoError(t, err)
	require.Equal(t, 0, count)

	// Deleting an already-deleted message is not found (idempotent for callers).
	require.ErrorIs(t, st.DeleteAssistantMessage(ctx, "th-del", "op-1"), ErrNotFound)
}
