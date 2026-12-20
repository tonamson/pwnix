package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/domain"
)

// Chat feedback and chat trajectory rewards.
//
// Operators rate assistant-role chat replies (thumbs up/down). Ratings, the
// outcome of assistant action cards and supervisor campaign proposals are
// durable facts; SyncChatRewards derives reward rows for the thread's chat
// trajectory from them. Derived rows carry a "chat:" id prefix and are fully
// replaced on every sync, so syncing is idempotent and may run at write time
// (best-effort) and again at export time. Reward details carry ids and enum
// labels only.

const (
	ChatSourceSupervisor = "supervisor"
	ChatSourceAssistant  = "assistant"

	// MaxChatFeedbackReasonRunes bounds the optional free-text reason.
	MaxChatFeedbackReasonRunes = 300

	chatRewardIDPrefix = "chat:"
)

// ChatFeedback is one operator rating on an assistant-role chat message.
type ChatFeedback struct {
	MessageID string    `json:"message_id"`
	Source    string    `json:"source"`
	ThreadID  string    `json:"thread_id"`
	Rating    int       `json:"rating"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func validChatSource(source string) bool {
	return source == ChatSourceSupervisor || source == ChatSourceAssistant
}

// SetChatFeedback upserts the rating for a message. created_at is kept on
// update. The caller validates thread membership and message role.
func (s *Store) SetChatFeedback(ctx context.Context, fb ChatFeedback) (ChatFeedback, error) {
	fb.Reason = strings.TrimSpace(fb.Reason)
	switch {
	case !validChatSource(fb.Source):
		return fb, fmt.Errorf("chat feedback: unknown source %q", fb.Source)
	case strings.TrimSpace(fb.MessageID) == "" || strings.TrimSpace(fb.ThreadID) == "":
		return fb, errors.New("chat feedback: message_id and thread_id are required")
	case fb.Rating != 1 && fb.Rating != -1:
		return fb, errors.New("chat feedback: rating must be 1 or -1")
	case !utf8.ValidString(fb.Reason) || utf8.RuneCountInString(fb.Reason) > MaxChatFeedbackReasonRunes:
		return fb, fmt.Errorf("chat feedback: reason must be valid UTF-8 and at most %d characters", MaxChatFeedbackReasonRunes)
	}
	if fb.UpdatedAt.IsZero() {
		fb.UpdatedAt = s.nowUTC()
	}
	fb.UpdatedAt = fb.UpdatedAt.UTC()
	if fb.CreatedAt.IsZero() {
		fb.CreatedAt = fb.UpdatedAt
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO chat_feedback (message_id, source, thread_id, rating, reason, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(message_id) DO UPDATE SET rating=excluded.rating, reason=excluded.reason, updated_at=excluded.updated_at`,
		fb.MessageID, fb.Source, fb.ThreadID, fb.Rating, fb.Reason, formatTime(fb.CreatedAt), formatTime(fb.UpdatedAt))
	if err != nil {
		return fb, mapConstraintErr(err)
	}
	stored, err := s.GetChatFeedback(ctx, fb.MessageID)
	if err != nil {
		return fb, err
	}
	return *stored, nil
}

// DeleteChatFeedback clears a rating. Clearing a missing rating is a no-op.
func (s *Store) DeleteChatFeedback(ctx context.Context, messageID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM chat_feedback WHERE message_id=?`, messageID)
	return err
}

func (s *Store) GetChatFeedback(ctx context.Context, messageID string) (*ChatFeedback, error) {
	var fb ChatFeedback
	var createdAt, updatedAt string
	err := s.db.QueryRowContext(ctx, `SELECT message_id, source, thread_id, rating, reason, created_at, updated_at FROM chat_feedback WHERE message_id=?`, messageID).
		Scan(&fb.MessageID, &fb.Source, &fb.ThreadID, &fb.Rating, &fb.Reason, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	fb.CreatedAt, fb.UpdatedAt = parseTime(createdAt), parseTime(updatedAt)
	return &fb, nil
}

// ChatFeedbackRatings returns message_id -> rating for one thread.
func (s *Store) ChatFeedbackRatings(ctx context.Context, source, threadID string) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT message_id, rating FROM chat_feedback WHERE source=? AND thread_id=?`, source, threadID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var rating int
		if err := rows.Scan(&id, &rating); err != nil {
			return nil, err
		}
		out[id] = rating
	}
	return out, rows.Err()
}

// GetSupervisorMessage loads one supervisor message by id.
func (s *Store) GetSupervisorMessage(ctx context.Context, id string) (*domain.SupervisorMessage, error) {
	m, err := scanSupervisorMessage(s.db.QueryRowContext(ctx, `SELECT `+supervisorMessageCols+` FROM supervisor_messages WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// Chat reward weights. Value is always 1; the signed weight is the reward,
// matching the trajectory convention total = sum(Value * Weight).
const (
	chatWeightThumb              = 1.0
	chatWeightActionConfirmed    = 0.5
	chatWeightActionRejected     = -0.5
	chatWeightActionExpired      = -0.25
	chatWeightCampaignApproved   = 1.0
	chatWeightCampaignRejected   = -1.0
	chatWeightCampaignSuperseded = -0.5
)

// chatTrajectoryID returns the chat trajectory recorded for a thread, or ""
// when capture has not produced one. Run trajectories use agent thread ids,
// which never collide with supervisor/assistant thread ids.
func (s *Store) chatTrajectoryID(ctx context.Context, threadID string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM trajectories WHERE thread_id=? ORDER BY created_at, id LIMIT 1`, threadID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// SyncEngagementChatRewards syncs every supervisor thread of an engagement.
// Used after campaign confirmations, which are keyed by engagement.
func (s *Store) SyncEngagementChatRewards(ctx context.Context, engagementID string) error {
	ids, err := s.queryStrings(ctx, `SELECT id FROM supervisor_threads WHERE engagement_id=? ORDER BY id`, engagementID)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		errs = append(errs, s.SyncChatRewards(ctx, id))
	}
	return errors.Join(errs...)
}

// SyncAllChatRewards syncs every thread that has a trajectory and is a
// supervisor or assistant thread. rtexport runs it before loading records.
func (s *Store) SyncAllChatRewards(ctx context.Context) error {
	ids, err := s.queryStrings(ctx, `SELECT DISTINCT thread_id FROM trajectories
		WHERE thread_id IN (SELECT id FROM supervisor_threads UNION SELECT id FROM assistant_threads)
		ORDER BY thread_id`)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		errs = append(errs, s.SyncChatRewards(ctx, id))
	}
	return errors.Join(errs...)
}

func (s *Store) queryStrings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// SyncChatRewards replaces the derived "chat:" reward rows of the thread's
// chat trajectory. It is a no-op when the thread has no trajectory or is not
// a supervisor/assistant thread.
func (s *Store) SyncChatRewards(ctx context.Context, threadID string) error {
	if strings.TrimSpace(threadID) == "" {
		return nil
	}
	trajectoryID, err := s.chatTrajectoryID(ctx, threadID)
	if err != nil || trajectoryID == "" {
		return err
	}
	var source, engagementID string
	if _, err := s.GetAssistantThread(ctx, threadID); err == nil {
		source = ChatSourceAssistant
	} else if !errors.Is(err, ErrNotFound) {
		return err
	} else if t, err := s.GetSupervisorThread(ctx, threadID); err == nil {
		source, engagementID = ChatSourceSupervisor, t.EngagementID
	} else if errors.Is(err, ErrNotFound) {
		return nil
	} else {
		return err
	}

	var rewards []domain.TrajectoryReward
	add := func(id string, rs domain.RewardSource, metric string, weight float64, at string, details map[string]any) {
		details["chat_source"] = source
		raw, _ := json.Marshal(details)
		created := parseTime(at)
		if created.IsZero() {
			created = s.nowUTC()
		}
		rewards = append(rewards, domain.TrajectoryReward{
			ID: chatRewardIDPrefix + id, TrajectoryID: trajectoryID, Source: rs, Metric: metric,
			Value: 1, Weight: weight, DetailsJSON: string(raw), CreatedAt: created,
		})
	}

	// (a) Operator thumbs up/down.
	rows, err := s.db.QueryContext(ctx, `SELECT message_id, rating, updated_at FROM chat_feedback WHERE source=? AND thread_id=? ORDER BY message_id`, source, threadID)
	if err != nil {
		return err
	}
	type fbRow struct {
		id, at string
		rating int
	}
	var fbs []fbRow
	for rows.Next() {
		var r fbRow
		if err := rows.Scan(&r.id, &r.rating, &r.at); err != nil {
			rows.Close()
			return err
		}
		fbs = append(fbs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range fbs {
		metric := "operator_thumbs_up"
		if r.rating < 0 {
			metric = "operator_thumbs_down"
		}
		add("fb:"+r.id, domain.RewardSourceOperator, metric, chatWeightThumb*float64(r.rating), r.at,
			map[string]any{"message_id": r.id})
	}

	// (b) Assistant action card outcomes.
	if source == ChatSourceAssistant {
		rows, err := s.db.QueryContext(ctx, `SELECT id, action_type, status, reply_message_id, updated_at FROM assistant_actions
			WHERE thread_id=? AND (confirmed_at<>'' OR status IN ('rejected','expired')) ORDER BY id`, threadID)
		if err != nil {
			return err
		}
		type actionRow struct{ id, actionType, status, replyID, at string }
		var actions []actionRow
		for rows.Next() {
			var a actionRow
			if err := rows.Scan(&a.id, &a.actionType, &a.status, &a.replyID, &a.at); err != nil {
				rows.Close()
				return err
			}
			actions = append(actions, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, a := range actions {
			metric, weight := "action_confirmed", chatWeightActionConfirmed
			switch a.status {
			case domain.AssistantActionRejected:
				metric, weight = "action_rejected", chatWeightActionRejected
			case domain.AssistantActionExpired:
				metric, weight = "action_expired", chatWeightActionExpired
			}
			add("action:"+a.id, domain.RewardSourceApproval, metric, weight, a.at, map[string]any{
				"action_id": a.id, "action_type": a.actionType, "status": a.status, "reply_message_id": a.replyID,
			})
		}
	}

	// (c) Supervisor campaign proposals attributed to this thread.
	if source == ChatSourceSupervisor && engagementID != "" {
		if err := s.addCampaignChatRewards(ctx, engagementID, threadID, add); err != nil {
			return err
		}
	}

	return s.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `DELETE FROM trajectory_rewards WHERE trajectory_id=? AND id LIKE 'chat:%'`, trajectoryID); err != nil {
			return err
		}
		for _, r := range rewards {
			if err := r.Validate(); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO trajectory_rewards (`+trajectoryRewardCols+`) VALUES (?,?,?,?,?,?,?,?)`,
				r.ID, r.TrajectoryID, string(r.Source), r.Metric, r.Value, r.Weight, r.DetailsJSON, formatTime(r.CreatedAt)); err != nil {
				return mapConstraintErr(err)
			}
		}
		return nil
	})
}

// addCampaignChatRewards derives rewards from campaign brief/plan/scope
// proposals. A proposal is attributed to the supervisor thread with the most
// recent message at or before its creation (the conversation that produced
// it), falling back to the engagement's earliest thread.
func (s *Store) addCampaignChatRewards(ctx context.Context, engagementID, threadID string, add func(string, domain.RewardSource, string, float64, string, map[string]any)) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT 'brief', id, status, approved_at, created_at FROM campaign_briefs WHERE engagement_id=?
		UNION ALL SELECT 'plan', id, status, approved_at, created_at FROM campaign_plans WHERE engagement_id=?
		UNION ALL SELECT 'scope', id, status, approved_at, created_at FROM campaign_scope_proposals WHERE engagement_id=?
		ORDER BY 5, 2`, engagementID, engagementID, engagementID)
	if err != nil {
		return err
	}
	type proposal struct{ kind, id, status, approvedAt, createdAt string }
	var proposals []proposal
	for rows.Next() {
		var p proposal
		if err := rows.Scan(&p.kind, &p.id, &p.status, &p.approvedAt, &p.createdAt); err != nil {
			rows.Close()
			return err
		}
		proposals = append(proposals, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range proposals {
		var metric string
		var weight float64
		at := p.createdAt
		switch {
		case p.status == string(domain.ScopeProposalRejected):
			metric, weight = p.kind+"_rejected", chatWeightCampaignRejected
		case strings.TrimSpace(p.approvedAt) != "" || p.status == "approved" || p.status == "running" || p.status == "completed":
			metric, weight = p.kind+"_approved", chatWeightCampaignApproved
			if strings.TrimSpace(p.approvedAt) != "" {
				at = p.approvedAt
			}
		case p.status == "superseded":
			metric, weight = p.kind+"_superseded", chatWeightCampaignSuperseded
		default:
			continue // proposed (undecided) or failed without approval
		}
		var owner string
		if err := s.db.QueryRowContext(ctx, `
			SELECT t.id FROM supervisor_threads t
			LEFT JOIN supervisor_messages m ON m.thread_id=t.id AND m.created_at<=?
			WHERE t.engagement_id=?
			GROUP BY t.id
			ORDER BY COALESCE(MAX(m.created_at),'') DESC, t.created_at, t.id
			LIMIT 1`, p.createdAt, engagementID).Scan(&owner); err != nil {
			return err
		}
		if owner != threadID {
			continue
		}
		add("campaign:"+p.kind+":"+p.id, domain.RewardSourceApproval, "campaign_"+metric, weight, at,
			map[string]any{"proposal_kind": p.kind, "proposal_id": p.id, "status": p.status})
	}
	return nil
}
