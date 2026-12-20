package api

import (
	"context"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// Operator thumbs up/down on assistant-role chat replies. Ratings are stored
// in chat_feedback and turned into chat trajectory rewards (training
// preference data) on a best-effort basis that never fails the request.

type chatFeedbackRequest struct {
	Rating int    `json:"rating"`
	Reason string `json:"reason,omitempty"`
}

type chatFeedbackResponse struct {
	MessageID string    `json:"message_id"`
	ThreadID  string    `json:"thread_id"`
	Rating    int       `json:"rating"`
	Reason    string    `json:"reason"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (s *Server) setSupervisorMessageFeedback(w http.ResponseWriter, r *http.Request) {
	s.setChatFeedback(w, r, store.ChatSourceSupervisor)
}

func (s *Server) clearSupervisorMessageFeedback(w http.ResponseWriter, r *http.Request) {
	s.clearChatFeedback(w, r, store.ChatSourceSupervisor)
}

func (s *Server) setAssistantMessageFeedback(w http.ResponseWriter, r *http.Request) {
	s.setChatFeedback(w, r, store.ChatSourceAssistant)
}

func (s *Server) clearAssistantMessageFeedback(w http.ResponseWriter, r *http.Request) {
	s.clearChatFeedback(w, r, store.ChatSourceAssistant)
}

// ratableChatMessage writes an error and returns false unless the thread
// exists and the message belongs to it with an assistant role.
func (s *Server) ratableChatMessage(w http.ResponseWriter, r *http.Request, source, threadID, messageID string) bool {
	ctx := r.Context()
	var msgThread, role, wantRole string
	if source == store.ChatSourceSupervisor {
		if _, err := s.deps.Store.GetSupervisorThread(ctx, threadID); err != nil {
			writeStoreErr(w, err, "supervisor thread not found")
			return false
		}
		m, err := s.deps.Store.GetSupervisorMessage(ctx, messageID)
		if err != nil {
			writeStoreErr(w, err, "message not found")
			return false
		}
		msgThread, role, wantRole = m.ThreadID, m.Role, domain.SupervisorRoleSupervisor
	} else {
		if _, err := s.deps.Store.GetAssistantThread(ctx, threadID); err != nil {
			writeStoreErr(w, err, "assistant thread not found")
			return false
		}
		m, err := s.deps.Store.GetAssistantMessage(ctx, messageID)
		if err != nil {
			writeStoreErr(w, err, "message not found")
			return false
		}
		msgThread, role, wantRole = m.ThreadID, m.Role, domain.AssistantRoleAssistant
	}
	if msgThread != threadID {
		writeError(w, http.StatusNotFound, "not_found", "message not found")
		return false
	}
	if role != wantRole {
		writeError(w, http.StatusBadRequest, "bad_request", "only assistant replies can be rated")
		return false
	}
	return true
}

func (s *Server) setChatFeedback(w http.ResponseWriter, r *http.Request, source string) {
	var req chatFeedbackRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Rating != 1 && req.Rating != -1 {
		writeError(w, http.StatusBadRequest, "bad_request", "rating must be 1 or -1")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > store.MaxChatFeedbackReasonRunes {
		writeError(w, http.StatusBadRequest, "bad_request", "reason must be valid UTF-8 and at most 300 characters")
		return
	}
	threadID, messageID := chi.URLParam(r, "id"), chi.URLParam(r, "messageId")
	if !s.ratableChatMessage(w, r, source, threadID, messageID) {
		return
	}
	fb, err := s.deps.Store.SetChatFeedback(r.Context(), store.ChatFeedback{
		MessageID: messageID, Source: source, ThreadID: threadID,
		Rating: req.Rating, Reason: reason, UpdatedAt: s.deps.Now().UTC(),
	})
	if err != nil {
		writeStoreErr(w, err, "message not found")
		return
	}
	s.syncChatRewards(r.Context(), threadID)
	writeJSON(w, http.StatusOK, chatFeedbackResponse{
		MessageID: fb.MessageID, ThreadID: fb.ThreadID, Rating: fb.Rating, Reason: fb.Reason, UpdatedAt: fb.UpdatedAt,
	})
}

func (s *Server) clearChatFeedback(w http.ResponseWriter, r *http.Request, source string) {
	threadID, messageID := chi.URLParam(r, "id"), chi.URLParam(r, "messageId")
	if !s.ratableChatMessage(w, r, source, threadID, messageID) {
		return
	}
	if err := s.deps.Store.DeleteChatFeedback(r.Context(), messageID); err != nil {
		writeStoreErr(w, err, "message not found")
		return
	}
	s.syncChatRewards(r.Context(), threadID)
	w.WriteHeader(http.StatusNoContent)
}

// syncChatRewards refreshes chat trajectory rewards after an operator action.
// Best-effort: the action is already durable, failures are ignored and
// rtexport re-syncs every chat thread before exporting.
func (s *Server) syncChatRewards(ctx context.Context, threadID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = s.deps.Store.SyncChatRewards(ctx, threadID)
}

// chatFeedbackRatings returns message_id -> rating for a thread; errors yield
// an empty map so message listing never fails on feedback reads.
func (s *Server) chatFeedbackRatings(ctx context.Context, source, threadID string) map[string]int {
	ratings, err := s.deps.Store.ChatFeedbackRatings(ctx, source, threadID)
	if err != nil {
		return map[string]int{}
	}
	return ratings
}
