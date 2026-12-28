package api

import (
	"errors"
	"net/http"
	"time"

	"pwnix/internal/config"
	"pwnix/internal/store"
)

type llmPromptResponse struct {
	Suffix        string `json:"suffix"`
	DefaultSuffix string `json:"default_suffix"`
	IsCustom      bool   `json:"is_custom"`
	MaxBytes      int    `json:"max_bytes"`
}

type llmPromptUpdateRequest struct {
	Suffix string `json:"suffix"`
}

func (s *Server) llmPromptDefaultSuffix() string {
	clean, err := config.NormalizeLLMSystemPromptSuffix(s.deps.LLMSystemPromptDefault)
	if err != nil {
		return ""
	}
	return clean
}

func (s *Server) llmPromptState(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	fallback := s.llmPromptDefaultSuffix()
	resp := llmPromptResponse{
		Suffix:        fallback,
		DefaultSuffix: fallback,
		IsCustom:      false,
		MaxBytes:      config.MaxLLMSystemPromptSuffixBytes,
	}
	raw, err := s.deps.Store.GetSetting(r.Context(), config.LLMSystemPromptSuffixSettingKey)
	if err == nil {
		clean, nerr := config.NormalizeLLMSystemPromptSuffix(raw)
		if nerr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "stored global system prompt is invalid")
			return
		}
		resp.Suffix = clean
		resp.IsCustom = true
	} else if !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load global system prompt")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) getLLMPromptSettings(w http.ResponseWriter, r *http.Request) {
	s.llmPromptState(w, r)
}

func (s *Server) updateLLMPromptSettings(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	var req llmPromptUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	clean, err := config.NormalizeLLMSystemPromptSuffix(req.Suffix)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	nowFn := s.deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if err := s.deps.Store.PutSetting(r.Context(), config.LLMSystemPromptSuffixSettingKey, clean, nowFn().UTC()); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to save global system prompt")
		return
	}
	s.appendPOCAudit(r.Context(), "", "llm_system_prompt_updated", map[string]any{
		"bytes": len(clean),
	})
	s.llmPromptState(w, r)
}

func (s *Server) resetLLMPromptSettings(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	err := s.deps.Store.DeleteSetting(r.Context(), config.LLMSystemPromptSuffixSettingKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to reset global system prompt")
		return
	}
	s.appendPOCAudit(r.Context(), "", "llm_system_prompt_reset", map[string]any{"default": true})
	s.llmPromptState(w, r)
}
