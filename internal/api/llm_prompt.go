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

func (s *Server) storedLLMPromptSetting(r *http.Request, key string) (string, bool, error) {
	raw, err := s.deps.Store.GetSetting(r.Context(), key)
	if errors.Is(err, store.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	clean, nerr := config.NormalizeLLMSystemPromptSuffix(raw)
	if nerr != nil {
		return "", false, nerr
	}
	return clean, true, nil
}

func (s *Server) llmPromptState(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	defaultSuffix, _, err := s.storedLLMPromptSetting(r, config.LLMSystemPromptSuffixDefaultSettingKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "stored default global system prompt is invalid")
		return
	}
	currentSuffix, hasCurrent, err := s.storedLLMPromptSetting(r, config.LLMSystemPromptSuffixSettingKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "stored global system prompt is invalid")
		return
	}
	suffix := defaultSuffix
	isCustom := false
	if hasCurrent {
		suffix = currentSuffix
		isCustom = currentSuffix != defaultSuffix
	}
	writeJSON(w, http.StatusOK, llmPromptResponse{
		Suffix:        suffix,
		DefaultSuffix: defaultSuffix,
		IsCustom:      isCustom,
		MaxBytes:      config.MaxLLMSystemPromptSuffixBytes,
	})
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
	defaultSuffix, found, err := s.storedLLMPromptSetting(r, config.LLMSystemPromptSuffixDefaultSettingKey)
	if err != nil || !found {
		writeError(w, http.StatusInternalServerError, "internal_error", "stored default global system prompt is missing or invalid")
		return
	}
	nowFn := s.deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if err := s.deps.Store.PutSetting(r.Context(), config.LLMSystemPromptSuffixSettingKey, defaultSuffix, nowFn().UTC()); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to reset global system prompt")
		return
	}
	s.appendPOCAudit(r.Context(), "", "llm_system_prompt_reset", map[string]any{"bytes": len(defaultSuffix)})
	s.llmPromptState(w, r)
}
