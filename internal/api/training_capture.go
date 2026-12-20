package api

import (
	"context"
	"net/http"

	"pwnix/internal/domain"
)

// trainingCaptureSettings are the global training-data capture settings
// (Settings → General). PWNIX_TRACE_CAPTURE remains the server-wide ceiling.
type trainingCaptureSettings struct {
	DefaultTraceCaptureMode   domain.TraceCaptureMode `json:"default_trace_capture_mode"`
	AssistantTraceCaptureMode domain.TraceCaptureMode `json:"assistant_trace_capture_mode"`
}

type trainingCaptureUpdateRequest struct {
	DefaultTraceCaptureMode   *domain.TraceCaptureMode `json:"default_trace_capture_mode"`
	AssistantTraceCaptureMode *domain.TraceCaptureMode `json:"assistant_trace_capture_mode"`
}

func (s *Server) loadTrainingCaptureSettings(ctx context.Context) (trainingCaptureSettings, error) {
	def, err := s.deps.Store.TraceCaptureModeSetting(ctx, domain.DefaultTraceCaptureModeSetting)
	if err != nil {
		return trainingCaptureSettings{}, err
	}
	assistant, err := s.deps.Store.TraceCaptureModeSetting(ctx, domain.AssistantTraceCaptureModeSetting)
	if err != nil {
		return trainingCaptureSettings{}, err
	}
	return trainingCaptureSettings{DefaultTraceCaptureMode: def, AssistantTraceCaptureMode: assistant}, nil
}

func (s *Server) getTrainingCaptureSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.loadTrainingCaptureSettings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

// updateTrainingCaptureSettings sets either or both modes. Omitted fields keep
// their stored value; every change is audited.
func (s *Server) updateTrainingCaptureSettings(w http.ResponseWriter, r *http.Request) {
	var req trainingCaptureUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.DefaultTraceCaptureMode == nil && req.AssistantTraceCaptureMode == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "no settings to update")
		return
	}
	updates := []struct {
		key   string
		field string
		value *domain.TraceCaptureMode
	}{
		{domain.DefaultTraceCaptureModeSetting, "default_trace_capture_mode", req.DefaultTraceCaptureMode},
		{domain.AssistantTraceCaptureModeSetting, "assistant_trace_capture_mode", req.AssistantTraceCaptureMode},
	}
	for _, u := range updates {
		if u.value != nil && !u.value.Valid() {
			writeError(w, http.StatusBadRequest, "bad_request", u.field+" must be off, metadata, or full")
			return
		}
	}
	ctx := r.Context()
	old, err := s.loadTrainingCaptureSettings(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	now := s.deps.Now().UTC()
	for _, u := range updates {
		if u.value == nil {
			continue
		}
		if err := s.deps.Store.PutSetting(ctx, u.key, string(*u.value), now); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	}
	settings, err := s.loadTrainingCaptureSettings(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if settings != old {
		s.recordOperatorAuditEvent(r, "training_capture_settings_updated", map[string]any{
			"old_default_trace_capture_mode":   string(old.DefaultTraceCaptureMode),
			"default_trace_capture_mode":       string(settings.DefaultTraceCaptureMode),
			"old_assistant_trace_capture_mode": string(old.AssistantTraceCaptureMode),
			"assistant_trace_capture_mode":     string(settings.AssistantTraceCaptureMode),
		}, now)
	}
	writeJSON(w, http.StatusOK, settings)
}
