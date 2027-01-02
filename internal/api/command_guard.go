package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/cmdrules"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

// The command-guard handlers are operator-only: they sit behind API auth and no
// agent tool reaches them.

type commandGuardResponse struct {
	Rules []toolcatalog.Rule `json:"rules"`
	toolcatalog.CommandGuardPolicy
}

func (s *Server) getCommandGuard(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	rules, err := cmdrules.List(r.Context(), s.deps.Store)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list command rules")
		return
	}
	writeJSON(w, http.StatusOK, commandGuardResponse{Rules: rules, CommandGuardPolicy: toolcatalog.DescribeCommandGuard()})
}

func (s *Server) createCommandRule(w http.ResponseWriter, r *http.Request) {
	rule, ok := s.decodeCommandRule(w, r)
	if !ok {
		return
	}
	rule, err := cmdrules.Create(r.Context(), s.deps.Store, rule)
	s.finishCommandRule(w, r, "command_rule_created", rule, http.StatusCreated, err)
}

func (s *Server) updateCommandRule(w http.ResponseWriter, r *http.Request) {
	rule, ok := s.decodeCommandRule(w, r)
	if !ok {
		return
	}
	rule.ID = chi.URLParam(r, "id")
	rule, err := cmdrules.Update(r.Context(), s.deps.Store, rule)
	s.finishCommandRule(w, r, "command_rule_updated", rule, http.StatusOK, err)
}

func (s *Server) deleteCommandRule(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := chi.URLParam(r, "id")
	err := cmdrules.Delete(r.Context(), s.deps.Store, id)
	s.finishCommandRule(w, r, "command_rule_deleted", toolcatalog.Rule{ID: id}, http.StatusNoContent, err)
}

func (s *Server) decodeCommandRule(w http.ResponseWriter, r *http.Request) (toolcatalog.Rule, bool) {
	var rule toolcatalog.Rule
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return rule, false
	}
	if err := decodeJSON(w, r, &rule); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return rule, false
	}
	rule.Pattern = strings.TrimSpace(rule.Pattern)
	rule.Description = strings.TrimSpace(rule.Description)
	if err := toolcatalog.ValidateRule(rule); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return rule, false
	}
	return rule, true
}

// finishCommandRule audits a successful write and applies it immediately.
func (s *Server) finishCommandRule(w http.ResponseWriter, r *http.Request, event string, rule toolcatalog.Rule, status int, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "command rule not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to save command rule")
		return
	}
	s.appendPOCAudit(r.Context(), "", event, map[string]any{
		"id": rule.ID, "kind": rule.Kind, "pattern": rule.Pattern, "category": rule.Category, "scope": rule.Scope, "enabled": rule.Enabled,
	})
	if err := cmdrules.Reload(r.Context(), s.deps.Store); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "rule saved but not yet applied")
		return
	}
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	writeJSON(w, status, rule)
}
