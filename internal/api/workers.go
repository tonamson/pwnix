package api

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/providers"
)

const (
	workerMaxListed      = 40
	workerMaxMessages    = 30
	workerMaxTextRunes   = 2000
	workerMaxArgsRunes   = 500
	workerMaxStatusRunes = 80
)

type runWorkerSummaryResponse struct {
	Total           int `json:"total"`
	Running         int `json:"running"`
	WaitingApproval int `json:"waiting_approval"`
	Active          int `json:"active"`
	Pending         int `json:"pending"`
	Done            int `json:"done"`
	Failed          int `json:"failed"`
}

type runWorkerToolCallResponse struct {
	ToolName  string `json:"tool_name"`
	Arguments string `json:"arguments,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

type runWorkerToolResultResponse struct {
	ToolName string `json:"tool_name"`
	Status   string `json:"status"`
}

type runWorkerMessageResponse struct {
	ID          string                        `json:"id"`
	Role        string                        `json:"role"`
	CreatedAt   time.Time                     `json:"created_at"`
	Text        string                        `json:"text,omitempty"`
	ToolCalls   []runWorkerToolCallResponse   `json:"tool_calls,omitempty"`
	ToolResults []runWorkerToolResultResponse `json:"tool_results,omitempty"`
	Truncated   bool                          `json:"truncated,omitempty"`
}

type runWorkerActivityResponse struct {
	Kind      string `json:"kind"`
	Text      string `json:"text,omitempty"`
	ToolName  string `json:"tool_name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
	Status    string `json:"status,omitempty"`
}

type runWorkerViewResponse struct {
	NodeID       string                     `json:"node_id"`
	NodeType     string                     `json:"node_type"`
	AgentRole    string                     `json:"agent_role"`
	Title        string                     `json:"title"`
	Status       string                     `json:"status"`
	Attempts     int                        `json:"attempts"`
	ThreadID     string                     `json:"thread_id,omitempty"`
	MessageCount int                        `json:"message_count"`
	Input        any                        `json:"input,omitempty"`
	Output       any                        `json:"output,omitempty"`
	LastActivity runWorkerActivityResponse  `json:"last_activity"`
	Messages     []runWorkerMessageResponse `json:"messages"`
	UpdatedAt    time.Time                  `json:"updated_at"`
}

type runWorkersResponse struct {
	Summary runWorkerSummaryResponse `json:"summary"`
	Workers []runWorkerViewResponse  `json:"workers"`
}

func sanitizeWorkerText(raw string, maxRunes int) (string, bool) {
	raw = strings.ToValidUTF8(raw, " ")
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r == '\r' {
			b.WriteRune('\n')
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if maxRunes > 0 && utf8.RuneCountInString(out) > maxRunes {
		runes := []rune(out)
		return strings.TrimSpace(string(runes[:maxRunes])), true
	}
	return out, false
}

func sanitizeWorkerJSON(red func(string) string, raw string, maxRunes int) any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return nil
	}
	var value any
	if err := json.Unmarshal([]byte(trimmed), &value); err != nil {
		clean := red(raw)
		clean, _ = sanitizeWorkerText(clean, maxRunes)
		return clean
	}
	var walk func(any, int) any
	walk = func(node any, depth int) any {
		if depth > 6 {
			return "[truncated]"
		}
		switch t := node.(type) {
		case string:
			clean := red(t)
			clean, truncated := sanitizeWorkerText(clean, maxRunes)
			if truncated {
				return clean + "…"
			}
			return clean
		case []any:
			if len(t) > 100 {
				t = t[:100]
			}
			out := make([]any, 0, len(t))
			for _, item := range t {
				out = append(out, walk(item, depth+1))
			}
			return out
		case map[string]any:
			out := make(map[string]any, len(t))
			count := 0
			for k, item := range t {
				if count >= 100 {
					break
				}
				count++
				key, _ := sanitizeWorkerText(red(k), workerMaxStatusRunes)
				if key == "" {
					key = "field"
				}
				out[key] = walk(item, depth+1)
			}
			return out
		default:
			return node
		}
	}
	return walk(value, 0)
}

func workerToolResultStatus(part providers.ContentPart) string {
	if part.IsError {
		return "error"
	}
	const marker = "[tool_result_envelope]"
	if idx := strings.Index(part.Output, marker); idx >= 0 {
		rest := strings.TrimSpace(part.Output[idx+len(marker):])
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[:nl]
		}
		var envelope struct {
			Status string `json:"status"`
		}
		if json.Unmarshal([]byte(rest), &envelope) == nil && strings.TrimSpace(envelope.Status) != "" {
			status, _ := sanitizeWorkerText(envelope.Status, workerMaxStatusRunes)
			if status != "" {
				return status
			}
		}
	}
	return "done"
}

func parseWorkerMessage(red func(string) string, m domain.AgentMessage) (runWorkerMessageResponse, bool) {
	out := runWorkerMessageResponse{ID: m.ID, Role: m.Role, CreatedAt: m.CreatedAt}
	if out.Role == "" {
		out.Role = "assistant"
	}
	trimmed := strings.TrimSpace(m.ContentJSON)
	if trimmed == "" || trimmed == "{}" {
		return out, false
	}
	var msg providers.Message
	if err := json.Unmarshal([]byte(trimmed), &msg); err != nil {
		return out, false
	}
	if msg.Role != "" {
		out.Role = string(msg.Role)
	}
	var textParts []string
	for _, part := range msg.Content {
		switch part.Type {
		case "text":
			if (out.Role == "assistant" || out.Role == "user") && strings.TrimSpace(part.Text) != "" {
				limit := workerMaxTextRunes
				if out.Role == "user" {
					limit = workerMaxTextRunes * 2
				}
				clean := red(part.Text)
				clean, truncated := sanitizeWorkerText(clean, limit)
				if truncated {
					out.Truncated = true
				}
				if clean != "" {
					textParts = append(textParts, clean)
				}
			}
		case "tool_call":
			args := red(part.Arguments)
			args, truncated := sanitizeWorkerText(args, workerMaxArgsRunes)
			if truncated {
				out.Truncated = true
			}
			name, _ := sanitizeWorkerText(red(part.ToolName), workerMaxStatusRunes)
			if name == "" {
				name = "unknown_tool"
			}
			out.ToolCalls = append(out.ToolCalls, runWorkerToolCallResponse{
				ToolName: name, Arguments: args, Truncated: truncated,
			})
		case "tool_result":
			name, _ := sanitizeWorkerText(red(part.ToolName), workerMaxStatusRunes)
			if name == "" {
				name = "unknown_tool"
			}
			out.ToolResults = append(out.ToolResults, runWorkerToolResultResponse{
				ToolName: name, Status: workerToolResultStatus(part),
			})
		}
	}
	out.Text = strings.Join(textParts, "\n\n")
	if out.Text == "" && len(out.ToolCalls) == 0 && len(out.ToolResults) == 0 {
		return out, false
	}
	return out, true
}

func workerStatusRank(status string) int {
	switch status {
	case "running":
		return 0
	case "waiting_approval":
		return 1
	case "ready", "pending":
		return 2
	case "paused":
		return 3
	case "done":
		return 4
	default:
		return 5
	}
}

func (s *Server) listRunWorkers(w http.ResponseWriter, r *http.Request) {
	run, ok := s.loadRun(w, r)
	if !ok {
		return
	}
	nodes, err := s.deps.Store.ListNodesByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	threads, err := s.deps.Store.ListAgentThreadsByRun(r.Context(), run.ID)
	if err != nil {
		writeStoreErr(w, err, "run not found")
		return
	}
	threadByNode := map[string]string{}
	for _, t := range threads {
		threadByNode[t.NodeID] = t.ID
	}
	redactor := s.apiRedactor()
	red := redactor.RedactString

	summary := runWorkerSummaryResponse{}
	workers := make([]runWorkerViewResponse, 0, len(nodes))
	for _, n := range nodes {
		view := runWorkerViewResponse{
			NodeID:    n.ID,
			NodeType:  string(n.Type),
			AgentRole: n.AgentRole,
			Title:     n.Title,
			Status:    string(n.Status),
			Attempts:  n.Attempts,
			UpdatedAt: n.UpdatedAt,
			Messages:  []runWorkerMessageResponse{},
		}
		title, _ := sanitizeWorkerText(red(n.Title), workerMaxTextRunes)
		view.Title = title
		view.Input = sanitizeWorkerJSON(red, n.InputJSON, workerMaxTextRunes*2)
		view.Output = sanitizeWorkerJSON(red, n.OutputJSON, workerMaxTextRunes*2)
		summary.Total++
		switch string(n.Status) {
		case "running":
			summary.Running++
		case "waiting_approval":
			summary.WaitingApproval++
		case "done":
			summary.Done++
		case "failed":
			summary.Failed++
		case "pending", "ready":
			summary.Pending++
		}
		if threadID := threadByNode[n.ID]; threadID != "" {
			view.ThreadID = threadID
			msgs, merr := s.deps.Store.ListAgentMessages(r.Context(), threadID)
			if merr == nil {
				view.MessageCount = len(msgs)
				parsed := make([]runWorkerMessageResponse, 0, len(msgs))
				for _, am := range msgs {
					if view, ok := parseWorkerMessage(red, am); ok {
						parsed = append(parsed, view)
					}
				}
				if len(parsed) > workerMaxMessages {
					parsed = parsed[len(parsed)-workerMaxMessages:]
				}
				view.Messages = parsed
				// Last activity prefers the newest assistant narration, then the
				// newest tool call, then a tool result fallback. This keeps the
				// summary readable while the message list carries every detail.
				for i := len(parsed) - 1; i >= 0; i-- {
					m := parsed[i]
					if m.Role == "assistant" && m.Text != "" {
						view.LastActivity = runWorkerActivityResponse{Kind: "assistant", Text: m.Text}
						break
					}
				}
				if view.LastActivity.Kind == "" {
					for i := len(parsed) - 1; i >= 0; i-- {
						m := parsed[i]
						if len(m.ToolCalls) > 0 {
							call := m.ToolCalls[len(m.ToolCalls)-1]
							view.LastActivity = runWorkerActivityResponse{
								Kind: "tool_call", ToolName: call.ToolName, Arguments: call.Arguments,
							}
							break
						}
					}
				}
				if view.LastActivity.Kind == "" {
					for i := len(parsed) - 1; i >= 0; i-- {
						m := parsed[i]
						if len(m.ToolResults) > 0 {
							res := m.ToolResults[len(m.ToolResults)-1]
							view.LastActivity = runWorkerActivityResponse{
								Kind: "tool_result", ToolName: res.ToolName, Status: res.Status,
							}
							break
						}
					}
				}
			}
		}
		workers = append(workers, view)
	}
	summary.Active = summary.Running + summary.WaitingApproval
	sort.SliceStable(workers, func(i, j int) bool {
		ri, rj := workerStatusRank(workers[i].Status), workerStatusRank(workers[j].Status)
		if ri != rj {
			return ri < rj
		}
		if !workers[i].UpdatedAt.Equal(workers[j].UpdatedAt) {
			return workers[i].UpdatedAt.After(workers[j].UpdatedAt)
		}
		return workers[i].NodeID < workers[j].NodeID
	})
	if len(workers) > workerMaxListed {
		workers = workers[:workerMaxListed]
	}
	writeJSON(w, http.StatusOK, runWorkersResponse{Summary: summary, Workers: workers})
}
