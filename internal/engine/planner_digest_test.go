package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/attackkb"
	"rtresearch/internal/gateway"
)

type digestAttackKB struct {
	output   string
	err      error
	requests []attackkb.Request
}

func (f *digestAttackKB) IsInternalTool(name string) bool { return attackkb.IsTool(name) }

func (f *digestAttackKB) Execute(_ context.Context, req attackkb.Request) (attackkb.Result, error) {
	f.requests = append(f.requests, req)
	if f.err != nil {
		return attackkb.Result{}, f.err
	}
	return attackkb.Result{Output: f.output}, nil
}

func TestPlannerInjectsBoundedAttackIdeasDigest(t *testing.T) {
	ideas := `{"schema_version":"knowledge_attack_v1","items":[
		{"id":"idea_aaaaaaaa","doc_id":"kdoc_aaaaaaaa","cve_ids":["CVE-2025-1111"],"title":"Deserialization gadget chain","vuln_class":"deserialization","attack_hypothesis":"reachable unsafe deserializer","confidence":0.8,"applicability":"high","cwe":["CWE-502"],"tools":["http_fetch","poc_runner"],"suggested_probes":[{"tool":"http_fetch","intent":"fetch serialized endpoint"},{"tool":"poc_runner","intent":"safe marker only"}]},
		{"id":"idea_bbbbbbbb","doc_id":"kdoc_bbbbbbbb","cve_ids":["CVE-2025-2222"],"title":"Path traversal upload","vuln_class":"path traversal","attack_hypothesis":"filename traversal reaches storage","confidence":0.6,"applicability":"medium","cwe":["CWE-22"],"tools":["ffuf"]}
	]}`

	t.Run("ideas inject wrapped bounded digest", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		fake := &digestAttackKB{output: ideas}
		h.eng.AttackKB = fake
		h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
			require.Equal(t, agents.RolePlanner, req.AgentRole)
			return gateway.CallResult{Text: planJSON(t, []agents.PlanNode{{
				Title: "Recon step", AgentRole: agents.RoleRecon, Instructions: "enumerate",
				SuccessCriteria: "assets identified",
			}})}, nil
		}
		run, err := h.eng.StartRun(h.ctx, testEngagementID, "assess example.com", "", "")
		require.NoError(t, err)
		planNode := h.nodeByRole(run.ID, agents.RolePlanner)
		require.NoError(t, h.eng.executePlannerNode(h.ctx, run, planNode))

		calls := h.gw.snapshot()
		require.Len(t, calls, 1)
		user := calls[0].Req.Messages[0].Content[0].Text
		assert.Contains(t, user, ":attack_ideas_digest>>>")
		assert.Contains(t, user, "<<<END:")
		assert.Contains(t, user, "Deserialization gadget chain")
		assert.Contains(t, user, "Path traversal upload")
		assert.Contains(t, user, "CVE-2025-1111")
		assert.LessOrEqual(t, len(user), attackIdeasDigestMaxBytes+4096, "digest plus prompt framing stays bounded")

		require.Len(t, fake.requests, 1)
		assert.Equal(t, attackkb.ToolKnowledgeAttackSearch, fake.requests[0].ToolName)
		var args map[string]any
		require.NoError(t, json.Unmarshal(fake.requests[0].Args, &args))
		assert.EqualValues(t, 5, args["limit"])
		assert.Contains(t, args["query"], "assess example.com")

		digest := h.eng.attackIdeasDigest(h.ctx, "assess example.com", `{"scope":"example.com"}`)
		require.NotEmpty(t, digest)
		assert.LessOrEqual(t, len(digest), attackIdeasDigestMaxBytes)
		assert.True(t, json.Valid([]byte(digest)))
	})

	t.Run("empty corpus and unavailable executor continue without digest", func(t *testing.T) {
		for name, fake := range map[string]*digestAttackKB{
			"empty": {output: `{"schema_version":"knowledge_attack_v1","items":[]}`},
			"error": {err: errors.New("corpus unavailable")},
		} {
			t.Run(name, func(t *testing.T) {
				h := newHarness(t)
				h.seedAll(0)
				h.eng.AttackKB = fake
				h.gw.script = func(req gateway.CallRequest, _ int) (gateway.CallResult, error) {
					return gateway.CallResult{Text: planJSON(t, []agents.PlanNode{{
						Title: "Recon step", AgentRole: agents.RoleRecon, Instructions: "enumerate",
					}})}, nil
				}
				run, err := h.eng.StartRun(h.ctx, testEngagementID, "assess example.com", "", "")
				require.NoError(t, err)
				planNode := h.nodeByRole(run.ID, agents.RolePlanner)
				require.NoError(t, h.eng.executePlannerNode(h.ctx, run, planNode))
				calls := h.gw.snapshot()
				require.Len(t, calls, 1)
				user := calls[0].Req.Messages[0].Content[0].Text
				assert.NotContains(t, user, "attack_ideas_digest")
			})
		}

		h := newHarness(t)
		h.eng.AttackKB = nil
		assert.Empty(t, h.eng.attackIdeasDigest(h.ctx, "assess example.com", ""))
	})

	t.Run("oversized corpus output is clipped to a valid bounded digest", func(t *testing.T) {
		h := newHarness(t)
		h.seedAll(0)
		huge := strings.Repeat("A", 20000)
		fake := &digestAttackKB{output: `{"schema_version":"knowledge_attack_v1","items":[{"id":"idea_aaaaaaaa","title":"` + huge + `","attack_hypothesis":"` + huge + `"}]}`}
		h.eng.AttackKB = fake
		digest := h.eng.attackIdeasDigest(h.ctx, "assess example.com", "")
		require.NotEmpty(t, digest)
		assert.LessOrEqual(t, len(digest), attackIdeasDigestMaxBytes)
		assert.True(t, json.Valid([]byte(digest)))
	})
}
