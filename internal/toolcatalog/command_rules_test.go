package toolcatalog

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSeedRules(t *testing.T) {
	seed := SeedRules()
	require.Greater(t, len(seed), 100)
	seen := map[string]bool{}
	for _, r := range seed {
		require.NoError(t, ValidateRule(r), r.Pattern)
		require.False(t, seen[r.ID], r.ID)
		seen[r.ID] = true
		require.Equal(t, r.Category, ClassifyCommand("x "+r.Pattern), r.Pattern)
	}
}

func TestSetRulesReplaces(t *testing.T) {
	t.Cleanup(func() { SetRules(SeedRules()) })
	SetRules([]Rule{
		{ID: "a", Kind: "command", Pattern: "nukectl wipe", Category: "destructive", Scope: "local", Enabled: true},
		{ID: "b", Kind: "contains", Pattern: "zap-all", Category: "destructive", Scope: "local", Enabled: false},
	})
	require.Equal(t, "destructive", ClassifyCommand("nukectl -y wipe"))
	require.Equal(t, "remote_exec", ClassifyCommand("zap-all"))
	require.Equal(t, "remote_exec", ClassifyCommand("dd if=/dev/zero"))
	// Logic rules are not data: they survive an empty rule set.
	require.Equal(t, "destructive", ClassifyCommand("rm -rf /tmp/x"))
}

func TestMatchTargetPayload(t *testing.T) {
	for _, bad := range []string{
		"1'; DROP TABLE users--",
		"http://v/?q=1%27%3B%20drop%20table%20users",
		"http://v/?q=drop+table+users",
		"http://v/?cmd=rm -rf /",
		"delete from users",
		"update users set admin=1",
		"1; ALTER TABLE users DROP COLUMN pw",
		"delete from a; select * from b where 1",
		"FLUSHALL",
	} {
		_, blocked := MatchTargetPayload(bad)
		require.True(t, blocked, bad)
	}
	for _, ok := range []string{
		"delete from users where id=1", "update users set a=1 where id=2",
		"1 UNION SELECT 1,2", "http://v/?format=json&q=halt", "sleep(5)", "dd", "shutdown",
	} {
		p, blocked := MatchTargetPayload(ok)
		require.False(t, blocked, ok+" matched "+p)
	}
}

func TestValidateRule(t *testing.T) {
	base := Rule{Kind: "contains", Pattern: "abc", Category: "destructive", Scope: "all"}
	require.NoError(t, ValidateRule(base))
	for _, bad := range []func(*Rule){
		func(r *Rule) { r.Pattern = "ab" },
		func(r *Rule) { r.Pattern = "  " },
		func(r *Rule) { r.Kind = "regex" },
		func(r *Rule) { r.Category = "x" },
		func(r *Rule) { r.Scope = "x" },
		func(r *Rule) { r.Pattern = strings.Repeat("a", 201) },
	} {
		r := base
		bad(&r)
		require.Error(t, ValidateRule(r), "%+v", r)
	}
}
