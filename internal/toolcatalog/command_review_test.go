package toolcatalog

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTargetPayloadShapes(t *testing.T) {
	for _, bad := range []string{
		`{"cmd":"rm -rf /"}`,
		`$(rm -rf /)`,
		`<?php system('rm -rf /'); ?>`,
		`{"q":"FLUSHALL"}`,
		`http://v/?p=100%&id=1%27%3BDROP%0ATABLE%0Ausers`,
		`x'; delete from users where 1=1; drop table t`,
		`delete from users;`,
		`1; delete from users--`,
	} {
		_, blocked := MatchTargetPayload(bad)
		require.True(t, blocked, bad)
	}
	for _, ok := range []string{
		`Items you delete from cart are kept`,
		`<li>Drop users here</li>`,
		`http://v/?mode=drop&user=5`,
		`update t set a='x;y' where id=1`,
	} {
		p, blocked := MatchTargetPayload(ok)
		require.False(t, blocked, ok+" matched "+p)
	}
}

func TestLocalProseAndSubstitution(t *testing.T) {
	require.Equal(t, "destructive", ClassifyCommand("echo $(rm -rf /)"))
	for _, bad := range []string{"service nginx stop", "kubectl -n prod --context a delete pod x", "ip link delete eth0", "aws --profile x s3 rb s3://b"} {
		require.Equal(t, "destructive", ClassifyCommand(bad), bad)
	}
	for _, ok := range []string{"The service did not stop after the request", "The IP address and link let users delete posts"} {
		require.Equal(t, "remote_exec", ClassifyCommand(ok), ok)
	}
}

func TestBlockedArgsJoinsArrays(t *testing.T) {
	for _, mode := range []string{"local", "gateway", "proxy", "cloud"} {
		_, rule, blocked := BlockedArgs(mode, json.RawMessage(`{"cmd":["rm","-rf","/"]}`))
		require.True(t, blocked, mode)
		require.Equal(t, "rm -rf", rule, mode)
	}
}

func TestValidateRuleRejectsBroadAndDead(t *testing.T) {
	for _, r := range []Rule{
		{Kind: "contains", Pattern: "://", Category: "destructive", Scope: "all"},
		{Kind: "contains", Pattern: "http", Category: "destructive", Scope: "all"},
		{Kind: "prefix", Pattern: "kubectl del", Category: "destructive", Scope: "local"},
		{Kind: "command", Pattern: "action=delete", Category: "destructive", Scope: "all"},
		{Kind: "command", Pattern: "useradd", Category: "persistence", Scope: "all"},
	} {
		require.Error(t, ValidateRule(r), r.Pattern)
	}
	t.Cleanup(func() { SetRules(SeedRules()) })
	SetRules([]Rule{{Kind: "contains", Pattern: "action=delete", Category: "destructive", Scope: "all", Enabled: true}})
	_, blocked := MatchTargetPayload("http://v/?action=delete")
	require.True(t, blocked)
}
