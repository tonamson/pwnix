package services

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/runtime"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
	"pwnix/internal/winrm"
)

// u3StepsFailedRuntime wraps fakeRuntime so cleanup/stop can fail closed for
// cleanup retry/escalation assertions.
type u3StepsFailedRuntime struct {
	*fakeRuntime
	cleanupErr error
	cleanupTry int
}

func (r *u3StepsFailedRuntime) Cleanup(ctx context.Context, ref runtime.WorkloadRef) error {
	r.cleanupTry++
	if r.cleanupErr != nil {
		return r.cleanupErr
	}
	return r.fakeRuntime.Cleanup(ctx, ref)
}

func TestSecurityU3ServiceScopeBypassMatrix(t *testing.T) {
	ctx := context.Background()

	// Profiles are immutable, strictly validated and only expose declared
	// actions. No profile accepts a host bind or public port argument.
	reg := BuiltinRegistry()
	profiles := reg.List()
	require.Len(t, profiles, 7)
	for _, profile := range profiles {
		require.NoError(t, ValidateProfile(profile))
		require.True(t, profile.LabOnly || profile.RequiresLabDefault, "%s must be lab-gated", profile.Name)
	}

	// Sliver listener: host-public-bind fields are rejected by the strict schema,
	// public/privileged ports and segment mismatches fail closed, and approved
	// listeners bind only the segment alias.
	t.Run("c2 listener host public port and approval lifecycle", func(t *testing.T) {
		f := newSvcFixture(t)
		require.NoError(t, f.st.CreateSegment(ctx, domain.Segment{
			ID: "seg-eng-lab-2", EngagementID: "eng-lab", Name: "rt-lab-other",
			Zone: domain.ZoneInternal, CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3,
			AttributesJSON: "{}", CreatedAt: f.now, UpdatedAt: f.now,
		}))
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-sec-listener", NodeID: "node-listener",
			Profile: "sliver", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(ctx, sess.ID))
		approvalsBefore, err := f.st.ListApprovals(ctx, "", "eng-lab")
		require.NoError(t, err)
		execsBefore := len(f.rt.execs)

		badInputs := []string{
			`{"op":"start","protocol":"https","port":8443,"host":"0.0.0.0"}`,
			`{"op":"start","protocol":"https","port":8443,"bind_host":"public"}`,
			`{"op":"start","protocol":"https","port":8443,"bind":"0.0.0.0"}`,
			`{"op":"start","protocol":"https","port":80}`,
			`{"op":"start","protocol":"https","port":8443,"segment_id":"seg-eng-lab-2"}`,
			`{"op":"start","protocol":"https","port":8443,"segment_id":"seg-missing"}`,
			`{"op":"start","protocol":"tcp","port":8443}`,
		}
		for i, input := range badInputs {
			var step *StepUpRequiredError
			ferr := f.manager.Action(ctx, ActionRequest{
				SessionID: sess.ID, ActionID: "bad-listener-" + string(rune('a'+i)),
				Action: "listener", InputJSON: input,
			})
			require.Error(t, ferr, input)
			require.False(t, errors.As(ferr, &step), "invalid listener input must fail before approval: %s", input)
		}
		afterBad, err := f.st.ListApprovals(ctx, "", "eng-lab")
		require.NoError(t, err)
		require.Len(t, afterBad, len(approvalsBefore), "rejected listener inputs must not request approvals")
		require.Len(t, f.rt.execs, execsBefore, "rejected listener inputs must not execute")
		row, err := f.st.GetSession(ctx, sess.ID)
		require.NoError(t, err)
		require.NotContains(t, row.MetadataJSON, `"listener"`)

		validInput := `{"op":"start","protocol":"https","port":8443,"segment_id":"seg-eng-lab"}`
		err = f.manager.Action(ctx, ActionRequest{
			SessionID: sess.ID, ActionID: "act-listener-sec", Action: "listener", InputJSON: validInput,
		})
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		require.Equal(t, "c2_listener", step.Class)
		require.Len(t, step.ApprovalHash, 64)
		_, err = f.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)

		// Tampered hash rejected without consuming.
		err = f.manager.Action(ctx, ActionRequest{
			SessionID: sess.ID, ActionID: "act-listener-sec", Action: "listener", InputJSON: validInput,
			ApprovalID: step.ApprovalID, ApprovalHash: strings.Repeat("f", 64),
		})
		require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
		still, err := f.st.GetApproval(ctx, step.ApprovalID)
		require.NoError(t, err)
		require.True(t, still.ConsumedAt.IsZero())

		require.NoError(t, f.manager.Action(ctx, ActionRequest{
			SessionID: sess.ID, ActionID: "act-listener-sec", Action: "listener", InputJSON: validInput,
			ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
		}))
		joined := strings.Join(f.rt.execs[len(f.rt.execs)-1], " ")
		require.Contains(t, joined, "/usr/local/bin/sliver-server")
		require.Contains(t, joined, "segment:seg-eng-lab")
		require.NotContains(t, joined, "0.0.0.0")
		require.NotContains(t, joined, "127.0.0.1")
		row, err = f.st.GetSession(ctx, sess.ID)
		require.NoError(t, err)
		require.Contains(t, row.MetadataJSON, `"bind":"segment"`)
		require.NotContains(t, row.MetadataJSON, "0.0.0.0")

		// Replay rejected.
		err = f.manager.Action(ctx, ActionRequest{
			SessionID: sess.ID, ActionID: "act-listener-replay", Action: "listener", InputJSON: validInput,
			ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
		})
		require.ErrorIs(t, err, approval.ErrApprovalConsumed)
	})

	// Responder: LabOnly hard-deny, NET_RAW/NET_ADMIN capability allowlist and
	// L2-only lab network; missing L2 provider fails closed before runtime create.
	t.Run("responder lab only capabilities and L2", func(t *testing.T) {
		profile, ok := BuiltinRegistry().Get("responder")
		require.True(t, ok)
		require.True(t, profile.LabOnly)
		require.ElementsMatch(t, []string{"NET_RAW", "NET_ADMIN"}, profile.RequiresCapabilities)
		require.Equal(t, "l2_poisoning", profile.StepUpClass)
		require.Error(t, ValidateCapabilities([]string{"SYS_ADMIN"}))
		bad := newResponderProfile()
		bad.RequiresCapabilities = []string{"NET_ADMIN", "SYS_ADMIN"}
		require.Error(t, ValidateProfile(bad))

		f := newSvcFixture(t)
		pol, err := f.st.GetEngagementPolicy(ctx, "eng-prod")
		require.NoError(t, err)
		pol.CampaignRulesJSON = `[{"id":"prod-responder","tool":"responder","action_class":"l2_poisoning","environment":"production","decision":"auto_allow"}]`
		require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *pol))
		_, err = f.manager.Create(ctx, CreateInput{
			EngagementID: "eng-prod", RunID: "run-sec-resp", Profile: "responder", SegmentID: "seg-eng-prod",
		})
		require.ErrorIs(t, err, ErrLabOnlyDenied)
		rows, err := f.st.ListSessionsByEngagement(ctx, "eng-prod")
		require.NoError(t, err)
		require.Empty(t, rows)

		// Missing capability in policy allowlist denies before approval.
		polLab, err := f.st.GetEngagementPolicy(ctx, "eng-lab")
		require.NoError(t, err)
		polLab.AllowedCapabilitiesJSON = `["NET_RAW"]`
		require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *polLab))
		_, err = f.manager.Create(ctx, CreateInput{
			EngagementID: "eng-lab", RunID: "run-sec-resp", Profile: "responder", SegmentID: "seg-eng-lab",
		})
		var denied *DeniedError
		require.ErrorAs(t, err, &denied)
		require.Contains(t, strings.ToLower(err.Error()), "capability")
		polLab.AllowedCapabilitiesJSON = `["NET_RAW","NET_ADMIN"]`
		require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *polLab))

		// Missing L2 provider fails closed at Start with no runtime container.
		noL2 := newSvcFixture(t)
		noL2.manager.L2Provider = nil
		sess := noL2.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-sec-resp-nol2", Profile: "responder", SegmentID: "seg-eng-lab",
		})
		err = noL2.manager.Start(ctx, sess.ID)
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "l2")
		require.Empty(t, noL2.rt.created)

		// L2 provider is only invoked with environment=lab, and Start propagates
		// only the allowlisted capabilities.
		require.ErrorIs(t, func() error {
			_, lerr := ensureL2ProviderNetwork(ctx, &fakeL2Provider{}, "eng-lab", "seg-eng-lab", domain.EnvironmentProduction)
			return lerr
		}(), ErrLabOnlyDenied)
		l2 := &fakeL2Provider{id: "l2-net-sec"}
		noL2.manager.L2Provider = l2
		require.NoError(t, noL2.manager.Start(ctx, sess.ID))
		require.Equal(t, []domain.Environment{domain.EnvironmentLab}, l2.envs)
		var spec runtime.WorkloadSpec
		for _, created := range noL2.rt.created {
			if created.SessionID == sess.ID {
				spec = created
			}
		}
		require.Equal(t, []string{"NET_RAW", "NET_ADMIN"}, spec.Capabilities)
		require.Equal(t, domain.EnvironmentLab, spec.Environment)
		require.Equal(t, "l2-net-sec", spec.Networks[0].SegmentID)
	})

	// Ligolo-ng: LabOnly hard-deny + NET_ADMIN required.
	t.Run("ligolo lab only capability and production rule", func(t *testing.T) {
		profile, ok := BuiltinRegistry().Get("ligolo-ng")
		require.True(t, ok)
		require.True(t, profile.LabOnly)
		require.Equal(t, []string{"NET_ADMIN"}, profile.RequiresCapabilities)
		require.Equal(t, "pivot_tunnel", profile.StepUpClass)
		f := newSvcFixture(t)
		pol, err := f.st.GetEngagementPolicy(ctx, "eng-prod")
		require.NoError(t, err)
		pol.CampaignRulesJSON = `[{"id":"prod-ligolo","tool":"ligolo-ng","action_class":"pivot_tunnel","environment":"production","decision":"step_up"}]`
		require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *pol))
		_, err = f.manager.Create(ctx, CreateInput{
			EngagementID: "eng-prod", RunID: "run-ligolo", Profile: "ligolo-ng", SegmentID: "seg-eng-prod",
		})
		require.ErrorIs(t, err, ErrLabOnlyDenied)

		polLab, err := f.st.GetEngagementPolicy(ctx, "eng-lab")
		require.NoError(t, err)
		polLab.AllowedCapabilitiesJSON = `[]`
		require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *polLab))
		_, err = f.manager.Create(ctx, CreateInput{
			EngagementID: "eng-lab", RunID: "run-ligolo", Profile: "ligolo-ng", SegmentID: "seg-eng-lab",
		})
		var denied *DeniedError
		require.ErrorAs(t, err, &denied)
		require.Contains(t, strings.ToLower(err.Error()), "capability")
	})

	// Pivot routes: scope-validated CIDR, explicit port, matching segments, no
	// default route and no gateway push/approval on rejected input.
	t.Run("pivot route scope and explicit port", func(t *testing.T) {
		f, admin, _ := newPivotFixture(t)
		require.NoError(t, f.st.AddScopeRule(ctx, domain.ScopeRule{
			ID: "route-sec-scope", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
			Value: "10.20.0.0/24", Ports: "445", CreatedAt: f.now,
		}))
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-sec-route", Profile: "chisel", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(ctx, sess.ID))
		beforeApprovals, err := f.st.ListApprovals(ctx, "", "eng-lab")
		require.NoError(t, err)
		badInputs := []string{
			`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"0.0.0.0/0","port":445,"protocol":"tcp"}`,
			`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.21.0.0/24","port":445,"protocol":"tcp"}`,
			`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","protocol":"tcp"}`,
			`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":0,"protocol":"tcp"}`,
			`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"icmp"}`,
			`{"op":"add","from_segment_id":"seg-eng-lab-2","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`,
			`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-missing","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`,
			`{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"any","host":"0.0.0.0"}`,
		}
		for i, input := range badInputs {
			var step *StepUpRequiredError
			ferr := f.manager.Action(ctx, ActionRequest{
				SessionID: sess.ID, ActionID: "bad-route-sec-" + string(rune('a'+i)),
				Action: "route", InputJSON: input,
			})
			require.Error(t, ferr, input)
			require.False(t, errors.As(ferr, &step), "invalid route must fail before approval: %s", input)
		}
		afterApprovals, err := f.st.ListApprovals(ctx, "", "eng-lab")
		require.NoError(t, err)
		require.Len(t, afterApprovals, len(beforeApprovals))
		require.Empty(t, admin.snapshots)
		row, err := f.st.GetSession(ctx, sess.ID)
		require.NoError(t, err)
		require.NotContains(t, row.MetadataJSON, `"routes"`)
	})

	// Metasploit: module, payload and option allowlists and target scope checked
	// before approvals/side effects.
	t.Run("metasploit module payload option allowlist", func(t *testing.T) {
		f := newSvcFixture(t)
		require.NoError(t, f.st.AddScopeRule(ctx, domain.ScopeRule{
			ID: "scope-msf-sec", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
			Value: "10.20.0.0/24", Ports: "80", CreatedAt: f.now,
		}))
		require.NoError(t, f.st.CreateSegment(ctx, domain.Segment{
			ID: "seg-msf-sec", EngagementID: "eng-lab", Name: "rt-lab-msf-sec",
			Zone: domain.ZoneInternal, CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3,
			AttributesJSON: "{}", CreatedAt: f.now, UpdatedAt: f.now,
		}))
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-msf-sec", NodeID: "node-msf-sec",
			Profile: "metasploit", SegmentID: "seg-msf-sec",
		})
		require.NoError(t, f.manager.Start(ctx, sess.ID))
		before, err := f.st.ListApprovals(ctx, "", "eng-lab")
		require.NoError(t, err)
		execsBefore := len(f.rt.execs)
		bad := []struct {
			action string
			input  string
		}{
			{"module_info", `{"module":"exploit/multi/handler"}`},
			{"module_info", `{"module":"exploit/multi/http/log4shell_header_injection;id"}`},
			{"module_check", `{"module":"auxiliary/scanner/http/http_version","target":"10.20.0.5","options":{"PAYLOAD":"x"}}`},
			{"exploit_run", `{"module":"exploit/multi/http/log4shell_header_injection","target":"10.20.0.5","payload":"cmd/unix/reverse_bash"}`},
			{"exploit_run", `{"module":"exploit/multi/http/log4shell_header_injection","target":"10.20.0.5","payload":"linux/x64/shell/reverse_tcp","options":{"Console":"x"}}`},
			{"exploit_run", `{"module":"exploit/multi/http/log4shell_header_injection","target":"10.20.0.5","payload":"linux/x64/meterpreter/reverse_http"}`},
			{"exploit_run", `{"module":"exploit/multi/http/log4shell_header_injection","target":"192.0.2.10","payload":"linux/x64/shell/reverse_tcp"}`},
			{"exploit_run", `{"module":"exploit/multi/handler","target":"10.20.0.5","payload":"linux/x64/shell/reverse_tcp"}`},
			{"console", `{"cmd":"sessions -i 1"}`},
		}
		for i, tc := range bad {
			var step *StepUpRequiredError
			ferr := f.manager.Action(ctx, ActionRequest{
				SessionID: sess.ID, ActionID: "bad-msf-sec-" + string(rune('a'+i)),
				Action: tc.action, InputJSON: tc.input,
			})
			require.Error(t, ferr, "%s %s", tc.action, tc.input)
			require.False(t, errors.As(ferr, &step), "invalid msf input must fail before approval: %s %s", tc.action, tc.input)
		}
		after, err := f.st.ListApprovals(ctx, "", "eng-lab")
		require.NoError(t, err)
		require.Len(t, after, len(before))
		require.Len(t, f.rt.execs, execsBefore)
	})

	// Windows native: scope, registered qemu-windows asset, port and network.
	t.Run("windows target scope registered asset and qemu-windows", func(t *testing.T) {
		f := newWindowsSecurityFixture(t)
		target := validWindowsToolInput(f).Target
		check := func(name string, mutate func(*winrm.Target), wantSubstr string) {
			t.Helper()
			tg := target
			mutate(&tg)
			_, err := f.runner.WinRM.ValidateTarget(ctx, tg)
			require.Error(t, err, name)
			if wantSubstr != "" {
				require.Contains(t, strings.ToLower(err.Error()), wantSubstr, name)
			}
		}
		check("wrong port", func(tg *winrm.Target) { tg.Port = 5986 }, "5985")
		check("unregistered host", func(tg *winrm.Target) { tg.Host = "172.32.0.99" }, "")
		check("hostname not IP", func(tg *winrm.Target) { tg.Host = "win.lab.example" }, "")
		check("wrong network", func(tg *winrm.Target) { tg.NetworkName = "rt-labwin-other" }, "rt-labwin")
		check("wrong segment", func(tg *winrm.Target) { tg.SegmentID = "seg-other" }, "segment")

		// Asset with wrong profile at another IP must not be accepted as
		// qemu-windows, even when Source=qemu and segment matches.
		require.NoError(t, f.svc.st.CreateAsset(ctx, domain.Asset{
			ID: "asset-wrong-win", EngagementID: "eng-lab", Kind: domain.AssetHost,
			Name: "wrong-win-asset", IP: "172.32.0.11", Source: "qemu",
			SegmentID: f.topo.Segment.ID, Status: domain.AssetStatusObserved,
			AttributesJSON: `{"provider":"qemu","profile":"not-qemu-windows","address":"172.32.0.11","winrm_port":5985}`,
			FirstSeen:      f.svc.now, LastSeen: f.svc.now, CreatedAt: f.svc.now, UpdatedAt: f.svc.now,
		}))
		check("wrong qemu-windows asset profile", func(tg *winrm.Target) { tg.Host = "172.32.0.11" }, "not a registered qemu-windows asset")

		// Out-of-scope target fails closed.
		require.NoError(t, f.svc.st.AddScopeRule(ctx, domain.ScopeRule{
			ID: "scope-win-excl", EngagementID: "eng-lab", Type: domain.ScopeExclude,
			Value: "172.32.0.10", CreatedAt: f.svc.now,
		}))
		_, err := f.runner.WinRM.ValidateTarget(ctx, target)
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "scope")
		require.Empty(t, f.transport.reqs)
	})
}

func TestSecurityU3StepUpClassesLabOnlyAndApprovalLifecycle(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	lab := domain.Engagement{
		ID: "eng-lab", Name: "lab", Status: domain.EngagementActive,
		Environment: domain.EnvironmentLab, Profile: domain.EngagementProfileAPTInternal,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	prod := lab
	prod.ID = "eng-prod"
	prod.Environment = domain.EnvironmentProduction

	// All seven step-up classes are mandatory defaults even for low risk.
	classes := []string{
		"c2_listener", "credential_dump", "persistence", "destructive",
		"cloud_write", "l2_poisoning", "pivot_tunnel",
	}
	for _, class := range classes {
		for _, env := range []domain.Engagement{lab, prod} {
			dec := policy.EvaluateV2(policy.ActionContext{
				Tool: "u3", ActionClass: class, Risk: "low",
				Engagement: env, Policy: domain.EngagementPolicy{ApprovalMode: domain.ApprovalModeRiskBased},
				Now: now,
			})
			require.Equal(t, policy.DecisionStepUp, dec.Decision, "%s in %s", class, env.Environment)
			require.Contains(t, dec.Reason, class)
		}
	}
	// Production is stricter for medium risk actions.
	mediumLab := policy.EvaluateV2(policy.ActionContext{
		Tool: "u3", ActionClass: "service_rotate", Risk: "medium",
		Engagement: lab, Policy: domain.EngagementPolicy{ApprovalMode: domain.ApprovalModeRiskBased}, Now: now,
	})
	mediumProd := policy.EvaluateV2(policy.ActionContext{
		Tool: "u3", ActionClass: "service_rotate", Risk: "medium",
		Engagement: prod, Policy: domain.EngagementPolicy{ApprovalMode: domain.ApprovalModeRiskBased}, Now: now,
	})
	require.Equal(t, policy.DecisionAutoAllow, mediumLab.Decision)
	require.Equal(t, policy.DecisionStepUp, mediumProd.Decision)

	// RequiresLabDefault: production needs explicit campaign rule + step-up.
	f := newSvcFixture(t)
	_, err := f.manager.Create(ctx, CreateInput{
		EngagementID: "eng-prod", RunID: "run-prod-sliver", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-prod",
	})
	var denied *DeniedError
	require.ErrorAs(t, err, &denied)
	require.Contains(t, err.Error(), "explicit production campaign rule")
	rows, err := f.st.ListSessionsByEngagement(ctx, "eng-prod")
	require.NoError(t, err)
	require.Empty(t, rows)
	approvals, err := f.st.ListApprovals(ctx, "", "eng-prod")
	require.NoError(t, err)
	require.Empty(t, approvals)

	pol, err := f.st.GetEngagementPolicy(ctx, "eng-prod")
	require.NoError(t, err)
	pol.CampaignRulesJSON = `[{"id":"prod-sliver","tool":"sliver","action_class":"c2_listener","environment":"production","decision":"step_up"}]`
	require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *pol))
	prodIn := CreateInput{
		EngagementID: "eng-prod", RunID: "run-prod-sliver", NodeID: "n",
		Profile: "sliver", SegmentID: "seg-eng-prod",
	}
	_, err = f.manager.Create(ctx, prodIn)
	var step *StepUpRequiredError
	require.ErrorAs(t, err, &step)
	require.Equal(t, "c2_listener", step.Class)
	_, err = f.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)

	// Tampered hash rejected without consuming.
	tampered := prodIn
	tampered.ApprovalID = step.ApprovalID
	tampered.ApprovalHash = strings.Repeat("0", 64)
	_, err = f.manager.Create(ctx, tampered)
	require.ErrorIs(t, err, approval.ErrApprovalHashMismatch)
	still, err := f.st.GetApproval(ctx, step.ApprovalID)
	require.NoError(t, err)
	require.True(t, still.ConsumedAt.IsZero())

	good := prodIn
	good.ApprovalID = step.ApprovalID
	good.ApprovalHash = step.ApprovalHash
	sess, err := f.manager.Create(ctx, good)
	require.NoError(t, err)
	require.NotNil(t, sess)
	consumed, err := f.st.GetApproval(ctx, step.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, "service_create:"+sess.ID, consumed.ConsumedRef)

	// Replay rejected.
	_, err = f.manager.Create(ctx, good)
	require.ErrorIs(t, err, approval.ErrApprovalConsumed)

	// LabOnly hard-deny even with explicit production rule + approval.
	pol.CampaignRulesJSON = `[{"id":"prod-responder","tool":"responder","action_class":"l2_poisoning","environment":"production","decision":"auto_allow"}]`
	require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *pol))
	_, err = f.manager.Create(ctx, CreateInput{
		EngagementID: "eng-prod", RunID: "run-prod-resp", Profile: "responder", SegmentID: "seg-eng-prod",
	})
	require.ErrorIs(t, err, ErrLabOnlyDenied)

	// Expired shared approval rejected without session creation.
	f2 := newSvcFixture(t)
	expIn := CreateInput{
		EngagementID: "eng-lab", RunID: "run-exp", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-lab",
	}
	_, err = f2.manager.Create(ctx, expIn)
	require.ErrorAs(t, err, &step)
	_, err = f2.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	f2.now = f2.now.Add(16 * time.Minute)
	f2.manager.Now = func() time.Time { return f2.now }
	f2.approvals.Now = func() time.Time { return f2.now }
	f2.adapter.Now = func() time.Time { return f2.now }
	expIn.ApprovalID, expIn.ApprovalHash = step.ApprovalID, step.ApprovalHash
	_, err = f2.manager.Create(ctx, expIn)
	require.ErrorIs(t, err, approval.ErrApprovalExpired)
	f2rows, err := f2.st.ListSessionsByEngagement(ctx, "eng-lab")
	require.NoError(t, err)
	require.Empty(t, f2rows)

	// Concurrent double consume over the shared approval store: exactly one
	// caller succeeds, all others get ErrApprovalConsumed.
	f3 := newSvcFixture(t)
	raceIn := CreateInput{
		EngagementID: "eng-lab", RunID: "run-race", NodeID: "n", Profile: "sliver", SegmentID: "seg-eng-lab",
	}
	_, err = f3.manager.Create(ctx, raceIn)
	require.ErrorAs(t, err, &step)
	_, err = f3.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	raceIn.ApprovalID, raceIn.ApprovalHash = step.ApprovalID, step.ApprovalHash
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = f3.manager.Create(ctx, raceIn)
		}(i)
	}
	wg.Wait()
	successes := 0
	for _, rerr := range errs {
		if rerr == nil {
			successes++
			continue
		}
		require.ErrorIs(t, rerr, approval.ErrApprovalConsumed)
	}
	require.Equal(t, 1, successes)

	// Windows-native approval lifecycle: expired approval rejected before
	// transport.
	wf := newWindowsSecurityFixture(t)
	winIn := validWindowsToolInput(wf)
	_, err = wf.runner.Run(ctx, "rubeus", winIn)
	var winStep *StepUpRequiredError
	require.ErrorAs(t, err, &winStep)
	_, err = wf.svc.approvals.Decide(ctx, winStep.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	wf.svc.now = wf.svc.now.Add(16 * time.Minute)
	wf.svc.approvals.Now = func() time.Time { return wf.svc.now }
	wf.runner.Now = func() time.Time { return wf.svc.now }
	wf.svc.adapter.Now = func() time.Time { return wf.svc.now }
	winIn.ApprovalID, winIn.ApprovalHash = winStep.ApprovalID, winStep.ApprovalHash
	_, err = wf.runner.Run(ctx, "rubeus", winIn)
	require.ErrorIs(t, err, approval.ErrApprovalExpired)
	require.Empty(t, wf.transport.reqs)
}

func TestSecurityU3FailClosedDependenciesNoHostExposure(t *testing.T) {
	ctx := context.Background()

	t.Run("missing runtime image and qemu windows assets fail closed", func(t *testing.T) {
		f := newSvcFixture(t)
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-missing-rt", Profile: "sliver", SegmentID: "seg-eng-lab",
		})
		f.manager.Runtimes = nil
		err := f.manager.Start(ctx, sess.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "runtime provider")
		require.Empty(t, f.rt.created)

		// Missing image at runtime create fails the session closed.
		f2 := newSvcFixture(t)
		f2.rt.createErr = errors.New("image pwnix-lab-sliver:local not found in dind")
		sess2 := f2.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-missing-img", Profile: "sliver", SegmentID: "seg-eng-lab",
		})
		err = f2.manager.Start(ctx, sess2.ID)
		require.Error(t, err)
		require.Contains(t, err.Error(), "image")
		row, gerr := f2.st.GetSession(ctx, sess2.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.SessionStatusFailed, row.Status)

		// QEMU Windows profile without lab-windows network fails closed before VM create.
		f3 := newSvcFixture(t)
		pol, err := f3.st.GetEngagementPolicy(ctx, "eng-lab")
		require.NoError(t, err)
		pol.LabProfiles = []string{"lab-isolated", "lab-windows"}
		require.NoError(t, f3.st.UpsertEngagementPolicy(ctx, *pol))
		winSess := f3.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-win-missing", NodeID: "node-win-missing",
			Profile: "windows", SegmentID: "seg-eng-lab",
		})
		f3.manager.WindowsNetwork = nil
		err = f3.manager.Start(ctx, winSess.ID)
		require.Error(t, err)
		require.ErrorIs(t, err, ErrWindowsNativeUnavailable)
		require.Empty(t, f3.rt.created)

		// Missing WinRM transport / client fails closed with no host fallback.
		wf := newWindowsSecurityFixture(t)
		noWinRM := *wf.runner
		noWinRM.WinRM = nil
		_, err = noWinRM.RunRubeus(ctx, validWindowsToolInput(wf))
		require.ErrorIs(t, err, ErrWindowsNativeUnavailable)
		_, err = (&winrm.Client{}).Run(ctx, winrm.RunRequest{})
		require.Error(t, err)
		require.ErrorIs(t, err, winrm.ErrUnavailable)
	})

	t.Run("missing pivot gateway fails closed", func(t *testing.T) {
		f, admin, _ := newPivotFixture(t)
		require.NoError(t, f.st.AddScopeRule(ctx, domain.ScopeRule{
			ID: "route-gw-scope", EngagementID: "eng-lab", Type: domain.ScopeCIDR,
			Value: "10.20.0.0/24", Ports: "445", CreatedAt: f.now,
		}))
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-gw-missing", Profile: "chisel", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(ctx, sess.ID))
		f.manager.Gateway = nil
		input := `{"op":"add","from_segment_id":"seg-eng-lab","to_segment_id":"seg-eng-lab-2","cidr":"10.20.0.0/24","port":445,"protocol":"tcp"}`
		err := f.manager.Action(ctx, ActionRequest{SessionID: sess.ID, ActionID: "act-gw-missing", Action: "route", InputJSON: input})
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		_, err = f.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		err = f.manager.Action(ctx, ActionRequest{
			SessionID: sess.ID, ActionID: "act-gw-missing", Action: "route", InputJSON: input,
			ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "gateway controller is not configured")
		require.Empty(t, admin.snapshots)
		row, gerr := f.st.GetSession(ctx, sess.ID)
		require.NoError(t, gerr)
		require.NotContains(t, row.MetadataJSON, `"routes"`)
	})

	t.Run("compose and workload specs publish no host ports or host paths", func(t *testing.T) {
		raw, err := os.ReadFile("../../compose.yaml")
		require.NoError(t, err)
		var doc map[string]any
		require.NoError(t, yaml.Unmarshal(raw, &doc))
		servicesMap, ok := doc["services"].(map[string]any)
		require.True(t, ok)
		for _, name := range []string{"lab-cloud", "lab-cloud-localstack", "qemu-windows", "samba-ad", "member"} {
			svc, ok := servicesMap[name].(map[string]any)
			require.True(t, ok, "compose service %s missing", name)
			_, hasPorts := svc["ports"]
			require.False(t, hasPorts, "%s must not publish host ports", name)
			require.NotEqual(t, true, svc["privileged"], "%s must not be privileged", name)
			if volumes, ok := svc["volumes"].([]any); ok {
				for _, item := range volumes {
					vol, _ := item.(string)
					require.NotContains(t, vol, "/var/run/docker.sock", "%s must not mount the host Docker socket", name)
					source := strings.SplitN(vol, ":", 2)[0]
					require.False(t, strings.HasPrefix(source, "/") || strings.HasPrefix(source, ".") || strings.HasPrefix(source, "~"),
						"%s must not use a host bind mount: %s", name, vol)
				}
			}
		}
		qemu := servicesMap["qemu-windows"].(map[string]any)
		require.Equal(t, "none", qemu["network_mode"])
		cloudSvc := servicesMap["lab-cloud"].(map[string]any)
		require.Equal(t, []any{"lab-cloud-net"}, cloudSvc["networks"])
		networks, ok := doc["networks"].(map[string]any)
		require.True(t, ok)
		labCloudNet, ok := networks["lab-cloud-net"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, true, labCloudNet["internal"])

		// Service workloads carry only isolated segment attachments and
		// allowlisted capabilities; no host bind/port publication metadata.
		f := newSvcFixture(t)
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-spec-sec", Profile: "responder", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(ctx, sess.ID))
		var spec runtime.WorkloadSpec
		for _, created := range f.rt.created {
			if created.SessionID == sess.ID {
				spec = created
			}
		}
		require.NotEmpty(t, spec.Networks)
		require.Equal(t, "l2-net-eng-lab", spec.Networks[0].SegmentID)
		require.Empty(t, spec.Networks[0].Alias)
		require.Empty(t, spec.Networks[0].IP)
		rawSpec, err := json.Marshal(spec)
		require.NoError(t, err)
		for _, forbidden := range []string{"PortBindings", "HostPort", "hostPath", "/var/run/docker.sock", "0.0.0.0"} {
			require.NotContains(t, string(rawSpec), forbidden)
		}

		// QEMU Windows VM attaches only the isolated rt-labwin-<eng> network.
		fw := newSvcFixture(t)
		pol, err := fw.st.GetEngagementPolicy(ctx, "eng-lab")
		require.NoError(t, err)
		pol.LabProfiles = []string{"lab-isolated", "lab-windows"}
		require.NoError(t, fw.st.UpsertEngagementPolicy(ctx, *pol))
		require.NoError(t, fw.st.AddScopeRule(ctx, domain.ScopeRule{
			ID: "scope-win-spec", EngagementID: "eng-lab", Type: domain.ScopeIP,
			Value: "172.32.0.10", Ports: "5985", CreatedAt: fw.now,
		}))
		fw.manager.WindowsNetwork = &fakeWindowsNetwork{net: sandbox.LabWindowsNetwork{
			Name: "rt-labwin-eng-lab", Subnet: "172.32.0.0/24", RunnerIP: "172.32.0.10",
		}}
		winSess := fw.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-win-spec", NodeID: "node-win-spec",
			Profile: "windows", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, fw.manager.Start(ctx, winSess.ID))
		var winSpec runtime.WorkloadSpec
		for _, created := range fw.rt.created {
			if created.SessionID == winSess.ID {
				winSpec = created
			}
		}
		require.Equal(t, runtime.KindVM, winSpec.Kind)
		require.Len(t, winSpec.Networks, 1)
		require.Equal(t, "rt-labwin-eng-lab", winSpec.Networks[0].SegmentID)
		require.Equal(t, "172.32.0.10", winSpec.Networks[0].IP)
		rawWinSpec, err := json.Marshal(winSpec)
		require.NoError(t, err)
		require.NotContains(t, string(rawWinSpec), "PortBindings")
		require.NotContains(t, string(rawWinSpec), "0.0.0.0")
	})

	t.Run("all ten session ops recognized and unknown fails closed", func(t *testing.T) {
		f := newSvcFixture(t)
		all := []string{
			"start", "health", "rotate", "stop", "exec", "file_upload", "file_download",
			"service_action", "listener", "route",
		}
		var invalid *InvalidInputError
		for _, op := range all {
			err := f.manager.AuthorizeOp(ctx, OpRequest{Op: op, SessionID: "missing-session"})
			require.Error(t, err, op)
			require.ErrorIs(t, err, store.ErrNotFound, "op %q must be recognized before session lookup", op)
			require.False(t, errors.As(err, &invalid), "op %q must not be rejected as unknown", op)
		}
		err := f.manager.AuthorizeOp(ctx, OpRequest{Op: "bogus", SessionID: "missing-session"})
		require.Error(t, err)
		require.ErrorAs(t, err, &invalid)
		require.Contains(t, strings.ToLower(err.Error()), "unknown session op")
	})

	t.Run("caps sessions vms actions and counter errors fail closed", func(t *testing.T) {
		// sessions cap
		f := newSvcFixture(t)
		pol, err := f.st.GetEngagementPolicy(ctx, "eng-lab")
		require.NoError(t, err)
		pol.CapsJSON = `{"max_sessions":1}`
		require.NoError(t, f.st.UpsertEngagementPolicy(ctx, *pol))
		require.NotNil(t, f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-cap-s", Profile: "sliver", SegmentID: "seg-eng-lab",
		}))
		second := CreateInput{EngagementID: "eng-lab", RunID: "run-cap-s", Profile: "sliver", SegmentID: "seg-eng-lab"}
		_, err = f.manager.Create(ctx, second)
		var step *StepUpRequiredError
		require.ErrorAs(t, err, &step)
		_, err = f.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		second.ApprovalID, second.ApprovalHash = step.ApprovalID, step.ApprovalHash
		_, err = f.manager.Create(ctx, second)
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		events, _ := f.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cap_reached", Limit: 10})
		require.NotEmpty(t, events)
		require.Contains(t, events[len(events)-1].PayloadJSON, `"metric":"sessions"`)

		// actions cap
		f2 := newSvcFixture(t)
		pol2, _ := f2.st.GetEngagementPolicy(ctx, "eng-lab")
		pol2.CapsJSON = `{"max_actions":1}`
		require.NoError(t, f2.st.UpsertEngagementPolicy(ctx, *pol2))
		sess2 := f2.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-cap-a", Profile: "metasploit", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f2.manager.Start(ctx, sess2.ID))
		require.NoError(t, f2.manager.Action(ctx, ActionRequest{
			SessionID: sess2.ID, ActionID: "cap-a-1", Action: "module_search", InputJSON: `{"query":"http"}`,
		}))
		err = f2.manager.Action(ctx, ActionRequest{
			SessionID: sess2.ID, ActionID: "cap-a-2", Action: "module_search", InputJSON: `{"query":"http"}`,
		})
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		events2, _ := f2.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cap_reached", Limit: 10})
		require.NotEmpty(t, events2)
		require.Contains(t, events2[len(events2)-1].PayloadJSON, `"metric":"actions"`)

		// vms cap via QEMU provider profile
		f3 := newSvcFixture(t)
		qp := newSliverProfile()
		qp.Name = "qemu-sec-service"
		qp.Provider = domain.SessionProviderQemu
		require.NoError(t, f3.manager.Registry.Register(qp))
		pol3, _ := f3.st.GetEngagementPolicy(ctx, "eng-lab")
		pol3.CapsJSON = `{"max_vms":1,"max_sessions":10}`
		require.NoError(t, f3.st.UpsertEngagementPolicy(ctx, *pol3))
		require.NotNil(t, f3.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-cap-v", Profile: qp.Name, SegmentID: "seg-eng-lab",
		}))
		qin := CreateInput{EngagementID: "eng-lab", RunID: "run-cap-v", Profile: qp.Name, SegmentID: "seg-eng-lab"}
		_, err = f3.manager.Create(ctx, qin)
		require.ErrorAs(t, err, &step)
		_, err = f3.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		qin.ApprovalID, qin.ApprovalHash = step.ApprovalID, step.ApprovalHash
		_, err = f3.manager.Create(ctx, qin)
		require.ErrorIs(t, err, policy.ErrCapExceeded)
		events3, _ := f3.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cap_reached", Limit: 10})
		require.NotEmpty(t, events3)
		require.Contains(t, events3[len(events3)-1].PayloadJSON, `"metric":"vms"`)

		// Counter read/write error fails closed and emits cap_counter_error.
		f4 := newSvcFixture(t)
		f4.manager.Caps = &policy.CapTracker{}
		_, err = f4.manager.Create(ctx, CreateInput{
			EngagementID: "eng-lab", RunID: "run-cap-err", Profile: "sliver", SegmentID: "seg-eng-lab",
		})
		require.ErrorAs(t, err, &step)
		_, err = f4.approvals.Decide(ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
		require.NoError(t, err)
		_, err = f4.manager.Create(ctx, CreateInput{
			EngagementID: "eng-lab", RunID: "run-cap-err", Profile: "sliver", SegmentID: "seg-eng-lab",
			ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash,
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "cap")
		rows, _ := f4.st.ListSessionsByEngagement(ctx, "eng-lab")
		require.Empty(t, rows)
		capErr, _ := f4.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cap_counter_error", Limit: 10})
		require.NotEmpty(t, capErr)
	})

	t.Run("stop cleanup fails after retry escalates and attests failed", func(t *testing.T) {
		f := newSvcFixture(t)
		failRT := &u3StepsFailedRuntime{fakeRuntime: f.rt, cleanupErr: errors.New("cleanup failed password=RuntimeSecret123!")}
		f.manager.Runtimes = map[string]runtime.RuntimeProvider{"dind": failRT, "qemu": failRT}
		sess := f.createWithApproval(t, CreateInput{
			EngagementID: "eng-lab", RunID: "run-sec-stop-fail", Profile: "sliver", SegmentID: "seg-eng-lab",
		})
		require.NoError(t, f.manager.Start(ctx, sess.ID))
		err := f.manager.Stop(ctx, sess.ID, "test_failure")
		require.Error(t, err)
		require.Contains(t, err.Error(), "cleanup failed")
		require.NotContains(t, err.Error(), "RuntimeSecret123!")
		require.Equal(t, 2, failRT.cleanupTry, "cleanup must retry exactly once")
		row, gerr := f.st.GetSession(ctx, sess.ID)
		require.NoError(t, gerr)
		require.Equal(t, domain.SessionStatusFailed, row.Status)
		actions, aerr := f.st.ListCleanupActionsByRun(ctx, "run-sec-stop-fail")
		require.NoError(t, aerr)
		require.Len(t, actions, 1)
		require.Equal(t, domain.CleanupStatusFailed, actions[0].Status)
		require.Contains(t, actions[0].AttestationJSON, `"verified":false`)
		require.Contains(t, actions[0].AttestationJSON, `"status":"failed"`)
		require.NotContains(t, actions[0].AttestationJSON, "RuntimeSecret123!")
		failed, ferr := f.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cleanup_failed", Limit: 10})
		require.NoError(t, ferr)
		require.NotEmpty(t, failed)
		require.Contains(t, failed[len(failed)-1].PayloadJSON, `"escalation":true`)
		require.NotContains(t, failed[len(failed)-1].PayloadJSON, "RuntimeSecret123!")
		att, verr := f.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cleanup_attestation", Limit: 10})
		require.NoError(t, verr)
		require.Empty(t, att, "failed stop must not emit a verified cleanup attestation")
		require.NoError(t, f.st.VerifyEventChain(ctx))
	})
}

func TestSecurityU3ServiceTokenSealedRedactedAndRotated(t *testing.T) {
	ctx := context.Background()
	f := newSvcFixture(t)
	sess := f.createWithApproval(t, CreateInput{
		EngagementID: "eng-lab", RunID: "run-token-sec", Profile: "sliver", SegmentID: "seg-eng-lab",
	})
	require.NoError(t, f.manager.Start(ctx, sess.ID))
	row, err := f.st.GetSession(ctx, sess.ID)
	require.NoError(t, err)
	var meta map[string]any
	require.NoError(t, json.Unmarshal([]byte(row.MetadataJSON), &meta))
	rotMeta, ok := meta["rotation"].(map[string]any)
	require.True(t, ok)
	oldRef, _ := rotMeta["token_ref"].(string)
	require.NotEmpty(t, oldRef)
	require.NotContains(t, row.MetadataJSON, "token\":\"")
	oldToken, err := f.vaultSvc.Resolve(ctx, oldRef, "eng-lab")
	require.NoError(t, err)
	require.NotEmpty(t, oldToken)
	require.NotContains(t, row.MetadataJSON, string(oldToken))

	// Runtime spec carries only credential_ref secret bindings, never token bytes.
	var spec runtime.WorkloadSpec
	for _, created := range f.rt.created {
		if created.SessionID == sess.ID {
			spec = created
		}
	}
	require.Len(t, spec.SecretBindings, 1)
	require.Equal(t, oldRef, spec.SecretBindings[0].CredentialID)
	require.Equal(t, int64(0o400), spec.SecretBindings[0].FileMode)
	rawSpec, err := json.Marshal(spec)
	require.NoError(t, err)
	require.NotContains(t, string(rawSpec), string(oldToken))

	events, err := f.st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-token-sec", Limit: 100})
	require.NoError(t, err)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, string(oldToken))
	}
	approvals, err := f.st.ListApprovals(ctx, "", "eng-lab")
	require.NoError(t, err)
	rawApprovals, err := json.Marshal(approvals)
	require.NoError(t, err)
	require.NotContains(t, string(rawApprovals), string(oldToken))
	actions, err := f.st.ListSessionActionsBySession(ctx, sess.ID)
	require.NoError(t, err)
	rawActions, err := json.Marshal(actions)
	require.NoError(t, err)
	require.NotContains(t, string(rawActions), string(oldToken))

	// Rotate issues a new sealed token, revokes the old one and never leaks.
	require.NoError(t, f.manager.Rotate(ctx, sess.ID))
	row2, err := f.st.GetSession(ctx, sess.ID)
	require.NoError(t, err)
	require.NotContains(t, row2.MetadataJSON, oldRef)
	meta = map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(row2.MetadataJSON), &meta))
	rotMeta, _ = meta["rotation"].(map[string]any)
	newRef, _ := rotMeta["token_ref"].(string)
	require.NotEmpty(t, newRef)
	require.NotEqual(t, oldRef, newRef)
	oldCred, err := f.st.GetCredential(ctx, oldRef)
	require.NoError(t, err)
	require.Equal(t, domain.CredentialStatusRevoked, oldCred.Status)
	newToken, err := f.vaultSvc.Resolve(ctx, newRef, "eng-lab")
	require.NoError(t, err)
	require.NotEmpty(t, newToken)
	require.NotEqual(t, string(oldToken), string(newToken))
	events2, err := f.st.ListEventsFiltered(ctx, store.EventFilter{RunID: "run-token-sec", Limit: 100})
	require.NoError(t, err)
	for _, ev := range events2 {
		require.NotContains(t, ev.PayloadJSON, string(oldToken))
		require.NotContains(t, ev.PayloadJSON, string(newToken))
	}
	require.NotContains(t, row2.MetadataJSON, string(newToken))
}
