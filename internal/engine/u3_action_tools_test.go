package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/policy"
	"pwnix/internal/queue"
	"pwnix/internal/rtnet"
	"pwnix/internal/runtime"
	"pwnix/internal/secrets"
	"pwnix/internal/services"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

func TestU3ActionToolsSpecsMetadataAndNoDuplicates(t *testing.T) {
	want := []string{
		ToolServiceProfilesList,
		ToolSessionCreate,
		ToolSessionAction,
		ToolSessionGet,
		ToolSessionActionsList,
		ToolCloudResourcesList,
		ToolCleanupAttestationGet,
	}
	for _, name := range want {
		spec, ok := LookupInternalTool(name)
		require.True(t, ok, "missing registered U3 action tool %s", name)
		require.NotEmpty(t, spec.Description, name)
		require.NotEmpty(t, spec.Roles, name)
		require.ElementsMatch(t, spec.Roles, spec.AllowedRoles, name)
		require.False(t, spec.OperatorOnly, "%s must not be operator-only", name)
		require.False(t, IsOperatorOnlyAction(name), "%s must not collide with an operator-only action", name)
		require.NoError(t, ValidateInternalToolGateMetadata(spec), name)
		require.Contains(t, []GateMode{GateModeReadonlyLocal, GateModeGated}, spec.GateMode, name)
		require.True(t, domain.ApprovalKind(spec.ApprovalKind).Valid(), name)
		require.NotNil(t, spec.PolicyMeta, "%s must expose static policy metadata for API/matrix callers", name)
		require.NotNil(t, spec.Validate, name)
		require.NotNil(t, spec.Sanitize, name)
		require.NotNil(t, spec.Execute, name)
		require.False(t, schemaDeclaresApprovalArgs(spec.Schema), "%s schema must not accept approval args", name)
		// Strict schema top-level additionalProperties:false is enforced by the
		// shared registry validator; re-check explicitly for clarity.
		var doc map[string]any
		require.NoError(t, json.Unmarshal(spec.Schema, &doc), name)
		require.Equal(t, "object", doc["type"], name)
		require.Equal(t, false, doc["additionalProperties"], name)
		if name == ToolSessionAction {
			props, ok := doc["properties"].(map[string]any)
			require.True(t, ok)
			inputSchema, ok := props["input"].(map[string]any)
			require.True(t, ok)
			require.Equal(t, false, inputSchema["additionalProperties"], "session_action nested input schema must be strict")
		}
	}
	for _, forbidden := range []string{"session_stop", "session_rotate", "pivot_route_add", "lab_service_start"} {
		if forbidden == "lab_service_start" {
			continue // pre-existing phase3 tool owned elsewhere
		}
		_, exists := LookupInternalTool(forbidden)
		require.False(t, exists, "unified session_action must not add separate %s tool", forbidden)
	}

	// Kinds/metrics match the risk model: reads are readonly_local with audited
	// rationale, mutations are gated with service_action approvals and caps.
	for _, name := range []string{ToolServiceProfilesList, ToolSessionGet, ToolSessionActionsList, ToolCloudResourcesList, ToolCleanupAttestationGet} {
		spec, _ := LookupInternalTool(name)
		require.Equal(t, GateModeReadonlyLocal, spec.GateMode, name)
		require.Nil(t, spec.TargetExtractor, name)
		_, ok := ReadonlyLocalToolRationale(name)
		require.True(t, ok, "%s requires audited readonly rationale", name)
		require.True(t, spec.PlannerSelectable, name)
		require.False(t, spec.RequiresApproval, name)
	}
	for _, name := range []string{ToolSessionCreate, ToolSessionAction} {
		spec, _ := LookupInternalTool(name)
		require.Equal(t, GateModeGated, spec.GateMode, name)
		require.NotNil(t, spec.TargetExtractor, name)
		require.Equal(t, "lab_isolated", spec.NetworkMode, name)
		require.Equal(t, domain.ApprovalKindServiceAction, spec.ApprovalKind, name)
		require.NotNil(t, spec.ApprovalBinding, name)
		require.Equal(t, ApprovalConsumerService, spec.ApprovalBinding.Consumer, name)
		require.False(t, spec.PlannerSelectable, "%s is destructive/session action and not planner-selectable", name)
		require.True(t, spec.RequiresApproval, name)
	}
	createSpec, _ := LookupInternalTool(ToolSessionCreate)
	require.Equal(t, domain.CapMetricSessions, createSpec.CapMetric)
	actionSpec, _ := LookupInternalTool(ToolSessionAction)
	require.Equal(t, domain.CapMetricActions, actionSpec.CapMetric)
	cloudSpec, _ := LookupInternalTool(ToolCloudResourcesList)
	require.Equal(t, domain.CapMetricCloudResource, cloudSpec.CapMetric)

	// Mutations are exploit-only; read tools are restricted to explicit worker
	// roles and never expose operator/planning surfaces.
	allowedRead := map[string]bool{
		agents.RoleRecon: true, agents.RoleAnalyst: true, agents.RoleExploit: true, agents.RoleVerifier: true,
	}
	for _, name := range []string{ToolServiceProfilesList, ToolSessionGet, ToolSessionActionsList, ToolCloudResourcesList, ToolCleanupAttestationGet} {
		spec, _ := LookupInternalTool(name)
		for _, role := range spec.Roles {
			require.True(t, allowedRead[role], "%s unexpected read role %s", name, role)
		}
		for _, role := range []string{agents.RoleSupervisor, agents.RolePlanner, agents.RoleAssistant, agents.RoleReporter, agents.RoleCurator, agents.RoleLabReplay, agents.RoleREAAnalyst, "unknown"} {
			for _, listed := range ListInternalTools(role) {
				require.NotEqual(t, name, listed.Name, "%s must not be exposed to role %s", name, role)
			}
		}
	}
	for _, name := range []string{ToolSessionCreate, ToolSessionAction} {
		spec, _ := LookupInternalTool(name)
		require.Equal(t, []string{agents.RoleExploit}, spec.Roles, name)
		for _, role := range []string{agents.RoleRecon, agents.RoleAnalyst, agents.RoleVerifier, agents.RoleReporter, agents.RoleCurator, agents.RoleSupervisor, agents.RolePlanner} {
			for _, listed := range ListInternalTools(role) {
				require.NotEqual(t, name, listed.Name, "%s must not be exposed to role %s", name, role)
			}
		}
	}

	// Duplicate registration of any U3 tool spec fails closed.
	for _, spec := range u3ActionToolSpecs() {
		require.Error(t, RegisterInternalTool(spec), "duplicate %s must be rejected", spec.Name)
	}

	// U3 matrix source owns exactly these entries once; internal source excludes
	// them so no duplicate surface rows exist.
	meta := actionSpec.PolicyMeta
	require.NotNil(t, meta)
	m, err := meta(json.RawMessage(`{}`))
	require.NoError(t, err)
	require.Equal(t, "high", m.Risk)
	require.True(t, m.RequiresApproval)
	require.True(t, policy.ValidApprovalClass(m.ApprovalClass))
}

func TestU3ActionToolsSchemasStrictBoundedNoApprovalArgs(t *testing.T) {
	createSchema := json.RawMessage(`{}`)
	_ = createSchema
	cases := []struct {
		name string
		good string
		bad  []string
	}{
		{
			name: ToolServiceProfilesList,
			good: `{"engagement_id":"eng-1"}`,
			bad: []string{
				`{}`,
				`{"engagement_id":"eng-1","extra":1}`,
				`{"engagement_id":"eng-1","approval_id":"apr"}`,
				`{"engagement_id":"bad id"}`,
			},
		},
		{
			name: ToolSessionCreate,
			good: `{"engagement_id":"eng-1","service_profile":"sliver","segment_id":"seg-1"}`,
			bad: []string{
				`{"engagement_id":"eng-1","service_profile":"sliver"}`,
				`{"engagement_id":"eng-1","service_profile":"sliver","segment_id":"seg-1","approval_id":"a"}`,
				`{"engagement_id":"eng-1","service_profile":"sliver","segment_id":"seg-1","approval_hash":"h"}`,
				`{"engagement_id":"eng-1","service_profile":"sliver","segment_id":"seg-1","kind":"bogus"}`,
				`{"engagement_id":"eng-1","service_profile":"sliver","segment_id":"seg-1","extra":true}`,
				`{"engagement_id":"eng-1","service_profile":"bad profile","segment_id":"seg-1"}`,
			},
		},
		{
			name: ToolSessionAction,
			good: `{"engagement_id":"eng-1","session_id":"sess-1","op":"health"}`,
			bad: []string{
				`{"engagement_id":"eng-1","session_id":"sess-1"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"unknown"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"health","approval_id":"a"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"health","approval_hash":"h"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"service_action"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"file_upload","path":"x.txt"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"file_upload","path":"x.txt","artifact_id":"art-1","content":"raw"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"file_upload","path":"../etc/passwd","artifact_id":"art-1"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"exec"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"exec","input":{"cmd":["id"],"approval_id":"a"}}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"exec","input":{"cmd":["id"],"password":"raw"}}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"exec","input":{"cmd":["id"],"content":"raw"}}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"exec","input":{"cmd":["id"],"unknown":1}}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"service_action","action":"list_sessions","input":{"bogus":1}}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","op":"health","extra":1}`,
			},
		},
		{
			name: ToolSessionGet,
			good: `{"engagement_id":"eng-1","session_id":"sess-1"}`,
			bad: []string{
				`{"engagement_id":"eng-1"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","extra":"x"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","approval_id":"x"}`,
			},
		},
		{
			name: ToolSessionActionsList,
			good: `{"engagement_id":"eng-1","session_id":"sess-1","limit":10}`,
			bad: []string{
				`{"engagement_id":"eng-1"}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","limit":0}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","limit":101}`,
				`{"engagement_id":"eng-1","session_id":"sess-1","extra":1}`,
			},
		},
		{
			name: ToolCloudResourcesList,
			good: `{"engagement_id":"eng-1","status":"created","provider":"aws","limit":20}`,
			bad: []string{
				`{}`,
				`{"engagement_id":"eng-1","status":"bogus"}`,
				`{"engagement_id":"eng-1","provider":"bogus"}`,
				`{"engagement_id":"eng-1","limit":101}`,
				`{"engagement_id":"eng-1","extra":1}`,
			},
		},
		{
			name: ToolCleanupAttestationGet,
			good: `{"engagement_id":"eng-1","run_id":"run-1","limit":20}`,
			bad: []string{
				`{"engagement_id":"eng-1"}`,
				`{"engagement_id":"eng-1","run_id":"run-1","limit":0}`,
				`{"engagement_id":"eng-1","run_id":"run-1","extra":1}`,
			},
		},
	}
	for _, tc := range cases {
		spec, ok := LookupInternalTool(tc.name)
		require.True(t, ok, tc.name)
		canonical, err := spec.Validate(json.RawMessage(tc.good))
		require.NoError(t, err, "%s good args", tc.name)
		require.True(t, json.Valid(canonical), tc.name)
		for _, bad := range tc.bad {
			_, err := spec.Validate(json.RawMessage(bad))
			require.Error(t, err, "%s must reject %s", tc.name, bad)
		}
	}

	// session_action accepts the full unified op enum and canonicalizes without
	// accepting raw content for file upload.
	actionSpec, _ := LookupInternalTool(ToolSessionAction)
	for _, op := range []string{"start", "health", "rotate", "stop", "exec", "file_upload", "file_download", "service_action", "listener", "route"} {
		var raw string
		switch op {
		case "exec":
			raw = `{"engagement_id":"eng-1","session_id":"sess-1","op":"exec","input":{"cmd":["id"]}}`
		case "file_upload":
			raw = `{"engagement_id":"eng-1","session_id":"sess-1","op":"file_upload","path":"note.txt","artifact_id":"art-1"}`
		case "file_download":
			raw = `{"engagement_id":"eng-1","session_id":"sess-1","op":"file_download","path":"note.txt"}`
		case "service_action":
			raw = `{"engagement_id":"eng-1","session_id":"sess-1","op":"service_action","action":"list_sessions","input":{}}`
		case "listener":
			raw = `{"engagement_id":"eng-1","session_id":"sess-1","op":"listener","input":{"op":"start","protocol":"https","port":8443}}`
		case "route":
			raw = `{"engagement_id":"eng-1","session_id":"sess-1","op":"route","input":{"op":"add","from_segment_id":"seg-1","to_segment_id":"seg-2","cidr":"10.20.0.0/24","port":443,"protocol":"tcp"}}`
		default:
			raw = `{"engagement_id":"eng-1","session_id":"sess-1","op":"` + op + `"}`
		}
		canonical, err := actionSpec.Validate(json.RawMessage(raw))
		require.NoError(t, err, op)
		require.True(t, json.Valid(canonical), op)
	}
}

// --- real-store/services/cloudbroker/fake-runtime fixture ------------------

type u3ActionToolFixture struct {
	h          *harness
	st         *store.Store
	eng        *Engine
	approvals  *approval.Service
	caps       *policy.CapTracker
	services   *services.Manager
	rt         *recordingSessionRuntime
	artifacts  *artifacts.Store
	vault      *vault.Service
	redactor   *vault.Redactor
	credID     string
	credSecret string
}

const u3FixtureSecret = "U3ActionToolSecretValue!"

func newU3ActionToolFixture(t *testing.T, capsJSON string) *u3ActionToolFixture {
	t.Helper()
	h := newHarness(t)
	clock := func() time.Time { return *h.now }
	now := *h.now
	if capsJSON == "" {
		capsJSON = "{}"
	}
	sealer, err := secrets.New([]byte("0123456789abcdef0123456789abcdef"))
	require.NoError(t, err)
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: h.st, Sealer: sealer, Redactor: redactor, Now: clock}
	approvalSvc := &approval.Service{Store: h.st, Now: clock}
	caps := &policy.CapTracker{Store: h.st, Now: clock}
	art := &artifacts.Store{Records: h.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: clock}
	rt := &recordingSessionRuntime{}
	manager := &services.Manager{
		Store:         h.st,
		Runtimes:      map[string]runtime.RuntimeProvider{"dind": rt, "qemu": rt, "cloud": rt},
		Vault:         vaultSvc,
		Redactor:      redactor,
		Caps:          caps,
		Approvals:     services.NewSharedApprovals(approvalSvc, clock),
		Registry:      services.BuiltinRegistry(),
		Artifacts:     art,
		Now:           clock,
		HealthTimeout: 100 * time.Millisecond,
	}
	h.eng.Vault = vaultSvc
	h.eng.Redactor = redactor
	h.eng.Artifacts = art
	h.eng.Approvals = approvalSvc
	h.eng.Caps = caps
	h.eng.Runtimes = manager.Runtimes
	h.eng.Services = manager
	h.eng.SessionTTL = 30 * time.Minute

	require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID: testEngagementID, Name: "Test Engagement", Client: "Acme", ContractRef: "CTR-1",
		AuthorizedBy: "Operator", Status: domain.EngagementActive,
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID:            testEngagementID,
		ApprovalMode:            domain.ApprovalModeRiskBased,
		AllowedPacksTools:       []string{"apt-internal", "phase3"},
		Phase3Enabled:           true,
		LabProfiles:             []string{"lab-isolated", "lab-windows"},
		AllowedCapabilitiesJSON: `["NET_RAW","NET_ADMIN"]`,
		CampaignRulesJSON:       "[]",
		CapsJSON:                capsJSON,
		StepUpClassesJSON:       `["c2_listener","credential_dump","persistence","destructive","cloud_write","l2_poisoning","pivot_tunnel"]`,
		UpdatedAt:               now,
	}))
	for _, seg := range []domain.Segment{
		{ID: "seg-1", EngagementID: testEngagementID, Name: "rt-lab-one", Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: now, UpdatedAt: now},
		{ID: "seg-2", EngagementID: testEngagementID, Name: "rt-lab-two", Zone: domain.ZoneInternal, CIDR: "10.20.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}", CreatedAt: now, UpdatedAt: now},
	} {
		require.NoError(t, h.st.CreateSegment(h.ctx, seg))
	}
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-route", EngagementID: testEngagementID, Type: domain.ScopeCIDR,
		Value: "10.20.0.0/24", Ports: "443", CreatedAt: now,
	}))
	require.NoError(t, h.st.AddScopeRule(h.ctx, domain.ScopeRule{
		ID: "scope-host", EngagementID: testEngagementID, Type: domain.ScopeIP,
		Value: "10.20.0.10", Ports: "80,443", CreatedAt: now,
	}))
	// Second engagement for cross-engagement denial tests.
	require.NoError(t, h.st.CreateEngagement(h.ctx, domain.Engagement{
		ID: "eng-other", Name: "Other Engagement", Client: "Other", ContractRef: "C-2",
		AuthorizedBy: "Operator", Status: domain.EngagementActive,
		Profile: domain.EngagementProfileAPTInternal, Environment: domain.EnvironmentLab,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID: "eng-other", ApprovalMode: domain.ApprovalModeRiskBased,
		AllowedPacksTools: []string{"apt-internal", "phase3"}, Phase3Enabled: true,
		LabProfiles: []string{"lab-isolated"}, AllowedCapabilitiesJSON: `["NET_RAW","NET_ADMIN"]`,
		CampaignRulesJSON: "[]", CapsJSON: "{}", UpdatedAt: now,
	}))
	require.NoError(t, h.st.CreateSegment(h.ctx, domain.Segment{
		ID: "seg-other", EngagementID: "eng-other", Name: "rt-lab-other", Zone: domain.ZoneInternal,
		CIDR: "10.30.0.0/24", Profile: domain.SegmentProfileL3, AttributesJSON: "{}",
		CreatedAt: now, UpdatedAt: now,
	}))
	cred, err := vaultSvc.AddCredential(h.ctx, vault.AddCredentialInput{
		ID: "cred-1", EngagementID: testEngagementID, Kind: domain.CredentialPassword,
		Principal: "admin", Domain: "LAB", Target: "dc01", Secret: []byte(u3FixtureSecret),
	})
	require.NoError(t, err)
	redactor.AddSecret(u3FixtureSecret)
	return &u3ActionToolFixture{
		h: h, st: h.st, eng: h.eng, approvals: approvalSvc, caps: caps,
		services: manager, rt: rt, artifacts: art, vault: vaultSvc,
		redactor: redactor, credID: cred.ID, credSecret: u3FixtureSecret,
	}
}

func (fx *u3ActionToolFixture) seedServiceSession(t *testing.T, profile, segmentID, runID, nodeID string) *domain.Session {
	t.Helper()
	if runID == "" {
		runID = "run-seed-" + uuid.NewString()
	}
	if nodeID == "" {
		nodeID = "node-seed-" + uuid.NewString()
	}
	in := services.CreateInput{
		EngagementID: testEngagementID, RunID: runID, NodeID: nodeID,
		Profile: profile, SegmentID: segmentID,
	}
	sess, err := fx.services.Create(fx.h.ctx, in)
	var step *services.StepUpRequiredError
	require.ErrorAs(t, err, &step)
	_, derr := fx.approvals.Decide(fx.h.ctx, step.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	in.ApprovalID = step.ApprovalID
	in.ApprovalHash = step.ApprovalHash
	sess, err = fx.services.Create(fx.h.ctx, in)
	require.NoError(t, err)
	require.NotNil(t, sess)
	_, err = fx.eng.EnqueueSessionOp(fx.h.ctx, SessionOpPayload{
		Op: SessionOpStart, SessionID: sess.ID,
		ApprovalID: step.ApprovalID, ApprovalHash: step.ApprovalHash, CapsReserved: true,
	})
	require.NoError(t, err)
	fx.runQueuedSessionJob(t)
	reloaded, err := fx.st.GetSession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusRunning, reloaded.Status)
	return reloaded
}

func (fx *u3ActionToolFixture) runQueuedSessionJob(t *testing.T) *domain.Session {
	t.Helper()
	job, err := fx.h.q.Claim(fx.h.ctx, "test-worker", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job, "expected a queued session_op job")
	require.Equal(t, JobKindSessionOp, job.Kind)
	require.NoError(t, fx.eng.HandleJob(fx.h.ctx, *job))
	require.NoError(t, fx.h.q.Complete(fx.h.ctx, job.ID, job.LeaseOwner))
	sessionID := ""
	var payload SessionOpPayload
	if json.Unmarshal(job.Payload, &payload) == nil {
		sessionID = payload.SessionID
	}
	if sessionID == "" {
		return nil
	}
	sess, _ := fx.st.GetSession(fx.h.ctx, sessionID)
	return sess
}

func (fx *u3ActionToolFixture) seedGenericRunningSession(t *testing.T, runID, nodeID string) domain.Session {
	t.Helper()
	sess := domain.Session{
		ID: "sess-generic-" + uuid.NewString(), EngagementID: testEngagementID,
		RunID: runID, NodeID: nodeID, Provider: domain.SessionProviderDind,
		Kind: domain.SessionKindShell, Status: domain.SessionStatusRunning,
		NetworkID: "seg-1", SegmentID: "seg-1", ImageRef: "alpine:3.22",
		ContainerID: "cid-generic-1", CleanupSpecJSON: "{}",
		MetadataJSON: fmt.Sprintf(`{"secret_refs":[%q]}`, fx.credID),
		CreatedAt:    *fx.h.now, UpdatedAt: *fx.h.now,
	}
	require.NoError(t, fx.st.CreateSession(fx.h.ctx, sess))
	return sess
}

func (fx *u3ActionToolFixture) requestAndApprove(t *testing.T, run *domain.Run, node *domain.Node, callName, args string) (string, agents.ToolCallOutcome) {
	t.Helper()
	call := internalToolCall(callName, args)
	outcome, err := fx.eng.executeToolCall(fx.h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	require.NotEmpty(t, outcome.ApprovalID)
	_, derr := fx.approvals.Decide(fx.h.ctx, outcome.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, derr)
	res, err := fx.eng.executeApprovedToolCall(fx.h.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	return outcome.ApprovalID, res
}

func TestU3ActionToolsSessionCreateApprovalFlowAndJob(t *testing.T) {
	fx := newU3ActionToolFixture(t, "{}")
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	args := `{"engagement_id":"` + testEngagementID + `","service_profile":"sliver","segment_id":"seg-1"}`
	call := internalToolCall(ToolSessionCreate, args)
	outcome, err := fx.eng.executeToolCall(fx.h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	require.Equal(t, "untrusted", outcome.Trust)
	require.Equal(t, string(domain.ApprovalKindServiceAction), outcome.ApprovalKind)
	require.True(t, outcome.ApprovalRequired)
	// No side effects before approval.
	sessions, err := fx.st.ListSessionsByEngagement(fx.h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Empty(t, sessions)
	require.Empty(t, fx.rt.snapshotCreates())
	cleanups, err := fx.st.ListCleanupActionsByRun(fx.h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, cleanups)
	apr, err := fx.st.GetApproval(fx.h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, apr.Status)
	require.Equal(t, domain.ApprovalKindServiceAction, apr.ApprovalKind)
	require.Equal(t, run.ID, apr.RunID)
	require.Equal(t, node.ID, apr.NodeID)
	require.Len(t, apr.InvocationHash, 64)

	// Approve, then tampered args must not burn the approval or create a session.
	_, err = fx.approvals.Decide(fx.h.ctx, outcome.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	tamperedCall := internalToolCall(ToolSessionCreate, `{"engagement_id":"`+testEngagementID+`","service_profile":"sliver","segment_id":"seg-2"}`)
	tampered, err := fx.eng.executeApprovedToolCall(fx.h.ctx, run, node, tamperedCall, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, tampered.Status, tampered.Error)
	require.Equal(t, "approval_invalid", tampered.ErrorCode)
	still, err := fx.st.GetApproval(fx.h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.True(t, still.ConsumedAt.IsZero(), "tamper must not consume approval")
	require.Empty(t, sessions)

	// Resume the approved call -> create + queued start job.
	res, err := fx.eng.executeApprovedToolCall(fx.h.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	var queued u3QueuedActionResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &queued))
	require.Equal(t, "queued", queued.Status)
	require.NotEmpty(t, queued.JobID)
	require.NotEmpty(t, queued.SessionID)
	require.Equal(t, "sliver", queued.ServiceProfile)
	require.Equal(t, "creating", queued.SessionStatus)
	require.NotContains(t, res.Output, u3FixtureSecret)
	require.Empty(t, fx.rt.snapshotCreates(), "runtime must not start before the session_op job")
	consumed, err := fx.st.GetApproval(fx.h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "service_create:"+queued.SessionID, consumed.ConsumedRef)
	created, err := fx.st.GetSession(fx.h.ctx, queued.SessionID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusCreating, created.Status)
	require.Equal(t, "seg-1", created.SegmentID)
	cleanups, err = fx.st.ListCleanupActionsByRun(fx.h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, cleanups, 1)

	// Replay rejected; no second session or approval created.
	replay, err := fx.eng.executeApprovedToolCall(fx.h.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, replay.Status)
	require.Contains(t, strings.ToLower(replay.Error), "already used")
	approvals, err := fx.st.ListApprovalsByRun(fx.h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, approvals, 1, "ApprovalBridge must create exactly one approval")
	sessions, err = fx.st.ListSessionsByEngagement(fx.h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Len(t, sessions, 1)

	// Run the queued start job: runtime start + running status.
	fx.rt.stats = runtime.WorkloadStats{ID: "container-1", Running: true, Health: "healthy"}
	fx.runQueuedSessionJob(t)
	started, err := fx.st.GetSession(fx.h.ctx, queued.SessionID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusRunning, started.Status)
	require.Len(t, fx.rt.snapshotCreates(), 1)
	require.NoError(t, fx.st.VerifyEventChain(fx.h.ctx))
}

func TestU3ActionToolsSessionCreateExpiredAndCrossEngagementDenied(t *testing.T) {
	fx := newU3ActionToolFixture(t, "{}")
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)

	// Cross-engagement segment denied at gate before approval side effects.
	crossArgs := `{"engagement_id":"` + testEngagementID + `","service_profile":"sliver","segment_id":"seg-other"}`
	cross, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolSessionCreate, crossArgs), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, cross.Status, cross.Error)
	require.Equal(t, "scope_denied", cross.ErrorCode)
	approvals, err := fx.st.ListApprovalsByRun(fx.h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)
	sessions, err := fx.st.ListSessionsByEngagement(fx.h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Empty(t, sessions)

	// Expired approval denied without side effects or burn.
	args := `{"engagement_id":"` + testEngagementID + `","service_profile":"sliver","segment_id":"seg-1"}`
	call := internalToolCall(ToolSessionCreate, args)
	outcome, err := fx.eng.executeToolCall(fx.h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status)
	_, err = fx.approvals.Decide(fx.h.ctx, outcome.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	*fx.h.now = fx.h.now.Add(16 * time.Minute)
	expired, err := fx.eng.executeApprovedToolCall(fx.h.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, expired.Status, expired.Error)
	require.Equal(t, "approval_expired", expired.ErrorCode)
	apr, err := fx.st.GetApproval(fx.h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero())
	sessions, err = fx.st.ListSessionsByEngagement(fx.h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Empty(t, sessions)
	require.Empty(t, fx.rt.snapshotCreates())
}

func TestU3ActionToolsSessionActionServiceFlowAndStopIdempotent(t *testing.T) {
	fx := newU3ActionToolFixture(t, "{}")
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	sess := fx.seedServiceSession(t, "sliver", "seg-1", run.ID, node.ID)
	fx.rt.execFn = func(_ runtime.WorkloadRef, cmd []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		return runtime.ExecResult{ExitCode: 0, Stdout: []byte("ok " + fx.credSecret + "\n")}, nil
	}

	// Service exec: requires approval, queues session_op, consumes once, redacts.
	execArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"exec","input":{"cmd":["version"]}}`, testEngagementID, sess.ID)
	approvalID, res := fx.requestAndApprove(t, run, node, ToolSessionAction, execArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	var queued u3QueuedActionResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &queued))
	require.Equal(t, "queued", queued.Status)
	require.Equal(t, "exec", queued.Op)
	require.NotEmpty(t, queued.JobID)
	require.NotEmpty(t, queued.ActionID)
	require.NotContains(t, res.Output, fx.credSecret)
	consumed, err := fx.st.GetApproval(fx.h.ctx, approvalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "session_action:"+queued.ActionID, consumed.ConsumedRef)
	require.Empty(t, fx.rt.snapshotExecs(), "runtime exec must wait for the session_op job")

	// Run queued job: Manager.Action sees the pre-consumed approval exactly once.
	fx.runQueuedSessionJob(t)
	execs := fx.rt.snapshotExecs()
	require.Len(t, execs, 1)
	require.Equal(t, []string{"version"}, execs[0].Cmd)
	actions, err := fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	var execAction *domain.SessionAction
	for i := range actions {
		if actions[i].ID == queued.ActionID {
			execAction = &actions[i]
		}
	}
	require.NotNil(t, execAction)
	require.Equal(t, domain.SessionActionDone, execAction.Status)
	require.NotContains(t, execAction.InputJSON, fx.credSecret)
	consumed, err = fx.st.GetApproval(fx.h.ctx, approvalID)
	require.NoError(t, err)
	require.Equal(t, "session_action:"+queued.ActionID, consumed.ConsumedRef)

	// Replay through the engine denied; no second exec/approval.
	replayCall := internalToolCall(ToolSessionAction, execArgs)
	replay, err := fx.eng.executeApprovedToolCall(fx.h.ctx, run, node, replayCall, approvalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, replay.Status, replay.Error)
	require.Len(t, fx.rt.snapshotExecs(), 1)
	approvals, err := fx.st.ListApprovalsByRun(fx.h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, approvals, 2, "seed creation approval + exec approval only")

	// Unified service_action op.
	svcArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"service_action","action":"list_sessions","input":{}}`, testEngagementID, sess.ID)
	_, res = fx.requestAndApprove(t, run, node, ToolSessionAction, svcArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	require.NoError(t, json.Unmarshal([]byte(res.Output), &queued))
	require.Equal(t, "list_sessions", queued.Action)
	fx.rt.execFn = func(_ runtime.WorkloadRef, _ []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		return runtime.ExecResult{ExitCode: 0, Stdout: []byte("No active sessions or jobs.\n")}, nil
	}
	fx.runQueuedSessionJob(t)

	// Service file_upload accepts only bounded artifact refs; content is
	// redacted and never echoed in the result or persisted action input.
	uploadArt, err := fx.artifacts.Put(fx.h.ctx, run.ID, "service-upload", domain.ArtifactUntrusted, "text/plain", []byte("upload-safe-content"))
	require.NoError(t, err)
	uploadArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"file_upload","path":"notes/up.txt","artifact_id":%q}`, testEngagementID, sess.ID, uploadArt.ID)
	_, res = fx.requestAndApprove(t, run, node, ToolSessionAction, uploadArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	require.NotContains(t, res.Output, "upload-safe-content")
	require.NoError(t, json.Unmarshal([]byte(res.Output), &queued))
	uploadActionID := queued.ActionID
	fx.runQueuedSessionJob(t)
	uploads := fx.rt.snapshotUploads()
	require.NotEmpty(t, uploads)
	require.Contains(t, string(uploads[len(uploads)-1].Data), "upload-safe-content")
	actions, err = fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	for _, a := range actions {
		if a.ID == uploadActionID {
			require.Equal(t, domain.SessionActionDone, a.Status)
			require.NotContains(t, a.InputJSON, "upload-safe-content")
			require.Contains(t, a.InputJSON, "[REDACTED sha256=")
		}
	}

	// Service file_download returns a bounded untrusted output artifact ref.
	fx.rt.execFn = func(_ runtime.WorkloadRef, cmd []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		if len(cmd) == 2 && cmd[0] == "cat" {
			return runtime.ExecResult{ExitCode: 0, Stdout: []byte("service-download " + fx.credSecret)}, nil
		}
		return runtime.ExecResult{ExitCode: 0, Stdout: []byte("ok\n")}, nil
	}
	downloadArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"file_download","path":"notes/down.txt"}`, testEngagementID, sess.ID)
	_, res = fx.requestAndApprove(t, run, node, ToolSessionAction, downloadArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	require.NotContains(t, res.Output, fx.credSecret)
	require.NoError(t, json.Unmarshal([]byte(res.Output), &queued))
	downloadActionID := queued.ActionID
	fx.runQueuedSessionJob(t)
	actions, err = fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	var svcDownload domain.SessionAction
	for _, a := range actions {
		if a.ID == downloadActionID {
			svcDownload = a
		}
	}
	require.Equal(t, domain.SessionActionDone, svcDownload.Status)
	require.NotEmpty(t, svcDownload.OutputArtifactID)
	dlData, dlRec, err := fx.artifacts.Read(fx.h.ctx, svcDownload.OutputArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, dlRec.Trust)
	require.NotContains(t, string(dlData), fx.credSecret)
	require.Contains(t, string(dlData), "[REDACTED]")

	// Stop is idempotent across repeated calls; runtime stop/cleanup happens once.
	stopArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"stop"}`, testEngagementID, sess.ID)
	_, res = fx.requestAndApprove(t, run, node, ToolSessionAction, stopArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	fx.runQueuedSessionJob(t)
	stopped, err := fx.st.GetSession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusCleaned, stopped.Status)
	require.Equal(t, 1, fx.rt.stopCount())
	require.Equal(t, 1, fx.rt.cleanupCount())
	_, res = fx.requestAndApprove(t, run, node, ToolSessionAction, stopArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	fx.runQueuedSessionJob(t)
	stoppedAgain, err := fx.st.GetSession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionStatusCleaned, stoppedAgain.Status)
	require.Equal(t, 1, fx.rt.stopCount(), "second stop must be idempotent")
	require.Equal(t, 1, fx.rt.cleanupCount())
	require.NoError(t, fx.st.VerifyEventChain(fx.h.ctx))
}

func TestU3ActionToolsSessionActionGenericFileRefsAndRedaction(t *testing.T) {
	fx := newU3ActionToolFixture(t, "{}")
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	sess := fx.seedGenericRunningSession(t, run.ID, node.ID)
	art, err := fx.artifacts.Put(fx.h.ctx, run.ID, "test-upload", domain.ArtifactUntrusted, "text/plain", []byte("payload "+fx.credSecret))
	require.NoError(t, err)

	uploadArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"file_upload","path":"notes/data.txt","artifact_id":%q}`, testEngagementID, sess.ID, art.ID)
	approvalID, res := fx.requestAndApprove(t, run, node, ToolSessionAction, uploadArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	require.NotContains(t, res.Output, fx.credSecret)
	require.NotContains(t, res.Output, "payload ")
	var queued u3QueuedActionResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &queued))
	require.Equal(t, art.ID, queued.ArtifactID)
	approvalRow, err := fx.st.GetApproval(fx.h.ctx, approvalID)
	require.NoError(t, err)
	require.False(t, approvalRow.ConsumedAt.IsZero())
	actions, err := fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, domain.SessionActionPending, actions[0].Status)
	require.NotContains(t, actions[0].InputJSON, fx.credSecret)
	require.NotContains(t, actions[0].InputJSON, "payload ")

	fx.runQueuedSessionJob(t)
	uploads := fx.rt.snapshotUploads()
	require.Len(t, uploads, 1)
	require.Equal(t, "data.txt", uploads[0].Filename)
	require.NotContains(t, string(uploads[0].Data), fx.credSecret)
	require.Contains(t, string(uploads[0].Data), "[REDACTED]")
	actions, err = fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionActionDone, actions[0].Status)

	// file_download produces a bounded untrusted output artifact ref, never raw
	// content in the tool result.
	fx.rt.execFn = func(_ runtime.WorkloadRef, cmd []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		require.Equal(t, []string{"cat", "/work/notes/out.txt"}, cmd)
		return runtime.ExecResult{ExitCode: 0, Stdout: []byte("downloaded " + fx.credSecret + " data")}, nil
	}
	downloadArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"file_download","path":"notes/out.txt"}`, testEngagementID, sess.ID)
	_, res = fx.requestAndApprove(t, run, node, ToolSessionAction, downloadArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	require.NotContains(t, res.Output, fx.credSecret)
	require.NoError(t, json.Unmarshal([]byte(res.Output), &queued))
	fx.runQueuedSessionJob(t)
	actions, err = fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	var dl domain.SessionAction
	for _, a := range actions {
		if a.ID == queued.ActionID {
			dl = a
		}
	}
	require.Equal(t, domain.SessionActionDone, dl.Status)
	require.NotEmpty(t, dl.OutputArtifactID, "download must link an untrusted output artifact")
	data, rec, err := fx.artifacts.Read(fx.h.ctx, dl.OutputArtifactID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, domain.ArtifactUntrusted, rec.Trust)
	require.NotContains(t, string(data), fx.credSecret)
	require.Contains(t, string(data), "[REDACTED]")

	// session_actions_list is redacted, bounded and engagement-scoped.
	run2, node2 := newInternalRunNode(fx.h, agents.RoleExploit)
	listCall := internalToolCall(ToolSessionActionsList, fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"limit":1}`, testEngagementID, sess.ID))
	listOut, err := fx.eng.executeToolCall(fx.h.ctx, run2, node2, listCall, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, listOut.Status, listOut.Error)
	require.True(t, strings.HasPrefix(listOut.Output, "{"))
	require.NotContains(t, listOut.Output, fx.credSecret)
	var listResp u3SessionActionsListResponse
	require.NoError(t, json.Unmarshal([]byte(listOut.Output), &listResp))
	require.Equal(t, "untrusted", listResp.Trust)
	require.Equal(t, 1, listResp.Count)
	require.Equal(t, 2, listResp.Total)
	require.True(t, listResp.Truncated)

	// Cross-engagement session read/action denied.
	otherSess := domain.Session{
		ID: "sess-other", EngagementID: "eng-other", Provider: domain.SessionProviderDind,
		Kind: domain.SessionKindShell, Status: domain.SessionStatusRunning,
		SegmentID: "seg-other", ImageRef: "alpine:3.22", CleanupSpecJSON: "{}", MetadataJSON: "{}",
		CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now,
	}
	require.NoError(t, fx.st.CreateSession(fx.h.ctx, otherSess))
	crossRead, err := fx.eng.executeToolCall(fx.h.ctx, run2, node2, internalToolCall(ToolSessionGet, fmt.Sprintf(`{"engagement_id":%q,"session_id":"sess-other"}`, testEngagementID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, crossRead.Status, crossRead.Error)
	crossAction, err := fx.eng.executeToolCall(fx.h.ctx, run2, node2, internalToolCall(ToolSessionAction, fmt.Sprintf(`{"engagement_id":%q,"session_id":"sess-other","op":"health"}`, testEngagementID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, crossAction.Status, crossAction.Error)
	require.Equal(t, "scope_denied", crossAction.ErrorCode)
}

func TestU3ActionToolsRoleScopeAndApprovalArgDenials(t *testing.T) {
	fx := newU3ActionToolFixture(t, "{}")
	run, node := newInternalRunNode(fx.h, agents.RoleRecon)
	// Recon cannot invoke mutating session tools.
	outcome, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolSessionCreate, `{"engagement_id":"`+testEngagementID+`","service_profile":"sliver","segment_id":"seg-1"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, outcome.Status, outcome.Error)
	require.Contains(t, outcome.Error, "not allowed for role")
	approvals, err := fx.st.ListApprovalsByRun(fx.h.ctx, run.ID)
	require.NoError(t, err)
	require.Empty(t, approvals)

	// Out-of-scope service action target denied at gate before approval.
	expRun, expNode := newInternalRunNode(fx.h, agents.RoleExploit)
	sess := fx.seedServiceSession(t, "sliver", "seg-1", expRun.ID, expNode.ID)
	seedApprovals, err := fx.st.ListApprovalsByRun(fx.h.ctx, expRun.ID)
	require.NoError(t, err)
	require.Len(t, seedApprovals, 1, "seed creation approval")
	scopeArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"service_action","action":"list_sessions","input":{"target":"evil.example"}}`, testEngagementID, sess.ID)
	scopeOut, err := fx.eng.executeToolCall(fx.h.ctx, expRun, expNode, internalToolCall(ToolSessionAction, scopeArgs), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, scopeOut.Status, scopeOut.Error)
	require.Equal(t, "scope_denied", scopeOut.ErrorCode)
	approvals, err = fx.st.ListApprovalsByRun(fx.h.ctx, expRun.ID)
	require.NoError(t, err)
	require.Len(t, approvals, 1, "scope denial must happen before approval request")

	// Route with a segment from another engagement is denied at gate.
	routeArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"route","input":{"op":"add","from_segment_id":"seg-1","to_segment_id":"seg-other","cidr":"10.30.0.0/24","port":443,"protocol":"tcp"}}`, testEngagementID, sess.ID)
	routeOut, err := fx.eng.executeToolCall(fx.h.ctx, expRun, expNode, internalToolCall(ToolSessionAction, routeArgs), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, routeOut.Status, routeOut.Error)
	require.Equal(t, "scope_denied", routeOut.ErrorCode)
	// Listener segment from another engagement is denied at gate.
	listenerArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"listener","input":{"op":"start","protocol":"https","port":8443,"segment_id":"seg-other"}}`, testEngagementID, sess.ID)
	listenerOut, err := fx.eng.executeToolCall(fx.h.ctx, expRun, expNode, internalToolCall(ToolSessionAction, listenerArgs), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, listenerOut.Status, listenerOut.Error)
	require.Equal(t, "scope_denied", listenerOut.ErrorCode)

	// Model-supplied approval args (top-level or nested) rejected before side effect.
	for _, args := range []string{
		fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"health","approval_id":"a"}`, testEngagementID, sess.ID),
		fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"service_action","action":"list_sessions","input":{"approval_id":"a"}}`, testEngagementID, sess.ID),
	} {
		out, err := fx.eng.executeToolCall(fx.h.ctx, expRun, expNode, internalToolCall(ToolSessionAction, args), "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusFailed, out.Status, out.Error)
		require.Contains(t, strings.ToLower(out.Error), "invalid arguments")
	}
	approvals, err = fx.st.ListApprovalsByRun(fx.h.ctx, expRun.ID)
	require.NoError(t, err)
	require.Len(t, approvals, 1, "invalid args/approval-arg denials must not create approvals")

	// Reporter read role denied; recon/exploit/verifier read allowed.
	repRun, repNode := newInternalRunNode(fx.h, agents.RoleReporter)
	repRead, err := fx.eng.executeToolCall(fx.h.ctx, repRun, repNode, internalToolCall(ToolSessionGet, fmt.Sprintf(`{"engagement_id":%q,"session_id":%q}`, testEngagementID, sess.ID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, repRead.Status)
	require.Contains(t, repRead.Error, "not allowed for role")
	verRun, verNode := newInternalRunNode(fx.h, agents.RoleVerifier)
	verRead, err := fx.eng.executeToolCall(fx.h.ctx, verRun, verNode, internalToolCall(ToolSessionGet, fmt.Sprintf(`{"engagement_id":%q,"session_id":%q}`, testEngagementID, sess.ID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, verRead.Status, verRead.Error)
}

func TestU3ActionToolsCapsAndNilDepsFailClosed(t *testing.T) {
	// Session cap: first create succeeds (gate check-only + Manager.Create
	// reservation), second is denied before side effects without double-count.
	fx := newU3ActionToolFixture(t, `{"max_sessions":1,"max_actions":100}`)
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	args := `{"engagement_id":"` + testEngagementID + `","service_profile":"sliver","segment_id":"seg-1"}`
	_, res := fx.requestAndApprove(t, run, node, ToolSessionCreate, args)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	// Do not run start job; session row already consumes one sessions counter.
	count, err := fx.st.GetCapCounter(fx.h.ctx, testEngagementID, run.ID, domain.CapMetricSessions)
	require.NoError(t, err)
	require.Equal(t, 1, count, "session_create must count exactly one session")
	call := internalToolCall(ToolSessionCreate, args)
	outcome, err := fx.eng.executeToolCall(fx.h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	_, err = fx.approvals.Decide(fx.h.ctx, outcome.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	second, err := fx.eng.executeApprovedToolCall(fx.h.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, second.Status, second.Error)
	require.Equal(t, "cap_exceeded", second.ErrorCode)
	sessions, err := fx.st.ListSessionsByEngagement(fx.h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	apr, err := fx.st.GetApproval(fx.h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero(), "cap denial must not consume approval")

	// Actions cap: direct gate rejects when actions cap is exhausted.
	fx2 := newU3ActionToolFixture(t, `{"max_actions":1}`)
	run2, node2 := newInternalRunNode(fx2.h, agents.RoleExploit)
	sess := fx2.seedGenericRunningSession(t, run2.ID, node2.ID)
	require.NoError(t, fx2.caps.IncrementAndCheck(fx2.h.ctx, testEngagementID, run2.ID, domain.CapMetricActions, 1))
	spec, ok := LookupInternalTool(ToolSessionAction)
	require.True(t, ok)
	eng, err := fx2.st.GetEngagement(fx2.h.ctx, testEngagementID)
	require.NoError(t, err)
	pol, err := fx2.st.GetEngagementPolicy(fx2.h.ctx, testEngagementID)
	require.NoError(t, err)
	scopeRules, err := fx2.st.ListScopeRules(fx2.h.ctx, testEngagementID)
	require.NoError(t, err)
	meta, err := spec.PolicyMeta(json.RawMessage(`{}`))
	require.NoError(t, err)
	gateRes, err := fx2.eng.internalToolGate().Authorize(fx2.h.ctx, InternalToolGateRequest{
		Engagement: *eng, Policy: *pol, ScopeRules: scopeRules,
		RunID: run2.ID, NodeID: node2.ID, Role: agents.RoleExploit,
		Args: json.RawMessage(fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"health"}`, testEngagementID, sess.ID)),
		Spec: spec, Meta: meta, ForceEffectChecks: true,
	})
	require.NoError(t, err)
	require.False(t, gateRes.Allowed)
	require.Equal(t, "cap_exceeded", gateRes.ErrorCode)

	// Cloud resources cap: read-only list never consumes or is blocked by the
	// cap counter.
	fx3 := newU3ActionToolFixture(t, `{"max_cloud_resources":1}`)
	run3, node3 := newInternalRunNode(fx3.h, agents.RoleExploit)
	res3, err := fx3.eng.executeToolCall(fx3.h.ctx, run3, node3, internalToolCall(ToolCloudResourcesList, `{"engagement_id":"`+testEngagementID+`"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, res3.Status, res3.Error)
	require.NoError(t, fx3.caps.IncrementAndCheck(fx3.h.ctx, testEngagementID, run3.ID, domain.CapMetricCloudResource, 1))
	res3, err = fx3.eng.executeToolCall(fx3.h.ctx, run3, node3, internalToolCall(ToolCloudResourcesList, `{"engagement_id":"`+testEngagementID+`"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, res3.Status, res3.Error)
	cloudCount, err := fx3.st.GetCapCounter(fx3.h.ctx, testEngagementID, run3.ID, domain.CapMetricCloudResource)
	require.NoError(t, err)
	require.Equal(t, 1, cloudCount)

	// Nil deps fail closed for every tool (no panic, no side effects).
	for _, spec := range u3ActionToolSpecs() {
		_, err := spec.Execute(context.Background(), InternalToolRequest{
			EngagementID: testEngagementID, Role: agents.RoleExploit,
			ToolName: spec.Name, CanonicalArgs: `{"engagement_id":"` + testEngagementID + `","session_id":"x","run_id":"y","op":"health","service_profile":"sliver","segment_id":"seg-1"}`,
		})
		require.Error(t, err, spec.Name)
	}
	storeOnly := &Engine{Store: fx3.st}
	createSpec, _ := LookupInternalTool(ToolSessionCreate)
	_, err = createSpec.Execute(withInternalToolExecutors(context.Background(), storeOnly), InternalToolRequest{
		EngagementID: testEngagementID, Role: agents.RoleExploit, ToolName: ToolSessionCreate,
		CanonicalArgs: `{"engagement_id":"` + testEngagementID + `","service_profile":"sliver","segment_id":"seg-1"}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "service manager is not configured")
}

func TestU3ActionToolsReadToolsRedactionFiltersAndCleanupRefs(t *testing.T) {
	fx := newU3ActionToolFixture(t, "{}")
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)

	// service_profiles_list: engagement/role-filtered metadata, honest
	// availability and unavailable image reason.
	probe := &u3ProbeTools{fakeTools: fx.h.tools, err: fmt.Errorf("probe says %s", u3FixtureSecret)}
	fx.eng.Tools = probe
	profOut, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolServiceProfilesList, `{"engagement_id":"`+testEngagementID+`"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, profOut.Status, profOut.Error)
	require.NotContains(t, profOut.Output, u3FixtureSecret)
	var profResp u3ServiceProfilesResponse
	require.NoError(t, json.Unmarshal([]byte(profOut.Output), &profResp))
	require.Equal(t, "untrusted", profResp.Trust)
	require.NotEmpty(t, profResp.Profiles)
	var sliverView *u3ServiceProfileView
	for i := range profResp.Profiles {
		if profResp.Profiles[i].Name == "sliver" {
			sliverView = &profResp.Profiles[i]
		}
	}
	require.NotNil(t, sliverView)
	require.False(t, sliverView.Available)
	require.Contains(t, sliverView.UnavailableReason, "image unavailable")
	require.NotContains(t, sliverView.UnavailableReason, u3FixtureSecret)
	require.True(t, sliverView.LaunchAllowedForRole)
	require.NotEmpty(t, sliverView.Actions)
	fx.eng.Tools = fx.h.tools
	profOut, err = fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolServiceProfilesList, `{"engagement_id":"`+testEngagementID+`"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, profOut.Status, profOut.Error)
	var availableResp u3ServiceProfilesResponse
	require.NoError(t, json.Unmarshal([]byte(profOut.Output), &availableResp))
	for _, p := range availableResp.Profiles {
		if p.Name == "sliver" {
			require.True(t, p.Available, p.UnavailableReason)
		}
	}

	// Seed service session with metadata secret/internal URL; session_get and
	// actions list are redacted and bounded.
	sess := fx.seedServiceSession(t, "sliver", "seg-1", run.ID, node.ID)
	rawMeta := fmt.Sprintf(`{"service_profile":"sliver","note":%q,"base_url_internal":"http://internal","nested":{"value":%q}}`, "value "+fx.credSecret, "nested "+fx.credSecret)
	require.NoError(t, fx.st.UpdateSession(fx.h.ctx, domain.Session{
		ID: sess.ID, EngagementID: sess.EngagementID, RunID: sess.RunID, NodeID: sess.NodeID,
		Provider: sess.Provider, Kind: sess.Kind, Status: sess.Status, NetworkID: sess.NetworkID,
		SegmentID: sess.SegmentID, ImageRef: sess.ImageRef, ContainerID: sess.ContainerID,
		VMID: sess.VMID, ExpiresAt: sess.ExpiresAt, CleanupSpecJSON: sess.CleanupSpecJSON,
		MetadataJSON: rawMeta, CreatedAt: sess.CreatedAt, UpdatedAt: sess.UpdatedAt,
	}))
	getOut, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolSessionGet, fmt.Sprintf(`{"engagement_id":%q,"session_id":%q}`, testEngagementID, sess.ID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, getOut.Status, getOut.Error)
	require.NotContains(t, getOut.Output, fx.credSecret)
	require.NotContains(t, getOut.Output, "base_url_internal")
	require.Contains(t, getOut.Output, `"trust":"untrusted"`)
	require.LessOrEqual(t, len(getOut.Output), maxInternalToolOutputBytes)
	// Seed a legacy action row with injected secret + error text.
	require.NoError(t, fx.st.CreateSessionAction(fx.h.ctx, domain.SessionAction{
		ID: "act-redact-1", SessionID: sess.ID, Action: "exec",
		InputJSON: fmt.Sprintf(`{"cmd":["echo","%s"],"token":"%s"}`, fx.credSecret, fx.credSecret),
		Status:    domain.SessionActionFailed, Error: "failed with " + fx.credSecret,
		CreatedAt: *fx.h.now,
	}))
	actsOut, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolSessionActionsList, fmt.Sprintf(`{"engagement_id":%q,"session_id":%q}`, testEngagementID, sess.ID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, actsOut.Status, actsOut.Error)
	require.NotContains(t, actsOut.Output, fx.credSecret)
	require.Contains(t, actsOut.Output, "[REDACTED]")
	require.LessOrEqual(t, len(actsOut.Output), maxInternalToolOutputBytes)

	// cloud_resources_list filters and redacts tags; no cross-engagement rows.
	for _, res := range []domain.CloudResource{
		{ID: "cr-1", EngagementID: testEngagementID, RunID: run.ID, Provider: "aws", Account: "123456789012", Region: "us-east-1", ResourceID: "i-1", ARN: "arn:aws:ec2:us-east-1:123456789012:instance/i-1", Kind: "ec2", Name: "box", TagsJSON: fmt.Sprintf(`{"note":"%s","token":"%s"}`, "tag "+fx.credSecret, fx.credSecret), Status: domain.CloudResourceStatusCreated, CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now},
		{ID: "cr-2", EngagementID: testEngagementID, RunID: run.ID, Provider: "gcp", Account: "proj", Region: "us-central1", ResourceID: "vm-2", Kind: "gce", Name: "box2", TagsJSON: `{}`, Status: domain.CloudResourceStatusDeleted, CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now},
		{ID: "cr-other", EngagementID: "eng-other", RunID: "run-other", Provider: "aws", Account: "other", Region: "us-west-1", ResourceID: "i-other", Kind: "ec2", Name: "other-box", TagsJSON: `{}`, Status: domain.CloudResourceStatusCreated, CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now},
	} {
		_, err := fx.st.UpsertCloudResource(fx.h.ctx, res)
		require.NoError(t, err)
	}
	cloudOut, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolCloudResourcesList, fmt.Sprintf(`{"engagement_id":%q,"provider":"aws","status":"created","limit":1}`, testEngagementID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, cloudOut.Status, cloudOut.Error)
	require.NotContains(t, cloudOut.Output, fx.credSecret)
	require.NotContains(t, cloudOut.Output, "cr-other")
	require.Contains(t, cloudOut.Output, `"trust":"untrusted"`)
	var cloudResp u3CloudResourcesListResponse
	require.NoError(t, json.Unmarshal([]byte(cloudOut.Output), &cloudResp))
	require.Equal(t, 1, cloudResp.Count)
	require.Equal(t, 1, cloudResp.Total)
	require.False(t, cloudResp.Truncated)

	// cleanup_attestation_get returns redacted cleanup/persistence/ATT&CK refs.
	cleanupRun, cleanupNode := newInternalRunNode(fx.h, agents.RoleExploit)
	require.NoError(t, fx.st.CreateCleanupAction(fx.h.ctx, domain.CleanupAction{
		ID: "clean-act-1", EngagementID: testEngagementID, RunID: cleanupRun.ID,
		Kind: domain.CleanupKindPersistence, TargetRef: "host:box",
		CommandJSON:     fmt.Sprintf(`{"argv":["cleanup"],"note":"%s"}`, "secret "+fx.credSecret),
		Status:          domain.CleanupStatusDone,
		AttestationJSON: fmt.Sprintf(`{"status":"done","note":"%s","technique_id":"T1059"}`, "attested "+fx.credSecret),
		CreatedAt:       *fx.h.now, UpdatedAt: *fx.h.now,
	}))
	require.NoError(t, fx.st.CreatePersistenceItem(fx.h.ctx, domain.PersistenceItem{
		ID: "persist-1", EngagementID: testEngagementID, RunID: cleanupRun.ID,
		TechniqueID: "T1547.001", Target: "host " + fx.credSecret,
		Description: "desc " + fx.credSecret, CleanupActionID: "clean-act-1",
		RollbackStatus: domain.RollbackStatusDone, DetectionGuidance: "guide " + fx.credSecret,
		InstalledAt: *fx.h.now, CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now,
	}))
	require.NoError(t, fx.st.CreateAttackStep(fx.h.ctx, domain.AttackStep{
		ID: "step-1", EngagementID: testEngagementID, RunID: cleanupRun.ID, NodeID: cleanupNode.ID,
		Tactic: "persistence", TechniqueID: "T1059", TechniqueName: "Command and Scripting Interpreter",
		Target: "host " + fx.credSecret, Outcome: "success",
		EvidenceRefJSON: `["ev-1","ev-2"]`, Timestamp: *fx.h.now,
	}))
	cleanupOut, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolCleanupAttestationGet, fmt.Sprintf(`{"engagement_id":%q,"run_id":%q}`, testEngagementID, cleanupRun.ID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, cleanupOut.Status, cleanupOut.Error)
	require.NotContains(t, cleanupOut.Output, fx.credSecret)
	require.Contains(t, cleanupOut.Output, `"trust":"untrusted"`)
	require.Contains(t, cleanupOut.Output, `"all_done":true`)
	require.Contains(t, cleanupOut.Output, `"T1547.001"`)
	require.Contains(t, cleanupOut.Output, `"T1059"`)
	require.Contains(t, cleanupOut.Output, `"ev-1"`)
	require.Contains(t, cleanupOut.Output, `"persistence"`)
	require.LessOrEqual(t, len(cleanupOut.Output), maxInternalToolOutputBytes)
	var cleanupResp u3CleanupAttestationResponse
	require.NoError(t, json.Unmarshal([]byte(cleanupOut.Output), &cleanupResp))
	require.Equal(t, 1, cleanupResp.Total)
	require.Equal(t, 1, cleanupResp.Done)
	require.Len(t, cleanupResp.Persistence, 1)
	require.Len(t, cleanupResp.AttackSteps, 1)
	require.ElementsMatch(t, []string{"T1059", "T1547.001"}, cleanupResp.AttackRefs)
	// Cross-engagement/missing run surfaces as a failed tool result.
	crossCleanup, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolCleanupAttestationGet, fmt.Sprintf(`{"engagement_id":%q,"run_id":%q}`, testEngagementID, "run-other")), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, crossCleanup.Status, crossCleanup.Error)
	require.Contains(t, crossCleanup.Error, "run")
}

// --- review follow-up regression tests ------------------------------------

func TestU3ActionToolsCrossSegmentRouteGateAndApproval(t *testing.T) {
	fx := newU3ActionToolFixture(t, `{"max_actions":100}`)
	pol, err := fx.st.GetEngagementPolicy(fx.h.ctx, testEngagementID)
	require.NoError(t, err)
	pol.L3GatewayEnabled = true
	require.NoError(t, fx.st.UpsertEngagementPolicy(fx.h.ctx, *pol))
	var pushed atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/admin/policy" {
			http.NotFound(w, r)
			return
		}
		var snap rtnet.PolicySnapshot
		if derr := json.NewDecoder(r.Body).Decode(&snap); derr != nil {
			http.Error(w, "bad snapshot", http.StatusBadRequest)
			return
		}
		v := pushed.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int64{"version": v})
	}))
	t.Cleanup(srv.Close)
	fx.services.Gateway = &gateway.Controller{
		Store: fx.st, Admin: rtnet.NewAdminClient(srv.URL, "tok", srv.Client()),
		Now: func() time.Time { return *fx.h.now },
	}
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	sess := fx.seedServiceSession(t, "chisel", "seg-1", run.ID, node.ID)

	routeArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"route","input":{"op":"add","from_segment_id":"seg-1","to_segment_id":"seg-2","cidr":"10.20.0.0/24","port":443,"protocol":"tcp"}}`, testEngagementID, sess.ID)
	approvalID, res := fx.requestAndApprove(t, run, node, ToolSessionAction, routeArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	var queued u3QueuedActionResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &queued))
	require.Equal(t, "queued", queued.Status)
	require.Equal(t, SessionOpRoute, queued.Op)
	fx.runQueuedSessionJob(t)
	actions, err := fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	var routeAction *domain.SessionAction
	for i := range actions {
		if actions[i].ID == queued.ActionID {
			routeAction = &actions[i]
		}
	}
	require.NotNil(t, routeAction)
	require.Equal(t, domain.SessionActionDone, routeAction.Status, routeAction.Error)
	require.GreaterOrEqual(t, pushed.Load(), int64(1))
	stored, err := fx.st.GetRTNetSegmentPolicy(fx.h.ctx, testEngagementID, "seg-2")
	require.NoError(t, err)
	require.Contains(t, stored.PolicyJSON, "10.20.0.0/24")
	consumed, err := fx.st.GetApproval(fx.h.ctx, approvalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	require.Equal(t, "session_action:"+queued.ActionID, consumed.ConsumedRef)

	// Route source must match the session segment; wrong source denied at gate.
	wrongSource := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"route","input":{"op":"add","from_segment_id":"seg-2","to_segment_id":"seg-2","cidr":"10.20.0.0/24","port":443,"protocol":"tcp"}}`, testEngagementID, sess.ID)
	wrongOut, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolSessionAction, wrongSource), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, wrongOut.Status, wrongOut.Error)
	require.Equal(t, "scope_denied", wrongOut.ErrorCode)
	require.Contains(t, wrongOut.Error, "does not match session segment")

	// Ordinary non-route multi-segment targets still fail closed.
	multiArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"service_action","action":"status","input":{"segment_id":"seg-2"}}`, testEngagementID, sess.ID)
	multiOut, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolSessionAction, multiArgs), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, multiOut.Status, multiOut.Error)
	require.Equal(t, "scope_denied", multiOut.ErrorCode)
	require.Contains(t, multiOut.Error, "multiple engagement segments")
}

func TestU3ActionToolsArtifactEngagementFailClosedAndServiceUploadRefOnly(t *testing.T) {
	fx := newU3ActionToolFixture(t, `{"max_actions":100}`)
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	sess := fx.seedServiceSession(t, "sliver", "seg-1", run.ID, node.ID)
	approvalsBefore, err := fx.st.ListApprovalsByRun(fx.h.ctx, run.ID)
	require.NoError(t, err)

	// Unowned artifact (empty RunID) must fail closed before approval request.
	unowned, err := fx.artifacts.Put(fx.h.ctx, "", "unowned", domain.ArtifactUntrusted, "text/plain", []byte("unowned content"))
	require.NoError(t, err)
	require.Empty(t, unowned.RunID)
	unownedArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"file_upload","path":"notes/unowned.txt","artifact_id":%q}`, testEngagementID, sess.ID, unowned.ID)
	out, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolSessionAction, unownedArgs), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, out.Status, out.Error)
	require.Contains(t, out.Error, "not bound to an engagement run")
	approvalsAfter, err := fx.st.ListApprovalsByRun(fx.h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, approvalsAfter, len(approvalsBefore), "unowned artifact must not create approval")
	actions, err := fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	require.Empty(t, actions)

	// Near-64KiB in-engagement artifact upload keeps only redacted content in
	// action rows and artifact refs (never raw bytes) in durable job payloads.
	const sentinel = "U3UploadNote123!"
	content := sentinel + strings.Repeat("Z", 60*1024)
	art, err := fx.artifacts.Put(fx.h.ctx, run.ID, "near64k", domain.ArtifactUntrusted, "text/plain", []byte(content))
	require.NoError(t, err)
	uploadArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"file_upload","path":"notes/large.txt","artifact_id":%q}`, testEngagementID, sess.ID, art.ID)
	_, res := fx.requestAndApprove(t, run, node, ToolSessionAction, uploadArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	require.NotContains(t, res.Output, sentinel)
	var queued u3QueuedActionResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &queued))
	require.Equal(t, art.ID, queued.ArtifactID)

	// Durable job payload before execution carries artifact ref/hash only.
	jobs, err := fx.st.ListActiveJobsByKind(fx.h.ctx, JobKindSessionOp)
	require.NoError(t, err)
	var uploadJob []byte
	for _, j := range jobs {
		if j.ID == queued.JobID {
			uploadJob = j.Payload
		}
	}
	require.NotEmpty(t, uploadJob)
	require.NotContains(t, string(uploadJob), sentinel)
	require.NotContains(t, string(uploadJob), content)
	require.Contains(t, string(uploadJob), art.ID)
	require.Contains(t, string(uploadJob), art.SHA256)

	fx.runQueuedSessionJob(t)
	uploads := fx.rt.snapshotUploads()
	require.NotEmpty(t, uploads)
	require.Contains(t, string(uploads[len(uploads)-1].Data), sentinel)
	require.Greater(t, len(uploads[len(uploads)-1].Data), 60*1024)

	actions, err = fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	var uploadAction *domain.SessionAction
	for i := range actions {
		if actions[i].ID == queued.ActionID {
			uploadAction = &actions[i]
		}
	}
	require.NotNil(t, uploadAction)
	require.Equal(t, domain.SessionActionDone, uploadAction.Status, uploadAction.Error)
	require.NotContains(t, uploadAction.InputJSON, sentinel)
	require.NotContains(t, uploadAction.InputJSON, content)
	require.Contains(t, uploadAction.InputJSON, "[REDACTED sha256=")

	// Durable jobs row and event chain must not retain raw upload bytes.
	var durablePayload string
	require.NoError(t, fx.st.DB().QueryRowContext(fx.h.ctx, `SELECT payload FROM jobs WHERE id=?`, queued.JobID).Scan(&durablePayload))
	require.NotContains(t, durablePayload, sentinel)
	require.Contains(t, durablePayload, art.ID)
	evs, err := fx.st.ListEventsFiltered(fx.h.ctx, store.EventFilter{RunID: run.ID, Limit: 1000})
	require.NoError(t, err)
	rawEvents, err := json.Marshal(evs)
	require.NoError(t, err)
	require.NotContains(t, string(rawEvents), sentinel)
	require.NoError(t, fx.st.VerifyEventChain(fx.h.ctx))
}

func u3DecodeApprovalProposal(t *testing.T, raw string) string {
	t.Helper()
	var encoded string
	if err := json.Unmarshal([]byte(raw), &encoded); err == nil {
		if decoded, derr := base64.StdEncoding.DecodeString(encoded); derr == nil {
			return string(decoded)
		}
	}
	return raw
}

func TestU3ActionToolsGenericFileUploadArtifactHashTamperAndNear64K(t *testing.T) {
	// Tamper after approval request but before approved execution fails at
	// prepare/approval validation; approval stays unconsumed and no action/job
	// or upload side effect occurs.
	fx := newU3ActionToolFixture(t, `{"max_actions":100}`)
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	sess := fx.seedGenericRunningSession(t, run.ID, node.ID)
	art, err := fx.artifacts.Put(fx.h.ctx, run.ID, "generic-upload", domain.ArtifactUntrusted, "text/plain", []byte("original-generic-content"))
	require.NoError(t, err)
	args := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"file_upload","path":"notes/generic.txt","artifact_id":%q}`, testEngagementID, sess.ID, art.ID)
	call := internalToolCall(ToolSessionAction, args)
	outcome, err := fx.eng.executeToolCall(fx.h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	apr, err := fx.st.GetApproval(fx.h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	proposal := u3DecodeApprovalProposal(t, apr.ProposedActionJSON)
	require.Contains(t, proposal, art.SHA256, "generic approval payload must bind artifact_sha256")
	_, err = fx.approvals.Decide(fx.h.ctx, outcome.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(art.Path, []byte("TAMPERED-CONTENT"), 0o600))
	tampered, err := fx.eng.executeApprovedToolCall(fx.h.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, tampered.Status, tampered.Output)
	require.Contains(t, strings.ToLower(tampered.Error), "hash")
	apr, err = fx.st.GetApproval(fx.h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero(), "tamper failure must not consume approval")
	actions, err := fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	require.Empty(t, actions, "tamper failure must not create action rows")
	jobs, err := fx.st.ListActiveJobsByKind(fx.h.ctx, JobKindSessionOp)
	require.NoError(t, err)
	require.Empty(t, jobs, "tamper failure must not queue a job")
	require.Empty(t, fx.rt.snapshotUploads())

	// Tamper after approval/queueing but before worker execution fails closed
	// before upload.
	fx2 := newU3ActionToolFixture(t, `{"max_actions":100}`)
	run2, node2 := newInternalRunNode(fx2.h, agents.RoleExploit)
	sess2 := fx2.seedGenericRunningSession(t, run2.ID, node2.ID)
	art2, err := fx2.artifacts.Put(fx2.h.ctx, run2.ID, "generic-upload-2", domain.ArtifactUntrusted, "text/plain", []byte("original-generic-content-2"))
	require.NoError(t, err)
	args2 := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"file_upload","path":"notes/generic2.txt","artifact_id":%q}`, testEngagementID, sess2.ID, art2.ID)
	_, res := fx2.requestAndApprove(t, run2, node2, ToolSessionAction, args2)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	var queued u3QueuedActionResult
	require.NoError(t, json.Unmarshal([]byte(res.Output), &queued))
	require.Equal(t, SessionOpFileUpload, queued.Op)
	require.NoError(t, os.WriteFile(art2.Path, []byte("TAMPERED-CONTENT"), 0o600))
	job, err := fx2.h.q.Claim(fx2.h.ctx, "test-worker", time.Minute)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, queued.JobID, job.ID)
	require.Equal(t, JobKindSessionOp, job.Kind)
	err = fx2.eng.HandleJob(fx2.h.ctx, *job)
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "hash")
	require.NoError(t, fx2.h.q.Fail(fx2.h.ctx, job.ID, job.LeaseOwner, "tampered artifact"))
	require.Empty(t, fx2.rt.snapshotUploads(), "tampered artifact bytes must not be uploaded")
	actions2, err := fx2.st.ListSessionActionsBySession(fx2.h.ctx, sess2.ID)
	require.NoError(t, err)
	require.Len(t, actions2, 1)
	require.Equal(t, domain.SessionActionFailed, actions2[0].Status)
	require.Contains(t, strings.ToLower(actions2[0].Error), "hash")

	// Valid near-64KiB generic artifact upload works, binds artifact_sha256 in
	// the approval/action payload, and never persists raw bytes or sentinel in
	// durable jobs/actions/approvals/events.
	fx3 := newU3ActionToolFixture(t, `{"max_actions":100}`)
	run3, node3 := newInternalRunNode(fx3.h, agents.RoleExploit)
	sess3 := fx3.seedGenericRunningSession(t, run3.ID, node3.ID)
	const sentinel = "GenericUploadNote123!"
	content := sentinel + strings.Repeat("Z", 60*1024)
	art3, err := fx3.artifacts.Put(fx3.h.ctx, run3.ID, "generic-near64k", domain.ArtifactUntrusted, "text/plain", []byte(content))
	require.NoError(t, err)
	args3 := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"file_upload","path":"notes/generic-large.txt","artifact_id":%q}`, testEngagementID, sess3.ID, art3.ID)
	approvalID3, res3 := fx3.requestAndApprove(t, run3, node3, ToolSessionAction, args3)
	require.Equal(t, agents.ToolStatusDone, res3.Status, res3.Error)
	require.NotContains(t, res3.Output, sentinel)
	require.NoError(t, json.Unmarshal([]byte(res3.Output), &queued))
	require.Equal(t, SessionOpFileUpload, queued.Op)
	apr3, err := fx3.st.GetApproval(fx3.h.ctx, approvalID3)
	require.NoError(t, err)
	proposal3 := u3DecodeApprovalProposal(t, apr3.ProposedActionJSON)
	require.Contains(t, proposal3, art3.SHA256)
	require.NotContains(t, proposal3, sentinel)
	actions3, err := fx3.st.ListSessionActionsBySession(fx3.h.ctx, sess3.ID)
	require.NoError(t, err)
	require.Len(t, actions3, 1)
	require.Contains(t, actions3[0].InputJSON, art3.ID)
	require.Contains(t, actions3[0].InputJSON, art3.SHA256)
	require.NotContains(t, actions3[0].InputJSON, sentinel)

	jobs3, err := fx3.st.ListActiveJobsByKind(fx3.h.ctx, JobKindSessionOp)
	require.NoError(t, err)
	var uploadJob []byte
	for _, j := range jobs3 {
		if j.ID == queued.JobID {
			uploadJob = j.Payload
		}
	}
	require.NotEmpty(t, uploadJob)
	require.Contains(t, string(uploadJob), queued.ActionID)
	require.NotContains(t, string(uploadJob), sentinel)
	require.NotContains(t, string(uploadJob), content)
	require.NotContains(t, string(uploadJob), art3.SHA256+":raw")

	fx3.runQueuedSessionJob(t)
	uploads := fx3.rt.snapshotUploads()
	require.Len(t, uploads, 1)
	require.Equal(t, "generic-large.txt", uploads[0].Filename)
	require.Contains(t, string(uploads[0].Data), sentinel)
	require.Greater(t, len(uploads[0].Data), 60*1024)
	actions3, err = fx3.st.ListSessionActionsBySession(fx3.h.ctx, sess3.ID)
	require.NoError(t, err)
	require.Equal(t, domain.SessionActionDone, actions3[0].Status, actions3[0].Error)
	require.Contains(t, actions3[0].InputJSON, art3.ID)
	require.Contains(t, actions3[0].InputJSON, art3.SHA256)
	require.NotContains(t, actions3[0].InputJSON, sentinel)

	var durablePayload string
	require.NoError(t, fx3.st.DB().QueryRowContext(fx3.h.ctx, `SELECT payload FROM jobs WHERE id=?`, queued.JobID).Scan(&durablePayload))
	require.Contains(t, durablePayload, queued.ActionID)
	require.NotContains(t, durablePayload, sentinel)
	require.NotContains(t, durablePayload, content)
	evs, err := fx3.st.ListEventsFiltered(fx3.h.ctx, store.EventFilter{RunID: run3.ID, Limit: 1000})
	require.NoError(t, err)
	rawEvents, err := json.Marshal(evs)
	require.NoError(t, err)
	require.NotContains(t, string(rawEvents), sentinel)
	require.NoError(t, fx3.st.VerifyEventChain(fx3.h.ctx))
}

func TestU3ActionToolsDirectConsumeFailureLeavesNoQueuedJobOrCapBypass(t *testing.T) {
	fx := newU3ActionToolFixture(t, `{"max_actions":10,"max_sessions":10}`)
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	sess := fx.seedServiceSession(t, "sliver", "seg-1", run.ID, node.ID)
	execArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"exec","input":{"cmd":["version"]}}`, testEngagementID, sess.ID)
	call := internalToolCall(ToolSessionAction, execArgs)
	outcome, err := fx.eng.executeToolCall(fx.h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	_, err = fx.approvals.Decide(fx.h.ctx, outcome.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	capBefore, err := fx.st.GetCapCounter(fx.h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
	require.NoError(t, err)

	// Break the approval service store so consume fails after grant validation.
	fx.eng.Approvals = &approval.Service{}
	spec, ok := LookupInternalTool(ToolSessionAction)
	require.True(t, ok)
	canonical, err := spec.Validate(json.RawMessage(execArgs))
	require.NoError(t, err)
	grant := &ApprovalGrant{
		ApprovalID: outcome.ApprovalID, ApprovalHash: outcome.ApprovalHash,
		Kind: string(domain.ApprovalKindServiceAction), RunID: run.ID, NodeID: node.ID,
	}
	_, err = spec.Execute(withInternalToolExecutors(fx.h.ctx, fx.eng), InternalToolRequest{
		EngagementID: testEngagementID, RunID: run.ID, NodeID: node.ID,
		Role: agents.RoleExploit, ToolName: ToolSessionAction,
		CanonicalArgs: string(canonical), ApprovalID: outcome.ApprovalID, ApprovalGrant: grant,
	})
	require.Error(t, err)
	require.Contains(t, strings.ToLower(err.Error()), "approval")

	jobs, err := fx.st.ListActiveJobsByKind(fx.h.ctx, JobKindSessionOp)
	require.NoError(t, err)
	require.Empty(t, jobs, "consume failure must not leave an executable queued job")
	apr, err := fx.st.GetApproval(fx.h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalApproved, apr.Status)
	require.True(t, apr.ConsumedAt.IsZero())
	require.Empty(t, apr.ConsumedRef)
	capAfter, err := fx.st.GetCapCounter(fx.h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, capBefore, capAfter, "local action cap reservation must roll back on consume failure")
	actions, err := fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, domain.SessionActionFailed, actions[0].Status)
	require.Empty(t, fx.rt.snapshotExecs())
}

func TestU3ActionToolsServiceActionCapSingleChargeAndRejectBeforeApproval(t *testing.T) {
	// max_actions=2: approval request + approved resume each charge one action;
	// services.Manager.Action must not charge a third time.
	fx := newU3ActionToolFixture(t, `{"max_actions":2,"max_sessions":10}`)
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	sess := fx.seedServiceSession(t, "sliver", "seg-1", run.ID, node.ID)
	fx.rt.execFn = func(_ runtime.WorkloadRef, _ []string, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		return runtime.ExecResult{ExitCode: 0, Stdout: []byte("ok\n")}, nil
	}
	execArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"exec","input":{"cmd":["version"]}}`, testEngagementID, sess.ID)
	approvalID, res := fx.requestAndApprove(t, run, node, ToolSessionAction, execArgs)
	require.Equal(t, agents.ToolStatusDone, res.Status, res.Error)
	count, err := fx.st.GetCapCounter(fx.h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 2, count, "request + resume must charge actions exactly twice")
	consumed, err := fx.st.GetApproval(fx.h.ctx, approvalID)
	require.NoError(t, err)
	require.False(t, consumed.ConsumedAt.IsZero())
	fx.runQueuedSessionJob(t)
	require.Len(t, fx.rt.snapshotExecs(), 1)
	count, err = fx.st.GetCapCounter(fx.h.ctx, testEngagementID, run.ID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 2, count, "Manager.Action must not charge actions a third time")
	actions, err := fx.st.ListSessionActionsBySession(fx.h.ctx, sess.ID)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, domain.SessionActionDone, actions[0].Status, actions[0].Error)

	// Exhausted cap at direct tool execution boundary rejects before approval
	// consumption, action row, queue job or runtime side effect.
	fx2 := newU3ActionToolFixture(t, `{"max_actions":3,"max_sessions":10}`)
	run2, node2 := newInternalRunNode(fx2.h, agents.RoleExploit)
	sess2 := fx2.seedServiceSession(t, "sliver", "seg-1", run2.ID, node2.ID)
	execArgs2 := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q,"op":"exec","input":{"cmd":["version"]}}`, testEngagementID, sess2.ID)
	call := internalToolCall(ToolSessionAction, execArgs2)
	outcome, err := fx2.eng.executeToolCall(fx2.h.ctx, run2, node2, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	_, err = fx2.approvals.Decide(fx2.h.ctx, outcome.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	count2, err := fx2.st.GetCapCounter(fx2.h.ctx, testEngagementID, run2.ID, domain.CapMetricActions)
	require.NoError(t, err)
	require.Equal(t, 1, count2)
	require.NoError(t, fx2.caps.IncrementAndCheck(fx2.h.ctx, testEngagementID, run2.ID, domain.CapMetricActions, 2))
	spec, ok := LookupInternalTool(ToolSessionAction)
	require.True(t, ok)
	canonical, err := spec.Validate(json.RawMessage(execArgs2))
	require.NoError(t, err)
	grant := &ApprovalGrant{
		ApprovalID: outcome.ApprovalID, ApprovalHash: outcome.ApprovalHash,
		Kind: string(domain.ApprovalKindServiceAction), RunID: run2.ID, NodeID: node2.ID,
	}
	_, err = spec.Execute(withInternalToolExecutors(fx2.h.ctx, fx2.eng), InternalToolRequest{
		EngagementID: testEngagementID, RunID: run2.ID, NodeID: node2.ID,
		Role: agents.RoleExploit, ToolName: ToolSessionAction, CanonicalArgs: string(canonical),
		ApprovalGrant: grant,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "cap")
	apr, err := fx2.st.GetApproval(fx2.h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero(), "cap failure must not consume approval")
	require.Empty(t, apr.ConsumedRef)
	actions2, err := fx2.st.ListSessionActionsBySession(fx2.h.ctx, sess2.ID)
	require.NoError(t, err)
	require.Empty(t, actions2, "cap failure must not create an action row")
	jobs2, err := fx2.st.ListActiveJobsByKind(fx2.h.ctx, JobKindSessionOp)
	require.NoError(t, err)
	require.Empty(t, jobs2, "cap failure must not queue a job")
	require.Empty(t, fx2.rt.snapshotExecs())
	// Worker boundary also rejects past cap before approval consumption.
	_, pausedErr := fx2.eng.executeApprovedToolCall(fx2.h.ctx, run2, node2, call, outcome.ApprovalID)
	require.ErrorIs(t, pausedErr, errPaused)
	apr, err = fx2.st.GetApproval(fx2.h.ctx, outcome.ApprovalID)
	require.NoError(t, err)
	require.True(t, apr.ConsumedAt.IsZero())
	require.Empty(t, fx2.rt.snapshotExecs())
}

func TestU3ActionToolsSessionCreateEnqueueFailureReleasesCapsAndCleanup(t *testing.T) {
	fx := newU3ActionToolFixture(t, `{"max_sessions":2,"max_actions":100}`)
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	args := `{"engagement_id":"` + testEngagementID + `","service_profile":"sliver","segment_id":"seg-1"}`
	call := internalToolCall(ToolSessionCreate, args)
	outcome, err := fx.eng.executeToolCall(fx.h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusNeedsApproval, outcome.Status, outcome.Error)
	_, err = fx.approvals.Decide(fx.h.ctx, outcome.ApprovalID, domain.ApprovalApproved, "ok")
	require.NoError(t, err)
	// Force session_op enqueue failure after Manager.Create created the row.
	fx.eng.Queue = u3FailEnqueueQueue{Queue: fx.eng.Queue, err: errors.New("queue down")}
	res, err := fx.eng.executeApprovedToolCall(fx.h.ctx, run, node, call, outcome.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusFailed, res.Status, res.Error)
	require.Contains(t, res.Error, "enqueue session start")
	count, err := fx.st.GetCapCounter(fx.h.ctx, testEngagementID, run.ID, domain.CapMetricSessions)
	require.NoError(t, err)
	require.Equal(t, 0, count, "enqueue failure must release sessions cap")
	sessions, err := fx.st.ListSessionsByEngagement(fx.h.ctx, testEngagementID)
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	require.Equal(t, domain.SessionStatusFailed, sessions[0].Status)
	cleanups, err := fx.st.ListCleanupActionsByRun(fx.h.ctx, run.ID)
	require.NoError(t, err)
	require.Len(t, cleanups, 1)
	require.Equal(t, domain.CleanupStatusSkipped, cleanups[0].Status)
	require.Empty(t, fx.rt.snapshotCreates())
}

func TestU3ActionToolsLoopGuardAndProfileAvailabilityPolicyDeny(t *testing.T) {
	fx := newU3ActionToolFixture(t, `{"max_actions":100}`)
	run, node := newInternalRunNode(fx.h, agents.RoleRecon)
	sess := fx.seedGenericRunningSession(t, run.ID, node.ID)
	getArgs := fmt.Sprintf(`{"engagement_id":%q,"session_id":%q}`, testEngagementID, sess.ID)
	call := internalToolCall(ToolSessionGet, getArgs)
	for i := 0; i < 2; i++ {
		out, err := fx.eng.executeToolCall(fx.h.ctx, run, node, call, "nonce", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	}
	dup, err := fx.eng.executeToolCall(fx.h.ctx, run, node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDenied, dup.Status)
	require.Equal(t, "duplicate_tool_call", dup.ErrorCode)
	require.Contains(t, dup.Error, "duplicate tool call")

	// service_profiles_list availability uses the full policy evaluation path:
	// a campaign deny rule makes the profile unavailable with the deny reason.
	pol, err := fx.st.GetEngagementPolicy(fx.h.ctx, testEngagementID)
	require.NoError(t, err)
	pol.CampaignRulesJSON = `[{"id":"deny-sliver","tool":"sliver","decision":"deny"}]`
	require.NoError(t, fx.st.UpsertEngagementPolicy(fx.h.ctx, *pol))
	exploitRun, exploitNode := newInternalRunNode(fx.h, agents.RoleExploit)
	profOut, err := fx.eng.executeToolCall(fx.h.ctx, exploitRun, exploitNode, internalToolCall(ToolServiceProfilesList, `{"engagement_id":"`+testEngagementID+`"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, profOut.Status, profOut.Error)
	var resp u3ServiceProfilesResponse
	require.NoError(t, json.Unmarshal([]byte(profOut.Output), &resp))
	found := false
	for _, p := range resp.Profiles {
		if p.Name == "sliver" {
			found = true
			require.False(t, p.Available)
			require.Contains(t, p.UnavailableReason, "denied by campaign rule")
		}
	}
	require.True(t, found)
}

func TestU3ActionToolsCleanupOwnershipChecks(t *testing.T) {
	fx := newU3ActionToolFixture(t, "{}")
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	// Resource with a cleanup action from another engagement and same-engagement
	// resource with a matching cleanup action.
	require.NoError(t, fx.st.CreateCleanupAction(fx.h.ctx, domain.CleanupAction{
		ID: "clean-other-eng", EngagementID: "eng-other", RunID: run.ID,
		Kind: domain.CleanupKindCloudResource, TargetRef: "cloud:aws:other",
		CommandJSON: "{}", Status: domain.CleanupStatusDone, AttestationJSON: `{"note":"foreign"}`,
		CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now,
	}))
	require.NoError(t, fx.st.CreateCleanupAction(fx.h.ctx, domain.CleanupAction{
		ID: "clean-good", EngagementID: testEngagementID, RunID: run.ID,
		Kind: domain.CleanupKindCloudResource, TargetRef: "cloud:aws:good",
		CommandJSON: "{}", Status: domain.CleanupStatusDone, AttestationJSON: `{"note":"good"}`,
		CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now,
	}))
	for _, res := range []domain.CloudResource{
		{ID: "cr-foreign-clean", EngagementID: testEngagementID, RunID: run.ID, Provider: "aws", Account: "123", Region: "us-east-1", ResourceID: "i-foreign", Kind: "ec2", Name: "foreign", TagsJSON: `{}`, Status: domain.CloudResourceStatusCreated, CleanupActionID: "clean-other-eng", CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now},
		{ID: "cr-good-clean", EngagementID: testEngagementID, RunID: run.ID, Provider: "aws", Account: "123", Region: "us-east-1", ResourceID: "i-good", Kind: "ec2", Name: "good", TagsJSON: `{}`, Status: domain.CloudResourceStatusCreated, CleanupActionID: "clean-good", CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now},
	} {
		_, err := fx.st.UpsertCloudResource(fx.h.ctx, res)
		require.NoError(t, err)
	}
	cloudOut, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolCloudResourcesList, fmt.Sprintf(`{"engagement_id":%q,"provider":"aws"}`, testEngagementID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, cloudOut.Status, cloudOut.Error)
	var cloudResp u3CloudResourcesListResponse
	require.NoError(t, json.Unmarshal([]byte(cloudOut.Output), &cloudResp))
	byID := map[string]u3CloudResourceView{}
	for _, v := range cloudResp.Resources {
		byID[v.ID] = v
	}
	foreign := byID["cr-foreign-clean"]
	require.Empty(t, foreign.CleanupActionID)
	require.Empty(t, foreign.CleanupActionStatus)
	good := byID["cr-good-clean"]
	require.Equal(t, "clean-good", good.CleanupActionID)
	require.Equal(t, string(domain.CleanupStatusDone), good.CleanupActionStatus)

	// cleanup_attestation_get ignores persistence cleanup refs that do not
	// belong to the requested run/engagement.
	cleanupRun, _ := newInternalRunNode(fx.h, agents.RoleExploit)
	require.NoError(t, fx.st.CreateCleanupAction(fx.h.ctx, domain.CleanupAction{
		ID: "clean-foreign-run", EngagementID: testEngagementID, RunID: "run-other",
		Kind: domain.CleanupKindPersistence, TargetRef: "host:box",
		CommandJSON: "{}", Status: domain.CleanupStatusDone, AttestationJSON: `{"note":"foreign-run"}`,
		CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now,
	}))
	require.NoError(t, fx.st.CreatePersistenceItem(fx.h.ctx, domain.PersistenceItem{
		ID: "persist-foreign-clean", EngagementID: testEngagementID, RunID: cleanupRun.ID,
		TechniqueID: "T1547.001", Target: "host:box", Description: "desc",
		CleanupActionID: "clean-foreign-run", RollbackStatus: domain.RollbackStatusPending,
		DetectionGuidance: "guide", InstalledAt: *fx.h.now, CreatedAt: *fx.h.now, UpdatedAt: *fx.h.now,
	}))
	cleanupOut, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolCleanupAttestationGet, fmt.Sprintf(`{"engagement_id":%q,"run_id":%q}`, testEngagementID, cleanupRun.ID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, cleanupOut.Status, cleanupOut.Error)
	var cleanupResp u3CleanupAttestationResponse
	require.NoError(t, json.Unmarshal([]byte(cleanupOut.Output), &cleanupResp))
	require.Len(t, cleanupResp.Persistence, 1)
	require.Empty(t, cleanupResp.Persistence[0].CleanupActionID)
	require.Empty(t, cleanupResp.Persistence[0].CleanupActionStatus)
	require.Empty(t, cleanupResp.Persistence[0].CleanupAttestation)
}

type u3FailEnqueueQueue struct {
	queue.Queue
	err error
}

func (q u3FailEnqueueQueue) Enqueue(context.Context, string, []byte, time.Time) (string, error) {
	return "", q.err
}

func TestU3ActionToolsCloudResourcesListRealCloudBroker(t *testing.T) {
	h, _, clock := u3PrepareHarness(t)
	env := u3AttachCloud(t, h, clock)
	run, node := newInternalRunNode(h.harness, agents.RoleExploit)
	fres := env.runStratusWrite(t, run.ID, node.ID)
	require.NotEmpty(t, fres.Resources)
	resourceID := ""
	for _, r := range fres.Resources {
		if r.Status == domain.CloudResourceStatusCreated {
			resourceID = r.ID
			break
		}
	}
	require.NotEmpty(t, resourceID)
	out, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(ToolCloudResourcesList, fmt.Sprintf(`{"engagement_id":%q,"provider":"aws","status":"created"}`, testEngagementID)), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, out.Status, out.Error)
	require.NotContains(t, out.Output, u3E2ECloudSecretKey)
	var resp u3CloudResourcesListResponse
	require.NoError(t, json.Unmarshal([]byte(out.Output), &resp))
	found := false
	for _, v := range resp.Resources {
		if v.ID == resourceID {
			found = true
			require.Equal(t, "123456789012", v.Account)
			require.Equal(t, "aws", v.Provider)
		}
	}
	require.True(t, found, "real cloudbroker Stratus resource must be listed")
}

type u3ProbeTools struct {
	*fakeTools
	err error
}

func (p *u3ProbeTools) ProbeImage(context.Context, string) error { return p.err }

func TestU3ActionToolsMatrixAndToolCatalogCoexist(t *testing.T) {
	fx := newU3ActionToolFixture(t, "{}")
	eng, err := fx.st.GetEngagement(fx.h.ctx, testEngagementID)
	require.NoError(t, err)
	pol, err := fx.st.GetEngagementPolicy(fx.h.ctx, testEngagementID)
	require.NoError(t, err)
	entries, err := BuildToolMatrix(fx.st, eng, *pol, "", *fx.h.now, nil)
	require.NoError(t, err)
	for _, name := range []string{ToolServiceProfilesList, ToolSessionCreate, ToolSessionAction, ToolSessionGet, ToolSessionActionsList, ToolCloudResourcesList, ToolCleanupAttestationGet} {
		var matches []ToolMatrixEntry
		for _, entry := range entries {
			if entry.Name == name {
				matches = append(matches, entry)
			}
		}
		require.Len(t, matches, 1, "%s must appear exactly once in ToolMatrix", name)
		require.Equal(t, string(ToolSourceU3), matches[0].Source)
		require.False(t, matches[0].OperatorOnly)
		require.NotEmpty(t, matches[0].Roles)
		require.True(t, json.Valid(matches[0].InputSchema))
	}
	// U3 enters the shared worker catalog with strict schemas and role filtering.
	run, node := newInternalRunNode(fx.h, agents.RoleExploit)
	catOut, err := fx.eng.executeToolCall(fx.h.ctx, run, node, internalToolCall(ToolListAvailableTools, `{"engagement_id":"`+testEngagementID+`"}`), "nonce", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, catOut.Status, catOut.Error)
	require.Contains(t, catOut.Output, `"name":"session_create"`)
	require.Contains(t, catOut.Output, `"name":"session_action"`)
	require.Contains(t, catOut.Output, `"name":"service_profiles_list"`)
}
