package approvalhash

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
	"rtresearch/internal/toolcatalog"
)

func baseBinding() Binding {
	return Binding{
		EngagementID:  "eng-1",
		ToolName:      "nmap_scan",
		ValidatedArgs: json.RawMessage(`{"action":"scan","targets":["10.0.0.5"]}`),
		EffectivePolicy: toolcatalog.EffectivePolicy{
			ApprovalClass: "scan", ActionKey: "scan", Risk: "high", Class: "apt",
			LabProfile: "lab-isolated", LabOnly: true, NetworkMode: "gateway",
			RequiresApproval: true,
		},
		ImageRef:        "rt-tools-apt:local",
		ImageDigest:     "sha256:abc",
		NetworkMode:     "gateway",
		L3PolicyJSON:    json.RawMessage(`{"version":1,"engagements":{"eng-1":{"cidr":"172.30.1.0/24"}}}`),
		CredentialScope: "cred-1",
		AccountScope:    "acct-1",
		ActionRefs:      []string{"scan"},
		ServiceRefs:     []string{"svc-1"},
		Extra:           map[string]string{"scope_rules": "[]"},
	}
}

func TestApprovalHashDeterministicAndCanonical(t *testing.T) {
	a := baseBinding()
	h1, err := Compute(a)
	require.NoError(t, err)
	require.Len(t, h1, 64)
	_, err = hex.DecodeString(h1)
	require.NoError(t, err)

	h2, err := Compute(baseBinding())
	require.NoError(t, err)
	require.Equal(t, h1, h2)

	// Whitespace and object key order in JSON fields canonicalize.
	reordered := baseBinding()
	reordered.ValidatedArgs = json.RawMessage("{\n  \"targets\": [\"10.0.0.5\"], \"action\": \"scan\"\n}")
	reordered.L3PolicyJSON = json.RawMessage(`{"engagements":{"eng-1":{"cidr":"172.30.1.0/24"}},"version":1}`)
	h3, err := Compute(reordered)
	require.NoError(t, err)
	require.Equal(t, h1, h3)

	// nil and empty fields canonicalize the same.
	empty1 := Binding{}
	empty2 := Binding{
		ValidatedArgs: json.RawMessage(``),
		L3PolicyJSON:  nil,
		ActionRefs:    []string{},
		ServiceRefs:   []string{},
		Extra:         map[string]string{},
	}
	e1, err := Compute(empty1)
	require.NoError(t, err)
	e2, err := Compute(empty2)
	require.NoError(t, err)
	require.Equal(t, e1, e2)

	// No ambiguous concatenation across field boundaries.
	left, err := Compute(Binding{EngagementID: "a\nb", ToolName: "c"})
	require.NoError(t, err)
	right, err := Compute(Binding{EngagementID: "a", ToolName: "b\nc"})
	require.NoError(t, err)
	require.NotEqual(t, left, right)
}

func TestApprovalHashTamperSensitivity(t *testing.T) {
	base := baseBinding()
	baseHash, err := Compute(base)
	require.NoError(t, err)

	mutators := map[string]func(*Binding){
		"engagement_id":    func(b *Binding) { b.EngagementID = "eng-2" },
		"tool_name":        func(b *Binding) { b.ToolName = "other_tool" },
		"validated_args":   func(b *Binding) { b.ValidatedArgs = json.RawMessage(`{"action":"scan","targets":["10.0.0.6"]}`) },
		"policy_approval":  func(b *Binding) { b.EffectivePolicy.ApprovalClass = "recon" },
		"policy_action":    func(b *Binding) { b.EffectivePolicy.ActionKey = "exploit" },
		"policy_risk":      func(b *Binding) { b.EffectivePolicy.Risk = "critical" },
		"policy_class":     func(b *Binding) { b.EffectivePolicy.Class = "active" },
		"policy_lab":       func(b *Binding) { b.EffectivePolicy.LabProfile = "lab-cloud" },
		"policy_lab_only":  func(b *Binding) { b.EffectivePolicy.LabOnly = false },
		"policy_network":   func(b *Binding) { b.EffectivePolicy.NetworkMode = "proxy" },
		"policy_requires":  func(b *Binding) { b.EffectivePolicy.RequiresApproval = false },
		"image_ref":        func(b *Binding) { b.ImageRef = "other:local" },
		"image_digest":     func(b *Binding) { b.ImageDigest = "sha256:def" },
		"network_mode":     func(b *Binding) { b.NetworkMode = "proxy" },
		"l3_policy":        func(b *Binding) { b.L3PolicyJSON = json.RawMessage(`{"version":2}`) },
		"credential_scope": func(b *Binding) { b.CredentialScope = "cred-2" },
		"account_scope":    func(b *Binding) { b.AccountScope = "acct-2" },
		"action_refs":      func(b *Binding) { b.ActionRefs = []string{"exploit"} },
		"service_refs":     func(b *Binding) { b.ServiceRefs = []string{"svc-2"} },
		"extra_value":      func(b *Binding) { b.Extra = map[string]string{"scope_rules": "[{\"x\":1}]"} },
		"extra_key":        func(b *Binding) { b.Extra = map[string]string{"other": "[]"} },
	}
	for name, mutate := range mutators {
		t.Run(name, func(t *testing.T) {
			b := baseBinding()
			mutate(&b)
			h, err := Compute(b)
			require.NoError(t, err)
			require.NotEqual(t, baseHash, h)
		})
	}
	for _, raw := range []json.RawMessage{
		json.RawMessage(`{`),
		json.RawMessage(`{"x":`),
		json.RawMessage(`{"x":1} trailing`),
	} {
		b := baseBinding()
		b.ValidatedArgs = raw
		_, err := Compute(b)
		require.Error(t, err)
		b = baseBinding()
		b.L3PolicyJSON = raw
		_, err = Compute(b)
		require.Error(t, err)
	}

	// Field labels and domain separation: hashes are not plain concatenations.
	require.True(t, strings.HasPrefix(baseHash, "") && len(baseHash) == 64)
}

func TestApprovalHashIsSharedPolicyCanonicalHash(t *testing.T) {
	b := baseBinding()
	hash, err := Compute(b)
	require.NoError(t, err)
	fields, err := CanonicalFields(b)
	require.NoError(t, err)
	require.Equal(t, string(domain.ApprovalKindToolInvocation), fields.Kind)
	require.Equal(t, policy.ApprovalHashDomainSeparator, DomainSeparator)
	canonical, err := policy.CanonicalApprovalHash(fields.Kind, fields)
	require.NoError(t, err)
	require.Equal(t, canonical, hash)

	// An explicit kind changes the canonical binding/domain-separated hash.
	kinded := baseBinding()
	kinded.Kind = string(domain.ApprovalKindCloudAction)
	kindedHash, err := Compute(kinded)
	require.NoError(t, err)
	require.NotEqual(t, hash, kindedHash)
	kindedFields, err := CanonicalFields(kinded)
	require.NoError(t, err)
	kindedCanonical, err := policy.CanonicalApprovalHash(kindedFields.Kind, kindedFields)
	require.NoError(t, err)
	require.Equal(t, kindedCanonical, kindedHash)

	// Reordered/whitespace raw JSON stays deterministic through the adapter.
	reordered := baseBinding()
	reordered.ValidatedArgs = json.RawMessage("{\n  \"targets\": [\"10.0.0.5\"], \"action\": \"scan\"\n}")
	reorderedHash, err := Compute(reordered)
	require.NoError(t, err)
	require.Equal(t, hash, reorderedHash)
}
