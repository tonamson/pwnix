package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Typed action payloads shared by the proposal tools and the API executor.
// payload_json is always the canonical marshaling of one of these structs; the
// executor decodes strictly (unknown fields rejected) and never trusts model
// text or proposal-time facts.

type AssistantEngagementCreatePayload struct {
	Name             string            `json:"name"`
	Client           string            `json:"client,omitempty"`
	ContractRef      string            `json:"contract_ref,omitempty"`
	AuthorizedBy     string            `json:"authorized_by,omitempty"`
	ValidFrom        string            `json:"valid_from,omitempty"`
	ValidTo          string            `json:"valid_to,omitempty"`
	Notes            string            `json:"notes,omitempty"`
	Profile          EngagementProfile `json:"profile,omitempty"`
	Environment      Environment       `json:"environment,omitempty"`
	TraceCaptureMode TraceCaptureMode  `json:"trace_capture_mode,omitempty"`
	TestType         TestType          `json:"test_type,omitempty"`
	SourceRef        string            `json:"source_ref,omitempty"`
}

type AssistantEngagementUpdatePayload struct {
	EngagementID     string             `json:"engagement_id"`
	Name             *string            `json:"name,omitempty"`
	Client           *string            `json:"client,omitempty"`
	ContractRef      *string            `json:"contract_ref,omitempty"`
	AuthorizedBy     *string            `json:"authorized_by,omitempty"`
	ValidFrom        *string            `json:"valid_from,omitempty"`
	ValidTo          *string            `json:"valid_to,omitempty"`
	Notes            *string            `json:"notes,omitempty"`
	Profile          *EngagementProfile `json:"profile,omitempty"`
	Environment      *Environment       `json:"environment,omitempty"`
	TraceCaptureMode *TraceCaptureMode  `json:"trace_capture_mode,omitempty"`
}

type AssistantEngagementStatusPayload struct {
	EngagementID string `json:"engagement_id"`
}

type AssistantScopeAddPayload struct {
	EngagementID string `json:"engagement_id"`
	Type         string `json:"type"`
	Value        string `json:"value"`
	Ports        string `json:"ports,omitempty"`
	Note         string `json:"note,omitempty"`
}

type AssistantScopeDeletePayload struct {
	EngagementID string `json:"engagement_id"`
	RuleID       string `json:"rule_id"`
}

// AssistantPolicyUpdatePayload mirrors policyRequest with pointers so omitted
// fields preserve the stored policy. Every supplied field must also appear in
// the action summary.
type AssistantPolicyUpdatePayload struct {
	EngagementID              string        `json:"engagement_id"`
	ApprovalMode              *ApprovalMode `json:"approval_mode,omitempty"`
	PassiveSourcesEnabled     *[]string     `json:"passive_sources_enabled,omitempty"`
	AllowedPacksTools         *[]string     `json:"allowed_packs_tools,omitempty"`
	MaxRatePerMin             *int          `json:"max_rate_per_min,omitempty"`
	AutoWebResearch           *bool         `json:"auto_web_research,omitempty"`
	AutoApproveLowRisk        *bool         `json:"auto_approve_low_risk,omitempty"`
	AutoApproveHTTPFetch      *bool         `json:"auto_approve_http_fetch,omitempty"`
	CVEWatchEnabled           *bool         `json:"cve_watch_enabled,omitempty"`
	DefaultBudgetTokens       *int          `json:"default_budget_tokens,omitempty"`
	L3GatewayEnabled          *bool         `json:"l3_gateway_enabled,omitempty"`
	L3MaxPacketsPerSecond     *int          `json:"l3_max_packets_per_second,omitempty"`
	L3MaxPacketBurst          *int          `json:"l3_max_packet_burst,omitempty"`
	L3MaxConnectionsPerMinute *int          `json:"l3_max_connections_per_minute,omitempty"`
	L3MaxConnectionBurst      *int          `json:"l3_max_connection_burst,omitempty"`
	L3MaxConcurrent           *int          `json:"l3_max_concurrent,omitempty"`
	L3DNSQueriesPerMinute     *int          `json:"l3_dns_queries_per_minute,omitempty"`
	L3DNSBurst                *int          `json:"l3_dns_burst,omitempty"`
	CloudEnabled              *bool         `json:"cloud_enabled,omitempty"`
	Phase3Enabled             *bool         `json:"phase3_enabled,omitempty"`
	LabProfiles               *[]string     `json:"lab_profiles,omitempty"`
	PerRoleBudgetTokens       *int          `json:"per_role_budget_tokens,omitempty"`
	CampaignRulesJSON         *string       `json:"campaign_rules_json,omitempty"`
	CapsJSON                  *string       `json:"caps_json,omitempty"`
	StepUpClassesJSON         *string       `json:"step_up_classes_json,omitempty"`
	AllowedCapabilitiesJSON   *string       `json:"allowed_capabilities_json,omitempty"`
}

type AssistantRunStartPayload struct {
	EngagementID string          `json:"engagement_id"`
	Goal         string          `json:"goal"`
	ModelRouting json.RawMessage `json:"model_routing,omitempty"`
}

type AssistantPlaybookRunPayload struct {
	EngagementID string            `json:"engagement_id"`
	Playbook     string            `json:"playbook"`
	Version      string            `json:"version,omitempty"`
	Params       map[string]string `json:"params,omitempty"`
}

type AssistantReportRequestPayload struct {
	RunID string `json:"run_id"`
}

type AssistantRunControlPayload struct {
	RunID  string `json:"run_id"`
	Action string `json:"action"`
	Reason string `json:"reason,omitempty"`
}

type AssistantCleanupProposePayload struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	Reason       string `json:"reason"`
}

// DecodeAssistantActionPayload strictly decodes canonical action payload JSON.
// Unknown fields and trailing data are rejected so a tampered or model-shaped
// payload can never partially execute.
func DecodeAssistantActionPayload(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("decode assistant action payload: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("decode assistant action payload: trailing data")
		}
		return fmt.Errorf("decode assistant action payload: %w", err)
	}
	return nil
}
