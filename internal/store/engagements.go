package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
)

const engagementCols = `id, name, client, contract_ref, authorized_by, notes, valid_from, valid_to, status, created_at, updated_at, profile, environment, trace_capture_mode, test_type, source_ref`

func (s *Store) CreateEngagement(ctx context.Context, e domain.Engagement) error {
	e = e.Normalize()
	e.TraceCaptureMode = e.TraceCaptureMode.Effective()
	e.TestType = e.TestType.Effective()
	if err := e.Validate(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO engagements (`+engagementCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, s.redactString(e.Name), s.redactString(e.Client), s.redactString(e.ContractRef), s.redactString(e.AuthorizedBy), s.redactString(e.Notes),
		formatTime(e.ValidFrom), formatTime(e.ValidTo), string(e.Status),
		formatTime(e.CreatedAt), formatTime(e.UpdatedAt),
		string(e.Profile), string(e.Environment), string(e.TraceCaptureMode),
		string(e.TestType), e.SourceRef)
	return mapConstraintErr(err)
}

func scanEngagement(sc interface{ Scan(...any) error }) (domain.Engagement, error) {
	var e domain.Engagement
	var validFrom, validTo, status, createdAt, updatedAt, profile, environment, traceCaptureMode, testType, sourceRef string
	err := sc.Scan(&e.ID, &e.Name, &e.Client, &e.ContractRef, &e.AuthorizedBy, &e.Notes,
		&validFrom, &validTo, &status, &createdAt, &updatedAt, &profile, &environment, &traceCaptureMode,
		&testType, &sourceRef)
	if err != nil {
		return e, err
	}
	e.ValidFrom = parseTime(validFrom)
	e.ValidTo = parseTime(validTo)
	e.Status = domain.EngagementStatus(status)
	e.CreatedAt = parseTime(createdAt)
	e.UpdatedAt = parseTime(updatedAt)
	e.Profile = domain.EngagementProfile(profile).Effective()
	if !e.Profile.Valid() {
		return domain.Engagement{}, fmt.Errorf("stored engagement %s has invalid profile %q", e.ID, profile)
	}
	e.Environment = domain.Environment(environment).Effective()
	if !e.Environment.Valid() {
		return domain.Engagement{}, fmt.Errorf("stored engagement %s has invalid environment %q", e.ID, environment)
	}
	e.TraceCaptureMode = domain.TraceCaptureMode(traceCaptureMode).Effective()
	if !e.TraceCaptureMode.Valid() {
		return domain.Engagement{}, fmt.Errorf("stored engagement %s has invalid trace capture mode %q", e.ID, traceCaptureMode)
	}
	e.TestType = domain.TestType(testType).Effective()
	if !e.TestType.Valid() {
		return domain.Engagement{}, fmt.Errorf("stored engagement %s has invalid test type %q", e.ID, testType)
	}
	e.SourceRef = sourceRef
	return e, nil
}

func (s *Store) GetEngagement(ctx context.Context, id string) (*domain.Engagement, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+engagementCols+` FROM engagements WHERE id=?`, id)
	e, err := scanEngagement(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *Store) ListEngagements(ctx context.Context) ([]domain.Engagement, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+engagementCols+` FROM engagements ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Engagement{}
	for rows.Next() {
		e, err := scanEngagement(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) UpdateEngagement(ctx context.Context, e domain.Engagement) error {
	e = e.Normalize()
	e.TraceCaptureMode = e.TraceCaptureMode.Effective()
	e.TestType = e.TestType.Effective()
	if err := e.Validate(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE engagements SET name=?, client=?, contract_ref=?, authorized_by=?, notes=?, valid_from=?, valid_to=?, status=?, updated_at=?, profile=?, environment=?, trace_capture_mode=?, test_type=?, source_ref=? WHERE id=?`,
		s.redactString(e.Name), s.redactString(e.Client), s.redactString(e.ContractRef), s.redactString(e.AuthorizedBy), s.redactString(e.Notes),
		formatTime(e.ValidFrom), formatTime(e.ValidTo), string(e.Status),
		formatTime(e.UpdatedAt), string(e.Profile), string(e.Environment), string(e.TraceCaptureMode),
		string(e.TestType), e.SourceRef, e.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteEngagement(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM engagements WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const scopeRuleCols = `id, engagement_id, type, value, ports, note, created_at`

func (s *Store) AddScopeRule(ctx context.Context, r domain.ScopeRule) error {
	r.Value = s.redactString(r.Value)
	r.Ports = s.redactString(r.Ports)
	r.Note = s.redactString(r.Note)
	_, err := s.db.ExecContext(ctx, `INSERT INTO scope_rules (`+scopeRuleCols+`) VALUES (?,?,?,?,?,?,?)`,
		r.ID, r.EngagementID, string(r.Type), r.Value, r.Ports, r.Note, formatTime(r.CreatedAt))
	return mapConstraintErr(err)
}

func scanScopeRule(sc interface{ Scan(...any) error }) (domain.ScopeRule, error) {
	var r domain.ScopeRule
	var typ, createdAt string
	err := sc.Scan(&r.ID, &r.EngagementID, &typ, &r.Value, &r.Ports, &r.Note, &createdAt)
	if err != nil {
		return r, err
	}
	r.Type = domain.ScopeRuleType(typ)
	r.CreatedAt = parseTime(createdAt)
	return r, nil
}

func (s *Store) ListScopeRules(ctx context.Context, engagementID string) ([]domain.ScopeRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+scopeRuleCols+` FROM scope_rules WHERE engagement_id=? ORDER BY created_at, id`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ScopeRule{}
	for rows.Next() {
		r, err := scanScopeRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteScopeRule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scope_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func marshalStringList(v []string) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

const engagementAssignedTargetsSettingPrefix = "engagement_policy.assigned_targets_json:"

func engagementAssignedTargetsSettingKey(engagementID string) string {
	return engagementAssignedTargetsSettingPrefix + engagementID
}

func (s *Store) UpsertEngagementPolicy(ctx context.Context, p domain.EngagementPolicy) error {
	if err := domain.ValidateLabProfiles(p.LabProfiles); err != nil {
		return err
	}
	if err := p.ValidateAssignedTargets(); err != nil {
		return err
	}
	passive, err := marshalStringList(p.PassiveSourcesEnabled)
	if err != nil {
		return err
	}
	allowed, err := marshalStringList(p.AllowedPacksTools)
	if err != nil {
		return err
	}
	labProfiles := p.LabProfiles
	if labProfiles == nil {
		labProfiles = []string{}
	}
	labProfilesJSON, err := marshalStringList(labProfiles)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO engagement_policies (engagement_id, approval_mode, passive_sources_enabled, allowed_packs_tools, max_rate_per_min, auto_web_research, auto_approve_low_risk, auto_approve_http_fetch, cve_watch_enabled, default_budget_tokens, per_role_budget_tokens, updated_at, l3_gateway_enabled, l3_max_packets_per_second, l3_max_packet_burst, l3_max_connections_per_minute, l3_max_connection_burst, l3_max_concurrent, l3_dns_queries_per_minute, l3_dns_burst, cloud_enabled, phase3_enabled, lab_profiles_json, campaign_rules_json, caps_json, step_up_classes_json, allowed_capabilities_json)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(engagement_id) DO UPDATE SET
		  approval_mode=excluded.approval_mode,
		  passive_sources_enabled=excluded.passive_sources_enabled,
		  allowed_packs_tools=excluded.allowed_packs_tools,
		  max_rate_per_min=excluded.max_rate_per_min,
		  auto_web_research=excluded.auto_web_research,
		  auto_approve_low_risk=excluded.auto_approve_low_risk,
		  auto_approve_http_fetch=excluded.auto_approve_http_fetch,
		  cve_watch_enabled=excluded.cve_watch_enabled,
		  default_budget_tokens=excluded.default_budget_tokens,
		  per_role_budget_tokens=excluded.per_role_budget_tokens,
		  updated_at=excluded.updated_at,
		  l3_gateway_enabled=excluded.l3_gateway_enabled,
		  l3_max_packets_per_second=excluded.l3_max_packets_per_second,
		  l3_max_packet_burst=excluded.l3_max_packet_burst,
		  l3_max_connections_per_minute=excluded.l3_max_connections_per_minute,
		  l3_max_connection_burst=excluded.l3_max_connection_burst,
		  l3_max_concurrent=excluded.l3_max_concurrent,
		  l3_dns_queries_per_minute=excluded.l3_dns_queries_per_minute,
		  l3_dns_burst=excluded.l3_dns_burst,
		  cloud_enabled=excluded.cloud_enabled,
		  phase3_enabled=excluded.phase3_enabled,
		  lab_profiles_json=excluded.lab_profiles_json,
		  campaign_rules_json=excluded.campaign_rules_json,
		  caps_json=excluded.caps_json,
		  step_up_classes_json=excluded.step_up_classes_json,
		  allowed_capabilities_json=excluded.allowed_capabilities_json`,
		p.EngagementID, string(p.ApprovalMode), passive, allowed, p.MaxRatePerMin,
		boolInt(p.AutoWebResearch), boolInt(p.AutoApproveLowRisk), boolInt(p.AutoApproveHTTPFetch), boolInt(p.CVEWatchEnabled), p.DefaultBudgetTokens, p.PerRoleBudgetTokens, formatTime(p.UpdatedAt),
		boolInt(p.L3GatewayEnabled), p.L3MaxPacketsPerSecond, p.L3MaxPacketBurst,
		p.L3MaxConnectionsPerMinute, p.L3MaxConnectionBurst, p.L3MaxConcurrent,
		p.L3DNSQueriesPerMinute, p.L3DNSBurst,
		boolInt(p.CloudEnabled), boolInt(p.Phase3Enabled), labProfilesJSON,
		p.CampaignRulesJSON, p.CapsJSON, p.StepUpClassesJSON, p.AllowedCapabilitiesJSON)
	if err != nil {
		return err
	}
	key := engagementAssignedTargetsSettingKey(p.EngagementID)
	if strings.TrimSpace(p.AssignedTargetsJSON) == "" {
		if derr := s.DeleteSetting(ctx, key); derr != nil && !errors.Is(derr, ErrNotFound) {
			return derr
		}
		return nil
	}
	return s.PutSetting(ctx, key, p.AssignedTargetsJSON, p.UpdatedAt)
}

func (s *Store) GetEngagementPolicy(ctx context.Context, engagementID string) (*domain.EngagementPolicy, error) {
	var p domain.EngagementPolicy
	var mode, passiveJSON, allowedJSON, updatedAt, labProfilesJSON string
	var auto, autoApprove, autoApproveHTTP, cve, gateway, cloudEnabled, phase3Enabled int
	err := s.db.QueryRowContext(ctx, `SELECT engagement_id, approval_mode, passive_sources_enabled, allowed_packs_tools, max_rate_per_min, auto_web_research, auto_approve_low_risk, auto_approve_http_fetch, cve_watch_enabled, default_budget_tokens, per_role_budget_tokens, updated_at, l3_gateway_enabled, l3_max_packets_per_second, l3_max_packet_burst, l3_max_connections_per_minute, l3_max_connection_burst, l3_max_concurrent, l3_dns_queries_per_minute, l3_dns_burst, cloud_enabled, phase3_enabled, lab_profiles_json, campaign_rules_json, caps_json, step_up_classes_json, allowed_capabilities_json FROM engagement_policies WHERE engagement_id=?`, engagementID).
		Scan(&p.EngagementID, &mode, &passiveJSON, &allowedJSON, &p.MaxRatePerMin, &auto, &autoApprove, &autoApproveHTTP, &cve, &p.DefaultBudgetTokens, &p.PerRoleBudgetTokens, &updatedAt,
			&gateway, &p.L3MaxPacketsPerSecond, &p.L3MaxPacketBurst, &p.L3MaxConnectionsPerMinute,
			&p.L3MaxConnectionBurst, &p.L3MaxConcurrent, &p.L3DNSQueriesPerMinute, &p.L3DNSBurst,
			&cloudEnabled, &phase3Enabled, &labProfilesJSON,
			&p.CampaignRulesJSON, &p.CapsJSON, &p.StepUpClassesJSON, &p.AllowedCapabilitiesJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.ApprovalMode = domain.ApprovalMode(mode)
	_ = json.Unmarshal([]byte(passiveJSON), &p.PassiveSourcesEnabled)
	_ = json.Unmarshal([]byte(allowedJSON), &p.AllowedPacksTools)
	p.AutoWebResearch = auto != 0
	p.AutoApproveLowRisk = autoApprove != 0
	p.AutoApproveHTTPFetch = autoApproveHTTP != 0
	p.CVEWatchEnabled = cve != 0
	p.L3GatewayEnabled = gateway != 0
	p.CloudEnabled = cloudEnabled != 0
	p.Phase3Enabled = phase3Enabled != 0
	if raw, aerr := s.GetSetting(ctx, engagementAssignedTargetsSettingKey(engagementID)); aerr == nil {
		p.AssignedTargetsJSON = raw
	} else if !errors.Is(aerr, ErrNotFound) {
		return nil, aerr
	}
	profiles, err := domain.LabProfilesFromJSON([]byte(labProfilesJSON))
	if err != nil {
		return nil, err
	}
	if len(profiles) > 0 {
		p.LabProfiles = profiles
	}
	p.UpdatedAt = parseTime(updatedAt)
	return &p, nil
}
