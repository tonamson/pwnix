// Pure helpers shared by LabClient and Node tests for the Phase 3 lab
// settings form, danger confirmation, service stop gating and complete policy
// update payloads. The engagement policy PUT replaces all fields, so helpers
// preserve every existing policy field while overriding the M7 opt-in fields.

export const LAB_PROFILES = ['lab-isolated', 'lab-windows', 'lab-cloud'];

function stringList(value) {
  return Array.isArray(value)
    ? value.filter((item) => typeof item === 'string' && item !== '')
    : [];
}

function finiteNumber(value) {
  const parsed = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(parsed) ? parsed : 0;
}

export function labSettingsFormFromResponse(settings) {
  const source = settings && typeof settings === 'object' ? settings : {};
  return {
    allowed_lab_profiles: stringList(source.allowed_lab_profiles),
    enabled_services: stringList(source.enabled_services),
  };
}

export function labEnableRequiresConfirm(form) {
  const source = form && typeof form === 'object' ? form : {};
  return (
    stringList(source.allowed_lab_profiles).length > 0 ||
    stringList(source.enabled_services).length > 0
  );
}

export function labSettingsUpdatePayload(form, confirm) {
  const source = form && typeof form === 'object' ? form : {};
  return {
    allowed_lab_profiles: stringList(source.allowed_lab_profiles),
    enabled_services: stringList(source.enabled_services),
    confirm: Boolean(confirm),
  };
}

export function toggleLabListValue(list, value, checked) {
  const current = stringList(list);
  if (checked) {
    return current.includes(value) ? current : [...current, value];
  }
  return current.filter((item) => item !== value);
}

export function labServiceCanStop(status) {
  return status === 'creating' || status === 'running';
}

export function policyUpdatePayloadFrom(policy, overrides = {}) {
  const source = policy && typeof policy === 'object' ? policy : {};
  const override = overrides && typeof overrides === 'object' ? overrides : {};
  const labProfiles =
    override.lab_profiles !== undefined
      ? stringList(override.lab_profiles)
      : stringList(source.lab_profiles);
  return {
    approval_mode: source.approval_mode || 'risk_based',
    passive_sources_enabled: stringList(source.passive_sources_enabled),
    allowed_packs_tools: stringList(source.allowed_packs_tools),
    max_rate_per_min: finiteNumber(source.max_rate_per_min),
    auto_web_research: Boolean(source.auto_web_research),
    cve_watch_enabled: Boolean(source.cve_watch_enabled),
    default_budget_tokens: finiteNumber(source.default_budget_tokens),
    l3_gateway_enabled: Boolean(source.l3_gateway_enabled),
    l3_max_packets_per_second: finiteNumber(source.l3_max_packets_per_second),
    l3_max_packet_burst: finiteNumber(source.l3_max_packet_burst),
    l3_max_connections_per_minute: finiteNumber(source.l3_max_connections_per_minute),
    l3_max_connection_burst: finiteNumber(source.l3_max_connection_burst),
    l3_max_concurrent: finiteNumber(source.l3_max_concurrent),
    l3_dns_queries_per_minute: finiteNumber(source.l3_dns_queries_per_minute),
    l3_dns_burst: finiteNumber(source.l3_dns_burst),
    cloud_enabled:
      override.cloud_enabled !== undefined
        ? Boolean(override.cloud_enabled)
        : Boolean(source.cloud_enabled),
    phase3_enabled:
      override.phase3_enabled !== undefined
        ? Boolean(override.phase3_enabled)
        : Boolean(source.phase3_enabled),
    lab_profiles: labProfiles,
  };
}
