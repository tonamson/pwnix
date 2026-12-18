// Pure helpers shared by the M6 UI components and Node tests. Proposal
// parsing is defensive: proposed_action_json is untrusted display data and is
// only ever returned as plain strings/numbers for React text nodes. No HTML is
// interpreted here.

export const NETWORK_MODES = ['gateway', 'proxy', 'offline', 'research', 'local', 'none'];

export const L3_CAP_KEYS = [
  'packets_per_second',
  'packet_burst',
  'connections_per_minute',
  'connection_burst',
  'max_concurrent',
  'dns_queries_per_minute',
  'dns_burst',
];

export const L3_OVERRIDE_FIELD_MAP = {
  l3_max_packets_per_second: 'packets_per_second',
  l3_max_packet_burst: 'packet_burst',
  l3_max_connections_per_minute: 'connections_per_minute',
  l3_max_connection_burst: 'connection_burst',
  l3_max_concurrent: 'max_concurrent',
  l3_dns_queries_per_minute: 'dns_queries_per_minute',
  l3_dns_burst: 'dns_burst',
};

function asRecord(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
  return value;
}

function asString(value) {
  return typeof value === 'string' ? value : '';
}

function asStringArray(value) {
  if (!Array.isArray(value)) return [];
  return value.filter((item) => typeof item === 'string');
}

function asFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function asNonNegativeInteger(value) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function safePrettyJSON(value) {
  try {
    return JSON.stringify(value, null, 2) ?? '';
  } catch {
    return '';
  }
}

function extractAllowRules(l3Policy) {
  if (!l3Policy || !Array.isArray(l3Policy.allow)) return [];
  const rules = [];
  for (const item of l3Policy.allow) {
    const record = asRecord(item);
    if (!record) continue;
    const cidr = asString(record.cidr);
    const ip = asString(record.ip);
    const target = cidr || ip;
    const port =
      typeof record.port === 'number' && Number.isFinite(record.port)
        ? String(record.port)
        : asString(record.port);
    const protocol = asString(record.protocol);
    if (!target && !port && !protocol) continue;
    rules.push({target, cidr, ip, port, protocol});
  }
  return rules;
}

function extractCaps(source) {
  const record = asRecord(source);
  if (!record) return null;
  const caps = {};
  let any = false;
  for (const key of L3_CAP_KEYS) {
    const value = asFiniteNumber(record[key]);
    caps[key] = value;
    if (value !== null) any = true;
  }
  return any ? caps : null;
}

function emptyProposalView(rawText) {
  return {
    valid: false,
    rawText,
    parsedText: '',
    tool: '',
    argv: [],
    image: '',
    imageId: '',
    scopeRuleCount: null,
    matchedScopeRuleIds: [],
    resolvedIps: [],
    networkMode: '',
    risk: '',
    approvalClass: '',
    toolClass: '',
    actionKey: '',
    requiresApproval: null,
    gatewayProtocols: [],
    l3Available: false,
    l3SegmentName: '',
    l3SegmentId: '',
    l3SegmentCidr: '',
    l3Allow: [],
    l3Exclude: [],
    l3DnsAllow: [],
    l3MatchedScopeRuleIds: [],
    l3ResolvedIps: [],
    caps: null,
  };
}

export function parseApprovalProposalAction(raw) {
  let rawText = '';
  let parsed = null;
  if (typeof raw === 'string') {
    rawText = raw;
    const trimmed = raw.trim();
    if (trimmed === '') return emptyProposalView(rawText);
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return emptyProposalView(rawText);
    }
  } else if (raw !== null && typeof raw === 'object' && !Array.isArray(raw)) {
    parsed = raw;
    rawText = safePrettyJSON(raw);
  } else {
    return emptyProposalView(typeof raw === 'string' ? raw : '');
  }
  const record = asRecord(parsed);
  if (!record) return emptyProposalView(rawText);

  const l3Record = asRecord(record.l3_policy);
  const argvSource = Array.isArray(record.normalized_argv)
    ? record.normalized_argv
    : Array.isArray(record.argv)
      ? record.argv
      : [];
  const argv = asStringArray(argvSource);
  const allow = extractAllowRules(l3Record);
  const l3Matched = asStringArray(l3Record?.matched_scope_rule_ids);
  const topMatched = asStringArray(record.matched_scope_rule_ids);
  const matchedScopeRuleIds = topMatched.length > 0 ? topMatched : l3Matched;
  const l3Resolved = asStringArray(l3Record?.resolved_ips);
  const topResolved = asStringArray(record.resolved_ips);
  const resolvedIps = topResolved.length > 0 ? topResolved : l3Resolved;
  const caps =
    extractCaps(record.effective_l3_caps) ||
    extractCaps(l3Record?.effective_caps) ||
    extractCaps(l3Record?.rate);

  const networkMode =
    asString(record.network_mode) ||
    asString(l3Record?.network_mode) ||
    (l3Record?.gateway === true ? 'gateway' : '');
  const l3Available = Boolean(
    networkMode === 'gateway' ||
      l3Record ||
      caps ||
      allow.length > 0 ||
      matchedScopeRuleIds.length > 0 ||
      resolvedIps.length > 0,
  );

  return {
    valid: true,
    rawText,
    parsedText: safePrettyJSON(parsed),
    tool: asString(record.tool),
    argv,
    image: asString(record.image),
    imageId: asString(record.image_id),
    scopeRuleCount: asNonNegativeInteger(record.scope_rule_count),
    matchedScopeRuleIds,
    resolvedIps,
    networkMode,
    risk: asString(record.risk),
    approvalClass: asString(record.approval_class),
    toolClass: asString(record.class),
    actionKey: asString(record.action_key),
    requiresApproval:
      typeof record.requires_approval === 'boolean' ? record.requires_approval : null,
    gatewayProtocols: asStringArray(record.gateway_protocols),
    l3Available,
    l3SegmentName: asString(l3Record?.segment_name),
    l3SegmentId: asString(l3Record?.segment_id),
    l3SegmentCidr: asString(l3Record?.segment_cidr),
    l3Allow: allow,
    l3Exclude: asStringArray(l3Record?.exclude),
    l3DnsAllow: asStringArray(l3Record?.dns_allow),
    l3MatchedScopeRuleIds: l3Matched,
    l3ResolvedIps: l3Resolved,
    caps,
  };
}

export function summarizeActionClasses(actionClasses) {
  const record = asRecord(actionClasses);
  if (!record) return [];
  const entries = [];
  for (const [key, value] of Object.entries(record)) {
    if (typeof value !== 'string' || value.trim() === '') continue;
    entries.push({action: key, approvalClass: value});
  }
  entries.sort((a, b) => {
    if (a.action === '_default' && b.action !== '_default') return -1;
    if (b.action === '_default' && a.action !== '_default') return 1;
    return a.action.localeCompare(b.action);
  });
  return entries;
}

export function oastFormFromSettings(settings) {
  const record = asRecord(settings) ?? {};
  return {
    enabled: Boolean(record.enabled),
    server_url: asString(record.server_url),
    allow_private: Boolean(record.allow_private),
    token: '',
  };
}

function parseIPv4(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const octets = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (value < 0 || value > 255) return null;
    octets.push(value);
  }
  return octets;
}

function isLoopbackOrPrivateHost(host) {
  const lower = host.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.localhost') || lower === 'host.docker.internal') {
    return true;
  }
  const ipv4 = parseIPv4(lower);
  if (ipv4) {
    const [a, b] = ipv4;
    if (a === 127 || a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
  }
  const stripped = lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
  if (stripped === '::1') return true;
  if (/^f[cd][0-9a-f]{2}:/i.test(stripped)) return true;
  if (/^fe80:/i.test(stripped)) return true; // link-local rejected below
  return false;
}

function isAlwaysBlockedHost(host) {
  const lower = host.toLowerCase();
  const stripped = lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
  if (
    stripped === '169.254.169.254' ||
    stripped === 'fd00:ec2::254' ||
    stripped.startsWith('fe80:') ||
    stripped.startsWith('169.254.') ||
    stripped === '0.0.0.0' ||
    stripped === '::'
  ) {
    return true;
  }
  return (
    lower === 'metadata.google.internal' ||
    lower === 'metadata' ||
    lower.endsWith('.metadata.google.internal')
  );
}

function validateOastServerUrl(raw, allowPrivate) {
  if (raw.length > 2048) return {error: 'urlTooLong'};
  if (/[\s\x00-\x1f\x7f]/.test(raw)) return {error: 'urlInvalid'};
  const schemeMatch = raw.match(/^([A-Za-z][A-Za-z0-9+.-]*):\/\//);
  if (!schemeMatch) return {error: 'urlInvalid'};
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== 'https' && scheme !== 'http') return {error: 'urlScheme'};
  if (raw.includes('\\') || raw.includes('?') || raw.includes('#')) return {error: 'urlQuery'};
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return {error: 'urlInvalid'};
  }
  if (parsed.username !== '' || parsed.password !== '') return {error: 'urlUserinfo'};
  if (parsed.search !== '' || parsed.hash !== '') return {error: 'urlQuery'};
  if (parsed.pathname !== '/' && parsed.pathname !== '') return {error: 'urlPath'};
  const host = parsed.hostname;
  if (!host) return {error: 'urlHost'};
  const hostLower = host.toLowerCase();
  if (hostLower.endsWith('.') || hostLower.includes('%') || hostLower.includes('..')) {
    return {error: 'urlHost'};
  }
  if (isAlwaysBlockedHost(hostLower)) return {error: 'urlInvalid'};
  const bareHost =
    hostLower.startsWith('[') && hostLower.endsWith(']') ? hostLower.slice(1, -1) : hostLower;
  const isIpv4 = parseIPv4(bareHost) !== null;
  const isIpv6 = !isIpv4 && bareHost.includes(':');
  if (!isIpv4 && !isIpv6) {
    const labels = hostLower.split('.');
    for (const label of labels) {
      if (label === '' || label.length > 63) return {error: 'urlHost'};
      if (label.startsWith('-') || label.endsWith('-')) return {error: 'urlHost'};
      if (!/^[a-z0-9_-]+$/.test(label)) return {error: 'urlHost'};
    }
  }
  const privateHost = isLoopbackOrPrivateHost(hostLower);
  if (privateHost && !allowPrivate) return {error: 'urlHttpPrivate'};
  if (scheme === 'http') {
    if (!allowPrivate) return {error: 'urlHttpPrivate'};
    if (!privateHost) return {error: 'urlScheme'};
  }
  return {ok: true};
}

export function validateOastSettingsForm(values) {
  const form = asRecord(values) ?? {};
  const enabled = Boolean(form.enabled);
  const allowPrivate = Boolean(form.allow_private);
  const rawUrl = asString(form.server_url).trim();
  const rawToken = asString(form.token);
  if (rawUrl === '') {
    if (enabled) return {ok: false, error: 'urlRequired'};
  } else {
    const urlCheck = validateOastServerUrl(rawUrl, allowPrivate);
    if (!urlCheck.ok) return {ok: false, error: urlCheck.error};
  }
  const token = rawToken.trim();
  if (token !== '') {
    if (token.length > 4096) return {ok: false, error: 'tokenInvalid'};
    for (const char of token) {
      const code = char.codePointAt(0);
      if (code <= 0x20 || code === 0x7f || /\s/.test(char)) {
        return {ok: false, error: 'tokenInvalid'};
      }
    }
  }
  const payload = {
    enabled,
    server_url: rawUrl,
    allow_private: allowPrivate,
  };
  if (token !== '') payload.token = token;
  return {ok: true, payload};
}

export function effectiveL3Preview(globalCaps, overrideCaps) {
  const globalRecord = asRecord(globalCaps) ?? {};
  const overrideRecord = asRecord(overrideCaps) ?? {};
  const effective = {};
  const source = {};
  let clamped = false;
  for (const key of L3_CAP_KEYS) {
    const globalValue = asFiniteNumber(globalRecord[key]);
    const rawOverride = asFiniteNumber(overrideRecord[key]);
    const overrideValue =
      rawOverride !== null && rawOverride >= 0 ? Math.floor(rawOverride) : 0;
    const base = globalValue !== null ? globalValue : 0;
    if (overrideValue === 0) {
      effective[key] = base;
      source[key] = 'global';
      continue;
    }
    if (overrideValue > base) {
      effective[key] = base;
      source[key] = 'clamped';
      clamped = true;
      continue;
    }
    effective[key] = overrideValue;
    source[key] = 'override';
  }
  return {effective, source, clamped};
}
