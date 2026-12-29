// Pure parsing and safety helpers for the global assistant UI. Every string
// returned here is rendered as a React text node; this module never builds
// HTML and never trusts model-provided controls or URLs.

export const ASSISTANT_ACTION_STATUSES = [
  'pending',
  'executing',
  'succeeded',
  'failed',
  'rejected',
  'expired',
  'superseded',
];

export const ASSISTANT_PENDING_STATUSES = ['pending', 'executing'];

export const ASSISTANT_EVENT_KINDS = [
  'assistant_message',
  'assistant_reply',
  'assistant_action_proposed',
  'assistant_action',
];

export const ASSISTANT_ACTION_TITLE_KEYS = {
  'engagement.create': 'actions.engagementCreate',
  'engagement.update': 'actions.engagementUpdate',
  'engagement.activate': 'actions.engagementActivate',
  'engagement.archive': 'actions.engagementArchive',
  'scope.add': 'actions.scopeAdd',
  'scope.delete': 'actions.scopeDelete',
  'policy.update': 'actions.policyUpdate',
  'run.start': 'actions.runStart',
  'playbook.run': 'actions.playbookRun',
  'report.request': 'actions.reportRequest',
  'run.control': 'actions.runControl',
  'cleanup.propose': 'actions.cleanupPropose',
};

export const ASSISTANT_STATUS_LABEL_KEYS = {
  pending: 'status.pending',
  executing: 'status.executing',
  succeeded: 'status.succeeded',
  failed: 'status.failed',
  rejected: 'status.rejected',
  expired: 'status.expired',
  superseded: 'status.superseded',
};

export const ASSISTANT_CONSEQUENCE_KEYS = [
  'createsDraft',
  'updatesFields',
  'activates',
  'archives',
  'addsScope',
  'deletesScope',
  'updatesPolicy',
  'startsRun',
  'startsPlaybook',
  'requestsReport',
  'controlsRun',
  'cleanupAdvisory',
  'existingApprovalsApply',
  'authorizationWindowApplies',
  'capsApply',
];

export const ASSISTANT_FIELD_LABEL_KEYS = {
  name: 'fields.name',
  client: 'fields.client',
  contract_ref: 'fields.contractRef',
  authorized_by: 'fields.authorizedBy',
  valid_from: 'fields.validFrom',
  valid_to: 'fields.validTo',
  profile: 'fields.profile',
  environment: 'fields.environment',
  trace_capture_mode: 'fields.traceCaptureMode',
  status: 'fields.status',
  notes: 'fields.notes',
  type: 'fields.scopeType',
  scope_type: 'fields.scopeType',
  value: 'fields.scopeValue',
  scope_value: 'fields.scopeValue',
  ports: 'fields.ports',
  note: 'fields.note',
  approval_mode: 'fields.approvalMode',
  passive_sources_enabled: 'fields.passiveSourcesEnabled',
  allowed_packs_tools: 'fields.allowedPacksTools',
  max_rate_per_min: 'fields.maxRatePerMin',
  auto_web_research: 'fields.autoWebResearch',
  cve_watch_enabled: 'fields.cveWatchEnabled',
  default_budget_tokens: 'fields.defaultBudgetTokens',
  l3_gateway_enabled: 'fields.l3GatewayEnabled',
  l3_max_packets_per_second: 'fields.l3MaxPacketsPerSecond',
  l3_max_packet_burst: 'fields.l3MaxPacketBurst',
  l3_max_connections_per_minute: 'fields.l3MaxConnectionsPerMinute',
  l3_max_connection_burst: 'fields.l3MaxConnectionBurst',
  l3_max_concurrent: 'fields.l3MaxConcurrent',
  l3_dns_queries_per_minute: 'fields.l3DNSQueriesPerMinute',
  l3_dns_burst: 'fields.l3DNSBurst',
  cloud_enabled: 'fields.cloudEnabled',
  phase3_enabled: 'fields.phase3Enabled',
  lab_profiles: 'fields.labProfiles',
  campaign_rules_json: 'fields.campaignRulesJson',
  caps_json: 'fields.capsJson',
  step_up_classes_json: 'fields.stepUpClassesJson',
  allowed_capabilities_json: 'fields.allowedCapabilitiesJson',
  goal: 'fields.goal',
  model_routing: 'fields.modelRouting',
  model_routing_role: 'fields.modelRoutingRole',
  playbook: 'fields.playbook',
  version: 'fields.version',
  playbook_param: 'fields.playbookParam',
  run_action: 'fields.runAction',
  reason: 'fields.reason',
};

export const ASSISTANT_ACTION_ERROR_KEYS = {
  action_stale: 'actionStale',
  action_expired: 'actionExpired',
  action_in_progress: 'actionInProgress',
  action_cross_thread: 'actionCrossThread',
  action_superseded: 'actionSuperseded',
  action_not_pending: 'actionFailed',
  action_failed: 'actionFailed',
};

const ALLOWED_HREF_PREFIXES = [
  '/',
  '/engagements',
  '/runs',
  '/findings',
  '/reports',
  '/approvals',
  '/playbooks',
  '/cve-library',
  '/curator',
  '/stats',
  '/logs',
  '/settings/tools',
  '/topology',
  '/policy',
  '/vault',
  '/settings',
  '/providers',
];

const MAX_HREF_LENGTH = 512;
const MAX_CONTEXT_CITATIONS = 20;
const MAX_ACTION_FIELDS = 64;
const MAX_ACTIONS = 20;

export function asRecord(value) {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value;
  }
  return null;
}

function parseMaybeJSON(value) {
  if (typeof value !== 'string') return value;
  const trimmed = value.trim();
  if (trimmed === '') return '';
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return value;
  try {
    return JSON.parse(trimmed);
  } catch {
    return value;
  }
}

export function isSafeAssistantHref(value) {
  if (typeof value !== 'string') return false;
  const href = value.trim();
  if (!href || href.length > MAX_HREF_LENGTH) return false;
  if (!href.startsWith('/') || href.startsWith('//')) return false;
  if (/[\\\u0000-\u001f\u007f]/.test(href)) return false;
  if (/%5c|%0[0-9a-f]|%1[0-9a-f]|%7f/i.test(href)) return false;
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(href)) return false;
  let path = href;
  const cut = path.search(/[?#]/);
  if (cut !== -1) path = path.slice(0, cut);
  if (!path.startsWith('/')) return false;
  return ALLOWED_HREF_PREFIXES.some((prefix) => {
    if (prefix === '/') return path === '/' || path.startsWith('/');
    return path === prefix || path.startsWith(`${prefix}/`);
  });
}

export function assistantFieldLabel(key) {
  const raw = typeof key === 'string' ? key.trim() : '';
  if (!raw) return null;
  const parameterMatch = /^(?:params?|playbook_param)\.(.+)$/.exec(raw);
  if (parameterMatch) {
    return {key: 'fields.playbookParam', values: {key: parameterMatch[1]}};
  }
  if (raw === 'playbook_param') {
    return {key: 'fields.playbookParam', values: {key: 'value'}};
  }
  const routingMatch = /^model_routing\.(.+)$/.exec(raw);
  if (routingMatch) {
    return {key: 'fields.modelRoutingRole', values: {role: routingMatch[1]}};
  }
  if (raw === 'model_routing_role') {
    return {key: 'fields.modelRoutingRole', values: {role: 'role'}};
  }
  const mapped = ASSISTANT_FIELD_LABEL_KEYS[raw];
  return mapped ? {key: mapped, values: {}} : null;
}

export function assistantActionTitleKey(actionType) {
  return ASSISTANT_ACTION_TITLE_KEYS[actionType] ?? '';
}

export function assistantStatusKey(status) {
  return ASSISTANT_STATUS_LABEL_KEYS[status] ?? '';
}

export function assistantConsequenceKey(consequence) {
  return ASSISTANT_CONSEQUENCE_KEYS.includes(consequence)
    ? `consequences.${consequence}`
    : '';
}

export function assistantActionErrorKey(code) {
  return ASSISTANT_ACTION_ERROR_KEYS[code] ?? '';
}

export function parseAssistantContent(value) {
  let current = value;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        current = JSON.parse(trimmed);
      } catch {
        current = value;
      }
    } else {
      return {text: value, citations: [], truncated: false, invalid: false, reasoning: ''};
    }
  }
  if (typeof current === 'string') {
    return {text: current, citations: [], truncated: false, invalid: false, reasoning: ''};
  }
  const record = asRecord(current);
  if (!record) {
    return {text: '', citations: [], truncated: false, invalid: true, reasoning: ''};
  }
  const text = typeof record.text === 'string' ? record.text : '';
  if (typeof record.text !== 'string') {
    return {text: '', citations: [], truncated: false, invalid: true, reasoning: ''};
  }
  const citations = [];
  if (Array.isArray(record.citations)) {
    for (const rawCitation of record.citations.slice(0, MAX_CONTEXT_CITATIONS)) {
      const citation = asRecord(rawCitation);
      if (!citation) continue;
      const label = typeof citation.label === 'string' ? citation.label.trim() : '';
      const href = typeof citation.href === 'string' ? citation.href.trim() : '';
      if (!label || !isSafeAssistantHref(href)) continue;
      citations.push({label: label.slice(0, 200), href});
    }
  }
  return {
    text,
    citations,
    ...(Array.isArray(record.images) ? {
      images: record.images.slice(0, 3).filter((src) =>
        typeof src === 'string' && /^data:image\/(?:jpeg|png);base64,[A-Za-z0-9+/]+=*$/.test(src)),
    } : {}),
    truncated: record.truncated === true,
    invalid: typeof record.text !== 'string',
    reasoning: typeof record.reasoning === 'string' ? record.reasoning : '',
  };
}

function parseAssistantTarget(value) {
  const record = asRecord(value);
  if (!record) return {kind: '', id: '', label: '', ui_path: ''};
  return {
    kind: typeof record.kind === 'string' ? record.kind : '',
    id: typeof record.id === 'string' ? record.id : '',
    label: typeof record.label === 'string' ? record.label : '',
    ui_path: typeof record.ui_path === 'string' ? record.ui_path : '',
  };
}

export function parseAssistantSummary(value) {
  const record = asRecord(parseMaybeJSON(value));
  if (!record) {
    return {
      complete: false,
      target: {kind: '', id: '', label: '', ui_path: ''},
      fields: [],
      consequences: [],
    };
  }
  const fields = [];
  if (Array.isArray(record.fields)) {
    for (const rawField of record.fields.slice(0, MAX_ACTION_FIELDS)) {
      const field = asRecord(rawField);
      if (!field || typeof field.key !== 'string' || field.key.trim() === '') continue;
      const parsed = {key: field.key.trim()};
      if ('from' in field) parsed.from = field.from;
      if ('to' in field) parsed.to = field.to;
      if ('value' in field) parsed.value = field.value;
      fields.push(parsed);
    }
  }
  const consequences = [];
  if (Array.isArray(record.consequences)) {
    for (const rawConsequence of record.consequences) {
      if (typeof rawConsequence !== 'string') continue;
      const consequence = rawConsequence.trim();
      if (ASSISTANT_CONSEQUENCE_KEYS.includes(consequence)) consequences.push(consequence);
    }
  }
  return {
    complete: record.complete === true,
    target: parseAssistantTarget(record.target),
    fields,
    consequences,
  };
}

function asString(value) {
  return typeof value === 'string' ? value : '';
}

export function assistantActionCardRefresh(state, nextActionId) {
  if (state && state.actionId === nextActionId) return state;
  return {
    actionId: nextActionId,
    review: false,
    rejecting: false,
    reason: '',
    busy: false,
    error: '',
  };
}

export function isCurrentAssistantRequest(requestId, latestRequestId, threadId, activeThreadId) {
  return requestId === latestRequestId && threadId === activeThreadId;
}

export function isActiveAssistantThread(threadId, activeThreadId) {
  return typeof threadId === 'string' && threadId !== '' && threadId === activeThreadId;
}

export function assistantTextLength(value) {
  return Array.from(typeof value === 'string' ? value : '').length;
}

export function canConfirmAssistantAction(action, summary, busy = false) {
  if (!action || action.status !== 'pending' || busy) return false;
  if (!summary || summary.complete !== true) return false;
  return typeof action.payload_hash === 'string' && action.payload_hash.trim() !== '';
}

export function parseAssistantAction(value) {
  const record = asRecord(value);
  if (!record) return null;
  const id = asString(record.id);
  const threadId = asString(record.thread_id);
  const actionType = asString(record.action_type);
  const status = asString(record.status);
  if (!id || !threadId || !actionType) return null;
  if (!ASSISTANT_ACTION_STATUSES.includes(status)) return null;
  const result = asRecord(parseMaybeJSON(record.result_json));
  return {
    id,
    thread_id: threadId,
    request_message_id: asString(record.request_message_id),
    reply_message_id: asString(record.reply_message_id),
    action_type: actionType,
    status,
    summary_json: parseAssistantSummary(record.summary_json),
    payload_hash: asString(record.payload_hash),
    result_json: result,
    error_code: asString(record.error_code),
    error_message: asString(record.error_message),
    created_at: asString(record.created_at),
    updated_at: asString(record.updated_at),
    expires_at: asString(record.expires_at),
    confirmed_at: asString(record.confirmed_at),
    executed_at: asString(record.executed_at),
  };
}

function timestamp(value) {
  if (typeof value !== 'string' || value.trim() === '') return 0;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : 0;
}

export function mergeAssistantActionResult(action, result) {
  const parsed = parseAssistantAction(action);
  if (!parsed) return null;
  const mergedResult = asRecord(result);
  return {
    ...parsed,
    result_json: mergedResult ?? parsed.result_json,
  };
}

export function orderAssistantActions(values) {
  const parsed = [];
  if (Array.isArray(values)) {
    for (const value of values) {
      const action = parseAssistantAction(value);
      if (action) parsed.push({action, index: parsed.length});
    }
  }
  parsed.sort((left, right) => {
    const leftPending = ASSISTANT_PENDING_STATUSES.includes(left.action.status);
    const rightPending = ASSISTANT_PENDING_STATUSES.includes(right.action.status);
    if (leftPending !== rightPending) return leftPending ? -1 : 1;
    if (leftPending) {
      const statusOrder =
        left.action.status === right.action.status
          ? 0
          : left.action.status === 'pending'
            ? -1
            : 1;
      if (statusOrder !== 0) return statusOrder;
      const created = timestamp(left.action.created_at) - timestamp(right.action.created_at);
      if (created !== 0) return created;
      return left.index - right.index;
    }
    const leftTime = timestamp(left.action.updated_at || left.action.created_at);
    const rightTime = timestamp(right.action.updated_at || right.action.created_at);
    if (leftTime !== rightTime) return rightTime - leftTime;
    return left.index - right.index;
  });
  return parsed.slice(0, MAX_ACTIONS).map((entry) => entry.action);
}

export function assistantPendingCount(values) {
  if (!Array.isArray(values)) return 0;
  let count = 0;
  for (const value of values) {
    const status = asRecord(value)?.status;
    if (status === 'pending' || status === 'executing') count += 1;
  }
  return count;
}

export function assistantResultLinks(action) {
  const record = asRecord(action);
  if (!record) return [];
  const result = asRecord(record.result_json) ?? {};
  const summary = asRecord(record.summary_json);
  const target = summary ? asRecord(summary.target) : null;
  const links = [];
  const seen = new Set();
  const jobId = asString(result.job_id);
  function add(href, label) {
    if (!isSafeAssistantHref(href) || seen.has(href)) return;
    seen.add(href);
    links.push({href, label: label || ''});
  }
  add(asString(result.ui_path), jobId);
  if (target) add(asString(target.ui_path), jobId);
  const engagementId = asString(result.engagement_id);
  if (engagementId) {
    add(`/engagements?id=${encodeURIComponent(engagementId)}`, engagementId);
  }
  const runId = asString(result.run_id);
  if (runId) add(`/runs?id=${encodeURIComponent(runId)}`, runId);
  const playbookRunId = asString(result.playbook_run_id);
  if (playbookRunId) {
    add(`/playbooks?run=${encodeURIComponent(playbookRunId)}`, playbookRunId);
  }
  return links;
}

export function parseAssistantEventKind(data) {
  if (typeof data !== 'string' || data.trim() === '') return '';
  let parsed;
  try {
    parsed = JSON.parse(data);
  } catch {
    return '';
  }
  const record = asRecord(parsed);
  if (!record) return '';
  for (const key of ['kind', 'event', 'type']) {
    const value = record[key];
    if (typeof value === 'string' && value.trim() !== '') return value.trim();
  }
  return '';
}

export function isAssistantEventKind(kind) {
  return typeof kind === 'string' && ASSISTANT_EVENT_KINDS.includes(kind);
}

export function optimisticAssistantMessage({
  threadId,
  text,
  id = `optimistic-${Date.now()}`,
  now = new Date().toISOString(),
} = {}) {
  return {
    id: String(id),
    thread_id: typeof threadId === 'string' ? threadId : '',
    role: 'operator',
    content_json: {text: typeof text === 'string' ? text : ''},
    context_json: {},
    usage_record_id: '',
    created_at: now,
  };
}
