import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  ASSISTANT_CONTEXT_KEYS,
  assistantContextLabelKey,
  detectAssistantContext,
} from '../lib/assistantContext.mjs';
import {
  ASSISTANT_ACTION_STATUSES,
  ASSISTANT_ACTION_TITLE_KEYS,
  ASSISTANT_CONSEQUENCE_KEYS,
  ASSISTANT_FIELD_LABEL_KEYS,
  ASSISTANT_STATUS_LABEL_KEYS,
  assistantActionCardRefresh,
  assistantActionErrorKey,
  assistantActionTitleKey,
  assistantConsequenceKey,
  assistantFieldLabel,
  assistantPendingCount,
  assistantResultLinks,
  assistantStatusKey,
  assistantTextLength,
  canConfirmAssistantAction,
  isActiveAssistantThread,
  isAssistantEventKind,
  isCurrentAssistantRequest,
  isSafeAssistantHref,
  mergeAssistantActionResult,
  optimisticAssistantMessage,
  orderAssistantActions,
  parseAssistantAction,
  parseAssistantContent,
  parseAssistantEventKind,
  parseAssistantSummary,
} from '../lib/assistantUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const readJSON = (relative) => JSON.parse(read(relative));

const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');
const globalAssistant = read('../components/GlobalAssistant.tsx');
const actionCard = read('../components/AssistantActionCard.tsx');
const appShell = read('../components/AppShell.tsx');
const engagementDetail = read('../components/EngagementDetail.tsx');
const statsClient = read('../components/StatsClient.tsx');
const runLib = read('../lib/run.ts');
const api = read('../lib/api.ts');
const apiPathsDts = read('../lib/apiPaths.d.mts');
const types = read('../lib/types.ts');
const nextConfig = read('../next.config.ts');

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) => {
    const full = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flatten(value, full)
      : [full];
  });
}

function flattenValues(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) => {
    const full = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flattenValues(value, full)
      : [[full, value]];
  });
}

function lookup(root, path) {
  let current = root;
  for (const part of path.split('.')) {
    if (!current || typeof current !== 'object') return undefined;
    current = current[part];
  }
  return current;
}

function placeholders(value) {
  return [...String(value).matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort();
}

test('assistant apiPaths build exact encoded routes and queries', () => {
  assert.equal(apiPaths.assistantThreads(), '/api/v1/assistant/threads');
  assert.equal(apiPaths.assistantThreads({limit: 30}), '/api/v1/assistant/threads?limit=30');
  assert.equal(
    apiPaths.assistantThreads({limit: 30, before: 'a/b c'}),
    '/api/v1/assistant/threads?limit=30&before=a%2Fb+c',
  );
  assert.equal(apiPaths.assistantThread('t/1'), '/api/v1/assistant/threads/t%2F1');
  assert.equal(
    apiPaths.assistantThreadMessages('t/1', {limit: 100, before: 'x&y'}),
    '/api/v1/assistant/threads/t%2F1/messages?limit=100&before=x%26y',
  );
  assert.equal(
    apiPaths.assistantThreadEvents('t/1'),
    '/api/v1/assistant/threads/t%2F1/events',
  );
  assert.equal(
    apiPaths.assistantThreadActions('t/1', {status: 'pending,executing', limit: 20}),
    '/api/v1/assistant/threads/t%2F1/actions?status=pending%2Cexecuting&limit=20',
  );
  assert.equal(
    apiPaths.assistantActionConfirm('a/1'),
    '/api/v1/assistant/actions/a%2F1/confirm',
  );
  assert.equal(
    apiPaths.assistantActionReject('a/1'),
    '/api/v1/assistant/actions/a%2F1/reject',
  );
  for (const name of [
    'assistantThreads',
    'assistantThread',
    'assistantThreadMessages',
    'assistantThreadEvents',
    'assistantThreadActions',
    'assistantActionConfirm',
    'assistantActionReject',
  ]) {
    assert.ok(apiPathsDts.includes(`${name}:`), `apiPaths.d.mts declares ${name}`);
  }
  for (const name of [
    'listAssistantThreads',
    'createAssistantThread',
    'getAssistantThread',
    'listAssistantMessages',
    'postAssistantMessage',
    'listAssistantActions',
    'confirmAssistantAction',
    'rejectAssistantAction',
  ]) {
    assert.ok(api.includes(`export function ${name}(`), `api exports ${name}`);
  }
  assert.ok(api.includes('apiPaths.assistantThreads(params)'));
  assert.ok(api.includes('apiPaths.assistantThreadMessages(threadId, params)'));
  assert.ok(api.includes('apiPaths.assistantActionConfirm(actionId)'));
  assert.ok(api.includes('apiPaths.assistantActionReject(actionId)'));
  assert.ok(api.includes('};\nexport type UsageStatsParams'), 'api.ts keeps a newline before exported types');
  assert.ok(!api.includes('payload_json'), 'client API never accepts payload_json');
  assert.ok(!api.includes('console.log'), 'API client never logs bodies');
  for (const typeName of [
    'AssistantThread',
    'AssistantMessage',
    'AssistantAction',
    'AssistantActionSummary',
    'AssistantCitation',
    'AssistantContext',
    'AssistantPostResponse',
  ]) {
    assert.ok(types.includes(`export type ${typeName}`), `types exports ${typeName}`);
  }
});

test('detectAssistantContext covers every whitelisted route and suggestion pair', () => {
  const cases = [
    ['/', '', 'dashboard', {}, ['dashboardOverview', 'dashboardAttention']],
    [
      '/engagements',
      '?id=eng-1',
      'engagements',
      {engagement_id: 'eng-1'},
      ['engagementsSummary', 'createCampaign'],
    ],
    [
      '/runs',
      '?id=run-1&engagement_id=eng-1',
      'runs',
      {run_id: 'run-1', engagement_id: 'eng-1'},
      ['runStatus', 'runFailure'],
    ],
    [
      '/findings',
      '?engagement_id=eng-1&run_id=run-1&finding_id=fin-1',
      'findings',
      {engagement_id: 'eng-1', run_id: 'run-1', finding_id: 'fin-1'},
      ['findingsSummary', 'findingDetail'],
    ],
    [
      '/reports',
      '?engagement_id=eng-1&id=run-1',
      'reports',
      {engagement_id: 'eng-1', run_id: 'run-1'},
      ['reportsLatest', 'reportSummary'],
    ],
    [
      '/approvals',
      '?id=appr-1&engagement_id=eng-1',
      'approvals',
      {approval_id: 'appr-1', engagement_id: 'eng-1'},
      ['approvalsPending', 'approvalDetail'],
    ],
    ['/playbooks', '', 'playbooks', {}, ['playbooksAvailable', 'playbookSteps']],
    [
      '/cve-library',
      '?id=cve-2024-1234',
      'cveLibrary',
      {cve_id: 'CVE-2024-1234'},
      ['cveSummary', 'cveExploitability'],
    ],
    [
      '/curator',
      '?run=cur-1',
      'curator',
      {curator_run_id: 'cur-1'},
      ['curatorStatus', 'kbCoverage'],
    ],
    ['/stats', '', 'stats', {}, ['usageSummary', 'costDrivers']],
    ['/logs', '', 'logs', {}, ['logsRecent', 'logsErrors']],
    ['/settings/tools', '', 'tools', {}, ['toolsOverview', 'toolLookup']],
    [
      '/topology',
      '?engagement_id=eng-1&asset_id=asset-1',
      'topology',
      {engagement_id: 'eng-1', asset_id: 'asset-1'},
      ['topologySummary', 'topologyAssets'],
    ],
    [
      '/policy',
      '?engagement_id=eng-1&tab=approvals',
      'policy',
      {engagement_id: 'eng-1', selected_tab: 'approvals'},
      ['policySummary', 'policyApprovalMode'],
    ],
    [
      '/vault',
      '?engagement_id=eng-1&loot_id=loot-1',
      'vault',
      {engagement_id: 'eng-1', loot_id: 'loot-1'},
      ['vaultEntries', 'lootSummary'],
    ],
    ['/settings/lab', '', 'lab', {}, ['labServices', 'labSettings']],
    ['/settings/cloud', '', 'cloud', {}, ['cloudSettings', 'cloudAccounts']],
    [
      '/settings/rate-limits',
      '',
      'rateLimits',
      {},
      ['rateLimitSummary', 'rateLimitRules'],
    ],
    [
      '/settings/cve-research',
      '',
      'cveResearch',
      {},
      ['cveResearchStatus', 'cveCuratorStatus'],
    ],
    ['/providers', '', 'providers', {}, ['providersStatus', 'providerModels']],
    ['/settings', '', 'settings', {}, ['settingsSummary', 'settingsHelp']],
    ['/settings/general', '', 'settings', {}, ['settingsSummary', 'settingsHelp']],
  ];
  for (const [pathname, search, pageKey, expected, suggestions] of cases) {
    const detection = detectAssistantContext({pathname, search, locale: 'en'});
    assert.equal(detection.pagePath, pathname, `${pathname} pagePath`);
    assert.equal(detection.pageKey, pageKey, `${pathname} pageKey`);
    assert.deepEqual(
      detection.context,
      {page_path: pathname, locale: 'en', ...expected},
      `${pathname} context`,
    );
    assert.deepEqual(detection.suggestionKeys, suggestions, `${pathname} suggestions`);
    assert.ok(detection.suggestionKeys.every((key) => lookup(en, `Assistant.suggestions.${key}`)));
    if (pageKey) {
      assert.ok(lookup(en, `Assistant.pages.${pageKey}`), `${pageKey} has a page label`);
      assert.equal(assistantContextLabelKey(pageKey), `pages.${pageKey}`);
    }
  }
  assert.equal(assistantContextLabelKey('unknown'), '');
  assert.equal(detectAssistantContext({pathname: '/not-real'}).pageKey, '');
  assert.deepEqual(detectAssistantContext({pathname: '/not-real'}).suggestionKeys, []);
});

test('detectAssistantContext strips locale, ignores unsafe keys and caps context', () => {
  const stripped = detectAssistantContext({
    pathname: '/vi/runs',
    search: '?id=run-1',
    locale: 'vi',
  });
  assert.equal(stripped.pagePath, '/runs');
  assert.deepEqual(stripped.context, {
    page_path: '/runs',
    locale: 'vi',
    run_id: 'run-1',
  });
  assert.equal(
    detectAssistantContext({pathname: '/en/settings/tools', locale: 'en'}).pagePath,
    '/settings/tools',
  );
  assert.equal(detectAssistantContext({pathname: '/en', locale: 'en'}).pagePath, '/');
  assert.equal(detectAssistantContext({pathname: '/vi', locale: 'vi'}).pagePath, '/');

  const ignored = detectAssistantContext({
    pathname: '/engagements',
    search:
      '?id=eng-1&token=secret&cookie=session&email=a%40b.test&severity=high&q=free+text&foo=bar',
    locale: 'en',
  });
  assert.deepEqual(ignored.context, {
    page_path: '/engagements',
    locale: 'en',
    engagement_id: 'eng-1',
  });
  for (const key of ['token', 'cookie', 'email', 'severity', 'q', 'foo']) {
    assert.ok(!(key in ignored.context));
  }

  const invalid = detectAssistantContext({
    pathname: '/engagements',
    search: '?id=%20bad%20id&engagement_id=ok-1',
    locale: 'en',
  });
  assert.deepEqual(invalid.context, {page_path: '/engagements', locale: 'en'});
  assert.deepEqual(
    detectAssistantContext({pathname: '/runs', search: '?id=-bad'}).context,
    {page_path: '/runs', locale: 'en'},
  );
  assert.deepEqual(
    detectAssistantContext({pathname: '/cve-library', search: '?id=cve-2024-1'}).context,
    {page_path: '/cve-library', locale: 'en'},
  );
  assert.deepEqual(
    detectAssistantContext({pathname: '/policy', search: '?tab=secrets'}).context,
    {page_path: '/policy', locale: 'en'},
  );
  const longId = 'a'.repeat(400);
  assert.deepEqual(
    detectAssistantContext({pathname: '/runs', search: `?id=${longId}`}).context,
    {page_path: '/runs', locale: 'en'},
  );
  const longPath = `/${'x'.repeat(400)}`;
  const cappedPath = detectAssistantContext({pathname: longPath});
  assert.ok(
    new TextEncoder().encode(cappedPath.pagePath).length <= 256,
    'page_path stays within 256 bytes',
  );
  const capped = detectAssistantContext({
    pathname: '/policy',
    search: '?engagement_id=eng-1&tab=policy',
  });
  assert.ok(Object.keys(capped.context).length <= 20);
  assert.ok(new TextEncoder().encode(JSON.stringify(capped.context)).length <= 4096);
  assert.ok(ASSISTANT_CONTEXT_KEYS.includes('page_path'));
  assert.ok(!ASSISTANT_CONTEXT_KEYS.includes('token'));
  assert.ok(!ASSISTANT_CONTEXT_KEYS.includes('cookie'));
});

test('isSafeAssistantHref accepts only validated relative UI paths', () => {
  for (const href of [
    '/',
    '/engagements?id=eng-1',
    '/runs?id=run-1',
    '/findings?finding_id=fin-1',
    '/reports?id=rep-1',
    '/approvals?id=appr-1',
    '/playbooks?run=pb-1',
    '/cve-library?id=CVE-2024-1234',
    '/curator?run=cur-1',
    '/stats',
    '/logs?file=app.log',
    '/settings/tools',
    '/topology?engagement_id=eng-1',
    '/policy?tab=approvals',
    '/vault?loot_id=loot-1',
    '/settings/cloud',
    '/providers',
    '/runs?id=a%20b',
  ]) {
    assert.equal(isSafeAssistantHref(href), true, `${href} is safe`);
  }
  for (const href of [
    '',
    'https://evil.test',
    'http://evil.test/runs',
    '//evil.test/runs',
    'javascript:alert(1)',
    'data:text/html,<script>x</script>',
    '/runs\\evil',
    '/runs\nnext',
    '/runs%5cevil',
    '/runs%0anext',
    `/${'a'.repeat(600)}`,
  ]) {
    assert.equal(isSafeAssistantHref(href), false, `${JSON.stringify(href)} is rejected`);
  }
  assert.equal(isSafeAssistantHref(null), false);
  assert.equal(isSafeAssistantHref(42), false);
});

test('parseAssistantContent handles plain, structured, invalid and truncated content', () => {
  assert.deepEqual(parseAssistantContent('hello'), {
    text: 'hello',
    citations: [],
    truncated: false,
    invalid: false,
  });
  assert.deepEqual(parseAssistantContent('{"text":"hi"}'), {
    text: 'hi',
    citations: [],
    truncated: false,
    invalid: false,
  });
  const structured = parseAssistantContent(
    JSON.stringify({
      text: 'answer',
      truncated: true,
      citations: [
        {label: 'Run', href: '/runs?id=run-1'},
        {label: 'Bad scheme', href: 'javascript:alert(1)'},
        {label: 'Bad path', href: '//evil.test'},
        {label: '', href: '/runs'},
        {label: 'Second', href: '/engagements?id=eng-1'},
      ],
    }),
  );
  assert.equal(structured.text, 'answer');
  assert.equal(structured.truncated, true);
  assert.equal(structured.invalid, false);
  assert.deepEqual(structured.citations, [
    {label: 'Run', href: '/runs?id=run-1'},
    {label: 'Second', href: '/engagements?id=eng-1'},
  ]);
  const unknown = parseAssistantContent({summary: 'not assistant content'});
  assert.equal(unknown.text, '');
  assert.equal(unknown.invalid, true);
  assert.deepEqual(unknown.citations, []);
  assert.equal(parseAssistantContent([1, 2, 3]).invalid, true);
  assert.equal(parseAssistantContent(null).invalid, true);
  assert.equal(parseAssistantContent('<b>not html</b>').text, '<b>not html</b>');
});

const POLICY_FIELDS = [
  'name',
  'client',
  'contract_ref',
  'authorized_by',
  'valid_from',
  'valid_to',
  'profile',
  'environment',
  'trace_capture_mode',
  'status',
  'notes',
  'type',
  'value',
  'ports',
  'note',
  'approval_mode',
  'passive_sources_enabled',
  'allowed_packs_tools',
  'max_rate_per_min',
  'auto_web_research',
  'cve_watch_enabled',
  'default_budget_tokens',
  'l3_gateway_enabled',
  'l3_max_packets_per_second',
  'l3_max_packet_burst',
  'l3_max_connections_per_minute',
  'l3_max_connection_burst',
  'l3_max_concurrent',
  'l3_dns_queries_per_minute',
  'l3_dns_burst',
  'cloud_enabled',
  'phase3_enabled',
  'lab_profiles',
  'campaign_rules_json',
  'caps_json',
  'step_up_classes_json',
  'allowed_capabilities_json',
  'goal',
  'model_routing',
  'model_routing_role',
  'playbook',
  'version',
  'playbook_param',
  'run_action',
  'reason',
];

const ALL_CONSEQUENCES = [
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

const ACTION_TYPES = [
  'engagement.create',
  'engagement.update',
  'engagement.activate',
  'engagement.archive',
  'scope.add',
  'scope.delete',
  'policy.update',
  'run.start',
  'playbook.run',
  'report.request',
  'run.control',
  'cleanup.propose',
];

function makeAction(overrides = {}) {
  return {
    id: 'act-1',
    thread_id: 'thr-1',
    request_message_id: 'msg-1',
    reply_message_id: 'msg-2',
    action_type: 'engagement.create',
    status: 'pending',
    summary_json: {
      complete: true,
      target: {
        kind: 'engagement',
        id: 'eng-1',
        label: 'Acme Q1',
        ui_path: '/engagements?id=eng-1',
      },
      fields: POLICY_FIELDS.map((key) => ({key, value: `value-${key}`})),
      consequences: ALL_CONSEQUENCES,
    },
    payload_hash: 'a'.repeat(64),
    result_json: {},
    error_code: '',
    error_message: '',
    created_at: '2026-12-19T10:00:00Z',
    updated_at: '2026-12-19T10:00:00Z',
    expires_at: '2026-12-19T11:00:00Z',
    confirmed_at: '',
    executed_at: '',
    ...overrides,
  };
}

test('parseAssistantAction narrows views without exposing payload_json', () => {
  const parsed = parseAssistantAction(makeAction());
  assert.ok(parsed);
  assert.equal(parsed.summary_json.complete, true);
  assert.equal(parsed.summary_json.target.label, 'Acme Q1');
  assert.equal(parsed.summary_json.fields.length, POLICY_FIELDS.length);
  assert.deepEqual(parsed.summary_json.consequences, ALL_CONSEQUENCES);
  assert.ok(!JSON.stringify(parsed).includes('payload_json'));
  assert.ok(!('payload_json' in parsed));
  assert.equal(parseAssistantAction(makeAction({status: 'unknown'})), null);
  assert.equal(parseAssistantAction({id: 'x'}), null);
  assert.equal(parseAssistantAction(null), null);
  assert.equal(
    parseAssistantSummary({
      complete: 'yes',
      target: {kind: 'run', id: 'run-1', label: 'Run'},
      fields: [{key: ''}, {key: 'status', from: 'running', to: 'paused'}],
      consequences: ['startsRun', 'unknownConsequence', 7],
    }).complete,
    false,
  );
  const summary = parseAssistantSummary({
    complete: true,
    target: {kind: 'run', id: 'run-1', label: 'Run'},
    fields: [{key: ''}, {key: 'status', from: 'running', to: 'paused'}],
    consequences: ['startsRun', 'unknownConsequence', 7],
  });
  assert.equal(summary.complete, true);
  assert.equal(summary.target.kind, 'run');
  assert.deepEqual(summary.fields, [{key: 'status', from: 'running', to: 'paused'}]);
  assert.deepEqual(summary.consequences, ['startsRun']);
});

test('orderAssistantActions keeps pending oldest first and terminals newest first', () => {
  const actions = [];
  for (let index = 0; index < 3; index += 1) {
    actions.push(
      makeAction({
        id: `pending-${index}`,
        status: index === 0 ? 'executing' : 'pending',
        created_at: `2026-12-19T10:0${index}:00Z`,
      }),
    );
  }
  for (let index = 0; index < 22; index += 1) {
    actions.push(
      makeAction({
        id: `terminal-${index}`,
        status: index % 2 === 0 ? 'succeeded' : 'rejected',
        created_at: `2026-12-18T10:${String(index).padStart(2, '0')}:00Z`,
        updated_at: `2026-12-19T09:${String(index).padStart(2, '0')}:00Z`,
      }),
    );
  }
  actions.push(makeAction({id: 'bad-status', status: 'deleted'}));
  const ordered = orderAssistantActions(actions);
  assert.equal(ordered.length, 20);
  assert.deepEqual(
    ordered.slice(0, 3).map((action) => action.id),
    ['pending-1', 'pending-2', 'pending-0'],
  );
  assert.equal(ordered[3].id, 'terminal-21');
  assert.equal(ordered[ordered.length - 1].id, 'terminal-5');
  assert.ok(!ordered.some((action) => action.id === 'bad-status'));
  assert.equal(assistantPendingCount(actions), 3);
  assert.equal(assistantPendingCount([{status: 'succeeded'}]), 0);
});

test('action card refresh preserves same-id error/busy/reject state and resets on id change', () => {
  const state = {
    actionId: 'act-1',
    review: true,
    rejecting: true,
    reason: 'not safe',
    busy: true,
    error: 'action_stale',
  };
  assert.equal(assistantActionCardRefresh(state, 'act-1'), state);
  const preserved = assistantActionCardRefresh(state, 'act-1');
  assert.equal(preserved.error, 'action_stale');
  assert.equal(preserved.busy, true);
  assert.equal(preserved.rejecting, true);
  assert.equal(preserved.review, true);
  assert.equal(preserved.reason, 'not safe');
  assert.deepEqual(assistantActionCardRefresh(state, 'act-2'), {
    actionId: 'act-2',
    review: false,
    rejecting: false,
    reason: '',
    busy: false,
    error: '',
  });
});

test('assistant request and send guards reject stale thread/request completions', () => {
  assert.equal(isCurrentAssistantRequest(2, 2, 'thr-1', 'thr-1'), true);
  assert.equal(isCurrentAssistantRequest(1, 2, 'thr-1', 'thr-1'), false);
  assert.equal(isCurrentAssistantRequest(2, 2, 'thr-1', 'thr-2'), false);
  assert.equal(isCurrentAssistantRequest(2, 2, '', ''), true);
  assert.equal(isActiveAssistantThread('thr-1', 'thr-1'), true);
  assert.equal(isActiveAssistantThread('thr-1', 'thr-2'), false);
  assert.equal(isActiveAssistantThread('', ''), false);
});

test('confirm gating requires pending, complete summary and a payload hash', () => {
  const action = makeAction();
  const complete = parseAssistantSummary(action.summary_json);
  assert.equal(canConfirmAssistantAction(action, complete, false), true);
  assert.equal(canConfirmAssistantAction(action, complete, true), false);
  assert.equal(canConfirmAssistantAction(action, {...complete, complete: false}, false), false);
  assert.equal(canConfirmAssistantAction({...action, status: 'executing'}, complete, false), false);
  assert.equal(canConfirmAssistantAction({...action, payload_hash: '  '}, complete, false), false);
  assert.equal(canConfirmAssistantAction(null, complete, false), false);
  assert.equal(canConfirmAssistantAction(action, null, false), false);
  assert.equal(assistantTextLength('abc'), 3);
  assert.equal(assistantTextLength('a😀'), 2);
  assert.equal(assistantTextLength(''), 0);
});

test('confirm result merges above action result for contract result links', () => {
  const action = makeAction({
    status: 'succeeded',
    result_json: {ui_path: '/runs?id=stale'},
  });
  const merged = mergeAssistantActionResult(action, {
    run_id: 'run-1',
    job_id: 'job-1',
    ui_path: '/runs?id=run-1',
  });
  assert.ok(merged);
  assert.deepEqual(merged.result_json, {
    run_id: 'run-1',
    job_id: 'job-1',
    ui_path: '/runs?id=run-1',
  });
  const links = assistantResultLinks(merged);
  assert.ok(links.some((link) => link.href === '/runs?id=run-1' && link.label === 'job-1'));
  assert.ok(!links.some((link) => link.href === '/runs?id=stale'));
  const fallback = mergeAssistantActionResult(action, null);
  assert.ok(fallback);
  assert.deepEqual(fallback.result_json, {ui_path: '/runs?id=stale'});
  assert.equal(mergeAssistantActionResult(null, {run_id: 'run-1'}), null);
});

test('assistant labels, result links and event parsing stay safe', () => {
  for (const actionType of ACTION_TYPES) {
    assert.equal(assistantActionTitleKey(actionType), ASSISTANT_ACTION_TITLE_KEYS[actionType]);
    assert.ok(assistantActionTitleKey(actionType).startsWith('actions.'));
  }
  for (const status of ASSISTANT_ACTION_STATUSES) {
    assert.equal(assistantStatusKey(status), ASSISTANT_STATUS_LABEL_KEYS[status]);
  }
  for (const consequence of ALL_CONSEQUENCES) {
    assert.equal(assistantConsequenceKey(consequence), `consequences.${consequence}`);
  }
  assert.equal(assistantConsequenceKey('unknown'), '');
  assert.equal(assistantActionErrorKey('action_stale'), 'actionStale');
  assert.equal(assistantActionErrorKey('action_cross_thread'), 'actionCrossThread');

  for (const raw of Object.keys(ASSISTANT_FIELD_LABEL_KEYS)) {
    const label = assistantFieldLabel(raw);
    assert.ok(label, `${raw} has a label`);
    assert.equal(label.key, ASSISTANT_FIELD_LABEL_KEYS[raw]);
  }
  assert.deepEqual(assistantFieldLabel('params.target'), {
    key: 'fields.playbookParam',
    values: {key: 'target'},
  });
  assert.deepEqual(assistantFieldLabel('model_routing.analyst'), {
    key: 'fields.modelRoutingRole',
    values: {role: 'analyst'},
  });
  assert.equal(assistantFieldLabel('unknown'), null);

  const action = makeAction({
    status: 'succeeded',
    result_json: {
      ui_path: '/runs?id=run-1',
      engagement_id: 'eng 1',
      run_id: 'run/1',
      playbook_run_id: 'pb-1',
      job_id: 'job-1',
    },
  });
  const links = assistantResultLinks(action);
  assert.ok(links.every((link) => isSafeAssistantHref(link.href)));
  assert.ok(links.some((link) => link.href === '/runs?id=run-1' && link.label === 'job-1'));
  assert.ok(links.some((link) => link.href === '/engagements?id=eng%201'));
  assert.ok(links.some((link) => link.href === '/runs?id=run%2F1'));
  assert.ok(links.some((link) => link.href === '/playbooks?run=pb-1'));
  assert.ok(!links.some((link) => link.href.startsWith('/reports')), 'no non-contract report_id fallback');
  const unsafe = assistantResultLinks(
    makeAction({
      status: 'succeeded',
      summary_json: {
        complete: true,
        target: {kind: 'run', id: 'run-1', label: 'Run', ui_path: 'javascript:alert(1)'},
        fields: [],
        consequences: [],
      },
      result_json: {ui_path: '//evil.test', run_id: 'run-1'},
    }),
  );
  assert.ok(unsafe.every((link) => !link.href.includes('evil')));
  assert.ok(unsafe.some((link) => link.href === '/runs?id=run-1'));

  assert.equal(parseAssistantEventKind('{"kind":"assistant_reply"}'), 'assistant_reply');
  assert.equal(parseAssistantEventKind('{"event":"assistant_action_proposed"}'), 'assistant_action_proposed');
  assert.equal(parseAssistantEventKind('not json'), '');
  assert.equal(parseAssistantEventKind('{"kind":42}'), '');
  assert.equal(isAssistantEventKind('assistant_reply'), true);
  assert.equal(isAssistantEventKind('assistant_action'), true);
  assert.equal(isAssistantEventKind('assistant_unknown'), false);
  assert.equal(isAssistantEventKind('run.status'), false);

  const optimistic = optimisticAssistantMessage({
    threadId: 'thr-1',
    text: 'hello',
    id: 'optimistic-1',
    now: '2026-12-19T10:00:00Z',
  });
  assert.equal(optimistic.role, 'operator');
  assert.deepEqual(optimistic.content_json, {text: 'hello'});
  assert.equal(optimistic.thread_id, 'thr-1');
  assert.equal(optimistic.id, 'optimistic-1');
});

const REQUIRED_TOP_LEVEL = [
  'launcherLabel',
  'panelTitle',
  'close',
  'newChat',
  'threads',
  'emptyTitle',
  'emptyBody',
  'inputLabel',
  'placeholder',
  'send',
  'sending',
  'loading',
  'loadingThreads',
  'errorTitle',
  'retry',
  'sendError',
  'liveReconnecting',
  'liveOffline',
  'citationsLabel',
  'noToken',
  'apiUnavailable',
  'characterCount',
  'actionTrayLabel',
  'actionPendingCount',
  'reviewAction',
  'confirmAction',
  'rejectAction',
  'actionConfirming',
  'actionSucceeded',
  'actionFailed',
  'actionRejected',
  'actionExpired',
  'actionSuperseded',
  'actionStale',
  'actionInProgress',
  'actionCrossThread',
  'actionExpiresIn',
  'actionConfirmHint',
  'actionRejectReason',
  'actionRejectPlaceholder',
  'actionResultOpen',
  'actionNoResult',
  'cancel',
];

const REQUIRED_ACTIONS = [
  'engagementCreate',
  'engagementUpdate',
  'engagementActivate',
  'engagementArchive',
  'scopeAdd',
  'scopeDelete',
  'policyUpdate',
  'runStart',
  'playbookRun',
  'reportRequest',
  'runControl',
  'cleanupPropose',
];

const REQUIRED_FIELDS = [
  'name',
  'client',
  'contractRef',
  'authorizedBy',
  'validFrom',
  'validTo',
  'profile',
  'environment',
  'traceCaptureMode',
  'status',
  'notes',
  'scopeType',
  'scopeValue',
  'ports',
  'note',
  'approvalMode',
  'passiveSourcesEnabled',
  'allowedPacksTools',
  'maxRatePerMin',
  'autoWebResearch',
  'cveWatchEnabled',
  'defaultBudgetTokens',
  'l3GatewayEnabled',
  'l3MaxPacketsPerSecond',
  'l3MaxPacketBurst',
  'l3MaxConnectionsPerMinute',
  'l3MaxConnectionBurst',
  'l3MaxConcurrent',
  'l3DNSQueriesPerMinute',
  'l3DNSBurst',
  'cloudEnabled',
  'phase3Enabled',
  'labProfiles',
  'campaignRulesJson',
  'capsJson',
  'stepUpClassesJson',
  'allowedCapabilitiesJson',
  'goal',
  'modelRouting',
  'modelRoutingRole',
  'playbook',
  'version',
  'playbookParam',
  'runAction',
  'reason',
];

const REQUIRED_CONSEQUENCES = [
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

const REQUIRED_PAGES = [
  'dashboard',
  'engagements',
  'runs',
  'findings',
  'reports',
  'approvals',
  'playbooks',
  'cveLibrary',
  'curator',
  'stats',
  'logs',
  'tools',
  'topology',
  'policy',
  'vault',
  'lab',
  'cloud',
  'rateLimits',
  'cveResearch',
  'providers',
  'settings',
];

const REQUIRED_SUGGESTIONS = [
  'dashboardOverview',
  'dashboardAttention',
  'engagementsSummary',
  'createCampaign',
  'runStatus',
  'runFailure',
  'findingsSummary',
  'findingDetail',
  'reportsLatest',
  'reportSummary',
  'approvalsPending',
  'approvalDetail',
  'playbooksAvailable',
  'playbookSteps',
  'cveSummary',
  'cveExploitability',
  'curatorStatus',
  'kbCoverage',
  'usageSummary',
  'costDrivers',
  'logsRecent',
  'logsErrors',
  'toolsOverview',
  'toolLookup',
  'topologySummary',
  'topologyAssets',
  'policySummary',
  'policyApprovalMode',
  'vaultEntries',
  'lootSummary',
  'labServices',
  'labSettings',
  'cloudSettings',
  'cloudAccounts',
  'rateLimitSummary',
  'rateLimitRules',
  'cveResearchStatus',
  'cveCuratorStatus',
  'providersStatus',
  'providerModels',
  'settingsSummary',
  'settingsHelp',
];

test('Assistant namespace has exact required keys with independent EN/VI copy', () => {
  assert.ok(en.Assistant && vi.Assistant, 'Assistant namespace exists');
  assert.deepEqual(flatten(vi.Assistant).sort(), flatten(en.Assistant).sort());
  for (const key of REQUIRED_TOP_LEVEL) {
    assert.equal(typeof en.Assistant[key], 'string', `Assistant.${key} EN`);
    assert.equal(typeof vi.Assistant[key], 'string', `Assistant.${key} VI`);
    assert.ok(en.Assistant[key].trim() !== '', `Assistant.${key} EN non-empty`);
    assert.ok(vi.Assistant[key].trim() !== '', `Assistant.${key} VI non-empty`);
    assert.notEqual(en.Assistant[key], vi.Assistant[key], `Assistant.${key} translated`);
  }
  for (const key of ['pending', 'executing', 'succeeded', 'failed', 'rejected', 'expired', 'superseded']) {
    assert.ok(en.Assistant.status[key] && vi.Assistant.status[key], `status.${key}`);
    assert.notEqual(en.Assistant.status[key], vi.Assistant.status[key]);
  }
  for (const key of REQUIRED_ACTIONS) {
    assert.ok(en.Assistant.actions[key] && vi.Assistant.actions[key], `actions.${key}`);
    assert.notEqual(en.Assistant.actions[key], vi.Assistant.actions[key]);
  }
  for (const key of REQUIRED_FIELDS) {
    assert.ok(en.Assistant.fields[key] && vi.Assistant.fields[key], `fields.${key}`);
    assert.notEqual(en.Assistant.fields[key], vi.Assistant.fields[key]);
  }
  for (const key of REQUIRED_CONSEQUENCES) {
    assert.ok(en.Assistant.consequences[key] && vi.Assistant.consequences[key], `consequences.${key}`);
    assert.notEqual(en.Assistant.consequences[key], vi.Assistant.consequences[key]);
  }
  for (const key of REQUIRED_PAGES) {
    assert.ok(en.Assistant.pages[key] && vi.Assistant.pages[key], `pages.${key}`);
    assert.notEqual(en.Assistant.pages[key], vi.Assistant.pages[key]);
  }
  for (const key of REQUIRED_SUGGESTIONS) {
    assert.ok(en.Assistant.suggestions[key] && vi.Assistant.suggestions[key], `suggestions.${key}`);
    assert.notEqual(en.Assistant.suggestions[key], vi.Assistant.suggestions[key]);
  }

  const enValues = flattenValues(en.Assistant);
  const viMap = new Map(flattenValues(vi.Assistant));
  for (const [key, value] of enValues) {
    assert.equal(typeof value, 'string', `${key} should be a string`);
    assert.ok(value.trim() !== '', `${key} should not be empty`);
    assert.ok(!value.includes('...') && !value.includes('…'), `${key} has no ellipsis`);
    assert.equal(viMap.get(key), vi.Assistant && lookup(vi.Assistant, key), `${key} VI exists`);
    assert.notEqual(value, viMap.get(key), `${key} has independent VI copy`);
    assert.deepEqual(
      placeholders(viMap.get(key)),
      placeholders(value),
      `${key} placeholders match`,
    );
  }
  assert.ok(en.Assistant.fields.playbookParam.includes('{key}'));
  assert.ok(vi.Assistant.fields.playbookParam.includes('{key}'));
  assert.ok(en.Assistant.fields.modelRoutingRole.includes('{role}'));
  assert.ok(vi.Assistant.fields.modelRoutingRole.includes('{role}'));

  for (const key of [
    'kindAssistantMessage',
    'kindAssistantReply',
    'kindAssistantAction',
    'kindAssistantActionProposed',
    'kindAssistantActionSucceeded',
    'kindAssistantActionFailed',
    'kindAssistantActionRejected',
    'actorAssistant',
  ]) {
    assert.ok(en.Events[key] && vi.Events[key], `Events.${key}`);
    assert.notEqual(en.Events[key], vi.Events[key], `Events.${key} translated`);
  }
  assert.ok(en.Stats.roleAssistant && vi.Stats.roleAssistant);
  assert.notEqual(en.Stats.roleAssistant, vi.Stats.roleAssistant);
});

test('action fixtures resolve every title, field, consequence and status in EN/VI', () => {
  for (const actionType of ACTION_TYPES) {
    const parsed = parseAssistantAction(makeAction({action_type: actionType}));
    assert.ok(parsed, `${actionType} parses`);
    const titleKey = assistantActionTitleKey(actionType);
    assert.ok(titleKey, `${actionType} has a title key`);
    for (const messages of [en, vi]) {
      assert.ok(lookup(messages, `Assistant.${titleKey}`), `${actionType} title translation`);
      for (const field of parsed.summary_json.fields) {
        const label = assistantFieldLabel(field.key);
        assert.ok(label, `${actionType} field ${field.key} has label`);
        const value = lookup(messages, `Assistant.${label.key}`);
        assert.equal(typeof value, 'string', `${actionType}.${field.key} label value`);
        assert.ok(value.trim() !== '', `${actionType}.${field.key} label non-empty`);
        for (const placeholder of Object.keys(label.values)) {
          assert.ok(
            value.includes(`{${placeholder}}`),
            `${actionType}.${field.key} label has {${placeholder}}`,
          );
        }
      }
      for (const consequence of parsed.summary_json.consequences) {
        assert.ok(
          lookup(messages, `Assistant.consequences.${consequence}`),
          `${actionType} consequence ${consequence}`,
        );
      }
      for (const status of ASSISTANT_ACTION_STATUSES) {
        assert.ok(
          lookup(messages, `Assistant.status.${status}`),
          `${actionType} status ${status}`,
        );
      }
      assert.ok(
        lookup(messages, `Assistant.${assistantActionErrorKey('action_stale')}`),
        `${actionType} stale error copy`,
      );
    }
  }
});

test('GlobalAssistant and AssistantActionCard source follow the safety contract', () => {
  assert.match(globalAssistant, /^'use client';/);
  assert.ok(globalAssistant.includes('useToken'));
  assert.ok(globalAssistant.includes("useTranslations('Assistant')"));
  assert.ok(globalAssistant.includes('useLocale'));
  assert.ok(globalAssistant.includes('usePathname'));
  assert.ok(globalAssistant.includes('subscribeSSE'));
  assert.ok(globalAssistant.includes("'rt.assistant.threadId'"));
  assert.ok(globalAssistant.includes('role="dialog"'));
  assert.ok(globalAssistant.includes('aria-labelledby="global-assistant-title"'));
  assert.ok(globalAssistant.includes('aria-expanded'));
  assert.ok(globalAssistant.includes("event.key !== 'Escape'"));
  assert.ok(globalAssistant.includes('SafeMarkdown'));
  assert.ok(globalAssistant.includes('AssistantActionCard'));
  assert.ok(globalAssistant.includes('next-intl'));
  assert.ok(globalAssistant.includes('bootstrapToken'));
  assert.ok(globalAssistant.includes('createAssistantThread'));
  assert.ok(globalAssistant.includes('postAssistantMessage'));
  assert.ok(globalAssistant.includes('listAssistantActions'));
  assert.ok(globalAssistant.includes('orderAssistantActions'));
  assert.ok(globalAssistant.includes('parseAssistantEventKind'));
  assert.ok(globalAssistant.includes('isSafeAssistantHref') === false, 'href safety lives in helper');
  assert.ok(globalAssistant.includes('isCurrentAssistantRequest'));
  assert.ok(globalAssistant.includes('isActiveAssistantThread(sendThreadId, activeThreadIdRef.current)'));
  assert.ok(globalAssistant.includes('sendEpoch'), 'thread creation is bound to the send epoch');
  assert.ok(globalAssistant.includes('assistantTextLength(text) > MAX_MESSAGE_LENGTH'));
  assert.ok(globalAssistant.includes('getAssistantThread(storedId)'));
  assert.ok(globalAssistant.includes('const locked = loadingThreads || sending || encoding'));
  assert.ok(globalAssistant.includes('disabled={locked}'));
  assert.ok(globalAssistant.includes('panel.showModal()'));
  assert.ok(globalAssistant.includes('panel.show()'));
  assert.ok(globalAssistant.includes('handleThreadChange(thread.id)'));
  assert.ok(globalAssistant.includes('addChatImages'));
  for (const key of ['contextLabel', 'panelSubtitle', 'inputHint', 'assistantNote', 'suggestionsLabel']) {
    assert.ok(!globalAssistant.includes(`t('${key}')`));
    assert.equal(en.Assistant[key], undefined, `unused Assistant.${key} stays removed`);
  }
  // Chat bubbles show only the time; the sender is an accessible name, not a visible label.
  assert.ok(!globalAssistant.includes('<strong className="text-xs text-text">{roleLabel}</strong>'));
  assert.ok(globalAssistant.includes("aria-label={t(isOperator ? 'roleOperator' : 'roleAssistant')}"));
  assert.ok(globalAssistant.includes('<time dateTime={message.created_at}'));
  // The launcher is an icon-only logo button with an accessible name.
  assert.ok(globalAssistant.includes("aria-label={t('launcherLabel')}"));
  assert.doesNotMatch(globalAssistant, />\s*\{t\('launcherLabel'\)\}\s*</, 'launcher has no visible text label');
  assert.ok(!globalAssistant.includes('dangerouslySetInnerHTML'));
  assert.ok(!globalAssistant.includes('setToken('));
  assert.ok(!globalAssistant.includes('Authorization'));
  assert.ok(!globalAssistant.includes('placeholder="Token'));
  assert.ok(!globalAssistant.includes('payload_json'));

  assert.ok(actionCard.includes('confirmAssistantAction'));
  assert.ok(actionCard.includes('rejectAssistantAction'));
  assert.ok(actionCard.includes('thread_id: threadId'));
  assert.ok(actionCard.includes('payload_hash: current.payload_hash'));
  assert.ok(actionCard.includes('reason: reason.trim() || undefined'));
  assert.ok(actionCard.includes('type="button"'));
  assert.ok(actionCard.includes('assistantActionCardRefresh(previous, action.id)'));
  assert.ok(actionCard.includes('disabled={!canConfirm || busy || isExecuting}'));
  assert.ok(actionCard.includes('loading={busy || isExecuting}'));
  assert.ok(actionCard.includes('controlsVisible'));
  assert.ok(actionCard.includes('canConfirmAssistantAction(current, summary, busy)'));
  assert.ok(actionCard.includes('mergeAssistantActionResult(response.action, response.result)'));
  assert.ok(actionCard.includes('parseAssistantSummary'));
  assert.ok(actionCard.includes('assistantResultLinks'));
  assert.ok(!actionCard.includes('dangerouslySetInnerHTML'));
  assert.ok(!actionCard.includes('payload_json'));
  assert.ok(!actionCard.includes('href={current.'), 'no model/action text used directly as href');

  assert.equal((appShell.match(/<GlobalAssistant \/>/g) ?? []).length, 1);
  assert.ok(appShell.includes("from './GlobalAssistant'"));
  assert.ok(engagementDetail.includes('SupervisorChat'));
  assert.ok(engagementDetail.includes('<SupervisorChat'));
  assert.ok(statsClient.includes("'assistant'"));
  assert.ok(statsClient.includes("assistant: 'roleAssistant'"));
  for (const event of [
    'assistant_message',
    'assistant_reply',
    'assistant_action',
    'assistant_action_proposed',
    'assistant_action_succeeded',
    'assistant_action_failed',
    'assistant_action_rejected',
  ]) {
    assert.ok(runLib.includes(`${event}: 'kind`), `run.ts maps ${event}`);
  }
  assert.ok(runLib.includes("assistant: 'actorAssistant'"));
  assert.ok(nextConfig.includes("output: 'export'"));
  assert.ok(existsSync(new URL('../app/[locale]/settings/tools/page.tsx', import.meta.url)));
  assert.ok(!existsSync(new URL('../app/[locale]/tools/page.tsx', import.meta.url)));
});

test('chat feedback thumbs: api paths, shared component contract and EN/VI copy', () => {
  assert.equal(
    apiPaths.assistantMessageFeedback('th 1', 'm/1'),
    '/api/v1/assistant/threads/th%201/messages/m%2F1/feedback',
  );
  assert.equal(
    apiPaths.supervisorMessageFeedback('th', 'm'),
    '/api/v1/supervisor/threads/th/messages/m/feedback',
  );

  const api = read('../lib/api.ts');
  assert.ok(api.includes('export async function setChatMessageFeedback('));
  assert.ok(api.includes("method: 'DELETE'"), 'rating 0 clears via DELETE');
  assert.ok(api.includes("jsonInit('PUT', {rating})"));

  const feedback = read('../components/MessageFeedback.tsx');
  assert.ok(feedback.includes("useTranslations('ChatFeedback')"));
  assert.ok(feedback.includes('aria-pressed={pressed}'), 'buttons expose toggle state');
  assert.ok(feedback.includes('aria-label={label}'), 'icon-only buttons have accessible names');
  assert.ok(feedback.includes('role="group"'));
  assert.ok(feedback.includes('setOverride(next)'), 'optimistic update before the request');
  assert.ok(feedback.includes('setOverride(previous)'), 'rolls back on error');
  assert.ok(feedback.includes("previous === value ? 0 : value"), 'pressing the active thumb clears it');
  assert.ok(feedback.includes('role="alert"'), 'save errors are announced');

  const assistant = read('../components/GlobalAssistant.tsx');
  assert.ok(assistant.includes("import MessageFeedback from '@/components/MessageFeedback'"));
  assert.ok(assistant.includes('kind="assistant"'));
  assert.ok(assistant.includes("message.role === 'assistant' && !isPending"), 'only real assistant replies are rateable');
  assert.ok(assistant.includes('rating={message.feedback_rating}'));

  const supervisor = read('../components/SupervisorChat.tsx');
  assert.ok(supervisor.includes("import MessageFeedback from '@/components/MessageFeedback'"));
  assert.ok(supervisor.includes('kind="supervisor"'));
  assert.ok(supervisor.includes("message.role === 'supervisor' && !isPending"));
  assert.ok(supervisor.includes('rating={message.feedback_rating}'));

  const en = readJSON('../messages/en.json').ChatFeedback;
  const vi = readJSON('../messages/vi.json').ChatFeedback;
  const keys = ['groupLabel', 'saveError', 'thumbsDown', 'thumbsUp'];
  assert.deepEqual(Object.keys(en).sort(), keys);
  assert.deepEqual(Object.keys(vi).sort(), keys);
  for (const key of keys) assert.notEqual(en[key], vi[key], `ChatFeedback.${key} is translated`);
});

test('global assistant paginates message history with a before-cursor', () => {
  const assistant = read('../components/GlobalAssistant.tsx');
  // Message history is fetched as pages carrying next_before, not one big list.
  assert.ok(assistant.includes('async function messagePage('), 'has a message page helper');
  assert.ok(
    assistant.includes('apiPaths.assistantThreadMessages(threadId, {limit: 100, before})'),
    'message page uses limit + before cursor',
  );
  assert.ok(!assistant.includes('listAssistantMessages('), 'no longer loads the whole history at once');
  // "Load older" walks the cursor backwards and prepends.
  assert.ok(assistant.includes('async function loadOlderMessages('), 'has a load-older handler');
  assert.ok(assistant.includes('messagePage(threadId, messageCursor)'), 'load-older passes the cursor');
  assert.ok(assistant.includes("t('loadOlder')") && assistant.includes("t('loadingOlder')"), 'renders the control');
  assert.ok(assistant.includes('setMessageCursor(page.next_before'), 'advances the cursor from next_before');
  // Live reloads keep already-loaded older messages instead of dropping them.
  assert.ok(assistant.includes('mergeMessageHistory(prev, msgPage.data)'), 'live reload merges, not replaces');

  const en = readJSON('../messages/en.json').Assistant;
  const vi = readJSON('../messages/vi.json').Assistant;
  for (const key of ['loadOlder', 'loadingOlder']) {
    assert.equal(typeof en[key], 'string', `en Assistant.${key}`);
    assert.equal(typeof vi[key], 'string', `vi Assistant.${key}`);
  }

  // Boundary: the cursor is placed in the query only when present.
  const first = apiPaths.assistantThreadMessages('th-1', {limit: 100});
  assert.ok(!first.includes('before='), 'first page has no before cursor');
  const older = apiPaths.assistantThreadMessages('th-1', {limit: 100, before: 'cur-123'});
  assert.ok(older.includes('before=cur-123'), 'older page carries the before cursor');
  assert.ok(older.includes('limit=100'));
});
