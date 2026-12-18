import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, existsSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  effectiveL3Preview,
  oastFormFromSettings,
  parseApprovalProposalAction,
  summarizeActionClasses,
  validateOastSettingsForm,
} from '../lib/m6Ui.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const readJSON = (relative) => JSON.parse(read(relative));

const toolsClient = read('../components/ToolsClient.tsx');
const approvalList = read('../components/ApprovalList.tsx');
const m6Helper = read('../lib/m6Ui.mjs');
const approvalsClient = read('../components/ApprovalsClient.tsx');
const rateLimits = read('../components/RateLimitsClient.tsx');
const scopePolicy = read('../components/ScopePolicyPanel.tsx');
const types = read('../lib/types.ts');
const api = read('../lib/api.ts');
const apiPathsDts = read('../lib/apiPaths.d.mts');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');
const packageJSON = readJSON('../package.json');

const L3_PROPOSAL = {
  tool: 'nmap_scan',
  args: {target: '172.31.240.10', ports: '3000'},
  normalized_argv: [
    '/usr/bin/nmap',
    '-n',
    '-Pn',
    '-sT',
    '-p',
    '3000',
    '--',
    '172.31.240.10',
  ],
  image: 'rt-tools-apt:local',
  image_id: 'sha256:' + 'a'.repeat(64),
  scope_rule_count: 4,
  network_mode: 'gateway',
  risk: 'high',
  class: 'apt',
  approval_class: 'recon',
  action_key: 'scan',
  requires_approval: true,
  gateway_protocols: ['tcp'],
  resolved_ips: ['172.31.240.10'],
  matched_scope_rule_ids: ['rule-1'],
  l3_policy: {
    gateway: true,
    network_mode: 'gateway',
    segment_name: 'rt-l3-eng-1',
    segment_id: 'seg-1',
    segment_cidr: '172.30.1.0/24',
    allow: [{ip: '172.31.240.10', port: '3000', protocol: 'tcp'}],
    exclude: ['172.31.240.99'],
    dns_allow: ['app.example.test'],
    rate: {
      packets_per_second: 100,
      packet_burst: 200,
      connections_per_minute: 60,
      connection_burst: 10,
      max_concurrent: 2,
      dns_queries_per_minute: 60,
      dns_burst: 10,
    },
    effective_caps: {
      packets_per_second: 100,
      packet_burst: 200,
      connections_per_minute: 60,
      connection_burst: 10,
      max_concurrent: 2,
      dns_queries_per_minute: 60,
      dns_burst: 10,
    },
    matched_scope_rule_ids: ['rule-1'],
    resolved_ips: ['172.31.240.10'],
  },
  effective_l3_caps: {
    packets_per_second: 100,
    packet_burst: 200,
    connections_per_minute: 60,
    connection_burst: 10,
    max_concurrent: 2,
    dns_queries_per_minute: 60,
    dns_burst: 10,
  },
};

test('apiPaths exposes the OAST settings route and declarations', () => {
  assert.equal(apiPaths.oastSettings(), '/api/v1/settings/oast');
  assert.ok(apiPathsDts.includes('oastSettings: () => string'));
});

test('tool and OAST types/API client are wired', () => {
  for (const field of [
    'license',
    'license_note',
    'uses_credentials',
    'data_inputs',
    'gateway_protocols',
    'approval_class',
    'action_classes',
    'attack_technique_ids',
    'lab_profile',
    'internal',
  ]) {
    assert.ok(types.includes(field), `Tool type includes ${field}`);
  }
  assert.ok(types.includes('export type OastSettings'), 'OastSettings type exported');
  assert.ok(types.includes('export type OastSettingsInput'), 'OastSettingsInput type exported');
  assert.ok(types.includes('token_set'), 'token_set field present');
  assert.ok(api.includes('getOASTSettings'), 'getOASTSettings exported');
  assert.ok(api.includes('updateOASTSettings'), 'updateOASTSettings exported');
  assert.ok(api.includes('apiPaths.oastSettings()'), 'OAST API uses apiPaths.oastSettings');
  assert.ok(api.includes('OastSettingsInput'), 'OAST API uses OastSettingsInput');
});

test('parseApprovalProposalAction parses L3 gateway proposals safely', () => {
  const view = parseApprovalProposalAction(JSON.stringify(L3_PROPOSAL));
  assert.equal(view.valid, true);
  assert.equal(view.tool, 'nmap_scan');
  assert.deepEqual(view.argv, L3_PROPOSAL.normalized_argv);
  assert.equal(view.image, 'rt-tools-apt:local');
  assert.equal(view.imageId, L3_PROPOSAL.image_id);
  assert.equal(view.scopeRuleCount, 4);
  assert.deepEqual(view.matchedScopeRuleIds, ['rule-1']);
  assert.equal(view.networkMode, 'gateway');
  assert.equal(view.risk, 'high');
  assert.equal(view.approvalClass, 'recon');
  assert.equal(view.toolClass, 'apt');
  assert.equal(view.actionKey, 'scan');
  assert.equal(view.requiresApproval, true);
  assert.deepEqual(view.gatewayProtocols, ['tcp']);
  assert.deepEqual(view.resolvedIps, ['172.31.240.10']);
  assert.equal(view.l3Available, true);
  assert.equal(view.l3SegmentName, 'rt-l3-eng-1');
  assert.equal(view.l3SegmentCidr, '172.30.1.0/24');
  assert.deepEqual(view.l3Allow, [
    {target: '172.31.240.10', cidr: '', ip: '172.31.240.10', port: '3000', protocol: 'tcp'},
  ]);
  assert.deepEqual(view.l3Exclude, ['172.31.240.99']);
  assert.deepEqual(view.l3DnsAllow, ['app.example.test']);
  assert.equal(view.caps.packets_per_second, 100);
  assert.equal(view.caps.packet_burst, 200);
  assert.equal(view.caps.connections_per_minute, 60);
  assert.equal(view.caps.connection_burst, 10);
  assert.equal(view.caps.max_concurrent, 2);
  assert.equal(view.caps.dns_queries_per_minute, 60);
  assert.equal(view.caps.dns_burst, 10);
  assert.ok(view.parsedText.includes('"nmap_scan"'), 'pretty raw JSON retained in details');
});

test('parseApprovalProposalAction handles legacy, missing, malformed and hostile input', () => {
  const legacy = parseApprovalProposalAction(
    JSON.stringify({
      tool: 'http_fetch',
      argv: ['/usr/bin/curl', 'https://example.com'],
      image: 'rt-sandbox-web:local',
      image_id: 'sha256:legacy',
      scope_rule_count: 1,
      network_mode: 'proxy',
      l3_policy: {allow: [{cidr: '10.0.0.0/24', port: '443', protocol: 'tcp'}]},
      effective_l3_caps: {packets_per_second: 'bad'},
    }),
  );
  assert.equal(legacy.valid, true);
  assert.deepEqual(legacy.argv, ['/usr/bin/curl', 'https://example.com'], 'falls back to argv');
  assert.equal(legacy.networkMode, 'proxy');
  assert.deepEqual(legacy.l3Allow[0], {
    target: '10.0.0.0/24',
    cidr: '10.0.0.0/24',
    ip: '',
    port: '443',
    protocol: 'tcp',
  });
  assert.equal(legacy.caps, null, 'non-numeric caps are ignored');

  const script = '<img src=x onerror=alert(1)>';
  const hostile = parseApprovalProposalAction(
    JSON.stringify({tool: script, normalized_argv: ['a', script], license_note: script}),
  );
  assert.equal(hostile.valid, true);
  assert.equal(hostile.tool, script, 'hostile text stays a plain string');
  assert.ok(!('license_note' in hostile), 'unknown fields are not exposed');

  for (const raw of ['', '   ', '{bad json', '[]', '42', 'null', null, undefined, 7]) {
    const view = parseApprovalProposalAction(raw);
    assert.equal(view.valid, false, `invalid input ${String(raw)} is rejected gracefully`);
    assert.equal(view.tool, '');
    assert.deepEqual(view.argv, []);
    assert.equal(view.l3Available, false);
  }
  const malformed = parseApprovalProposalAction('{bad json');
  assert.equal(malformed.rawText, '{bad json', 'malformed raw text retained for safe fallback');

  const partial = parseApprovalProposalAction(
    JSON.stringify({
      tool: 'naabu_scan',
      normalized_argv: ['/usr/bin/naabu', 7, '-p', '80'],
      matched_scope_rule_ids: ['r2'],
      l3_policy: {matched_scope_rule_ids: ['r1'], resolved_ips: ['1.2.3.4']},
    }),
  );
  assert.deepEqual(partial.argv, ['/usr/bin/naabu', '-p', '80'], 'non-string argv items dropped');
  assert.deepEqual(partial.matchedScopeRuleIds, ['r2'], 'top-level matched ids win');
  assert.deepEqual(partial.resolvedIps, ['1.2.3.4'], 'l3 resolved IPs fallback');
});

test('summarizeActionClasses produces sorted safe entries', () => {
  assert.deepEqual(summarizeActionClasses({discover: 'recon', _default: 'scan'}), [
    {action: '_default', approvalClass: 'scan'},
    {action: 'discover', approvalClass: 'recon'},
  ]);
  assert.deepEqual(summarizeActionClasses({good: 'scan', bad: 7, empty: ''}), [
    {action: 'good', approvalClass: 'scan'},
  ]);
  assert.deepEqual(summarizeActionClasses(null), []);
  assert.deepEqual(summarizeActionClasses(['x']), []);
});

test('oastFormFromSettings and validateOastSettingsForm preserve write-only tokens', () => {
  assert.deepEqual(
    oastFormFromSettings({
      enabled: true,
      server_url: 'https://oast.example.test',
      allow_private: false,
      token_set: true,
    }),
    {
      enabled: true,
      server_url: 'https://oast.example.test',
      allow_private: false,
      token: '',
    },
  );
  assert.deepEqual(oastFormFromSettings(null), {
    enabled: false,
    server_url: '',
    allow_private: false,
    token: '',
  });

  const blankToken = validateOastSettingsForm({
    enabled: true,
    server_url: 'https://oast.example.test',
    allow_private: false,
    token: '',
  });
  assert.equal(blankToken.ok, true);
  assert.deepEqual(blankToken.payload, {
    enabled: true,
    server_url: 'https://oast.example.test',
    allow_private: false,
  });
  assert.ok(!('token' in blankToken.payload), 'blank token is omitted from PUT payload');

  const withToken = validateOastSettingsForm({
    enabled: true,
    server_url: ' http://127.0.0.1:8080 ',
    allow_private: true,
    token: '  secret-token-1  ',
  });
  assert.equal(withToken.ok, true);
  assert.deepEqual(withToken.payload, {
    enabled: true,
    server_url: 'http://127.0.0.1:8080',
    allow_private: true,
    token: 'secret-token-1',
  });

  const disabled = validateOastSettingsForm({
    enabled: false,
    server_url: '',
    allow_private: false,
    token: '',
  });
  assert.equal(disabled.ok, true);
  assert.equal(disabled.payload.server_url, '');

  const cases = [
    [{enabled: true, server_url: '', allow_private: false, token: ''}, 'urlRequired'],
    [
      {enabled: true, server_url: 'http://oast.example.test', allow_private: false, token: ''},
      'urlHttpPrivate',
    ],
    [
      {enabled: true, server_url: 'http://oast.example.test', allow_private: true, token: ''},
      'urlScheme',
    ],
    [
      {enabled: true, server_url: 'ftp://oast.example.test', allow_private: false, token: ''},
      'urlScheme',
    ],
    [
      {enabled: true, server_url: 'https://user:pass@oast.example.test', allow_private: false, token: ''},
      'urlUserinfo',
    ],
    [
      {enabled: true, server_url: 'https://oast.example.test/a', allow_private: false, token: ''},
      'urlPath',
    ],
    [
      {enabled: true, server_url: 'https://oast.example.test?x=1', allow_private: false, token: ''},
      'urlQuery',
    ],
    [
      {enabled: true, server_url: 'https://oast.example.test#frag', allow_private: false, token: ''},
      'urlQuery',
    ],
    [
      {enabled: true, server_url: 'https://oast.example.test/a b', allow_private: false, token: ''},
      'urlInvalid',
    ],
    [
      {enabled: true, server_url: 'https://oast.example.test', allow_private: false, token: 'bad token'},
      'tokenInvalid',
    ],
    [
      {enabled: true, server_url: 'https://169.254.169.254', allow_private: true, token: ''},
      'urlInvalid',
    ],
    [
      {enabled: true, server_url: 'http://127.0.0.1:8080', allow_private: false, token: ''},
      'urlHttpPrivate',
    ],
    [
      {enabled: true, server_url: 'https://127.0.0.1:8080', allow_private: false, token: ''},
      'urlHttpPrivate',
    ],
    [
      {enabled: true, server_url: 'https://' + 'a'.repeat(2040) + '.test', allow_private: false, token: ''},
      'urlTooLong',
    ],
  ];
  for (const [input, error] of cases) {
    const result = validateOastSettingsForm(input);
    assert.equal(result.ok, false, `expected failure for ${input.server_url}`);
    assert.equal(result.error, error, `expected ${error} for ${input.server_url}`);
    assert.ok(!JSON.stringify(result).includes(input.token || '__never__'), 'token is never echoed');
  }
});

test('effectiveL3Preview inherits, overrides and clamps to global caps', () => {
  const global = {
    packets_per_second: 100,
    packet_burst: 200,
    connections_per_minute: 60,
    connection_burst: 10,
    max_concurrent: 2,
    dns_queries_per_minute: 60,
    dns_burst: 10,
  };
  const inherit = effectiveL3Preview(global, {});
  assert.deepEqual(inherit.effective, global);
  assert.equal(inherit.clamped, false);
  assert.equal(inherit.source.packets_per_second, 'global');

  const override = effectiveL3Preview(global, {
    packets_per_second: 40,
    max_concurrent: 1,
    dns_queries_per_minute: 20,
  });
  assert.equal(override.effective.packets_per_second, 40);
  assert.equal(override.effective.max_concurrent, 1);
  assert.equal(override.effective.dns_queries_per_minute, 20);
  assert.equal(override.effective.packet_burst, 200);
  assert.equal(override.source.packets_per_second, 'override');
  assert.equal(override.source.packet_burst, 'global');
  assert.equal(override.clamped, false);

  const clamped = effectiveL3Preview(global, {
    packets_per_second: 500,
    dns_burst: 99,
  });
  assert.equal(clamped.effective.packets_per_second, 100);
  assert.equal(clamped.effective.dns_burst, 10);
  assert.equal(clamped.source.packets_per_second, 'clamped');
  assert.equal(clamped.source.dns_burst, 'clamped');
  assert.equal(clamped.clamped, true);
});

test('ToolsClient consumes all tool metadata safely and preserves states', () => {
  for (const field of [
    'license',
    'license_note',
    'network_mode',
    'class',
    'risk',
    'allowed_roles',
    'requires_approval',
    'approval_class',
    'action_classes',
    'attack_technique_ids',
    'gateway_protocols',
    'uses_credentials',
    'data_inputs',
  ]) {
    assert.ok(toolsClient.includes(field), `ToolsClient consumes ${field}`);
  }
  for (const key of [
    'networkGateway',
    'networkProxy',
    'networkOffline',
    'networkResearch',
    'networkLocal',
    'networkNone',
    'licenseLabel',
    'licenseNoteLabel',
    'approvalClassLabel',
    'actionClassesLabel',
    'attackTechniquesLabel',
    'gatewayProtocolsLabel',
    'usesCredentialsLabel',
    'dataInputsLabel',
  ]) {
    assert.ok(toolsClient.includes(`'${key}'`), `ToolsClient references translation key ${key}`);
  }
  assert.ok(toolsClient.includes('summarizeActionClasses(tool.action_classes)'));
  assert.ok(toolsClient.includes('<Badge'), 'network and metadata rendered as badges');
  assert.ok(toolsClient.includes('data-testid="tool-network-mode"'));
  assert.ok(toolsClient.includes('ToolsSkeleton'), 'loading skeleton preserved');
  assert.ok(toolsClient.includes('EmptyState'), 'empty state preserved');
  assert.ok(toolsClient.includes('ErrorState'), 'error state preserved');
  assert.ok(toolsClient.includes('!token'), 'token-required state preserved');
  assert.ok(toolsClient.includes('listTools('), 'tool catalog fetch preserved');
  assert.ok(toolsClient.includes('retryTick'), 'refresh/retry state preserved');
  assert.ok(toolsClient.includes('whitespace-pre-wrap break-words'), 'license note is safe text');
  assert.ok(!toolsClient.includes('dangerouslySetInnerHTML'));
  assert.ok(!/<h4[\s>]/.test(toolsClient));
});

test('ToolsClient renders the OAST settings section without exposing tokens', () => {
  for (const key of ['oastTitle', 'oastEnabled', 'oastServerUrl', 'oastAllowPrivate', 'oastAllowPrivateWarning', 'oastTokenLabel', 'oastTokenSet', 'oastTokenMasked', 'oastSave', 'oastSaved']) {
    assert.ok(toolsClient.includes(key), `ToolsClient references ${key}`);
  }
  assert.ok(toolsClient.includes('getOASTSettings('), 'OAST GET wired');
  assert.ok(toolsClient.includes('updateOASTSettings('), 'OAST PUT wired');
  assert.ok(toolsClient.includes('token_set'), 'token_set drives masked indicator');
  assert.ok(toolsClient.includes('type="password"'), 'token input is password');
  assert.ok(toolsClient.includes('autoComplete="off"'), 'token input autocomplete off');
  assert.ok(toolsClient.includes('validateOastSettingsForm(form)'), 'client-side validation runs before PUT');
  assert.ok(toolsClient.includes('oastFormFromSettings(saved)'), 'form resets/clears token after save');
  assert.ok(!toolsClient.includes('console.log'), 'no secret logging');
  assert.ok(!/testConnection|testOAST|oastTest/i.test(toolsClient), 'no test-connection button');
  assert.ok(toolsClient.includes('CardTitle as="h3"'), 'OAST card title nests under page h2');
});

test('ApprovalList and ApprovalsClient render the safe L3 proposal summary', () => {
  for (const fragment of [
    'parseApprovalProposalAction',
    'ApprovalProposalSummary',
    'proposed_action_json',
    'l3Allow',
    'l3DnsAllow',
    'l3Exclude',
    'gatewayProtocols',
    'approval-l3-summary',
    'approval-argv',
    'approval-network-mode',
    'rawProposedAction',
  ]) {
    assert.ok(approvalList.includes(fragment), `ApprovalList includes ${fragment}`);
  }
  for (const field of [
    'normalized_argv',
    'image_id',
    'scope_rule_count',
    'matched_scope_rule_ids',
    'approval_class',
    'network_mode',
    'l3_policy',
    'effective_l3_caps',
  ]) {
    assert.ok(m6Helper.includes(field), `parseApprovalProposalAction handles ${field}`);
  }
  assert.ok(approvalList.includes('proposedActionMalformed'), 'malformed proposal fallback translated');
  assert.ok(approvalList.includes('proposedActionEmpty'), 'missing proposal fallback translated');
  assert.ok(!approvalList.includes('dangerouslySetInnerHTML'));
  assert.ok(!/<h4[\s>]/.test(approvalList));
  assert.ok(approvalsClient.includes('ApprovalProposalSummary'), 'approval inbox detail uses the summary');
  assert.ok(!approvalsClient.includes('proposedText'), 'raw JSON dump replaced in approval inbox');
});

test('L3 rate policy UI has validation help, effective preview and approval warning', () => {
  for (const key of [
    'l3Warning',
    'l3EffectiveRule',
    'l3LimitsHint',
    'l3RangeInvalid',
    'l3GatewayEnabled',
    'l3OverrideAboveGlobal',
    'l3InvalidateApprovalsWarning',
    'l3PreviewHint',
    'l3GlobalValue',
    'l3SourceGlobal',
    'l3SourceOverride',
    'l3SourceClamped',
  ]) {
    assert.ok(
      rateLimits.includes(`'${key}'`) || scopePolicy.includes(`'${key}'`),
      `L3 UI references translation key ${key}`,
    );
  }
  assert.ok(scopePolicy.includes('effectiveL3Preview('), 'live effective preview uses min/inherit helper');
  assert.ok(scopePolicy.includes('getEffectiveL3Rate('), 'effective endpoint still loaded');
  assert.ok(scopePolicy.includes('data-testid={`l3-effective-${capsKey}`}'));
  assert.ok(scopePolicy.includes('l3InvalidateApprovalsWarning'));
  assert.ok(scopePolicy.includes('cloud_enabled: Boolean(policy?.cloud_enabled)'), 'cloud_enabled preserved');
  assert.ok(scopePolicy.includes('phase3_enabled: Boolean(policy?.phase3_enabled)'), 'phase3 preserved');
  assert.ok(scopePolicy.includes('lab_profiles: Array.isArray(policy?.lab_profiles)'), 'lab_profiles preserved');
  for (const source of [rateLimits, scopePolicy]) {
    assert.ok(!source.includes('dangerouslySetInnerHTML'));
    assert.ok(!/<h4[\s>]/.test(source));
  }
});

test('M6 message keys exist in EN and VI with matching placeholders', () => {
  const required = {
    Tools: [
      'networkGateway',
      'networkProxy',
      'networkOffline',
      'networkResearch',
      'networkLocal',
      'networkNone',
      'internalTool',
      'licenseLabel',
      'licenseNoteLabel',
      'approvalClassLabel',
      'actionClassesLabel',
      'actionDefault',
      'attackTechniquesLabel',
      'gatewayProtocolsLabel',
      'usesCredentialsLabel',
      'usesCredentialsYes',
      'usesCredentialsNo',
      'dataInputsLabel',
      'labProfileLabel',
      'noneLabel',
      'oastTitle',
      'oastHint',
      'oastLoading',
      'oastLoadErrorTitle',
      'oastEnabled',
      'oastEnabledHint',
      'oastServerUrl',
      'oastServerUrlPlaceholder',
      'oastServerUrlHint',
      'oastAllowPrivate',
      'oastAllowPrivateWarning',
      'oastTokenLabel',
      'oastTokenSet',
      'oastTokenNotSet',
      'oastTokenMasked',
      'oastTokenPlaceholder',
      'oastTokenKeepPlaceholder',
      'oastTokenHint',
      'oastSave',
      'oastSaved',
      'oastSaveErrorTitle',
      'oastUrlRequired',
      'oastUrlTooLong',
      'oastUrlInvalid',
      'oastUrlScheme',
      'oastUrlHttpPrivate',
      'oastUrlUserinfo',
      'oastUrlQuery',
      'oastUrlPath',
      'oastUrlHost',
      'oastTokenInvalid',
    ],
    Approvals: [
      'toolLabel',
      'networkModeLabel',
      'effectiveRiskLabel',
      'effectiveApprovalClassLabel',
      'toolClassLabel',
      'actionKeyLabel',
      'imageLabel',
      'imageDigestLabel',
      'argvLabel',
      'scopeRulesLabel',
      'matchedRulesLabel',
      'matchedRuleIdsLabel',
      'resolvedIPsLabel',
      'l3SummaryTitle',
      'l3AllowRulesLabel',
      'l3NoAllowRules',
      'l3SegmentLabel',
      'l3DnsAllowLabel',
      'l3ExcludesLabel',
      'gatewayProtocolsLabel',
      'effectiveCapsTitle',
      'capPacketsPerSecond',
      'capPacketBurst',
      'capConnectionsPerMinute',
      'capConnectionBurst',
      'capMaxConcurrent',
      'capDNSQueriesPerMinute',
      'capDNSBurst',
      'rawProposedAction',
      'proposedActionMalformed',
      'proposedActionEmpty',
    ],
    RateLimits: ['l3EffectiveRule'],
    Engagements: [
      'l3InvalidateApprovalsWarning',
      'l3PreviewHint',
      'l3GlobalValue',
      'l3SourceLabel',
      'l3SourceGlobal',
      'l3SourceOverride',
      'l3SourceClamped',
    ],
  };
  const placeholders = (value) => [...value.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
  for (const [section, keys] of Object.entries(required)) {
    for (const key of keys) {
      assert.equal(typeof en[section]?.[key], 'string', `en.${section}.${key} exists`);
      assert.equal(typeof vi[section]?.[key], 'string', `vi.${section}.${key} exists`);
      assert.ok(en[section][key].trim().length > 0, `en.${section}.${key} non-empty`);
      assert.ok(vi[section][key].trim().length > 0, `vi.${section}.${key} non-empty`);
      assert.deepEqual(placeholders(vi[section][key]), placeholders(en[section][key]));
    }
  }
  assert.match(en.Tools.oastTitle, /OAST\s*\/\s*Interactsh/);
  assert.match(en.Tools.oastAllowPrivateWarning, /metadata/i);
  assert.match(en.Tools.oastTokenHint, /write-only|never displayed/i);
  assert.match(en.RateLimits.l3EffectiveRule, /invalidates pending/i);
  assert.match(en.Engagements.l3InvalidateApprovalsWarning, /invalidates pending/i);
});

test('M6 browser smoke infrastructure is pinned and wired', () => {
  assert.equal(
    packageJSON.devDependencies['@playwright/test'],
    '1.66.1',
    'Playwright test dependency is pinned exactly',
  );
  const version = packageJSON.devDependencies['@playwright/test'];
  assert.match(version, /^\d+\.\d+\.\d+$/);
  assert.ok(packageJSON.scripts['test:browser']?.includes('playwright test tests/browser'));
  const lock = readJSON('../package-lock.json');
  assert.equal(lock.packages['node_modules/@playwright/test'].version, version);
  assert.ok(existsSync(new URL('./browser/m6-ui.spec.mjs', import.meta.url)), 'browser spec exists');
  const spec = read('./browser/m6-ui.spec.mjs');
  assert.ok(spec.includes('RT_WEB_BROWSER_SMOKE'), 'browser spec honors RT_WEB_BROWSER_SMOKE');
  assert.ok(spec.includes('page.route'), 'browser spec mocks API via page.route');
  assert.ok(spec.includes('SKIP'), 'browser spec has clear skip logging');
  for (const expected of [
    '/api/v1/tools',
    '/api/v1/settings/oast',
    '/api/v1/settings/rate-limits',
    '/api/v1/approvals',
  ]) {
    assert.ok(spec.includes(expected), `browser spec mocks ${expected}`);
  }
});
