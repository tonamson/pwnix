import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, existsSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  LAB_PROFILES,
  LAB_POLICY_V2_DEFAULTS,
  isUnsetLabTimestamp,
  labEnableRequiresConfirm,
  labServiceCanStop,
  labSettingsFormFromResponse,
  labSettingsUpdatePayload,
  policyUpdatePayloadFrom,
  toggleLabListValue,
} from '../lib/labUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const readJSON = (relative) => JSON.parse(read(relative));

const client = read('../components/LabClient.tsx');
const page = read('../app/[locale]/settings/lab/page.tsx');
const layout = read('../app/[locale]/settings/layout.tsx');
const types = read('../lib/types.ts');
const api = read('../lib/api.ts');
const apiPathsDts = read('../lib/apiPaths.d.mts');
const labUi = read('../lib/labUi.mjs');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');
const nextConfig = read('../next.config.ts');

const LAB_MESSAGE_KEYS = [
  'title',
  'subtitle',
  'refresh',
  'loading',
  'loadErrorTitle',
  'retry',
  'cancel',
  'close',
  'securityWarningTitle',
  'securityWarning',
  'disabledByDefaultTitle',
  'disabledByDefault',
  'settingsTitle',
  'settingsHint',
  'settingsUpdatedAt',
  'labProfilesTitle',
  'labProfilesHint',
  'profileIsolated',
  'profileIsolatedHint',
  'profileWindows',
  'profileWindowsHint',
  'profileCloud',
  'profileCloudHint',
  'servicesTitle',
  'servicesHint',
  'available',
  'unavailable',
  'optional',
  'license',
  'labProfile',
  'image',
  'unavailableReason',
  'saveSettings',
  'saved',
  'saveError',
  'confirmEnableTitle',
  'confirmEnableDescription',
  'confirmEnable',
  'availabilityTitle',
  'availabilityHint',
  'runnersTitle',
  'runnersHint',
  'runnerWine',
  'runnerQemu',
  'imagesTitle',
  'imagesHint',
  'imageAvailable',
  'imageUnavailable',
  'reason',
  'skippedTitle',
  'skippedHint',
  'engagementTitle',
  'engagementHint',
  'engagementsLoadError',
  'noEngagements',
  'noEngagementsHint',
  'selectEngagement',
  'policyTitle',
  'policyHint',
  'policyLoadError',
  'policyCloudEnabled',
  'policyPhase3Enabled',
  'policyLabProfiles',
  'policyNoLabProfiles',
  'policyEnabled',
  'policyDisabled',
  'savePolicy',
  'policySaved',
  'policySaveError',
  'policyErrorEmpty',
  'managePolicy',
  'servicesTableTitle',
  'servicesTableHint',
  'servicesLoadError',
  'noServices',
  'noServicesHint',
  'service',
  'status',
  'health',
  'cleanupState',
  'created',
  'expires',
  'actions',
  'viewActions',
  'stopService',
  'stopping',
  'retryStop',
  'stopConfirmTitle',
  'stopConfirmDescription',
  'stopConfirmLabel',
  'stopRequested',
  'stopRequestedDescription',
  'stopError',
  'statusCreating',
  'statusRunning',
  'statusStopping',
  'statusStopped',
  'statusFailed',
  'statusCleaned',
  'healthUnknown',
  'healthHealthy',
  'healthUnhealthy',
  'cleanupNone',
  'cleanupRequested',
  'cleanupDone',
  'cleanupFailed',
  'serviceActionsTitle',
  'serviceActionsHint',
  'allowedActionsTitle',
  'serviceActionsEmpty',
  'requiresApproval',
  'mutating',
  'actionParams',
  'recordedActionsTitle',
  'noRecordedActions',
  'action',
  'approval',
];

test('apiPaths builds encoded lab settings, service, stop and action routes', () => {
  assert.equal(apiPaths.labSettings(), '/api/v1/settings/lab');
  assert.equal(
    apiPaths.labServices('eng/1'),
    '/api/v1/engagements/eng%2F1/lab/services',
  );
  assert.equal(
    apiPaths.labServiceStop('eng 1', 'svc/2'),
    '/api/v1/engagements/eng%201/lab/services/svc%2F2/stop',
  );
  assert.equal(
    apiPaths.labServiceActions('eng/1', 'svc?a=b'),
    '/api/v1/engagements/eng%2F1/lab/services/svc%3Fa%3Db/actions',
  );
  for (const key of ['labSettings', 'labServices', 'labServiceStop', 'labServiceActions']) {
    assert.ok(apiPathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }
});

test('Lab UI page is a static settings route and Settings keeps Cloud and Lab tabs', () => {
  assert.ok(page.includes("from '@/components/LabClient'"), 'page renders LabClient');
  assert.ok(page.includes('setRequestLocale(locale)'), 'page sets the request locale');
  assert.ok(!page.includes('useSearchParams'), 'static export forbids useSearchParams');
  assert.ok(!/\[[a-zA-Z]+\]/.test(page.replace('[locale]', '')), 'no nested dynamic route param');
  assert.ok(layout.includes("href: '/settings/lab'"), 'settings layout links the Lab tab');
  assert.ok(layout.includes("labelKey: 'tabLab'"), 'Lab tab label key present');
  assert.ok(layout.includes("href: '/settings/cloud'"), 'Cloud tab remains linked');
  assert.ok(layout.includes("labelKey: 'tabCloud'"), 'Cloud tab label key remains');
  assert.ok(layout.includes("href: '/settings/tools'"), 'Tools tab remains linked');
  assert.ok(en.Settings.tabLab && vi.Settings.tabLab, 'Lab tab translated in EN and VI');
  assert.ok(en.Settings.tabCloud && vi.Settings.tabCloud, 'Cloud tab translated in EN and VI');
  const sidebar = read('../components/Sidebar.tsx');
  // Task 2 IA: Settings is a single nav entry and Lab/Cloud live as grouped
  // settings tabs (no duplicate Sidebar entries).
  assert.ok(sidebar.includes("href: '/settings/general'"), 'Sidebar links the single Settings entry');
  assert.ok(sidebar.includes("matchPrefix: '/settings'"), 'Settings entry matches all settings routes');
  assert.ok(layout.includes("href: '/settings/lab'"), 'Lab tab remains in grouped settings layout');
  assert.ok(layout.includes("href: '/settings/cloud'"), 'Cloud tab remains in grouped settings layout');
  assert.ok(sidebar.includes('activeNavHref('), 'most specific nav link stays active');
  assert.ok(en.Nav.lab && vi.Nav.lab && en.Nav.cloud && vi.Nav.cloud, 'Nav Lab/Cloud keys exist');
});

test('labUi helpers gate confirmation and preserve complete policy payloads', () => {
  assert.deepEqual(LAB_PROFILES, ['lab-isolated', 'lab-windows', 'lab-cloud']);
  assert.deepEqual(labSettingsFormFromResponse(null), {
    allowed_lab_profiles: [],
    enabled_services: [],
  });
  assert.deepEqual(
    labSettingsFormFromResponse({
      allowed_lab_profiles: ['lab-isolated', '', 7],
      enabled_services: ['sliver', null],
    }),
    {allowed_lab_profiles: ['lab-isolated'], enabled_services: ['sliver']},
  );

  assert.equal(
    labEnableRequiresConfirm({allowed_lab_profiles: [], enabled_services: []}),
    false,
  );
  assert.equal(
    labEnableRequiresConfirm({allowed_lab_profiles: ['lab-isolated'], enabled_services: []}),
    true,
  );
  assert.equal(
    labEnableRequiresConfirm({allowed_lab_profiles: [], enabled_services: ['sliver']}),
    true,
  );

  assert.deepEqual(
    labSettingsUpdatePayload(
      {allowed_lab_profiles: ['lab-isolated'], enabled_services: ['sliver']},
      true,
    ),
    {
      allowed_lab_profiles: ['lab-isolated'],
      enabled_services: ['sliver'],
      confirm: true,
    },
  );
  assert.deepEqual(
    labSettingsUpdatePayload({allowed_lab_profiles: [], enabled_services: []}, false),
    {allowed_lab_profiles: [], enabled_services: [], confirm: false},
  );

  assert.deepEqual(toggleLabListValue(['lab-isolated'], 'lab-windows', true), [
    'lab-isolated',
    'lab-windows',
  ]);
  assert.deepEqual(toggleLabListValue(['lab-isolated'], 'lab-isolated', true), [
    'lab-isolated',
  ]);
  assert.deepEqual(toggleLabListValue(['lab-isolated', 'lab-windows'], 'lab-isolated', false), [
    'lab-windows',
  ]);

  assert.equal(labServiceCanStop('creating'), true);
  assert.equal(labServiceCanStop('running'), true);
  for (const status of ['stopping', 'stopped', 'failed', 'cleaned']) {
    assert.equal(labServiceCanStop(status), false, `${status} cannot be stopped again`);
  }

  const loadedPolicy = {
    engagement_id: 'eng-1',
    approval_mode: 'strict',
    passive_sources_enabled: ['passive-dns'],
    allowed_packs_tools: ['nmap_scan'],
    max_rate_per_min: 30,
    auto_web_research: true,
    cve_watch_enabled: true,
    default_budget_tokens: 4000,
    l3_gateway_enabled: true,
    l3_max_packets_per_second: 50,
    l3_max_packet_burst: 80,
    l3_max_connections_per_minute: 30,
    l3_max_connection_burst: 10,
    l3_max_concurrent: 2,
    l3_dns_queries_per_minute: 20,
    l3_dns_burst: 5,
    cloud_enabled: true,
    phase3_enabled: false,
    lab_profiles: ['lab-cloud'],
    campaign_rules_json: '[{"id":"deny-recon","action_class":"recon","decision":"deny"}]',
    caps_json: '{"max_hosts":5,"max_actions":20}',
    step_up_classes_json: '["c2_listener","recon"]',
    allowed_capabilities_json: '["NET_RAW"]',
    updated_at: '2026-12-19T00:00:00Z',
  };
  const payload = policyUpdatePayloadFrom(loadedPolicy, {
    cloud_enabled: false,
    phase3_enabled: true,
    lab_profiles: ['lab-isolated', 'lab-windows'],
  });
  assert.deepEqual(payload, {
    approval_mode: 'strict',
    passive_sources_enabled: ['passive-dns'],
    allowed_packs_tools: ['nmap_scan'],
    max_rate_per_min: 30,
    auto_web_research: true,
    cve_watch_enabled: true,
    default_budget_tokens: 4000,
    l3_gateway_enabled: true,
    l3_max_packets_per_second: 50,
    l3_max_packet_burst: 80,
    l3_max_connections_per_minute: 30,
    l3_max_connection_burst: 10,
    l3_max_concurrent: 2,
    l3_dns_queries_per_minute: 20,
    l3_dns_burst: 5,
    cloud_enabled: false,
    phase3_enabled: true,
    lab_profiles: ['lab-isolated', 'lab-windows'],
    campaign_rules_json: '[{"id":"deny-recon","action_class":"recon","decision":"deny"}]',
    caps_json: '{"max_hosts":5,"max_actions":20}',
    step_up_classes_json: '["c2_listener","recon"]',
    allowed_capabilities_json: '["NET_RAW"]',
  });
  assert.deepEqual(loadedPolicy.lab_profiles, ['lab-cloud'], 'source policy not mutated');
  assert.equal(loadedPolicy.campaign_rules_json, payload.campaign_rules_json);
  assert.equal(loadedPolicy.caps_json, payload.caps_json);
  assert.equal(loadedPolicy.step_up_classes_json, payload.step_up_classes_json);
  assert.equal(loadedPolicy.allowed_capabilities_json, payload.allowed_capabilities_json);
  const defaultsPayload = policyUpdatePayloadFrom({}, {});
  assert.equal(defaultsPayload.campaign_rules_json, LAB_POLICY_V2_DEFAULTS.campaign_rules_json);
  assert.equal(defaultsPayload.caps_json, LAB_POLICY_V2_DEFAULTS.caps_json);
  assert.equal(defaultsPayload.step_up_classes_json, LAB_POLICY_V2_DEFAULTS.step_up_classes_json);
  assert.equal(defaultsPayload.allowed_capabilities_json, LAB_POLICY_V2_DEFAULTS.allowed_capabilities_json);
  assert.equal(isUnsetLabTimestamp('1970-01-01T00:00:00.000000000Z'), true);
  assert.equal(isUnsetLabTimestamp('0001-01-01T00:00:00Z'), true);
  assert.equal(isUnsetLabTimestamp(''), true);
  assert.equal(isUnsetLabTimestamp('2026-12-19T00:00:00Z'), false);
  assert.notEqual(payload.passive_sources_enabled, loadedPolicy.passive_sources_enabled);

  // Every non-opt-in field must be present for the replacing PUT.
  for (const field of [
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
  ]) {
    assert.ok(Object.prototype.hasOwnProperty.call(payload, field), `payload includes ${field}`);
  }
  assert.ok(labUi.includes('override.lab_profiles'), 'helper supports lab profile override');
});

test('ScopePolicyPanel preserves V2 policy fields and lab helpers render epoch timestamps as unset', () => {
  const scopePolicy = read('../components/ScopePolicyPanel.tsx');
  assert.ok(scopePolicy.includes("from '@/lib/labUi.mjs'"), 'ScopePolicyPanel uses shared V2 defaults');
  for (const field of [
    'campaign_rules_json',
    'caps_json',
    'step_up_classes_json',
    'allowed_capabilities_json',
  ]) {
    assert.ok(scopePolicy.includes(`${field}:`), `ScopePolicyPanel payload includes ${field}`);
    assert.ok(scopePolicy.includes(`policy?.${field}`), `ScopePolicyPanel preserves loaded ${field}`);
    assert.ok(labUi.includes(field), `labUi payload includes ${field}`);
    assert.ok(types.includes(field), `types.ts includes ${field}`);
  }
  assert.ok(labUi.includes('isUnsetLabTimestamp'), 'labUi exports unset timestamp helper');
  assert.ok(client.includes('isUnsetLabTimestamp'), 'LabClient uses unset timestamp helper');
});

test('LabClient covers settings confirmation, availability and service stop flow', () => {
  for (const fn of [
    'getLabSettings',
    'updateLabSettings',
    'listEngagements',
    'getPolicy',
    'updatePolicy',
    'listLabServices',
    'stopLabService',
    'getLabServiceActions',
  ]) {
    assert.ok(client.includes(fn), `LabClient uses ${fn}`);
  }
  assert.ok(client.includes("useTranslations('Lab')"), 'Lab translations loaded');
  assert.ok(client.includes("from '@/lib/labUi.mjs'"), 'LabClient imports pure lab helpers');
  assert.ok(client.includes('useToken()'), 'token state handled');
  assert.ok(client.includes('ApiUnavailable'), 'generic API-unavailable state rendered');
  assert.ok(client.includes('EmptyState'), 'empty states rendered');
  assert.ok(client.includes('ErrorState'), 'error states rendered');
  assert.ok(client.includes('Skeleton'), 'loading states rendered');
  assert.ok(client.includes('ConfirmDialog'), 'danger confirmations use ConfirmDialog');
  assert.ok(client.includes('Modal'), 'service action metadata uses Modal');

  // Global settings form, danger confirm and complete policy merge.
  assert.ok(client.includes("useState<LabSettingsFormState>"), 'settings form state typed');
  assert.ok(client.includes('labEnableRequiresConfirm(settingsForm)'), 'confirm required before enable');
  assert.ok(client.includes('setConfirmingSettings(true)'), 'confirmation dialog opens for enabling');
  assert.ok(client.includes('confirm: true'), 'confirmed enable sends confirm:true');
  assert.ok(client.includes('updateLabSettings(payload)'), 'settings PUT wired');
  assert.ok(client.includes('confirmEnableDescription'), 'danger copy rendered in confirm dialog');
  assert.ok(client.includes('disabledByDefault'), 'disabled-by-default warnings rendered');
  assert.ok(client.includes('securityWarning'), 'security warning rendered');
  assert.ok(client.includes('policyUpdatePayloadFrom(policy,'), 'policy payload merged from loaded policy');
  assert.ok(client.includes('policySaveError'), 'policy save error state rendered inside form');
  assert.ok(client.includes('setPolicySaveError(message)'), 'policy save errors keep the form/toggles');
  assert.ok(!client.includes('setPolicyError(message)'), 'policy save failure does not replace form with load error');
  for (const field of ['cloud_enabled', 'phase3_enabled', 'lab_profiles']) {
    assert.ok(client.includes(field), `policy opt-in field ${field} wired`);
  }
  assert.ok(client.includes('updatePolicy(selectedEngagementId, payload)'), 'policy PUT wired');

  // Availability, license notes and exact reasons are rendered from API data.
  for (const key of [
    'availability_reason',
    'license_note',
    'runner_availability',
    'image_build_status',
    'skipped_tools',
    'descriptors',
  ]) {
    assert.ok(client.includes(key), `LabClient renders ${key}`);
  }
  assert.ok(client.includes('runner.reason'), 'runner availability reasons rendered');
  assert.ok(client.includes('image.reason'), 'image build reasons rendered');
  assert.ok(client.includes('tool.reason'), 'skipped tool reasons rendered');
  assert.ok(client.includes('descriptor.license_note'), 'descriptor license notes rendered');
  assert.ok(client.includes('descriptor.availability_reason'), 'descriptor unavailable reasons rendered');

  // Service table, stop confirmation and 202 stopping state.
  assert.ok(client.includes('listLabServices(engagementId'), 'services list wired');
  assert.ok(client.includes('stopLabService(selectedEngagementId, target.id)'), 'stop request wired');
  for (const key of [
    'service.status',
    'service.health',
    'service.cleanup_state',
    'service.created_at',
    'service.expires_at',
  ]) {
    assert.ok(client.includes(key), `service table includes ${key}`);
  }
  assert.ok(client.includes('stopConfirmDescription'), 'stop confirmation rendered');
  assert.ok(client.includes("status: result.status || 'stopping'"), '202 stopping state applied');
  assert.ok(client.includes("cleanup_state: 'requested'"), 'cleanup requested shown after stop');
  assert.ok(client.includes('stopRequestedDescription'), 'queued job id surfaced to operator');
  assert.ok(client.includes('labServiceCanStop(service.status)'), 'stop gated by service status');
  assert.ok(client.includes("service.status === 'stopping'"), 'stopping rows remain actionable');
  assert.ok(client.includes("t('retryStop')"), 'stopping rows offer retry stop action');
  assert.ok(client.includes('setServicesReloadTick'), 'services reload path exists');

  assert.ok(!client.includes('dangerouslySetInnerHTML'), 'no raw HTML injection');
  assert.ok(!/<h4[\s>]/.test(client), 'no skipped h4 headings');
  assert.ok(!client.includes('secret_encrypted'), 'ciphertext field never referenced');
  assert.ok(!client.includes('console.'), 'no console logging of state or secrets');
  assert.ok(!client.includes('localStorage'), 'token/localStorage untouched in Lab client');
});

test('Lab types and API client are wired', () => {
  for (const name of [
    'LabProfile',
    'LabDescriptorAction',
    'LabDescriptor',
    'LabAvailabilityEntry',
    'LabSkippedTool',
    'LabSettings',
    'LabSettingsInput',
    'LabServiceStatus',
    'LabService',
    'LabServiceStopResponse',
    'LabRecordedServiceAction',
    'LabServiceActions',
  ]) {
    assert.ok(types.includes(`export type ${name}`), `types.ts exports ${name}`);
  }
  for (const field of [
    'allowed_lab_profiles',
    'enabled_services',
    'availability_reason',
    'license_note',
    'requires_privileged_network',
    'requires_approval',
    'cleanup_state',
    'container_id',
    'runner_availability',
    'image_build_status',
    'skipped_tools',
    'recorded_actions',
    'job_id',
  ]) {
    assert.ok(types.includes(field), `types.ts includes ${field}`);
  }
  for (const fn of [
    'getLabSettings',
    'updateLabSettings',
    'listLabServices',
    'stopLabService',
    'getLabServiceActions',
  ]) {
    assert.ok(api.includes(`function ${fn}`), `api.ts exports ${fn}`);
  }
  for (const path of [
    'apiPaths.labSettings',
    'apiPaths.labServices',
    'apiPaths.labServiceStop',
    'apiPaths.labServiceActions',
  ]) {
    assert.ok(api.includes(path), `api.ts uses ${path}`);
  }
});

test('Lab message keys exist in EN and VI with matching placeholders', () => {
  const placeholders = (value) => [...value.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
  for (const key of LAB_MESSAGE_KEYS) {
    assert.equal(typeof en.Lab?.[key], 'string', `en.Lab.${key} exists`);
    assert.equal(typeof vi.Lab?.[key], 'string', `vi.Lab.${key} exists`);
    assert.ok(en.Lab[key].trim().length > 0, `en.Lab.${key} non-empty`);
    assert.ok(vi.Lab[key].trim().length > 0, `vi.Lab.${key} non-empty`);
    assert.deepEqual(
      placeholders(vi.Lab[key]),
      placeholders(en.Lab[key]),
      `placeholders for Lab.${key} match`,
    );
  }
  assert.match(en.Lab.securityWarning, /denied by default/i);
  assert.match(en.Lab.disabledByDefault, /disabled by default/i);
  assert.match(en.Lab.settingsHint, /treated as unavailable/i);
  assert.match(en.Lab.stopConfirmDescription, /\{service\}/);
  assert.match(en.Lab.stopRequestedDescription, /\{jobId\}/);
});

test('Lab settings UI keeps static export constraints', () => {
  assert.ok(nextConfig.includes("output: 'export'"), 'static export preserved');
  assert.ok(
    existsSync(new URL('../app/[locale]/settings/lab/page.tsx', import.meta.url)),
    'lab settings page exists',
  );
  assert.ok(!client.includes('useSearchParams'), 'no query-param hooks in static export');
});
