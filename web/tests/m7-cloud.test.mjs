import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, existsSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {allowlistFormFromSettings, allowlistFromForm} from '../lib/cloudAllowlist.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const readJSON = (relative) => JSON.parse(read(relative));

const client = read('../components/CloudLabClient.tsx');
const page = read('../app/[locale]/settings/cloud/page.tsx');
const layout = read('../app/[locale]/settings/layout.tsx');
const types = read('../lib/types.ts');
const api = read('../lib/api.ts');
const apiPathsDts = read('../lib/apiPaths.d.mts');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');
const nextConfig = read('../next.config.ts');

const CLOUD_MESSAGE_KEYS = [
  'title',
  'subtitle',
  'securityWarningTitle',
  'securityWarning',
  'settingsTitle',
  'settingsHint',
  'endpointAllowlistTitle',
  'endpointDefaultsHint',
  'endpointDenyAllHint',
  'labCloudEnabled',
  'allowInsecure',
  'credentialTTL',
  'rateLimitTitle',
  'requestsPerMinute',
  'burst',
  'maxConcurrent',
  'saveSettings',
  'engagementTitle',
  'policyTitle',
  'policyCloudEnabled',
  'policyPhase3Enabled',
  'policyLabProfiles',
  'managePolicy',
  'accountsTitle',
  'accountProvider',
  'accountID',
  'accountRegions',
  'addAccount',
  'credentialsTitle',
  'credentialAccount',
  'credentialType',
  'credentialSecret',
  'credentialWriteOnly',
  'credentialSave',
  'credentialRevoke',
  'credentialRevokeConfirmTitle',
  'credentialRevokeConfirmDescription',
  'credentialFieldsRequired',
  'credentialJSONInvalid',
  'secretMasked',
  'statusActive',
  'statusRevoked',
  'credentialTypeAccessKey',
  'credentialTypeSessionToken',
  'credentialTypeRoleARN',
  'credentialTypeAzureClientSecret',
  'credentialTypeAzureFederatedToken',
  'credentialTypeGCPServiceAccount',
  'fieldAccessKeyId',
  'fieldSecretAccessKey',
  'fieldSessionToken',
  'fieldRoleARN',
  'fieldTenantId',
  'fieldClientId',
  'fieldClientSecret',
  'fieldToken',
  'fieldServiceAccountJSON',
];

test('apiPaths builds encoded cloud settings, account and credential routes', () => {
  assert.equal(apiPaths.cloudSettings(), '/api/v1/settings/cloud');
  assert.equal(
    apiPaths.cloudAccounts('eng/1'),
    '/api/v1/engagements/eng%2F1/cloud/accounts',
  );
  assert.equal(
    apiPaths.cloudAccount('eng 1', 'acct/2'),
    '/api/v1/engagements/eng%201/cloud/accounts/acct%2F2',
  );
  assert.equal(
    apiPaths.cloudCredentials('eng/1'),
    '/api/v1/engagements/eng%2F1/cloud/credentials',
  );
  assert.equal(
    apiPaths.cloudCredentialRevoke('eng/1', 'cred/3'),
    '/api/v1/engagements/eng%2F1/cloud/credentials/cred%2F3/revoke',
  );
  for (const key of [
    'cloudSettings',
    'cloudAccounts',
    'cloudAccount',
    'cloudCredentials',
    'cloudCredentialRevoke',
  ]) {
    assert.ok(apiPathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }
});

test('Cloud UI page is a static settings route rendering the client component', () => {
  assert.ok(page.includes("from '@/components/CloudLabClient'"), 'page renders CloudLabClient');
  assert.ok(page.includes('setRequestLocale(locale)'), 'page sets the request locale');
  assert.ok(!page.includes('useSearchParams'), 'static export forbids useSearchParams');
  assert.ok(!/\[[a-zA-Z]+\]/.test(page.replace('[locale]', '')), 'no nested dynamic route param');
  assert.ok(layout.includes("href: '/settings/cloud'"), 'settings layout links the Cloud tab');
  assert.ok(layout.includes("labelKey: 'tabCloud'"), 'Cloud tab label key present');
  assert.ok(en.Settings.tabCloud && vi.Settings.tabCloud, 'Cloud tab translated in EN and VI');
});

test('endpoint allowlist form round-trips defaults and explicit deny-all lists', () => {
  const defaults = allowlistFormFromSettings({});
  assert.deepEqual(defaults.hosts, {aws: '', azure: '', gcp: ''});
  assert.deepEqual(defaults.present, {aws: false, azure: false, gcp: false});
  assert.deepEqual(allowlistFromForm(defaults.hosts, defaults.present), {});

  const denyAll = allowlistFormFromSettings({aws: []});
  assert.deepEqual(denyAll.hosts, {aws: '', azure: '', gcp: ''});
  assert.deepEqual(denyAll.present, {aws: true, azure: false, gcp: false});
  assert.deepEqual(allowlistFromForm(denyAll.hosts, denyAll.present), {aws: []});

  const mixed = allowlistFormFromSettings({
    aws: ['sts.amazonaws.com', '*.amazonaws.com'],
    azure: [],
  });
  assert.deepEqual(allowlistFromForm(mixed.hosts, mixed.present), {
    aws: ['sts.amazonaws.com', '*.amazonaws.com'],
    azure: [],
  });

  assert.deepEqual(
    allowlistFromForm(
      {aws: '', azure: '', gcp: ''},
      {aws: true, azure: false, gcp: false},
    ),
    {aws: []},
    'clearing a present provider stays explicit deny-all',
  );
  assert.deepEqual(
    allowlistFromForm(
      {aws: ' sts.amazonaws.com , s3.amazonaws.com\n', azure: '', gcp: ''},
      {aws: false, azure: false, gcp: false},
    ),
    {aws: ['sts.amazonaws.com', 's3.amazonaws.com']},
    'typing hosts for an absent provider adds it explicitly',
  );
  assert.deepEqual(
    allowlistFromForm({aws: '', azure: 'management.azure.com', gcp: ''}, {}),
    {azure: ['management.azure.com']},
    'absent providers without hosts stay omitted',
  );

  assert.ok(client.includes("from '@/lib/cloudAllowlist.mjs'"), 'CloudLabClient imports allowlist helpers');
  assert.ok(client.includes('allowlistFormFromSettings('), 'CloudLabClient loads the present provider map');
  assert.ok(client.includes('allowlistFromForm('), 'CloudLabClient builds the allowlist from form state');
  assert.ok(client.includes('allowlistPresent'), 'CloudLabClient tracks loaded provider keys');
  assert.ok(client.includes("t('endpointDefaultsHint')"), 'defaults hint rendered');
  assert.ok(client.includes("t('endpointDenyAllHint')"), 'explicit deny-all hint rendered');
});

test('CloudLabClient covers settings, accounts, write-only credentials and confirmations', () => {
  for (const fn of [
    'getCloudSettings',
    'updateCloudSettings',
    'listEngagements',
    'getPolicy',
    'listCloudAccounts',
    'createCloudAccount',
    'deleteCloudAccount',
    'listCloudCredentials',
    'createCloudCredential',
    'revokeCloudCredential',
  ]) {
    assert.ok(client.includes(fn), `CloudLabClient uses ${fn}`);
  }
  assert.ok(client.includes("useTranslations('CloudLab')"), 'CloudLab translations loaded');
  assert.ok(client.includes("useToken()"), 'token state handled');
  assert.ok(client.includes('ApiUnavailable'), 'generic API-unavailable state rendered');
  assert.ok(client.includes('EmptyState'), 'empty states rendered');
  assert.ok(client.includes('ErrorState'), 'error states rendered');
  assert.ok(client.includes('Skeleton'), 'loading states rendered');
  assert.ok(client.includes('ConfirmDialog'), 'destructive actions use ConfirmDialog');

  // Global settings form fields.
  for (const key of [
    'lab_cloud_enabled',
    'allow_insecure_lab_endpoints',
    'credential_ttl_seconds',
    'requests_per_minute',
    'burst',
    'max_concurrent',
    'endpoint_allowlist',
  ]) {
    assert.ok(client.includes(key), `settings payload includes ${key}`);
  }
  assert.ok(client.includes("t('securityWarning')"), 'security warning shown');
  assert.ok(client.includes('ttlRangeInvalid') && client.includes('rateRangeInvalid'), 'client bounds validation');

  // Credentials are write-only and masked.
  assert.ok(client.includes('secret_masked'), 'masked secret column rendered');
  assert.ok(client.includes("'****'"), 'explicit mask fallback rendered');
  assert.ok(client.includes('credentialWriteOnly'), 'write-only notice rendered');
  assert.ok(client.includes('serviceAccountJSON'), 'service-account JSON is handled write-only');
  assert.ok(!client.includes('secret_encrypted'), 'ciphertext field is never referenced');
  assert.ok(!client.includes('dangerouslySetInnerHTML'), 'no raw HTML injection');
  assert.ok(!/<h4[\s>]/.test(client), 'no skipped h4 headings');
});

test('CloudLabClient refresh reloads engagement data and resets stale state', () => {
  const headerStart = client.indexOf('const header = (');
  const headerEnd = client.indexOf('if (!ready)', headerStart);
  const headerSource = client.slice(headerStart, headerEnd);
  assert.ok(headerSource.includes('setRetryTick'), 'Refresh reloads settings and engagements');
  assert.ok(headerSource.includes('setReloadTick'), 'Refresh reloads policy, accounts and credentials');

  const resetMatch = client.match(
    /const resetEngagementData = useCallback\(\(\) => \{([\s\S]*?)\}, \[\]\);/,
  );
  assert.ok(resetMatch, 'engagement data reset helper exists');
  for (const resetCall of [
    'setPolicy(null)',
    "setPolicyError('')",
    'setAccounts([])',
    'setAccountsLoaded(false)',
    "setAccountsError('')",
    'setCredentials([])',
    'setCredentialsLoaded(false)',
    "setCredentialsError('')",
  ]) {
    assert.ok(resetMatch[1].includes(resetCall), `reset clears ${resetCall}`);
  }

  const effectStart = client.indexOf('if (!ready || !token || !selectedEngagementId)');
  assert.ok(effectStart >= 0, 'engagement effect found');
  const effectLoadStart = client.slice(
    effectStart,
    client.indexOf('const [policyResult', effectStart),
  );
  assert.ok(effectLoadStart.includes('resetEngagementData()'), 'engagement load resets before fetching');
  assert.ok(effectLoadStart.includes('setAccountsLoading(true)'), 'accounts loading state set');
  assert.ok(effectLoadStart.includes('setCredentialsLoading(true)'), 'credentials loading state set');

  const resetCalls = client.match(/resetEngagementData\(\)/g) ?? [];
  assert.ok(resetCalls.length >= 3, 'resets on empty selection, engagement load and selection change');
  assert.ok(
    client.includes('onChange={(event) => selectEngagement(event.target.value)}'),
    'engagement select clears previous data before loading',
  );
  assert.ok(client.includes('accountsLoading || !accountsLoaded'), 'accounts skeleton until loaded');
  assert.ok(client.includes('credentialsLoading || !credentialsLoaded'), 'credentials skeleton until loaded');
  assert.ok(
    client.includes("href={{pathname: '/engagements', query: {id: selectedEngagementId}}}"),
    'policy link targets the selected engagement',
  );
});

test('Cloud types and API client are wired', () => {
  for (const name of [
    'CloudProvider',
    'CloudRateLimit',
    'CloudSettings',
    'CloudSettingsInput',
    'CloudAccount',
    'CloudAccountInput',
    'CloudCredential',
    'CloudCredentialInput',
  ]) {
    assert.ok(types.includes(`export type ${name}`), `types.ts exports ${name}`);
  }
  for (const field of [
    'endpoint_allowlist',
    'lab_cloud_enabled',
    'allow_insecure_lab_endpoints',
    'credential_ttl_seconds',
    'requests_per_minute',
    'max_concurrent',
    'secret_set',
    'secret_masked',
    'cloud_account_id',
    'credential_type',
  ]) {
    assert.ok(types.includes(field), `types.ts includes ${field}`);
  }
  for (const fn of [
    'getCloudSettings',
    'updateCloudSettings',
    'listCloudAccounts',
    'createCloudAccount',
    'deleteCloudAccount',
    'listCloudCredentials',
    'createCloudCredential',
    'revokeCloudCredential',
  ]) {
    assert.ok(api.includes(`function ${fn}`), `api.ts exports ${fn}`);
  }
  for (const path of [
    'apiPaths.cloudSettings',
    'apiPaths.cloudAccounts',
    'apiPaths.cloudAccount',
    'apiPaths.cloudCredentials',
    'apiPaths.cloudCredentialRevoke',
  ]) {
    assert.ok(api.includes(path), `api.ts uses ${path}`);
  }
  for (const policyField of ['cloud_enabled', 'phase3_enabled', 'lab_profiles']) {
    assert.ok(types.includes(policyField), `Policy type includes ${policyField}`);
  }
});

test('Cloud message keys exist in EN and VI with matching non-empty values', () => {
  for (const key of CLOUD_MESSAGE_KEYS) {
    assert.equal(typeof en.CloudLab[key], 'string', `en.CloudLab.${key} exists`);
    assert.equal(typeof vi.CloudLab[key], 'string', `vi.CloudLab.${key} exists`);
    assert.ok(en.CloudLab[key].trim().length > 0, `en.CloudLab.${key} non-empty`);
    assert.ok(vi.CloudLab[key].trim().length > 0, `vi.CloudLab.${key} non-empty`);
  }
  assert.match(en.CloudLab.securityWarning, /denied by default/i);
  assert.match(en.CloudLab.securityWarning, /never displayed again/i);
  assert.match(en.CloudLab.credentialWriteOnly, /write-only/i);
  assert.match(en.CloudLab.settingsHint, /official defaults/i);
  assert.match(en.CloudLab.settingsHint, /denies all endpoints/i);
});

test('Cloud settings UI keeps static export constraints', () => {
  assert.ok(nextConfig.includes("output: 'export'"), 'static export preserved');
  assert.ok(existsSync(new URL('../app/[locale]/settings/cloud/page.tsx', import.meta.url)), 'cloud settings page exists');
  assert.ok(!client.includes('useSearchParams'), 'no query-param hooks in static export');
  assert.ok(!client.includes('dangerouslySetInnerHTML'), 'no raw HTML injection');
});
