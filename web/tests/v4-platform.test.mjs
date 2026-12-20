import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {parseErrorEnvelope} from '../lib/apiErrors.mjs';
import {
  ARTIFACT_TARGET_KINDS,
  CAPABILITY_STATUSES,
  PLATFORM_LAB_PROFILES,
  artifactUploadErrorKey,
  artifactUploadValidation,
  capabilityStatusKey,
  capabilityStatusTone,
  evidenceCanReveal,
  labCreatePayload,
  mitmCanStop,
  parseCommaList,
  statusLabelKey,
} from '../lib/v4Platform.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('TestV4SettingsTabAndApi', () => {
  // Route builders match Task 14 API routes and URL-encode identifiers.
  assert.equal(apiPaths.reaSettings(), '/api/v1/settings/rea');
  assert.equal(apiPaths.reaProviderProbe('rea/1 x'), '/api/v1/settings/rea/rea%2F1%20x/probe');
  assert.equal(apiPaths.capabilities(), '/api/v1/settings/capabilities');
  assert.equal(apiPaths.capabilityProbe('mitm proxy'), '/api/v1/settings/capabilities/mitm%20proxy/probe');
  assert.equal(apiPaths.toolProfiles(), '/api/v1/settings/tool-profiles');
  assert.equal(apiPaths.toolProfileVerify('adb/action'), '/api/v1/settings/tool-profiles/adb%2Faction/verify');
  assert.equal(apiPaths.appArtifacts(), '/api/v1/app-artifacts');
  assert.equal(apiPaths.appArtifact('app/1'), '/api/v1/app-artifacts/app%2F1');
  assert.equal(apiPaths.reaAnalysis('rea/1'), '/api/v1/rea-analyses/rea%2F1');
  assert.equal(apiPaths.evidence('ev/1'), '/api/v1/evidence/ev%2F1');
  assert.equal(apiPaths.evidenceRaw('ev/1'), '/api/v1/evidence/ev%2F1/raw');
  assert.equal(apiPaths.evidenceVerify('ev/1'), '/api/v1/evidence/ev%2F1/verify');
  assert.equal(apiPaths.mitmSessionStop('ms/1'), '/api/v1/mitm-sessions/ms%2F1/stop');
  assert.equal(apiPaths.iapFixtures(), '/api/v1/iap/fixtures');
  assert.equal(apiPaths.iapFixtures({engagement_id: 'eng/1'}), '/api/v1/iap/fixtures?engagement_id=eng%2F1');
  assert.equal(
    apiPaths.iapFixtureLedger('fix/1', {account_id: 'acct 1'}),
    '/api/v1/iap/fixtures/fix%2F1/ledger?account_id=acct+1',
  );
  assert.equal(apiPaths.iapFixtureReset('fix/1'), '/api/v1/iap/fixtures/fix%2F1/reset');
  assert.equal(apiPaths.engagementAppTargets('eng/1'), '/api/v1/campaigns/eng%2F1/app-targets');
  assert.equal(apiPaths.engagementDevices('eng/1'), '/api/v1/campaigns/eng%2F1/devices');
  assert.equal(apiPaths.engagementAppAuthorizations('eng/1'), '/api/v1/campaigns/eng%2F1/app-authorizations');
  assert.equal(apiPaths.engagementREAAnalyses('eng/1'), '/api/v1/campaigns/eng%2F1/rea-analyses');
  assert.equal(apiPaths.engagementPlatformLabs('eng/1'), '/api/v1/campaigns/eng%2F1/labs');
  assert.equal(
    apiPaths.engagementPlatformLabAction('eng/1', 'lab/2', 'replay'),
    '/api/v1/campaigns/eng%2F1/labs/lab%2F2/replay',
  );
  assert.equal(apiPaths.engagementMITMSessions('eng/1'), '/api/v1/campaigns/eng%2F1/mitm-sessions');
  assert.equal(apiPaths.engagementEvidence('eng/1'), '/api/v1/campaigns/eng%2F1/evidence');
  assert.equal(apiPaths.engagementImpactProofs('eng/1'), '/api/v1/campaigns/eng%2F1/impact-proofs');

  // Static settings route and Platforms tab.
  assert.ok(exists('../app/[locale]/settings/platforms/page.tsx'), 'platforms settings page exists');
  const page = read('../app/[locale]/settings/platforms/page.tsx');
  assert.ok(page.includes("from '@/components/PlatformSettingsClient'"));
  assert.ok(page.includes('setRequestLocale(locale)'));
  assert.ok(!page.includes('useSearchParams'), 'static export forbids useSearchParams');
  assert.ok(!/\[[a-zA-Z]+\]/.test(page.replace('[locale]', '')), 'no nested dynamic route');

  const layout = read('../app/[locale]/settings/layout.tsx');
  assert.ok(layout.includes("href: '/settings/platforms'"), 'Settings links Platforms tab');
  assert.ok(layout.includes("labelKey: 'tabPlatforms'"), 'Platforms tab label key present');
  for (const href of ['/settings/general', '/settings/rate-limits', '/settings/cve-research', '/settings/tools', '/settings/cloud', '/settings/lab']) {
    assert.ok(layout.includes(`href: '${href}'`), `existing tab ${href} stays`);
  }
  assert.ok(en.Settings.tabPlatforms && vi.Settings.tabPlatforms, 'Platforms tab translated');
  assert.notEqual(en.Settings.tabPlatforms, vi.Settings.tabPlatforms);

  // Settings client calls the Task 14 APIs and renders API status/reason only.
  const client = read('../components/PlatformSettingsClient.tsx');
  for (const fn of [
    'getREASettings',
    'updateREASettings',
    'probeREAProvider',
    'getCapabilities',
    'probeCapability',
    'listToolProfiles',
    'verifyToolProfile',
  ]) {
    assert.ok(client.includes(fn), `PlatformSettingsClient uses ${fn}`);
  }
  assert.ok(client.includes("useTranslations('Platforms')"));
  assert.ok(client.includes('capabilityStatusKey('), 'capability status keys come from helper map');
  assert.ok(client.includes('row.reason'), 'capability reasons are rendered from API rows');
  assert.ok(client.includes('capabilities.map('), 'capability rows render from API array');
  assert.ok(client.includes('toolProfiles.map('), 'tool profiles render from API array');
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!client.includes("status = 'available'"), 'never infers availability');
  assert.ok(!client.includes('status: \'available\''), 'never fabricates available rows');
  assert.ok(!client.includes('localStorage'));

  // API client / types wiring.
  const api = read('../lib/api.ts');
  for (const fn of [
    'getREASettings',
    'updateREASettings',
    'probeREAProvider',
    'getCapabilities',
    'probeCapability',
    'listToolProfiles',
    'verifyToolProfile',
    'uploadAppArtifact',
    'getAppArtifact',
    'getREAAnalysis',
    'listREAAnalysesForEngagement',
    'createREAAnalysis',
    'listEvidenceForEngagement',
    'getEvidence',
    'getEvidenceRaw',
    'verifyEvidence',
    'listImpactProofsForEngagement',
    'listPlatformTargetsForEngagement',
    'createPlatformTarget',
    'createMobileDevice',
    'createAppAuthorization',
    'listPlatformLabsForEngagement',
    'createPlatformLab',
    'platformLabAction',
    'listMITMSessionsForEngagement',
    'createMITMSession',
    'stopMITMSession',
    'listIAPFixtures',
    'getIAPFixtureLedger',
    'resetIAPFixture',
  ]) {
    assert.ok(new RegExp(`export (async )?function ${fn}\\(`).test(api), `api exports ${fn}`);
  }
  for (const pathName of [
    'reaSettings', 'reaProviderProbe', 'capabilities', 'capabilityProbe',
    'toolProfiles', 'toolProfileVerify', 'appArtifacts', 'appArtifact',
    'reaAnalysis', 'evidence', 'evidenceRaw', 'evidenceVerify',
    'mitmSessionStop', 'iapFixtures', 'iapFixtureLedger', 'iapFixtureReset',
    'engagementAppTargets', 'engagementDevices', 'engagementAppAuthorizations',
    'engagementREAAnalyses', 'engagementPlatformLabs', 'engagementPlatformLabAction',
    'engagementMITMSessions', 'engagementEvidence', 'engagementImpactProofs',
  ]) {
    assert.ok(api.includes(`apiPaths.${pathName}(`), `api.ts consumes apiPaths.${pathName}`);
  }

  const pathsDts = read('../lib/apiPaths.d.mts');
  for (const key of [
    'reaSettings', 'reaProviderProbe', 'capabilities', 'capabilityProbe',
    'toolProfiles', 'toolProfileVerify', 'appArtifacts', 'appArtifact',
    'reaAnalysis', 'evidence', 'evidenceRaw', 'evidenceVerify',
    'mitmSessionStop', 'iapFixtures', 'iapFixtureLedger', 'iapFixtureReset',
    'engagementAppTargets', 'engagementDevices', 'engagementAppAuthorizations',
    'engagementREAAnalyses', 'engagementPlatformLabs', 'engagementPlatformLabAction',
    'engagementMITMSessions', 'engagementEvidence', 'engagementImpactProofs',
  ]) {
    assert.ok(pathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }

  const types = read('../lib/types.ts');
  assert.ok(types.includes('export type CapabilityRow = {'));
  assert.ok(types.includes('export type EvidenceRow = {'));
  const capabilityBlock = types.match(/export type CapabilityRow = \{([\s\S]*?)\n\};/)?.[1] ?? '';
  for (const field of ['name: string', "status: CapabilityStatus", 'reason: string', 'verified_at?: string']) {
    assert.ok(capabilityBlock.includes(field), `CapabilityRow includes ${field}`);
  }
  const evidenceBlock = types.match(/export type EvidenceRow = \{([\s\S]*?)\n\};/)?.[1] ?? '';
  for (const field of ['id: string', 'kind: string', 'secret_class: string', 'masked_preview: string', 'custody: string', 'raw_available: boolean']) {
    assert.ok(evidenceBlock.includes(field), `EvidenceRow includes ${field}`);
  }

  // Every documented capability status has an honest translated label and
  // unknown statuses never collapse into available.
  assert.deepEqual(CAPABILITY_STATUSES, ['available', 'unavailable', 'license_gated', 'unverified', 'skipped']);
  for (const status of CAPABILITY_STATUSES) {
    const key = capabilityStatusKey(status);
    assert.ok(key, `${status} maps to a label key`);
    assert.ok(en.Platforms[key] && vi.Platforms[key], `${status} label translated`);
    assert.notEqual(en.Platforms[key], vi.Platforms[key]);
  }
  assert.equal(capabilityStatusKey('mystery'), '');
  assert.equal(capabilityStatusTone('mystery'), 'neutral');
  assert.equal(capabilityStatusTone('unavailable'), 'danger');
  assert.equal(statusLabelKey('mystery'), '');
  assert.equal(statusLabelKey('declared'), 'statusDeclared');

  // Browser spec supplies mocked API fetches for capability rows/reasons.
  assert.ok(exists('../tests/browser/v4-platform.spec.ts'), 'browser spec exists');
  const browserSpec = read('../tests/browser/v4-platform.spec.ts');
  assert.ok(browserSpec.includes("page.route('**/api/v1/**'"));
  assert.ok(browserSpec.includes('/api/v1/settings/rea'));
  assert.ok(browserSpec.includes('/api/v1/settings/capabilities'));
  assert.ok(browserSpec.includes('honest reason') || browserSpec.includes('reason'), 'browser spec asserts API reason text');
  assert.ok(browserSpec.includes('TestV4SettingsTabAndApi'));
});

test('TestV4EvidenceMaskedByDefault', () => {
  const viewer = read('../components/EvidenceViewer.tsx');
  assert.ok(viewer.includes("useTranslations('PlatformEvidence')"));
  assert.ok(viewer.includes('data-testid="evidence-viewer"'));
  assert.ok(viewer.includes('useState<Record<string, string>>({})'), 'revealed raw map starts empty');
  assert.ok(viewer.includes('evidenceCanReveal(row)'), 'reveal availability uses helper');
  assert.ok(viewer.includes('disabled={!evidenceCanReveal(row)'), 'reveal disabled when raw unavailable');
  assert.ok(viewer.includes('onClick={() => void revealRow(row)}'), 'reveal is an explicit click');
  assert.ok(viewer.includes('row.masked_preview'), 'masked preview is the default DOM content');
  assert.ok(viewer.includes('revealed[row.id] !== undefined'), 'raw only renders after reveal state exists');
  assert.ok(viewer.includes('<pre'), 'revealed raw renders as text in pre, not HTML');
  assert.ok(viewer.includes('getEvidenceRaw(row.id)'), 'reveal uses raw endpoint helper');
  assert.ok(!viewer.includes('dangerouslySetInnerHTML'));
  assert.ok(!viewer.includes('localStorage'));
  assert.ok(!viewer.includes('sessionStorage'));
  assert.ok(!viewer.includes('URLSearchParams'));
  assert.ok(!viewer.includes('history.replaceState'));
  assert.ok(!viewer.includes('raw_value'));
  assert.ok(!viewer.includes('raw_preview'));

  // Pure reveal guard.
  assert.equal(evidenceCanReveal(null), false);
  assert.equal(evidenceCanReveal({id: 'ev-1', raw_available: false}), false);
  assert.equal(evidenceCanReveal({id: '', raw_available: true}), false);
  assert.equal(evidenceCanReveal({id: 'ev-1', raw_available: true}), true);

  // Non-evidence components must never reference raw evidence APIs.
  const nonEvidence = [
    'PlatformSettingsClient.tsx',
    'AppArtifactPanel.tsx',
    'PlatformLabPanel.tsx',
    'IAPLedgerPanel.tsx',
    'MITMPanel.tsx',
  ];
  for (const file of nonEvidence) {
    const source = read(`../components/${file}`);
    for (const forbidden of ['getEvidenceRaw', 'apiPaths.evidenceRaw', '/raw', 'evidenceRaw', 'raw_available', 'raw_preview', 'raw_value']) {
      assert.ok(!source.includes(forbidden), `${file} does not reference ${forbidden}`);
    }
    assert.ok(!source.includes('dangerouslySetInnerHTML'), `${file} has no raw HTML`);
  }

  // Browser test proves the raw sentinel is absent from the DOM before click.
  const browserSpec = read('../tests/browser/v4-platform.spec.ts');
  assert.ok(browserSpec.includes('BEGIN PRIVATE KEY'));
  assert.ok(browserSpec.includes('localStorage'));
  assert.ok(browserSpec.includes('not.toContain') || browserSpec.includes('not.toBeTruthy') || browserSpec.includes('not.toContainText'), 'browser spec asserts sentinel absent');
});

test('TestV4EvidenceRevealAudited', () => {
  const viewer = read('../components/EvidenceViewer.tsx');
  const rawCalls = viewer.match(/getEvidenceRaw\(row\.id\)/g) ?? [];
  assert.ok(rawCalls.length >= 3, 'reveal, copy and download each call the audited raw endpoint');
  assert.ok(viewer.includes('await blob.text()'));
  assert.ok(viewer.includes('setRevealed((current) => ({...current, [row.id]: text}))') || viewer.includes('[row.id]: text'), 'revealed value kept only in component state');
  assert.ok(viewer.includes('navigator.clipboard.writeText('), 'copy uses clipboard only after audited read');
  assert.ok(viewer.includes('triggerBlobDownload('), 'download uses blob download helper');
  assert.ok(viewer.includes('delete next[row.id]'), 'hide drops revealed value from state');
  assert.ok(!viewer.includes('localStorage'));
  assert.ok(!viewer.includes('sessionStorage'));
  assert.ok(!viewer.includes('URLSearchParams'));
  assert.ok(!/toast\([^)]*(raw|text|value)/i.test(viewer), 'raw value is never placed in a toast');

  const api = read('../lib/api.ts');
  assert.ok(api.includes('export async function getEvidenceRaw('));
  assert.ok(api.includes('fetchDownload(apiPaths.evidenceRaw(id), options)'));
  assert.ok(api.includes('async function fetchDownload('));
  assert.ok(api.includes('Authorization'));
  assert.ok(!api.includes('localStorage.setItem(`evidence') && !api.includes('localStorage.setItem(\'evidence'));

  const browserSpec = read('../tests/browser/v4-platform.spec.ts');
  assert.ok(browserSpec.includes('/api/v1/evidence/ev-1/raw'));
  assert.ok(browserSpec.includes('Reveal'));
  assert.ok(browserSpec.includes('TARGET-EVIDENCE'));
  assert.ok(browserSpec.includes('localStorage'));
});

test('TestV4ArtifactUploadErrors', () => {
  const tooLarge = parseErrorEnvelope(
    413,
    JSON.stringify({error: {code: 'app_artifact_too_large', message: 'app artifact exceeds the upload size limit'}}),
  );
  const unsupported = parseErrorEnvelope(
    415,
    JSON.stringify({error: {code: 'app_artifact_unsupported', message: 'app artifact type is not supported'}}),
  );
  assert.equal(artifactUploadErrorKey(tooLarge), 'uploadErrorTooLarge');
  assert.equal(artifactUploadErrorKey(unsupported), 'uploadErrorUnsupported');
  assert.equal(artifactUploadErrorKey({status: 413}), 'uploadErrorTooLarge');
  assert.equal(artifactUploadErrorKey({code: 'app_artifact_too_large'}), 'uploadErrorTooLarge');
  assert.equal(artifactUploadErrorKey({status: 415}), 'uploadErrorUnsupported');
  assert.equal(artifactUploadErrorKey({code: 'app_artifact_unsupported'}), 'uploadErrorUnsupported');
  assert.equal(artifactUploadErrorKey({status: 400, code: 'app_artifact_invalid'}), '');

  // Localized 413/415 copy exists in both locales with independent strings.
  for (const key of ['uploadErrorTooLarge', 'uploadErrorUnsupported']) {
    assert.ok(en.Platforms[key] && vi.Platforms[key], `${key} exists in EN/VI`);
    assert.ok(en.Platforms[key].trim() && vi.Platforms[key].trim(), `${key} non-empty`);
    assert.notEqual(en.Platforms[key], vi.Platforms[key], `${key} translated`);
  }
  for (const locale of [en, vi]) {
    assert.match(locale.Platforms.uploadErrorTooLarge, /413|too large|size|kích thước|quá lớn/i);
    assert.match(locale.Platforms.uploadErrorUnsupported, /415|unsupported|not supported|không hỗ trợ|không được hỗ trợ/i);
  }

  // Form validation and helper payload building.
  assert.deepEqual(ARTIFACT_TARGET_KINDS, [
    'mobile_android', 'mobile_ios', 'desktop_electron', 'desktop_native', 'game_iap',
  ]);
  assert.deepEqual(
    artifactUploadValidation({target_kind: '', file: null, authorization_note: ' '}),
    {
      target_kind: 'artifactTargetKindRequired',
      file: 'artifactFileRequired',
      authorization_note: 'artifactNoteRequired',
    },
  );
  assert.deepEqual(
    artifactUploadValidation({target_kind: 'mobile_android', file: {name: 'app.apk'}, authorization_note: 'owner ok'}),
    {},
  );
  assert.deepEqual(parseCommaList('a, b ,, a'), ['a', 'b']);
  assert.deepEqual(parseCommaList(['x', ' x ', 'y']), ['x', 'y']);
  assert.deepEqual(PLATFORM_LAB_PROFILES, [
    'lab-android-emulator', 'lab-android-device', 'lab-ios-static', 'lab-electron',
    'lab-windows-qemu', 'lab-linux-native', 'lab-game-iap', 'lab-xenforo',
  ]);
  assert.deepEqual(
    labCreatePayload({
      kind: 'iap',
      profile: 'lab-game-iap',
      iap_fixture_id: 'fix-1',
      target_id: ' ',
      required_goals: 'currency_or_item_minting, payment_or_entitlement_abuse',
    }),
    {
      kind: 'iap',
      profile: 'lab-game-iap',
      iap_fixture_id: 'fix-1',
      required_goals: ['currency_or_item_minting', 'payment_or_entitlement_abuse'],
    },
  );
  assert.equal(mitmCanStop('running'), true);
  assert.equal(mitmCanStop('stopped'), false);
  assert.equal(mitmCanStop('failed'), false);

  const panel = read('../components/AppArtifactPanel.tsx');
  for (const marker of [
    "useTranslations('Platforms')",
    'uploadAppArtifact(',
    'artifactUploadErrorKey(',
    'artifactUploadValidation(',
    'listPlatformTargetsForEngagement(',
    'createPlatformTarget(',
    'createMobileDevice(',
    'createAppAuthorization(',
    'id="app-artifact-file"',
    'id="app-artifact-target-kind"',
    'id="app-artifact-note"',
    'role="alert"',
    'aria-busy="true"',
  ]) {
    assert.ok(panel.includes(marker), `AppArtifactPanel includes ${marker}`);
  }
  assert.ok(panel.includes("t('uploadErrorTooLarge')") || panel.includes('t(errorKey)'), 'localized 413 key is rendered');
  assert.ok(panel.includes('artifactUploadErrorKey(err)'), 'upload errors map status/code to localized copy');
  assert.ok(!panel.includes('dangerouslySetInnerHTML'));

  const api = read('../lib/api.ts');
  const uploadStart = api.indexOf('export async function uploadAppArtifact(');
  assert.ok(uploadStart >= 0, 'uploadAppArtifact exists');
  const uploadEnd = api.indexOf('\nexport function getAppArtifact(', uploadStart);
  const uploadSource = api.slice(uploadStart, uploadEnd > uploadStart ? uploadEnd : undefined);
  assert.ok(uploadSource.includes('new FormData()'));
  for (const marker of [
    "form.set('engagement_id'",
    "form.set('target_kind'",
    "form.set('authorization_note'",
    "form.set('file'",
    "form.set('package_id'",
    "form.set('bundle_id'",
    "form.set('version'",
    'apiPaths.appArtifacts()',
  ]) {
    assert.ok(uploadSource.includes(marker), `uploadAppArtifact includes ${marker}`);
  }
  assert.ok(!uploadSource.includes("headers.set('Content-Type'"), 'multipart upload lets fetch set boundary');

  const browserSpec = read('../tests/browser/v4-platform.spec.ts');
  assert.ok(browserSpec.includes('413'));
  assert.ok(browserSpec.includes('415'));
  assert.ok(browserSpec.includes('uploadErrorTooLarge'));
  assert.ok(browserSpec.includes('uploadErrorUnsupported'));
});
