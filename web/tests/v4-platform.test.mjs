import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {parseErrorEnvelope} from '../lib/apiErrors.mjs';
import {
  ARTIFACT_TARGET_KINDS,
  CAPABILITY_STATUSES,
  KNOWN_STATUS_VALUES,
  PLATFORM_LAB_PROFILES,
  REA_ANALYSIS_COMMANDS,
  allowedCommandsForTargetKind,
  artifactUploadErrorKey,
  artifactUploadValidation,
  capabilityStatusKey,
  capabilityStatusTone,
  evidenceCanReveal,
  labCreatePayload,
  mitmCanStop,
  parseCommaList,
  reaAnalysisCreatePayload,
  reaAnalysisValidation,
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

  // Settings client is read-only for APIs the production server does not wire.
  const client = read('../components/PlatformSettingsClient.tsx');
  for (const fn of [
    'getREASettings',
    'updateREASettings',
    'getCapabilities',
    'listToolProfiles',
  ]) {
    assert.ok(client.includes(fn), `PlatformSettingsClient uses ${fn}`);
  }
  for (const dead of ['probeREAProvider', 'probeCapability', 'verifyToolProfile', 'probeProvider', 'probeOneCapability', 'verifyProfile']) {
    assert.ok(!client.includes(dead), `PlatformSettingsClient has no dead control ${dead}`);
  }
  assert.ok(client.includes("t('readOnlyNote')"), 'truthful read-only note is shown');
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
    'REAAnalysisPanel.tsx',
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
  assert.ok(viewer.includes('useRef<'), 'focus refs are used');
  assert.ok(viewer.includes('rawRefs'), 'raw block has a focus ref');
  assert.ok(viewer.includes('revealButtonRefs'), 'reveal button has a return-focus ref');
  assert.ok(viewer.includes('tabIndex={0}'), 'revealed raw block is keyboard focusable');
  assert.ok(viewer.includes('role="region"'), 'revealed raw block is a labeled region');
  assert.ok(viewer.includes('aria-live="polite"'), 'reveal/hide announcement is live');
  assert.ok(viewer.includes("setAnnouncement(t('revealAnnouncement'))"), 'reveal announcement is localized');
  assert.ok(viewer.includes("setAnnouncement(t('hideAnnouncement'))"), 'hide announcement is localized');
  assert.ok(viewer.includes('node.focus()'), 'focus handoff moves focus to the raw block or reveal button');
  assert.ok(viewer.includes('data-testid="evidence-announcement"'));
  assert.ok(viewer.includes('setFocusRequest({rowId: row.id, target: \'raw\'})'));
  assert.ok(viewer.includes('setFocusRequest({rowId, target: \'reveal\'})'));
  for (const key of ['revealAnnouncement', 'hideAnnouncement']) {
    assert.ok(en.PlatformEvidence[key] && vi.PlatformEvidence[key], `${key} exists in EN/VI`);
    assert.notEqual(en.PlatformEvidence[key], vi.PlatformEvidence[key], `${key} translated`);
  }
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
  assert.ok(browserSpec.includes('toBeFocused'), 'browser spec asserts focus handoff');
  assert.ok(browserSpec.includes('evidence-announcement'), 'browser spec asserts live announcement');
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

test('TestV4StatusLabelsAndTones', async () => {
  const domainStatuses = [
    'available', 'unavailable', 'license_gated', 'unverified', 'skipped',
    'verified', 'declared', 'pulling', 'disabled', 'queued', 'running',
    'completed', 'failed', 'stopped', 'ready', 'reset', 'uploaded',
    'validated', 'rejected', 'quarantined', 'pending', 'authorized',
    'active', 'offline', 'revoked', 'expired', 'archived', 'created',
    'paid', 'granted', 'replayed', 'refunded', 'cancelled', 'issued',
    'consumed', 'invalid', 'planned', 'building', 'starting', 'stopping',
    'captured', 'retained', 'report_included', 'purged', 'draft',
  ];
  for (const status of domainStatuses) {
    assert.ok(KNOWN_STATUS_VALUES.includes(status), `${status} is a known domain status`);
  }
  const allowedTones = new Set(['success', 'warning', 'danger', 'info', 'neutral']);
  for (const status of KNOWN_STATUS_VALUES) {
    const key = statusLabelKey(status);
    assert.ok(key, `${status} maps to a label key`);
    assert.equal(capabilityStatusKey(status), key, `${status} palette key matches label key`);
    assert.ok(en.Platforms[key], `en.Platforms.${key} exists for ${status}`);
    assert.ok(vi.Platforms[key], `vi.Platforms.${key} exists for ${status}`);
    assert.ok(en.Platforms[key].trim(), `en.Platforms.${key} non-empty`);
    assert.ok(vi.Platforms[key].trim(), `vi.Platforms.${key} non-empty`);
    assert.notEqual(en.Platforms[key], vi.Platforms[key], `${status} label translated in VI`);
    const tone = capabilityStatusTone(status);
    assert.ok(allowedTones.has(tone), `${status} has a valid tone`);
    assert.notEqual(tone, undefined);
  }
  assert.equal(statusLabelKey('mystery'), '');
  assert.equal(capabilityStatusTone('mystery'), 'neutral');
  assert.equal(capabilityStatusTone('verified'), 'success');
  assert.equal(capabilityStatusTone('available'), 'success');
  assert.equal(capabilityStatusTone('unavailable'), 'danger');
  assert.equal(capabilityStatusTone('license_gated'), 'warning');
  assert.equal(capabilityStatusTone('unverified'), 'warning');
  assert.equal(capabilityStatusTone('uploaded'), 'info');
  assert.equal(capabilityStatusTone('validated'), 'success');
  assert.equal(capabilityStatusTone('quarantined'), 'warning');
  assert.equal(capabilityStatusTone('planned'), 'neutral');
  assert.equal(capabilityStatusTone('building'), 'info');
  assert.equal(capabilityStatusTone('starting'), 'info');
  assert.equal(capabilityStatusTone('stopping'), 'warning');
  assert.equal(capabilityStatusTone('archived'), 'neutral');
  assert.equal(capabilityStatusTone('invalid'), 'danger');

  const {statusTone} = await import('../lib/format.ts');
  const formatSource = read('../lib/format.ts');
  assert.ok(formatSource.includes("from './v4Platform.mjs'"), 'format.ts reuses the generalized V4 tone map');
  assert.ok(formatSource.includes('return capabilityStatusTone(key);'), 'format.statusTone delegates unknown/V4 statuses');
  const expectedTones = {
    validated: 'success',
    available: 'success',
    unavailable: 'danger',
    license_gated: 'warning',
    quarantined: 'warning',
    uploaded: 'info',
    planned: 'neutral',
    building: 'info',
    starting: 'info',
    invalid: 'danger',
    archived: 'neutral',
    revoked: 'danger',
    skipped: 'neutral',
    verified: 'success',
  };
  for (const [status, tone] of Object.entries(expectedTones)) {
    assert.equal(statusTone(status), tone, `format.statusTone(${status}) maps ${tone}`);
    assert.equal(capabilityStatusTone(status), tone, `capabilityStatusTone(${status}) maps ${tone}`);
    const key = statusLabelKey(status);
    assert.ok(en.Platforms[key] && vi.Platforms[key], `${status} label exists in EN and VI`);
  }
  for (const status of KNOWN_STATUS_VALUES) {
    assert.ok(allowedTones.has(statusTone(status)), `format.statusTone(${status}) returns a valid tone`);
  }

  const settingsClient = read('../components/PlatformSettingsClient.tsx');
  assert.ok(settingsClient.includes('statusTone(profile.status)'), 'tool profile status tone uses generalized format statusTone');
  assert.ok(settingsClient.includes('capabilityStatusTone(provider.status)'), 'provider status tone is mapped');
  assert.ok(settingsClient.includes('providerStatusText(provider.status)'), 'provider status label is localized');
  assert.ok(settingsClient.includes('capabilityStatusTone(row.status)'), 'capability status tone is mapped');
  assert.ok(settingsClient.includes('capabilityStatusKey(row.status)'), 'capability status label uses helper');
  for (const file of [
    'AppArtifactPanel.tsx',
    'PlatformLabPanel.tsx',
    'MITMPanel.tsx',
    'IAPLedgerPanel.tsx',
    'EvidenceViewer.tsx',
  ]) {
    // Each panel renders server statuses through the shared statusTone helper.
    const source = read(`../components/${file}`);
    assert.ok(source.includes("from '@/lib/format'"), `${file} imports generalized format statusTone`);
    assert.ok(source.includes('statusTone('), `${file} renders status badges through statusTone`);
  }
});

test('TestV4REAAnalysisPanel', () => {
  assert.deepEqual(REA_ANALYSIS_COMMANDS, [
    'inspect-artifact',
    'analyze-javascript-application',
    'inspect-android-package',
  ]);
  assert.deepEqual(allowedCommandsForTargetKind('mobile_android'), [
    'inspect-android-package',
  ]);
  assert.deepEqual(allowedCommandsForTargetKind('desktop_electron'), [
    'analyze-javascript-application',
  ]);
  for (const kind of ['mobile_ios', 'desktop_native', 'game_iap']) {
    assert.deepEqual(allowedCommandsForTargetKind(kind), ['inspect-artifact']);
  }
  assert.deepEqual(allowedCommandsForTargetKind(''), []);
  assert.deepEqual(allowedCommandsForTargetKind('toaster'), []);
  assert.deepEqual(reaAnalysisValidation({artifact_id: ' ', target_kind: '', command: ''}), {
    artifact_id: 'artifactIdRequired',
  });
  assert.deepEqual(
    reaAnalysisValidation({
      artifact_id: 'app-1',
      target_kind: 'toaster',
      command: 'shell',
      max_bytes: '0',
      timeout_seconds: '1.5',
    }),
    {
      target_kind: 'targetKindInvalid',
      command: 'commandInvalid',
      max_bytes: 'maxBytesInvalid',
      timeout_seconds: 'timeoutSecondsInvalid',
    },
  );
  assert.deepEqual(
    reaAnalysisValidation({
      artifact_id: 'app-1',
      target_kind: 'mobile_android',
      command: 'inspect-artifact',
    }),
    {command: 'commandInvalid'},
  );
  assert.deepEqual(
    reaAnalysisValidation({
      artifact_id: 'app-1',
      target_kind: '',
      command: 'inspect-artifact',
    }),
    {command: 'commandInvalid'},
  );
  assert.deepEqual(
    reaAnalysisValidation({
      artifact_id: 'app-1',
      target_kind: 'mobile_android',
      command: 'inspect-android-package',
      max_bytes: '1024',
      timeout_seconds: '60',
    }),
    {},
  );
  assert.deepEqual(
    reaAnalysisValidation({
      artifact_id: 'app-1',
      target_kind: 'desktop_electron',
      command: 'analyze-javascript-application',
    }),
    {},
  );
  assert.deepEqual(
    reaAnalysisValidation({
      artifact_id: 'app-1',
      target_kind: 'mobile_ios',
      command: 'inspect-artifact',
    }),
    {},
  );
  assert.deepEqual(
    reaAnalysisCreatePayload({
      artifact_id: ' app-1 ',
      target_kind: 'mobile_android',
      provider_id: 'rea-1',
      command: 'inspect-android-package',
      approval_id: '',
      scope_ref: 'scope-1',
      finding_id: '',
      run_id: '',
      node_id: '',
      max_bytes: '1024',
      timeout_seconds: 60,
    }),
    {
      artifact_id: 'app-1',
      target_kind: 'mobile_android',
      provider_id: 'rea-1',
      command: 'inspect-android-package',
      scope_ref: 'scope-1',
      max_bytes: 1024,
      timeout_seconds: 60,
    },
  );

  const panel = read('../components/REAAnalysisPanel.tsx');
  for (const marker of [
    "useTranslations('PlatformREA')",
    'listREAAnalysesForEngagement(',
    'getREAAnalysis(',
    'enqueueUnavailable',
    'data-testid="rea-analysis-detail"',
    'aria-busy="true"',
    'EmptyState',
    'ErrorState',
  ]) {
    assert.ok(panel.includes(marker), `REAAnalysisPanel includes ${marker}`);
  }
  for (const dead of ['createREAAnalysis(', 'handleEnqueue', 'reaAnalysisCreatePayload(', 'id="rea-artifact-id"', 'data-testid="rea-queued-result"']) {
    assert.ok(!panel.includes(dead), `REAAnalysisPanel has no dead enqueue control ${dead}`);
  }
  assert.ok(!panel.includes('dangerouslySetInnerHTML'));
  assert.ok(!panel.includes('localStorage'));
  assert.ok(!panel.includes('sessionStorage'));
  assert.ok(!/<h4[\s>]/.test(panel));
  assert.ok(panel.includes('detail.evidence_ids'), 'list/detail shows evidence IDs');
  assert.ok(panel.includes('detail.limitations'), 'detail shows limitations');
  assert.ok(panel.includes('analysis.limitations'), 'list shows limitations');

  const detail = read('../components/EngagementDetail.tsx');
  assert.ok(detail.includes("import REAAnalysisPanel from '@/components/REAAnalysisPanel'"));
  assert.ok(detail.includes('<REAAnalysisPanel engagementId={engagement.id} />'));

  const api = read('../lib/api.ts');
  for (const fn of ['createREAAnalysis', 'listREAAnalysesForEngagement', 'getREAAnalysis']) {
    assert.ok(new RegExp(`export function ${fn}\\(`).test(api), `api exports ${fn}`);
  }
  assert.ok(api.includes('apiPaths.engagementREAAnalyses(engagementId)'));
  assert.ok(api.includes('apiPaths.reaAnalysis(id)'));

  const browserSpec = read('../tests/browser/v4-platform.spec.ts');
  assert.ok(browserSpec.includes('/api/v1/campaigns/eng-1/rea-analyses'));
  assert.ok(browserSpec.includes('/api/v1/rea-analyses/rea-1'));
  assert.ok(!browserSpec.includes("getByRole('button', {name: 'Queue analysis'}).click()"), 'no dead REA enqueue browser flow');
});
