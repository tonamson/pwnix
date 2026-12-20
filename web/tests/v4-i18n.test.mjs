import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

const flatten = (obj, prefix = '') =>
  Object.entries(obj).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flatten(value, path)
      : [path];
  });

const flattenValues = (obj, prefix = '') =>
  Object.entries(obj).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flattenValues(value, path)
      : [[path, value]];
  });

const messageAt = (messages, path) =>
  path.split('.').reduce((node, part) => {
    if (!node || typeof node !== 'object') return undefined;
    return node[part];
  }, messages);

const placeholders = (value) =>
  [...value.matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort();

const V4_NAMESPACES = ['Platforms', 'PlatformLabs', 'PlatformIAP', 'PlatformEvidence', 'PlatformREA'];

const V4_EVENT_KINDS = [
  'rea_analysis_queued',
  'rea_analysis_started',
  'rea_analysis_completed',
  'rea_analysis_failed',
  'rea_analysis_skipped',
  'capability_probe_started',
  'capability_probe_completed',
  'capability_skip',
  'app_artifact_uploaded',
  'app_artifact_validated',
  'app_artifact_rejected',
  'target_evidence_captured',
  'target_evidence_read',
  'target_evidence_read_denied',
  'target_evidence_verified',
  'target_evidence_verify_rejected',
  'target_evidence_purged',
  'platform_lab_created',
  'platform_lab_started',
  'platform_lab_action_requested',
  'platform_lab_replay_passed',
  'platform_lab_replay_failed',
  'platform_lab_cleanup',
  'iap_replay_started',
  'iap_fixture_reset',
  'iap_proof_recorded',
  'impact_goal_verified',
  'live_promotion_granted',
  'live_promotion_denied',
  'platform_target_created',
  'mobile_device_registered',
  'mobile_app_authorization_created',
  'rea_settings_updated',
  'tool_profile_verified',
  'mitm_session_started',
  'mitm_session_stopped',
];

test('TestV4I18nParity', () => {
  // EN/VI global key parity and placeholder parity remain intact.
  assert.deepEqual(flatten(vi).sort(), flatten(en).sort(), 'EN/VI keys equal');

  for (const namespace of V4_NAMESPACES) {
    assert.ok(en[namespace] && typeof en[namespace] === 'object', `en.${namespace} exists`);
    assert.ok(vi[namespace] && typeof vi[namespace] === 'object', `vi.${namespace} exists`);
    assert.deepEqual(
      flatten(vi[namespace]).sort(),
      flatten(en[namespace]).sort(),
      `${namespace} EN/VI key parity`,
    );
    const viMap = new Map(flattenValues(vi[namespace]));
    for (const [key, value] of flattenValues(en[namespace])) {
      const vietnamese = viMap.get(key);
      assert.equal(typeof value, 'string', `en ${namespace}.${key} is string`);
      assert.equal(typeof vietnamese, 'string', `vi ${namespace}.${key} is string`);
      assert.ok(value.trim().length > 0, `en ${namespace}.${key} non-empty`);
      assert.ok(vietnamese.trim().length > 0, `vi ${namespace}.${key} non-empty`);
      assert.deepEqual(placeholders(vietnamese), placeholders(value), `placeholders match for ${namespace}.${key}`);
    }
  }

  // Representative keys carry independent EN/VI translations.
  const independent = {
    Platforms: ['title', 'subtitle', 'reaTitle', 'capabilitiesTitle', 'toolProfilesTitle', 'statusAvailable', 'statusUnavailable', 'statusLicenseGated', 'statusUnverified', 'statusSkipped', 'statusUploaded', 'statusValidated', 'statusQuarantined', 'statusPlanned', 'statusBuilding', 'statusStarting', 'statusStopping', 'statusArchived', 'statusInvalid', 'uploadErrorTooLarge', 'uploadErrorUnsupported', 'artifactUpload', 'targetsTitle', 'devicesTitle', 'appAuthTitle', 'evidencePolicyTitle'],
    PlatformLabs: ['title', 'hint', 'labsTitle', 'createLab', 'startLab', 'stopLab', 'replayLab', 'proofsTitle', 'mitmTitle', 'mitmStart', 'mitmStop'],
    PlatformIAP: ['title', 'hint', 'fixturesTitle', 'ledgerTitle', 'resetTitle', 'resetButton'],
    PlatformEvidence: ['title', 'hint', 'columnPreview', 'maskedNotice', 'reveal', 'hide', 'copy', 'download', 'auditNotice', 'rawUnavailable', 'revealAnnouncement', 'hideAnnouncement'],
    PlatformREA: ['title', 'hint', 'createTitle', 'artifactId', 'artifactIdRequired', 'targetKindDefault', 'commandHint', 'commandInvalid', 'advancedSummary', 'enqueue', 'listTitle', 'listEmpty', 'detailTitle', 'detailLoadError', 'noLimitations', 'noEvidence'],
  };
  for (const [namespace, keys] of Object.entries(independent)) {
    for (const key of keys) {
      const english = messageAt(en, `${namespace}.${key}`);
      const vietnamese = messageAt(vi, `${namespace}.${key}`);
      assert.equal(typeof english, 'string', `en ${namespace}.${key} exists`);
      assert.equal(typeof vietnamese, 'string', `vi ${namespace}.${key} exists`);
      assert.notEqual(english, vietnamese, `${namespace}.${key} is translated`);
    }
  }

  // New settings/campaign tab labels are translated in both locales.
  for (const [namespace, key] of [['Settings', 'tabPlatforms'], ['Engagements', 'tabPlatforms']]) {
    assert.ok(en[namespace][key] && vi[namespace][key], `${namespace}.${key} exists`);
    assert.notEqual(en[namespace][key], vi[namespace][key], `${namespace}.${key} translated`);
  }

  // New V4 event labels exist in both messages and the shared event label map.
  const runLib = read('../lib/run.ts');
  const eventMap = new Map();
  for (const match of runLib.matchAll(/([a-z][a-z0-9_]+):\s*'(kind[A-Za-z0-9]+)'/g)) {
    eventMap.set(match[1], match[2]);
  }
  for (const kind of V4_EVENT_KINDS) {
    const labelKey = eventMap.get(kind);
    assert.ok(labelKey, `${kind} mapped in EVENT_KIND_LABEL_KEYS`);
    assert.equal(typeof en.Events[labelKey], 'string', `en.Events.${labelKey} exists`);
    assert.equal(typeof vi.Events[labelKey], 'string', `vi.Events.${labelKey} exists`);
    assert.ok(en.Events[labelKey].trim().length > 0, `en.Events.${labelKey} non-empty`);
    assert.ok(vi.Events[labelKey].trim().length > 0, `vi.Events.${labelKey} non-empty`);
    assert.deepEqual(placeholders(vi.Events[labelKey]), placeholders(en.Events[labelKey]), `placeholders match for ${labelKey}`);
    assert.notEqual(en.Events[labelKey], vi.Events[labelKey], `Events.${labelKey} translated`);
  }

  // No placeholder verification key leaks a raw evidence preview in copy.
  for (const namespace of V4_NAMESPACES) {
    const serialized = JSON.stringify(en[namespace]) + JSON.stringify(vi[namespace]);
    assert.ok(!/BEGIN PRIVATE KEY|TARGET-EVIDENCE-SENTINEL/.test(serialized), `${namespace} copy has no raw sentinel`);
  }
});

test('V4 platform UI files stay static-export safe with no raw HTML or raw evidence leakage', () => {
  const required = [
    '../app/[locale]/settings/platforms/page.tsx',
    '../components/PlatformSettingsClient.tsx',
    '../components/AppArtifactPanel.tsx',
    '../components/REAAnalysisPanel.tsx',
    '../components/PlatformLabPanel.tsx',
    '../components/EvidenceViewer.tsx',
    '../components/IAPLedgerPanel.tsx',
    '../components/MITMPanel.tsx',
    '../tests/browser/v4-platform.spec.ts',
  ];
  for (const file of required) {
    assert.ok(exists(file), `${file} exists`);
  }

  const page = read('../app/[locale]/settings/platforms/page.tsx');
  assert.ok(!page.includes('useSearchParams'), 'no useSearchParams');
  assert.ok(!/\[[a-zA-Z]+\]/.test(page.replace('[locale]', '')), 'no dynamic segment');
  assert.ok(page.includes('setRequestLocale(locale)'));

  const componentFiles = [
    'PlatformSettingsClient.tsx',
    'AppArtifactPanel.tsx',
    'REAAnalysisPanel.tsx',
    'PlatformLabPanel.tsx',
    'EvidenceViewer.tsx',
    'IAPLedgerPanel.tsx',
    'MITMPanel.tsx',
    'EngagementDetail.tsx',
  ];
  for (const name of componentFiles) {
    const source = read(`../components/${name}`);
    assert.ok(!source.includes('dangerouslySetInnerHTML'), `${name} has no dangerouslySetInnerHTML`);
    assert.ok(!/<h4[\s>]/.test(source), `${name} has no skipped h4 heading`);
  }

  const detail = read('../components/EngagementDetail.tsx');
  for (const marker of [
    "import AppArtifactPanel from '@/components/AppArtifactPanel'",
    "import REAAnalysisPanel from '@/components/REAAnalysisPanel'",
    "import PlatformLabPanel from '@/components/PlatformLabPanel'",
    "import EvidenceViewer from '@/components/EvidenceViewer'",
    "import IAPLedgerPanel from '@/components/IAPLedgerPanel'",
    "import MITMPanel from '@/components/MITMPanel'",
    "t('tabPlatforms')",
    '<AppArtifactPanel engagementId={engagement.id} />',
    '<REAAnalysisPanel engagementId={engagement.id} />',
    '<PlatformLabPanel engagementId={engagement.id} />',
    '<EvidenceViewer engagementId={engagement.id} />',
    '<IAPLedgerPanel engagementId={engagement.id} />',
    '<MITMPanel engagementId={engagement.id} />',
  ]) {
    assert.ok(detail.includes(marker), `EngagementDetail includes ${marker}`);
  }
});
