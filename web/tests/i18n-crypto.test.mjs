import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {
  CAPABILITY_STATUSES,
  KNOWN_STATUS_VALUES,
  capabilityStatusTone,
  statusLabelKey,
} from '../lib/v4Platform.mjs';
import {
  CRYPTO_APPROVAL_KIND_LABEL_KEYS,
  CRYPTO_ASSET_KIND_LABEL_KEYS,
  CRYPTO_CAPABILITY_LABEL_KEYS,
  CRYPTO_CHAIN_LABEL_KEYS,
  CRYPTO_EVIDENCE_KIND_LABEL_KEYS,
  CRYPTO_KEY_FORMAT_LABEL_KEYS,
  CRYPTO_MILESTONE_LABEL_KEYS,
  CRYPTO_NETWORK_LABEL_KEYS,
  CRYPTO_PHASE_LABEL_KEYS,
  CRYPTO_PROOF_KIND_LABEL_KEYS,
  CRYPTO_PROOF_STATUSES,
  CRYPTO_RPC_KIND_LABEL_KEYS,
  CRYPTO_SECRET_CLASS_LABEL_KEYS,
  CRYPTO_SOURCE_KIND_LABEL_KEYS,
  CRYPTO_VERIFICATION_MODE_LABEL_KEYS,
} from '../lib/cryptoUi.mjs';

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

const placeholders = (value) => [...String(value).matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort();

const V5_EVENT_KINDS = [
  'crypto_settings_updated',
  'crypto_config_updated',
  'crypto_destination_registered',
  'crypto_destination_revoked',
  'crypto_proof_requested',
  'crypto_proof_previewed',
  'crypto_proof_sign_preview',
  'crypto_sweep_approvals_requested',
  'crypto_sweep_approved',
  'crypto_sweep_blocked',
  'crypto_sweep_failed',
  'crypto_sweep_planned',
  'crypto_sweep_signed',
  'crypto_sweep_broadcast',
  'crypto_sweep_verified',
  'crypto_sweep_skipped',
  'crypto_sweep_execute_enqueued',
  'crypto_proof_verify_enqueued',
  'crypto_proof_job_completed',
  'crypto_two_key_partial',
  'crypto_capability_skip',
  'crypto_custody_updated',
  'crypto_evidence_captured',
  'crypto_evidence_revealed',
  'crypto_evidence_purged',
  'crypto_evidence_promoted',
  'crypto_key_found',
  'crypto_wallet_inspected',
  'operator_secret_in_target',
];

test('TestENVIKeyParity', () => {
  assert.deepEqual(flatten(vi).sort(), flatten(en).sort(), 'EN/VI keys equal');

  assert.ok(en.Crypto && typeof en.Crypto === 'object', 'en.Crypto exists');
  assert.ok(vi.Crypto && typeof vi.Crypto === 'object', 'vi.Crypto exists');
  assert.deepEqual(
    flatten(vi.Crypto).sort(),
    flatten(en.Crypto).sort(),
    'Crypto EN/VI key parity',
  );
  const viMap = new Map(flattenValues(vi.Crypto));
  for (const [key, value] of flattenValues(en.Crypto)) {
    assert.equal(typeof value, 'string', `en.Crypto.${key} is string`);
    assert.ok(value.trim().length > 0, `en.Crypto.${key} non-empty`);
    const vietnamese = viMap.get(key);
    assert.equal(typeof vietnamese, 'string', `vi.Crypto.${key} is string`);
    assert.ok(vietnamese.trim().length > 0, `vi.Crypto.${key} non-empty`);
    assert.deepEqual(placeholders(vietnamese), placeholders(value), `placeholders match ${key}`);
  }

  for (const key of [
    'title',
    'subtitle',
    'mainnetDisabled',
    'mainnetDisabledHint',
    'previewTitle',
    'previewHint',
    'findingsHint',
    'revealRaw',
    'hideRaw',
    'operatorNotRendered',
    'labSeedMasked',
    'rawError',
    'evidenceAuditNotice',
    'telegramNotified',
    'telegramNotDispatched',
    'capabilityLoadError',
    'settingsHeading',
    'mainnetConfirmationHint',
    'mainnetConfirmationRequired',
    'rpcMaskedNotice',
    'destinationsHint',
    'destinationAdd',
    'waiverHint',
    'transfersHint',
    'verificationMode',
    'signPreviewTitle',
    'signPreviewHint',
    'signPreviewButton',
    'signPreviewError',
    'signPreviewNotReady',
    'signPreviewNoBroadcast',
    'mainnetSignPreviewRequired',
    'rawBinaryNotice',
  ]) {
    assert.ok(en.Crypto[key] && vi.Crypto[key], `Crypto.${key} exists`);
    assert.notEqual(en.Crypto[key], vi.Crypto[key], `Crypto.${key} translated`);
  }
  assert.equal(en.Crypto.previewTitle, 'Sweep preview');
  assert.equal(vi.Crypto.previewTitle, 'Xem trước quét ví');
  assert.equal(en.Crypto.mainnetDisabled, 'Mainnet disabled');

  // Every enum label map resolves to a translated Crypto key, so the UI never
  // renders bare snake_case enum values.
  const maps = [
    CRYPTO_CHAIN_LABEL_KEYS,
    CRYPTO_NETWORK_LABEL_KEYS,
    CRYPTO_PROOF_KIND_LABEL_KEYS,
    CRYPTO_SOURCE_KIND_LABEL_KEYS,
    CRYPTO_KEY_FORMAT_LABEL_KEYS,
    CRYPTO_ASSET_KIND_LABEL_KEYS,
    CRYPTO_VERIFICATION_MODE_LABEL_KEYS,
    CRYPTO_RPC_KIND_LABEL_KEYS,
    CRYPTO_SECRET_CLASS_LABEL_KEYS,
    CRYPTO_CAPABILITY_LABEL_KEYS,
    CRYPTO_MILESTONE_LABEL_KEYS,
    CRYPTO_PHASE_LABEL_KEYS,
    CRYPTO_APPROVAL_KIND_LABEL_KEYS,
    CRYPTO_EVIDENCE_KIND_LABEL_KEYS,
  ];
  for (const map of maps) {
    for (const [value, key] of Object.entries(map)) {
      assert.ok(en.Crypto[key], `en.Crypto.${key} exists for ${value}`);
      assert.ok(vi.Crypto[key], `vi.Crypto.${key} exists for ${value}`);
      assert.ok(en.Crypto[key].trim() && vi.Crypto[key].trim(), `${key} non-empty`);
    }
  }

  // Crypto proof/plan/transfer statuses reuse the v4Platform status helpers.
  for (const status of CRYPTO_PROOF_STATUSES) {
    assert.ok(KNOWN_STATUS_VALUES.includes(status), `${status} is a known domain status`);
    const key = statusLabelKey(status);
    assert.ok(key, `${status} maps to a status label key`);
    assert.ok(en.Platforms[key], `en.Platforms.${key} exists`);
    assert.ok(vi.Platforms[key], `vi.Platforms.${key} exists`);
    assert.notEqual(en.Platforms[key], vi.Platforms[key], `${status} label translated`);
    assert.ok(['success', 'warning', 'danger', 'info', 'neutral'].includes(capabilityStatusTone(status)));
  }
  for (const status of ['signed', 'confirmed', 'partial', 'reverted', 'denied']) {
    const key = statusLabelKey(status);
    assert.ok(key && en.Platforms[key] && vi.Platforms[key], `${status} label exists`);
    assert.notEqual(en.Platforms[key], vi.Platforms[key], `${status} label translated`);
  }
  assert.equal(statusLabelKey('denied'), 'statusDenied');
  assert.equal(capabilityStatusTone('denied'), 'danger');
  // Every known status label resolves in both locales and never exposes a raw
  // snake_case enum value.
  for (const status of KNOWN_STATUS_VALUES) {
    const key = statusLabelKey(status);
    assert.ok(key, `${status} has a label key`);
    assert.ok(en.Platforms[key] && vi.Platforms[key], `Platforms.${key} exists`);
    assert.ok(!en.Platforms[key].includes('_'), `en.Platforms.${key} is localized`);
    assert.ok(!vi.Platforms[key].includes('_'), `vi.Platforms.${key} is localized`);
  }
  for (const status of CAPABILITY_STATUSES) {
    assert.ok(statusLabelKey(status), `${status} stays mapped`);
  }

  // Every evidence/key format label resolves in both locales.
  for (const [format, key] of Object.entries(CRYPTO_KEY_FORMAT_LABEL_KEYS)) {
    assert.ok(en.Crypto[key], `en.Crypto.${key} exists for ${format}`);
    assert.ok(vi.Crypto[key], `vi.Crypto.${key} exists for ${format}`);
    assert.ok(en.Crypto[key].trim().length > 0, `en.Crypto.${key} non-empty`);
    assert.ok(vi.Crypto[key].trim().length > 0, `vi.Crypto.${key} non-empty`);
  }

  // V5 event labels exist in run.ts and both locales.
  const eventMap = new Map(
    [...read('../lib/run.ts').matchAll(/([a-z][a-z0-9_]+):\s*'(kind[A-Za-z0-9]+)'/g)].map(
      (match) => [match[1], match[2]],
    ),
  );
  for (const kind of V5_EVENT_KINDS) {
    const labelKey = eventMap.get(kind);
    assert.ok(labelKey, `${kind} mapped in EVENT_KIND_LABEL_KEYS`);
    assert.ok(en.Events[labelKey] && vi.Events[labelKey], `Events.${labelKey} exists`);
    assert.notEqual(en.Events[labelKey], vi.Events[labelKey], `Events.${labelKey} translated`);
    assert.equal(typeof en.Events[labelKey], 'string');
    assert.ok(en.Events[labelKey].trim().length > 0);
  }

  // Settings tab and nav labels.
  for (const [namespace, key] of [['Settings', 'tabCrypto'], ['Nav', 'crypto']]) {
    assert.ok(en[namespace][key] && vi[namespace][key], `${namespace}.${key} exists`);
    assert.notEqual(en[namespace][key], vi[namespace][key], `${namespace}.${key} translated`);
  }

  // No raw evidence sentinel leaked into messages.
  for (const namespace of ['Crypto', 'Platforms', 'Events', 'Settings', 'Nav']) {
    const serialized = JSON.stringify(en[namespace]) + JSON.stringify(vi[namespace]);
    assert.ok(!/BEGIN PRIVATE KEY|TARGET-EVIDENCE-SENTINEL|OPERATOR_SECRET_SENTINEL/.test(serialized));
  }
});

test('TestStaticExportRoutes', () => {
  const requiredFiles = [
    '../app/[locale]/crypto/page.tsx',
    '../app/[locale]/settings/crypto/page.tsx',
    '../components/CryptoProofClient.tsx',
    '../components/EvidencePanel.tsx',
    '../components/CryptoSettingsClient.tsx',
    '../lib/cryptoUi.mjs',
    '../lib/cryptoUi.d.mts',
    '../tests/browser/crypto-impact.spec.mjs',
  ];
  for (const file of requiredFiles) {
    assert.ok(exists(file), `${file} exists`);
  }
  for (const [pagePath, component] of [
    ['../app/[locale]/crypto/page.tsx', 'CryptoProofClient'],
    ['../app/[locale]/settings/crypto/page.tsx', 'CryptoSettingsClient'],
  ]) {
    const source = read(pagePath);
    assert.ok(source.includes(`from '@/components/${component}'`), `${pagePath} renders ${component}`);
    assert.ok(source.includes('setRequestLocale(locale)'), `${pagePath} sets request locale`);
    assert.ok(!source.includes('useSearchParams'), `${pagePath} avoids useSearchParams for static export`);
    assert.ok(!source.includes('fetch('), `${pagePath} has no build-time fetch`);
    assert.ok(
      !/\[[a-zA-Z]+\]/.test(source.replace('[locale]', '')),
      `${pagePath} has no dynamic route segment`,
    );
  }
  assert.ok(!exists('../app/[locale]/crypto/[id]/page.tsx'), 'no dynamic crypto detail route');
  assert.ok(!exists('../app/[locale]/settings/crypto/[id]/page.tsx'), 'no dynamic crypto settings route');
  assert.ok(!exists('../app/[locale]/crypto/[proof]/page.tsx'), 'no dynamic proof route');

  for (const component of [
    '../components/CryptoProofClient.tsx',
    '../components/EvidencePanel.tsx',
    '../components/CryptoSettingsClient.tsx',
  ]) {
    const source = read(component);
    assert.ok(source.startsWith("'use client';"), `${component} is a client component`);
    assert.ok(!source.includes('dangerouslySetInnerHTML'), `${component} has no raw HTML`);
    assert.ok(!source.includes('useSearchParams'), `${component} avoids useSearchParams`);
    assert.ok(!source.includes('localStorage'), `${component} has no localStorage`);
    assert.ok(!source.includes('sessionStorage'), `${component} has no sessionStorage`);
  }

  // Query params only (engagement/proof selectors); no raw evidence in URLs.
  const client = read('../components/CryptoProofClient.tsx');
  assert.ok(client.includes("params.get('engagement')"));
  assert.ok(client.includes("params.get('proof')"));
  assert.ok(client.includes('window.location.search'));
  assert.ok(!client.includes('raw_evidence'), 'raw evidence is never put in query params');
  const settings = read('../components/CryptoSettingsClient.tsx');
  assert.ok(settings.includes("params.get('engagement')"));

  // Settings layout and Sidebar additions.
  const layout = read('../app/[locale]/settings/layout.tsx');
  assert.ok(layout.includes("href: '/settings/crypto'"));
  assert.ok(layout.includes("labelKey: 'tabCrypto'"));
  const sidebar = read('../components/Sidebar.tsx');
  assert.ok(sidebar.includes("{href: '/crypto', labelKey: 'crypto', icon: 'crypto', matchPrefix: '/crypto'}"));
  assert.ok(sidebar.includes("case 'crypto':"));
  for (const existing of [
    "href: '/engagements'",
    "labelKey: 'engagements'",
    "href: '/settings/general'",
  ]) {
    assert.ok(sidebar.includes(existing), 'existing nav stays present');
  }
  assert.ok(layout.includes("href: '/settings/lab'"), 'settings layout keeps Lab tab');

  // Browser spec is gated truthfully on static export/smoke availability and
  // mocks API routes; no real chain/RPC calls are made.
  const spec = read('../tests/browser/crypto-impact.spec.mjs');
  assert.ok(spec.includes('PWNIX_WEB_BROWSER_SMOKE'), 'spec gated on smoke env');
  assert.ok(spec.includes('EXPORT_READY'), 'spec gated on static export presence');
  assert.ok(spec.includes('test.skip('), 'spec skips honestly when export is unavailable');
  assert.ok(spec.includes("page.route('**/api/v1/**'"), 'API routes are mocked');
  assert.ok(spec.includes('/en/crypto?engagement=eng-1'));
  assert.ok(spec.includes('/vi/crypto?engagement=eng-1'));
  assert.ok(spec.includes('Xem trước quét ví'));
  assert.ok(spec.includes('Mainnet disabled'));
  assert.ok(spec.includes('Sweep preview'));
  assert.ok(spec.includes('/en/settings/crypto'));
  assert.ok(spec.includes('/vi/settings/crypto'));
});
