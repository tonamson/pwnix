import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('settings anonymity UI and messages contract', () => {
  assert.equal(apiPaths.anonymitySettings(), '/api/v1/settings/anonymity');
  assert.equal(apiPaths.anonymityTorTest(), '/api/v1/settings/anonymity/test');
  const page = read('../app/[locale]/settings/anonymity/page.tsx');
  assert.ok(page.includes('AnonymityClient'));
  assert.ok(page.includes('setRequestLocale(locale)'));
  const client = read('../components/AnonymityClient.tsx');
  for (const marker of [
    "useTranslations('Anonymity')",
    'getAnonymitySettings',
    'updateAnonymitySettings',
    'useToken',
    'data-testid="anonymity-settings"',
    'control_enabled',
    'bridges',
    'oaST_mode'.replace('oaST', 'oast'),
  ]) {
    assert.ok(client.includes(marker), `AnonymityClient includes ${marker}`);
  }
  assert.ok(!client.includes('testAnonymityTor'), 'no dead Tor connectivity probe control');
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!client.includes('localStorage'));
  assert.ok(!client.includes('console.'));
  assert.ok(!/<h4[\s>]/.test(client));
  const layout = read('../app/[locale]/settings/layout.tsx');
  assert.ok(layout.includes("href: '/settings/anonymity'"));
  assert.ok(layout.includes("labelKey: 'tabAnonymity'"));
});

test('anonymity i18n keys parity and independent translations', () => {
  assert.ok(en.Anonymity && vi.Anonymity);
  assert.deepEqual(Object.keys(vi.Anonymity).sort(), Object.keys(en.Anonymity).sort());
  assert.ok(en.Settings.tabAnonymity && vi.Settings.tabAnonymity);
  assert.notEqual(en.Settings.tabAnonymity, vi.Settings.tabAnonymity);
  for (const key of ['title', 'subtitle', 'save', 'oastModeOnionOnly']) {
    assert.notEqual(vi.Anonymity[key], en.Anonymity[key]);
  }
});
