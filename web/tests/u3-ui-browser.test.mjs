import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

const browserSpec = read('./browser/u3-services-cloud.spec.mjs');
const sessionsClient = read('../components/SessionsClient.tsx');
const cloudClient = read('../components/CloudClient.tsx');
const cleanupPanel = read('../components/CleanupPanel.tsx');
const runView = read('../components/RunView.tsx');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');

const outDir = resolve(fileURLToPath(new URL('../out', import.meta.url)));
const exportReady =
  existsSync(resolve(outDir, 'en', 'sessions.html')) &&
  existsSync(resolve(outDir, 'vi', 'sessions.html')) &&
  existsSync(resolve(outDir, 'en', 'cloud.html')) &&
  existsSync(resolve(outDir, 'vi', 'cloud.html'));

function flattenKeys(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) => {
    const next = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flattenKeys(value, next)
      : [next];
  });
}

test('U3 browser spec covers sessions/C2, cloud and settings/runview flows with EN/VI and console error checks', () => {
  assert.ok(browserSpec.includes("test.describe('V2 U3 sessions/C2, cloud resources and cleanup UI'"));
  assert.ok(browserSpec.includes('Sessions/C2 page shows step-up approval display, retry flow, actions/logs and EN/VI switch'));
  assert.ok(browserSpec.includes('Cloud page shows filtered resources, masked vault credentials and cleanup attestation'));
  assert.ok(browserSpec.includes('Settings Cloud/Lab and RunView cleanup/persistence timeline render cleanly in EN and VI'));
  assert.ok(browserSpec.includes('EXPORT_READY'), 'browser spec must skip explicitly when static export is absent');
  assert.ok(browserSpec.includes('console:'), 'browser spec must assert zero unexpected console errors');
  assert.ok(browserSpec.includes("window.localStorage.setItem('rt_token'"));
  assert.ok(browserSpec.includes("expect(text).not.toContain('secret_access_key')"));
  assert.ok(browserSpec.includes("not.toContain('browser-u3-operator-token')"));
  assert.ok(browserSpec.includes("await expect(page.getByText('Step-up approval required')).toBeVisible()"));
  assert.ok(browserSpec.includes("await page.getByRole('button', {name: 'Approve and retry'}).click()"));
});

test('U3 UI sources keep unsafe HTML out and render bounded safe text for steps/attestations', () => {
  for (const [name, source] of [
    ['SessionsClient', sessionsClient],
    ['CloudClient', cloudClient],
    ['CleanupPanel', cleanupPanel],
    ['RunView', runView],
  ]) {
    assert.ok(!source.includes('dangerouslySetInnerHTML'), `${name} must never inject raw HTML`);
  }
  assert.ok(cleanupPanel.includes('cleanupReportSummary'));
  assert.ok(sessionsClient.includes('stepUpFromError'));
  assert.ok(sessionsClient.includes('SESSION_OPS') || sessionsClient.includes('sessionOps'));
  assert.ok(runView.includes('AttackTimeline') || runView.includes('cleanup'), 'RunView surfaces cleanup/persistence/ATT&CK timeline');
});

test('U3 EN/VI message parity holds for sessions/C2 and cloud message groups', () => {
  const enKeys = new Set(flattenKeys(en));
  const viKeys = new Set(flattenKeys(vi));
  const missingVi = [...enKeys].filter((key) => !viKeys.has(key));
  const missingEn = [...viKeys].filter((key) => !enKeys.has(key));
  assert.deepEqual(missingVi, []);
  assert.deepEqual(missingEn, []);
  for (const group of ['Sessions', 'Cloud', 'Cleanup', 'Common']) {
    assert.ok(en[group], `EN messages include ${group}`);
    assert.ok(vi[group], `VI messages include ${group}`);
  }
});

test(
  'U3 static export contains EN/VI sessions and cloud pages when built',
  {skip: exportReady ? false : 'web/out static export pages not built; run npm run build before claiming browser export evidence'},
  () => {
    for (const locale of ['en', 'vi']) {
      for (const page of ['sessions', 'cloud']) {
        const html = readFileSync(resolve(outDir, locale, `${page}.html`), 'utf8');
        assert.ok(html.length > 500, `${locale}/${page}.html must contain rendered shell`);
        assert.ok(!html.includes('secret_access_key'), 'no cloud secret field names in static HTML');
        assert.ok(!html.includes('AKIAIOSFODNN7EXAMPLE'), 'no cloud key material in static HTML');
      }
    }
  },
);
