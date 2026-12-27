import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('m10 platform settings api paths and client contract', () => {
  assert.equal(apiPaths.platformTargets('id/1'), '/api/v1/engagements/id%2F1/platform-targets');
  assert.equal(apiPaths.platformTargetStatus('e', 't'), '/api/v1/engagements/e/platform-targets/t/status');
  assert.equal(apiPaths.mobileDevices('e'), '/api/v1/engagements/e/mobile/devices');
  assert.equal(apiPaths.mobileDeviceRevoke('e', 'd'), '/api/v1/engagements/e/mobile/devices/d/revoke');
  assert.equal(apiPaths.mobileApps('e'), '/api/v1/engagements/e/mobile/apps');
  assert.equal(apiPaths.mobileAppRevoke('e', 'a'), '/api/v1/engagements/e/mobile/apps/a/revoke');
  assert.equal(apiPaths.k8sBootstrap('e'), '/api/v1/engagements/e/k8s/bootstrap');
  assert.equal(apiPaths.platformCapabilities(), '/api/v1/platform/capabilities');

  const page = read('../app/[locale]/settings/platforms/page.tsx');
  assert.ok(page.includes('M10AssignedTargetsPanel'));
  assert.ok(page.includes('setRequestLocale(locale)'));
  const client = read('../components/M10AssignedTargetsPanel.tsx');
  assert.ok(en.M10Platforms.mode.includes('assigned_sandbox'));
  assert.ok(vi.M10Platforms.mode.includes('assigned_sandbox'));
  for (const needle of [
    'mode',
    'noSecrets',
    'platformTargets',
    'mobileDevices',
    'listEngagements',
    'clusterFingerprint',
    'namespaceAllowlist',
    'hostKeyFingerprint',
    'identity',
    'kubernetes',
    'endpoint',
  ]) {
    assert.ok(client.includes(needle), needle);
  }
  assert.ok(!client.includes('k8sBootstrap'), 'no dead kubeconfig bootstrap control');
  assert.ok(!client.includes('target_mode:'), 'payload omits unknown target_mode field');
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!/type=["']?password/.test(client), 'no secret input field');
});

test('m10 platform settings i18n keys exist in both locales', () => {
  assert.ok(en.M10Platforms && vi.M10Platforms);
  assert.deepEqual(Object.keys(vi.M10Platforms).sort(), Object.keys(en.M10Platforms).sort());
  assert.notEqual(vi.M10Platforms.title, en.M10Platforms.title);
  for (const key of ['selectEngagement', 'noEngagements', 'clusterFingerprint', 'namespaceAllowlist', 'hostKeyFingerprint', 'loadError']) {
    assert.ok(en.M10Platforms[key] && vi.M10Platforms[key], `M10Platforms.${key} parity`);
    assert.notEqual(vi.M10Platforms[key], en.M10Platforms[key], `M10Platforms.${key} translated`);
  }
});
