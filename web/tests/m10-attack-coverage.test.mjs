import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('m10 platform coverage api paths and client contract', () => {
  assert.equal(apiPaths.attackCoveragePlatform({matrix: 'enterprise'}), '/api/v1/attack-coverage/platform?matrix=enterprise');
  assert.equal(apiPaths.attackCoveragePlatformNavigator({matrix: 'mobile'}), '/api/v1/attack-coverage/platform/navigator?matrix=mobile');
  assert.equal(apiPaths.attackCoverageTechniques(), '/api/v1/attack-coverage/techniques');
  assert.equal(apiPaths.attackCoverageReports({run_id: 'r1'}), '/api/v1/attack-coverage/reports?run_id=r1');

  const client = read('../components/AttackCoverageClient.tsx');
  assert.ok(client.includes('attackCoveragePlatform'));
  assert.ok(client.includes('downloadAttackCoveragePlatformNavigator'));
  assert.ok(client.includes('platformCoverage'));
  assert.ok(client.includes('snapshotMissing'));
  assert.ok(client.includes('executable_pct'));
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!/<h4[\s>]/.test(client));
});

test('m10 platform coverage i18n keys exist in both locales', () => {
  assert.ok(en.AttackCoverage && vi.AttackCoverage);
  assert.deepEqual(Object.keys(vi.AttackCoverage).sort(), Object.keys(en.AttackCoverage).sort());
  for (const key of ['platformCoverage', 'matrix', 'enterprise', 'mobile', 'executable', 'mapped', 'skipped', 'excluded', 'unmapped', 'sourceFilter', 'downloadNavigator']) {
    assert.ok(key in en.AttackCoverage, key);
    assert.ok(key in vi.AttackCoverage, key);
  }
  assert.notEqual(vi.AttackCoverage.platformCoverage, en.AttackCoverage.platformCoverage);
});
