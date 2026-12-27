import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('attack coverage api paths and page contract', () => {
  assert.equal(apiPaths.attackCoverageTechniques(), '/api/v1/attack-coverage/techniques');
  assert.equal(apiPaths.attackCoverageReports({run_id: 'r 1'}), '/api/v1/attack-coverage/reports?run_id=r+1');
  assert.equal(apiPaths.attackCoverageReport('id/1'), '/api/v1/attack-coverage/reports/id%2F1');
  assert.equal(apiPaths.attackCoverageNavigator('id'), '/api/v1/attack-coverage/reports/id/navigator');
  assert.equal(apiPaths.attackCoverageValidate(), '/api/v1/attack-coverage/validate');
  assert.equal(apiPaths.collectionArtifacts({run_id: 'r1'}), '/api/v1/collection/artifacts?run_id=r1');
  assert.equal(apiPaths.exfilStaged({run_id: 'r1'}), '/api/v1/exfil/staged?run_id=r1');

  const page = read('../app/[locale]/attack-coverage/page.tsx');
  assert.ok(page.includes('AttackCoverageClient'));
  assert.ok(page.includes('setRequestLocale(locale)'));
  const client = read('../components/AttackCoverageClient.tsx');
  assert.ok(client.includes('<h1'));
  assert.ok(client.includes('attackCoverageTechniques') && client.includes('attackCoverageReports'));
  assert.ok(client.includes('downloadAttackCoverageReportNavigator'));
  assert.ok(client.includes('data-testid="coverage-status-legend"'));
  assert.ok(client.includes('data-testid="coverage-skip-reasons"'));
  assert.ok(client.includes('legendMappedNote'));
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!/<h4[\s>]/.test(client));
});

test('attack coverage i18n keys exist in both locales', () => {
  assert.ok(en.AttackCoverage && vi.AttackCoverage);
  assert.deepEqual(Object.keys(vi.AttackCoverage).sort(), Object.keys(en.AttackCoverage).sort());
  assert.notEqual(vi.AttackCoverage.title, en.AttackCoverage.title);
});
