import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('partner api paths, page and client contract', () => {
  assert.equal(apiPaths.partnerEngagement('e 1'), '/api/v1/engagements/e%201/partner');
  assert.equal(apiPaths.partnerTargets('e1'), '/api/v1/engagements/e1/partner/targets');
  assert.equal(apiPaths.partnerTarget('e1', 't/1'), '/api/v1/engagements/e1/partner/targets/t%2F1');
  assert.equal(apiPaths.partnerAnonymityRotate('e1'), '/api/v1/engagements/e1/partner/anonymity/rotate');
  assert.equal(apiPaths.anonymitySettings(), '/api/v1/settings/anonymity');
  assert.equal(apiPaths.anonymityTorTest(), '/api/v1/settings/anonymity/test');
  assert.equal(apiPaths.partnerOperations('e1'), '/api/v1/engagements/e1/partner/operations');
  assert.equal(apiPaths.partnerOperationAnonymity('op1'), '/api/v1/partner/operations/op1/anonymity');
  assert.equal(apiPaths.partnerOperationScorecard('op1'), '/api/v1/partner/operations/op1/scorecard');

  const page = read('../app/[locale]/partner/page.tsx');
  assert.ok(page.includes('PartnerClient'));
  assert.ok(page.includes('setRequestLocale(locale)'));
  const client = read('../components/PartnerClient.tsx');
  for (const marker of [
    "useTranslations('Partner')",
    'getPartnerBundle',
    'configurePartnerEngagement',
    'addPartnerTarget',
    'deletePartnerTarget',
    'rotatePartnerAnonymity',
    'getAnonymitySettings',
    'updateAnonymitySettings',
    'listEngagements',
    'useToken',
    'listPartnerOperations',
    'getPartnerOperationAnonymity',
    'getPartnerOperationScorecard',
    'operations',
    'scorecard',
    'fingerprint_kind',
    'expected_fingerprint',
    'engagement_id',
    'data-testid="partner-page"',
  ]) {
    assert.ok(client.includes(marker), `PartnerClient includes ${marker}`);
  }
  assert.ok(!client.includes('testAnonymityTor'), 'no dead Tor connectivity probe control');
  assert.ok(!client.includes('apiFetch<Engagement[]>'), 'engagements use the real list wrapper');
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!client.includes('localStorage'));
  assert.ok(!client.includes('console.'));
  assert.ok(!/<h4[\s>]/.test(client));
  assert.ok(existsSync(new URL('../app/[locale]/partner/page.tsx', import.meta.url)));
});

test('partner i18n keys exist in both locales with independent copy', () => {
  assert.ok(en.Partner && vi.Partner);
  assert.deepEqual(Object.keys(vi.Partner).sort(), Object.keys(en.Partner).sort());
  for (const key of ['title', 'subtitle', 'save', 'torStatus', 'settingsTitle']) {
    assert.notEqual(vi.Partner[key], en.Partner[key], `vi.Partner.${key} translated`);
  }
});
