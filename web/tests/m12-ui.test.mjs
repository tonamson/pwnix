import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('M12 API paths, pages and clients contract', () => {
  assert.equal(apiPaths.m12Campaigns('e 1'), '/api/v1/engagements/e%201/m12/campaigns');
  assert.equal(apiPaths.m12Campaign('c/1'), '/api/v1/m12/campaigns/c%2F1');
  assert.equal(apiPaths.m12CampaignKill('c1'), '/api/v1/m12/campaigns/c1/kill');
  assert.equal(apiPaths.m12ExfilDecrypt('j1'), '/api/v1/m12/exfil-jobs/j1/decrypt');
  assert.equal(apiPaths.m12TelemetryCollect('e1', 's1'), '/api/v1/engagements/e1/m12/telemetry-sources/s1/collect');

  const implantsPage = read('../app/[locale]/implants/page.tsx');
  assert.ok(implantsPage.includes('ImplantClient'));
  assert.ok(implantsPage.includes('setRequestLocale(locale)'));
  const aptPage = read('../app/[locale]/autonomous-apt/page.tsx');
  assert.ok(aptPage.includes('AutonomousAPTClient'));
  assert.ok(aptPage.includes('setRequestLocale(locale)'));

  const implants = read('../components/ImplantClient.tsx');
  assert.ok(implants.includes('<h1'));
  assert.ok(implants.includes('m12Implants') && implants.includes('m12ImplantSessions'));
  assert.ok(implants.includes('m12Persistence') && implants.includes('m12ExfilJobs') && implants.includes('m12StealthActions'));
  assert.ok(!implants.includes('dangerouslySetInnerHTML'));
  assert.ok(!/<h4[\s>]/.test(implants));

  const apt = read('../components/AutonomousAPTClient.tsx');
  assert.ok(apt.includes('<h1'));
  assert.ok(apt.includes('m12Campaigns') && apt.includes('m12CampaignKill'));
  assert.ok(apt.includes('m12VulnRuns') && apt.includes('m12CampaignAction'));
  assert.ok(!apt.includes('dangerouslySetInnerHTML'));
  assert.ok(!/<h4[\s>]/.test(apt));
});

test('M12 i18n keys exist in both locales with independent copy', () => {
  for (const ns of ['Implants', 'AutonomousAPT']) {
    assert.ok(en[ns] && vi[ns], ns);
    assert.deepEqual(Object.keys(vi[ns]).sort(), Object.keys(en[ns]).sort());
    for (const key of ['title', 'subtitle', 'refresh', 'loadError']) {
      assert.notEqual(vi[ns][key], en[ns][key], `${ns}.${key}`);
    }
  }
  for (const key of ['implants', 'autonomousAPT']) {
    assert.ok(en.Nav[key] && vi.Nav[key]);
    assert.notEqual(en.Nav[key], vi.Nav[key]);
  }
});
