import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const exists = (rel) => existsSync(new URL(rel, import.meta.url));
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('M12 API path builders remain available for the operator API contract', () => {
  assert.equal(apiPaths.m12Campaigns('e 1'), '/api/v1/engagements/e%201/m12/campaigns');
  assert.equal(apiPaths.m12Campaign('c/1'), '/api/v1/m12/campaigns/c%2F1');
  assert.equal(apiPaths.m12CampaignKill('c1'), '/api/v1/m12/campaigns/c1/kill');
  assert.equal(apiPaths.m12ExfilDecrypt('j1'), '/api/v1/m12/exfil-jobs/j1/decrypt');
  assert.equal(apiPaths.m12TelemetryCollect('e1', 's1'), '/api/v1/engagements/e1/m12/telemetry-sources/s1/collect');
});

test('unwired M12 menu pages and clients are removed from the web navigation', () => {
  // The M12 runtimes are not wired in the production daemons; the pages only
  // listed empty tables and enqueued jobs that fail closed. They must not
  // return to the menu/route set until a real runtime and data path exists.
  assert.ok(!exists('../app/[locale]/autonomous-apt/page.tsx'));
  assert.ok(!exists('../app/[locale]/implants/page.tsx'));
  assert.ok(!exists('../components/AutonomousAPTClient.tsx'));
  assert.ok(!exists('../components/ImplantClient.tsx'));

  const sidebar = read('../components/Sidebar.tsx');
  assert.ok(!sidebar.includes("href: '/autonomous-apt'"));
  assert.ok(!sidebar.includes("href: '/implants'"));
  assert.ok(!sidebar.includes("labelKey: 'autonomousAPT'"));
  assert.ok(!sidebar.includes("labelKey: 'implants'"));

  const inventory = read('../scripts/ui-inventory.mjs');
  assert.ok(!inventory.includes("'/autonomous-apt'"));
  assert.ok(!inventory.includes("'/implants'"));

  for (const catalog of [en, vi]) {
    assert.ok(!('Implants' in catalog));
    assert.ok(!('AutonomousAPT' in catalog));
    assert.ok(!('implants' in catalog.Nav));
    assert.ok(!('autonomousAPT' in catalog.Nav));
  }
  assert.deepEqual(Object.keys(vi).sort(), Object.keys(en).sort());
});
