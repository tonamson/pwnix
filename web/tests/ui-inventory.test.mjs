import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {buildInventory, assertInventoryComplete, REQUIRED_ROUTES} from '../scripts/ui-inventory.mjs';

const webRoot = fileURLToPath(new URL('..', import.meta.url));

test('inventory covers every route and control verdict', async () => {
  const inv = await buildInventory({webRoot});
  // Every required post-M11 + late-milestone route is present.
  assert.deepEqual(inv.pages.map((p) => p.route).sort(), [...REQUIRED_ROUTES].sort());
  assert.equal(inv.totals.unknownControls, 0);
  assert.equal(inv.totals.verdicts.UNVERIFIED, 0);
  assert.deepEqual(inv.totals.unauditedNamespaces, []);
  assert.deepEqual(inv.totals.missingMessageNamespaces, []);
  assert.deepEqual(inv.totals.unresolvedNav, []);
  assert.deepEqual(inv.totals.unresolvedSettingsTabs, []);
  assert.equal(assertInventoryComplete(inv), true);
});

test('inventory rejects missing routes, unknown controls and unaudited namespaces', async () => {
  const inv = await buildInventory({webRoot});
  const broken = structuredClone(inv);
  broken.pages = broken.pages.filter((p) => p.route !== '/findings');
  broken.totals.unauditedNamespaces = ['UnusedNamespace'];
  broken.totals.unknownControls = 1;
  broken.totals.verdicts.UNVERIFIED = 1;
  assert.throws(() => assertInventoryComplete(broken), /missing required route \/findings/);
  assert.throws(() => assertInventoryComplete(broken), /unknownControls=1/);
  assert.throws(() => assertInventoryComplete(broken), /UNVERIFIED=1/);
  assert.throws(() => assertInventoryComplete(broken), /UnusedNamespace/);
});

test('inventory is deterministic and records control verdict families', async () => {
  const a = await buildInventory({webRoot});
  const b = await buildInventory({webRoot});
  assert.deepEqual(a.pages.map((p) => p.route), b.pages.map((p) => p.route));
  assert.equal(a.totals.controls, b.totals.controls);
  const verdicts = Object.values(a.totals.verdicts);
  assert.ok(verdicts.some((n) => n > 0), 'at least one control is classified');
  assert.ok(a.totals.controls > 50, 'inventory scans interactive controls');
  assert.ok(a.pages.some((p) => p.route === '/settings/general'));
  assert.ok(a.navHrefs.includes('/engagements'));
  assert.ok(a.settingsTabs.includes('general'));
});
