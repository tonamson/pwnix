import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {
  STATUS_DOMAINS,
  STATUS_DEFINITIONS,
  STATUS_TONES,
  statusLabel,
  sortByStatus,
  contrastRatio,
} from '../lib/status.mjs';
import {REQUIRED_ROUTES} from '../scripts/ui-inventory.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const webRoot = fileURLToPath(new URL('..', import.meta.url));

function parseNavGroups() {
  const src = read('../components/Sidebar.tsx');
  const block = src.slice(src.indexOf('export const NAV_GROUPS'), src.indexOf('export function isNavItemActive'));
  const groups = [];
  const groupRe = /\{\s*key:\s*'([^']+)',\s*items:\s*\[([\s\S]*?)\],\s*\}/g;
  let m;
  while ((m = groupRe.exec(block))) {
    const hrefs = [...m[2].matchAll(/href:\s*'([^']+)'/g)].map((x) => x[1]);
    groups.push({key: m[1], hrefs});
  }
  return groups;
}

function parseSettingsSections() {
  const src = read('../app/[locale]/settings/layout.tsx');
  const block = src.slice(src.indexOf('const SETTINGS_SECTIONS'), src.indexOf('const TAB_BY_KEY'));
  const sections = [];
  const re = /\{\s*key:\s*'(connection|capabilities|security)',\s*labelKey:\s*'[^']+',\s*tabs:\s*\[([^\]]*)\]\s*,?\s*\}/g;
  let m;
  while ((m = re.exec(block))) {
    const tabs = [...m[2].matchAll(/'([^']+)'/g)].map((x) => x[1]);
    sections.push({key: m[1], tabs});
  }
  return {src, sections};
}

test('navigation IA has exactly seven groups, max five items, no duplicate hrefs', () => {
  const groups = parseNavGroups();
  assert.deepEqual(groups.map((g) => g.key), ['overview', 'campaigns', 'operations', 'evidence', 'target', 'knowledge', 'settings']);
  assert.equal(groups.length, 7);
  const hrefs = [];
  for (const group of groups) {
    assert.ok(group.hrefs.length > 0 && group.hrefs.length <= 5, `${group.key} has 1..5 items`);
    hrefs.push(...group.hrefs);
  }
  assert.equal(new Set(hrefs).size, hrefs.length, 'no duplicate nav href');
  // Settings appears once with matchPrefix '/settings'.
  const settingsItems = groups.flatMap((g) => g.hrefs).filter((h) => h.startsWith('/settings'));
  assert.deepEqual(settingsItems, ['/settings/general']);
  const sidebar = read('../components/Sidebar.tsx');
  assert.ok(/href:\s*'\/settings\/general'[\s\S]{0,160}matchPrefix:\s*'\/settings'/.test(sidebar));
  assert.ok(!/href:\s*'\/settings\/(lab|cloud)'/.test(sidebar), 'no duplicate Lab/Cloud settings entries');
});

test('every required non-settings route is reachable from navigation or settings tabs', () => {
  const groups = parseNavGroups();
  const navHrefs = new Set(groups.flatMap((g) => g.hrefs));
  const {sections} = parseSettingsSections();
  const tabRoutes = new Set(sections.flatMap((s) => s.tabs.map((t) => `/settings/${t}`)));
  for (const route of REQUIRED_ROUTES) {
    if (route.startsWith('/settings')) {
      assert.ok(navHrefs.has('/settings/general') || tabRoutes.has(route), `settings route ${route} reachable`);
      if (route !== '/settings' && route !== '/settings/general') {
        assert.ok(tabRoutes.has(route), `settings tab ${route} reachable`);
      }
    } else {
      assert.ok(navHrefs.has(route), `required route ${route} is in nav`);
    }
  }
  const allNav = [...navHrefs, ...tabRoutes];
  for (const href of allNav) {
    assert.ok(existsSync(`${webRoot}app/[locale]${href}/page.tsx`), `${href} has a page`);
  }
});

test('settings tabs are grouped into Connection, Capabilities and Security with parity', () => {
  const {src, sections} = parseSettingsSections();
  assert.deepEqual(sections.map((s) => s.key), ['connection', 'capabilities', 'security']);
  assert.deepEqual(sections[0].tabs, ['general', 'rate-limits', 'notifications']);
  assert.deepEqual(sections[1].tabs, ['tools', 'cloud', 'lab', 'cve-research', 'platforms', 'skills', 'crypto']);
  assert.deepEqual(sections[2].tabs, ['anonymity', 'retention']);
  const all = sections.flatMap((s) => s.tabs);
  assert.equal(new Set(all).size, all.length, 'no duplicate tab');
  const tabKeys = [...src.matchAll(/key:\s*'([^']+)',\s*href:\s*'\/settings\//g)].map((m) => m[1]);
  assert.deepEqual([...tabKeys].sort(), [...all].sort(), 'every tab is assigned to exactly one section');
  // Mobile select + desktop grouped nav both exist.
  assert.ok(src.includes('<select'));
  assert.ok(src.includes('aria-current={active ?'));
});

test('statusLabel covers every DTO enum value, tone and order without raw enum labels', () => {
  const t = (key) => `translated:${key}`;
  for (const domain of STATUS_DOMAINS) {
    const defs = STATUS_DEFINITIONS[domain];
    assert.ok(defs && Object.keys(defs).length > 0, `${domain} definitions`);
    for (const [value, def] of Object.entries(defs)) {
      const res = statusLabel(domain, value, t);
      assert.equal(res.label, `translated:status.${domain}.${value}`);
      assert.notEqual(res.label, value, 'never returns raw enum');
      assert.ok(STATUS_TONES.includes(res.tone), `${domain}/${value} tone valid`);
      assert.equal(res.order, def.order);
      assert.equal(res.unknown, false);
    }
  }
  // Sorting by canonical order.
  const sorted = sortByStatus('severity', ['critical', 'info', 'high', 'low', 'medium']);
  assert.deepEqual(sorted, ['info', 'low', 'medium', 'high', 'critical']);
  // Case/whitespace normalization.
  assert.equal(statusLabel('run', '  RUNNING ', t).label, 'translated:status.run.running');
});

test('unknown status returns Unknown label, neutral tone and an audit warning', () => {
  const t = (key) => `translated:${key}`;
  const res = statusLabel('run', 'bogus_state', t);
  assert.equal(res.label, 'translated:status.unknown');
  assert.equal(res.tone, 'neutral');
  assert.equal(res.order, 999);
  assert.equal(res.unknown, true);
  assert.equal(res.auditWarning, 'unknown_status:run:bogus_state');
  // With no translator the built-in English fallback is used (never raw enum).
  const fallback = statusLabel('run', 'in_progress');
  assert.equal(fallback.label, 'Unknown');
  // Translator returning the raw value/key also falls back to built-in label.
  const rawT = (key) => (key === 'status.unknown' ? 'bogus_state' : key);
  assert.equal(statusLabel('run', 'bogus_state', rawT).label, 'Unknown');
  assert.equal(statusLabel('run', 'running', (key) => key).label, 'Running');
});

test('contrastRatio computes WCAG ratios and rejects invalid tokens', () => {
  assert.equal(Math.round(contrastRatio('#000000', '#ffffff')), 21);
  assert.equal(Math.round(contrastRatio('#ffffff', '#000000')), 21);
  assert.ok(contrastRatio('#6b7280', '#ffffff') >= 4.5);
  assert.equal(contrastRatio('not-a-color', '#ffffff'), 0);
  assert.equal(contrastRatio('#fff', '#000'), 21);
});
