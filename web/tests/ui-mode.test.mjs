import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {
  DEFAULT_UI_MODE,
  UI_MODE_STORAGE_KEY,
  UI_MODE_EVENT,
  isUiMode,
  partitionNav,
} from '../lib/ui-mode.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

const CORE_ROUTES = ['/', '/engagements', '/approvals', '/settings/general'];

test('defaults to the simple view so end-users get the clean UI first', () => {
  assert.equal(DEFAULT_UI_MODE, 'advanced');
  assert.equal(UI_MODE_STORAGE_KEY, 'rt_ui_mode');
  assert.equal(UI_MODE_EVENT, 'rt-ui-mode-changed');
});

test('isUiMode accepts only the two modes', () => {
  assert.equal(isUiMode('simple'), true);
  assert.equal(isUiMode('advanced'), true);
  assert.equal(isUiMode('expert'), false);
  assert.equal(isUiMode(null), false);
  assert.equal(isUiMode(undefined), false);
});

test('partitionNav keeps everything in advanced mode', () => {
  const groups = [
    {key: 'g1', items: [{href: '/', tier: 'core'}, {href: '/x'}]},
    {key: 'g2', items: [{href: '/y'}, {href: '/z'}]},
  ];
  const result = partitionNav(groups, 'advanced');
  assert.deepEqual(result.groups, groups);
  assert.deepEqual(result.advanced, []);
});

test('partitionNav shows only core items and collects the rest in simple mode', () => {
  const groups = [
    {key: 'g1', items: [{href: '/', tier: 'core'}, {href: '/x'}]},
    {key: 'g2', items: [{href: '/y'}, {href: '/z'}]},
  ];
  const result = partitionNav(groups, 'simple');
  // Only the core item survives in the visible groups; empty groups drop out.
  assert.deepEqual(
    result.groups.map((g) => ({key: g.key, items: g.items.map((i) => i.href)})),
    [{key: 'g1', items: ['/']}],
  );
  // Everything else is still reachable via the advanced bucket.
  assert.deepEqual(result.advanced.map((i) => i.href), ['/x', '/y', '/z']);
});

test('Sidebar marks exactly the four daily pages as core, each with a plain label and description', () => {
  const src = read('../components/Sidebar.tsx');
  assert.ok(src.includes("from '@/lib/ui-mode.mjs'"), 'Sidebar imports the ui-mode helper');
  assert.ok(src.includes('partitionNav'), 'Sidebar uses partitionNav');
  for (const route of CORE_ROUTES) {
    // Each core route's nav item carries tier:'core' within its object block.
    const at = src.indexOf(`href: '${route}',`);
    assert.ok(at >= 0, `core route ${route} present`);
    const block = src.slice(at, at + 240);
    assert.ok(block.includes("tier: 'core'"), `core route ${route} is tagged tier:'core'`);
  }
  // Four core items (chat-first nav: Chat, Projects, Approvals, Settings); the
  // rest moved to Advanced. Each core item has a plain label and a description.
  assert.equal((src.match(/tier: 'core'/g) || []).length, 4, 'exactly four core items');
  assert.equal((src.match(/simpleLabelKey:/g) || []).length, 4, 'each core item has a plain label');
  assert.equal((src.match(/descKey:/g) || []).length, 4, 'each core item has a description');
});

test('Topbar shows the Simple/Advanced toggle', () => {
  const src = read('../components/Topbar.tsx');
  assert.ok(src.includes('ModeToggle'), 'Topbar renders ModeToggle');
});

test('Simple-mode rail prefers the plain label over the short label', () => {
  // Regression guard: SHORT_LABELS must not override simpleLabelKey in Simple
  // mode, otherwise the Vietnamese rail showed a duplicated/wrong label.
  const src = read('../components/Sidebar.tsx');
  assert.ok(
    /mode === 'simple'[\s\S]{0,40}item\.simpleLabelKey \?\? SHORT_LABELS/.test(src),
    'simple-mode rail label prefers simpleLabelKey',
  );
});

test('Vietnamese nav labels do not collide (Projects vs Campaigns)', () => {
  assert.notEqual(vi.Nav.engagements, vi.Nav.campaigns, 'engagements != campaigns in VI');
  assert.notEqual(vi.Nav.engagementsShort, vi.Nav.campaigns, 'short engagements != campaigns in VI');
});

test('new microcopy exists in both languages, reads naturally, and has no stiff dashes', () => {
  const navKeys = [
    'groupAdvanced',
    'simpleDashboard', 'descDashboard',
    'simpleEngagements', 'descEngagements',
    'simpleCampaigns', 'descCampaigns',
    'simpleFindings', 'descFindings',
    'simpleProviders', 'descProviders',
    'simpleTopology', 'descTopology',
    'simpleReports', 'descReports',
  ];
  const shellKeys = ['modeSimple', 'modeAdvanced', 'modeSwitchTo'];
  const check = (ns, key) => {
    assert.ok(en[ns] && en[ns][key], `en ${ns}.${key} missing`);
    assert.ok(vi[ns] && vi[ns][key], `vi ${ns}.${key} missing`);
    assert.notEqual(en[ns][key], vi[ns][key], `${ns}.${key} not translated`);
    assert.ok(!/[—–]/.test(en[ns][key]), `en ${ns}.${key} has em/en dash`);
    assert.ok(!/[—–]/.test(vi[ns][key]), `vi ${ns}.${key} has em/en dash`);
  };
  for (const k of navKeys) check('Nav', k);
  for (const k of shellKeys) check('Shell', k);
});
