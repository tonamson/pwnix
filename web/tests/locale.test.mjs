import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {buildLocaleCookie, buildLocalePath, normalizeLocale} from '../lib/locale.mjs';

test('buildLocalePath switches locale while preserving pathname, query and hash', () => {
  assert.equal(
    buildLocalePath('/en/runs', 'vi', '?engagement_id=e1&id=r1', '#timeline'),
    '/vi/runs?engagement_id=e1&id=r1#timeline',
  );
  assert.equal(
    buildLocalePath('/vi/reports', 'en', '?engagement_id=e1&id=r1', ''),
    '/en/reports?engagement_id=e1&id=r1',
  );
});

test('buildLocalePath accepts locale-stripped paths and normalizes separators', () => {
  assert.equal(buildLocalePath('/runs', 'vi', '?id=r1', ''), '/vi/runs?id=r1');
  assert.equal(buildLocalePath('/engagements', 'vi', '?id=e1'), '/vi/engagements?id=e1');
  assert.equal(buildLocalePath('/', 'vi', '', ''), '/vi');
  assert.equal(buildLocalePath('', 'en', '?x=1', '#top'), '/en?x=1#top');
  assert.equal(buildLocalePath('/vi', 'en', '', '#top'), '/en#top');
  assert.equal(buildLocalePath('/en/settings/tools', 'vi', 'search', 'hash'), '/vi/settings/tools?search#hash');
});

test('locale cookie helpers persist only supported locales', () => {
  assert.equal(normalizeLocale('vi'), 'vi');
  assert.equal(normalizeLocale('en'), 'en');
  assert.equal(normalizeLocale('xx'), 'en');
  assert.equal(normalizeLocale(undefined), 'en');
  assert.equal(
    buildLocaleCookie('vi'),
    'rt_locale=vi; Path=/; Max-Age=31536000; SameSite=Lax',
  );
  assert.equal(
    buildLocaleCookie('xx'),
    'rt_locale=en; Path=/; Max-Age=31536000; SameSite=Lax',
  );
});

test('locale selection is persisted on switch and on locale pages', () => {
  const topbar = readFileSync(new URL('../components/Topbar.tsx', import.meta.url), 'utf8');
  assert.ok(topbar.includes('buildLocaleCookie(otherLocale)'));
  assert.ok(topbar.includes('document.cookie = buildLocaleCookie(otherLocale)'));
  const sync = readFileSync(new URL('../components/LocaleSync.tsx', import.meta.url), 'utf8');
  assert.ok(sync.includes('document.cookie = buildLocaleCookie(locale)'));
  const layout = readFileSync(new URL('../app/[locale]/layout.tsx', import.meta.url), 'utf8');
  assert.ok(layout.includes('<LocaleSync />'));
});

test('LocaleSwitch reads live location query/hash at click time', () => {
  const topbar = readFileSync(new URL('../components/Topbar.tsx', import.meta.url), 'utf8');
  assert.ok(topbar.includes('buildLocalePath'));
  assert.ok(topbar.includes('window.location.assign(target)'));
  assert.ok(topbar.includes('window.location.pathname'));
  assert.ok(topbar.includes('window.location.search'));
  assert.ok(topbar.includes('window.location.hash'));
  assert.ok(!topbar.includes('setSearch(window.location.search)'), 'no stale search caching');
  assert.ok(topbar.includes('onClick={switchLocale}'));
});
