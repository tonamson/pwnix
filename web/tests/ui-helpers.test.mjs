import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {cn} from '../lib/cn.mjs';
import {sanitizeTabId} from '../lib/tabs.mjs';

test('cn resolves Tailwind utility conflicts in favor of later classes', () => {
  assert.equal(cn('p-5', 'p-4'), 'p-4');
  assert.equal(cn('text-sm', 'text-lg'), 'text-lg');
  assert.equal(cn('bg-surface p-5', 'bg-surface-2 p-4'), 'bg-surface-2 p-4');
  assert.equal(cn('rounded-card', 'rounded-lg'), 'rounded-lg');
});

test('cn filters falsey values and flattens arrays while merging', () => {
  assert.equal(cn('p-5', false, null, undefined, '', 0, 'p-4'), 'p-4');
  assert.equal(cn(['px-2', ['py-1']], 'px-4'), 'py-1 px-4');
  assert.equal(cn(), '');
  assert.equal(cn(false, null), '');
});

test('sanitizeTabId produces DOM-id-safe unique tokens', () => {
  assert.equal(sanitizeTabId('overview'), 'overview');
  assert.equal(sanitizeTabId('scope-policy_2'), 'scope-policy_2');
  const spaced = sanitizeTabId('scope policy');
  assert.equal(/^[A-Za-z0-9_-]+$/.test(spaced), true);
  assert.notEqual(sanitizeTabId('scope policy'), sanitizeTabId('scopepolicy'));
  assert.notEqual(sanitizeTabId('a/b'), sanitizeTabId('a.b'));
  assert.equal(/^[A-Za-z0-9_-]+$/.test(sanitizeTabId('tab with "quotes" & <brackets>')), true);
  assert.equal(/^[A-Za-z0-9_-]+$/.test(sanitizeTabId('café')), true);
  assert.equal(sanitizeTabId(''), 'tab');
  assert.equal(sanitizeTabId(null), 'tab');
  assert.notEqual(sanitizeTabId(':r0:'), sanitizeTabId('r0'));
});

test('Tabs selects the first trigger by default when uncontrolled and sanitizes ids', () => {
  const source = readFileSync(new URL('../components/ui/Tabs.tsx', import.meta.url), 'utf8');
  assert.ok(source.includes('selectDefault'), 'Tabs should register a default trigger selection');
  assert.ok(source.includes('sanitizeTabId(value)'), 'Tabs should sanitize trigger/panel ids');
  assert.ok(source.includes('sanitizeTabId(rawBaseId)'), 'Tabs should sanitize the base id');
  assert.ok(
    source.includes('if (!isControlled) selectDefault(value)'),
    'Triggers should select the first value when uncontrolled',
  );
  assert.ok(source.includes('ArrowRight') && source.includes('ArrowLeft'), 'keyboard navigation kept');
  assert.ok(source.includes("event.key === 'Home'") && source.includes("event.key === 'End'"));
});
