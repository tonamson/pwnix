import test from 'node:test';
import assert from 'node:assert/strict';
import {syncStoredTheme} from '../lib/theme-sync.mjs';

test('syncStoredTheme applies the stored theme to the document and React state', () => {
  const applied = [];
  let state = null;
  const next = syncStoredTheme({
    getStoredTheme: () => 'light',
    applyTheme: (theme) => {
      applied.push(theme);
      return theme;
    },
    setThemeState: (theme) => {
      state = theme;
    },
  });
  assert.equal(next, 'light');
  assert.deepEqual(applied, ['light']);
  assert.equal(state, 'light');
});

test('syncStoredTheme keeps the applied theme and state in sync for system mode', () => {
  const calls = [];
  const next = syncStoredTheme({
    getStoredTheme: () => {
      calls.push('read');
      return 'system';
    },
    applyTheme: (theme) => calls.push(`apply:${theme}`),
    setThemeState: (theme) => calls.push(`state:${theme}`),
  });
  assert.equal(next, 'system');
  assert.deepEqual(calls, ['read', 'apply:system', 'state:system']);
});
