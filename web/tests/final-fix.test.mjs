import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const readComponent = (name) =>
  readFileSync(new URL(`../components/${name}`, import.meta.url), 'utf8');

test('Providers edit form exposes merge and clear header controls', () => {
  const providers = readComponent('ProvidersClient.tsx');
  assert.ok(providers.includes('clear_extra_headers'));
  assert.ok(providers.includes("t('clearExistingHeaders')"));
  assert.ok(providers.includes('HEADER_NAME_RE.test(authHeaderName)'));
  assert.ok(providers.includes("t('authHeaderNameInvalid')"));
  assert.ok(providers.includes('delete next[editedId]'), 'stale test result is cleared after edit');
  const types = readFileSync(new URL('../lib/types.ts', import.meta.url), 'utf8');
  assert.ok(types.includes('clear_extra_headers?: boolean'));
});

test('Runs clears query parameters when the engagement selection is cleared', () => {
  const runs = readComponent('RunsClient.tsx');
  assert.ok(runs.includes("updateQuery('', null)"));
});
