import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const src = read('../components/CommandGuardClient.tsx');

test('command guard page creates, updates and deletes rules', () => {
  for (const method of ['POST', 'PUT', 'DELETE']) {
    assert.ok(src.includes(`'${method}'`), `${method} call`);
  }
  assert.ok(src.includes('ConfirmDialog'), 'delete asks for confirmation');
});

test('every label the command guard page uses exists in both languages', () => {
  const keys = [...src.matchAll(/\bt\('([A-Za-z0-9_]+)'/g)].map((m) => m[1]);
  assert.ok(keys.length > 10);
  for (const lang of ['en', 'vi']) {
    const messages = JSON.parse(read(`../messages/${lang}.json`)).SettingsCommandGuard;
    for (const key of keys) assert.ok(messages[key], `${lang} ${key}`);
  }
});
