import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([k, v]) => {
    const key = prefix ? `${prefix}.${k}` : k;
    return v && typeof v === 'object' && !Array.isArray(v) ? flatten(v, key) : [key];
  });
}

test('en and vi messages have identical keys', () => {
  const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
  const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));
  assert.deepEqual(flatten(vi).sort(), flatten(en).sort());
});


test('all message values are non-empty and keep matching placeholders', () => {
  const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
  const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));

  function flattenValues(obj, prefix = '') {
    return Object.entries(obj).flatMap(([k, v]) => {
      const key = prefix ? `${prefix}.${k}` : k;
      return v && typeof v === 'object' && !Array.isArray(v)
        ? flattenValues(v, key)
        : [[key, v]];
    });
  }

  const placeholders = (value) => [...value.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

  for (const [key, value] of flattenValues(en)) {
    assert.equal(typeof value, 'string', `${key} should be a string`);
    assert.ok(value.trim().length > 0, `${key} should not be empty`);
  }
  for (const [key, value] of flattenValues(vi)) {
    assert.equal(typeof value, 'string', `${key} should be a string`);
    assert.ok(value.trim().length > 0, `${key} should not be empty`);
  }
  const viMap = new Map(flattenValues(vi));
  for (const [key, value] of flattenValues(en)) {
    assert.deepEqual(
      placeholders(viMap.get(key) ?? ''),
      placeholders(value),
      `placeholders for ${key} should match`,
    );
  }
});
