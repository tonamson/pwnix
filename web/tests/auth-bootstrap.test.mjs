import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const tokenLib = readFileSync(new URL('../lib/token.ts', import.meta.url), 'utf8');
const gate = readFileSync(new URL('../components/TokenGate.tsx', import.meta.url), 'utf8');

test('web token state auto-bootstraps the local operator token', () => {
  assert.match(tokenLib, /bootstrapToken/);
  assert.match(tokenLib, /\/api\/v1\/auth\/bootstrap/);
  assert.match(tokenLib, /method:\s*'POST'/);
  assert.match(tokenLib, /credentials:\s*'same-origin'/);
  assert.match(tokenLib, /cache:\s*'no-store'/);
  assert.match(tokenLib, /useToken\(/);
  assert.match(tokenLib, /void bootstrapToken\(\)/);
  // Stored tokens still short-circuit and no manual-entry prompt is required.
  assert.match(tokenLib, /const existing = getToken\(\)/);
  assert.match(tokenLib, /if \(existing\) return Promise\.resolve\(existing\)/);
});

test('token banner stays hidden when auto-bootstrap succeeds', () => {
  assert.match(gate, /if \(!ready \|\| token\) return null/);
});
