import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const readJSON = (relative) => JSON.parse(read(relative));

const tokenLib = read('../lib/token.ts');
const apiErrors = read('../lib/apiErrors.mjs');
const appShell = read('../components/AppShell.tsx');
const topbar = read('../components/Topbar.tsx');
const general = read('../components/GeneralClient.tsx');
const apiUnavailable = read('../components/ApiUnavailable.tsx');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');

test('web token state silently auto-bootstraps the local operator token', () => {
  assert.match(tokenLib, /bootstrapToken/);
  assert.match(tokenLib, /\/api\/v1\/auth\/bootstrap/);
  assert.match(tokenLib, /NEXT_PUBLIC_API_BASE/);
  assert.match(tokenLib, /method:\s*'POST'/);
  assert.match(tokenLib, /credentials:\s*'same-origin'/);
  assert.match(tokenLib, /cache:\s*'no-store'/);
  assert.match(tokenLib, /useToken\(/);
  assert.match(tokenLib, /void bootstrapToken\(\)/);
  assert.match(tokenLib, /bootstrapPromise/);
});

test('stored tokens render immediately and refresh without trapping stale ones', () => {
  assert.match(tokenLib, /const stored = getToken\(\)/);
  assert.match(tokenLib, /setTokenState\(stored\)/);
  assert.match(tokenLib, /if \(stored\) setReady\(true\)/);
  assert.doesNotMatch(tokenLib, /if \(existing\) return Promise\.resolve\(existing\)/);
  assert.match(tokenLib, /if \(!response\.ok\) return existing/);
  assert.match(tokenLib, /\.catch\(\(\) => existing\)/);
  assert.match(tokenLib, /setToken\(token\)/);
  assert.doesNotMatch(tokenLib, /clearToken/);
});

test('unauthorized API errors use generic copy without token wording', () => {
  assert.match(apiErrors, /Request rejected — reload the page to reconnect\./);
  assert.ok(!apiErrors.includes('invalid or missing token'));
});

test('manual operator token UI is gone from shell, topbar and settings', () => {
  assert.ok(!appShell.includes('TokenGate'));
  assert.ok(!appShell.includes('TokenBanner'));
  assert.ok(!appShell.includes('TokenModal'));
  assert.ok(!topbar.includes('onOpenToken'));
  assert.ok(!topbar.includes('useToken'));
  assert.ok(!topbar.includes("tNav('token')"));
  assert.ok(!general.includes('useToken'));
  assert.ok(!general.includes('auth.token'));
  assert.ok(!general.includes('pwnix-docker.sh token'));
});

test('data pages fall back to a generic API-unavailable state', () => {
  assert.match(apiUnavailable, /useTranslations\('Shell'\)/);
  assert.match(apiUnavailable, /apiUnavailableTitle/);
  assert.match(apiUnavailable, /apiUnavailableDescription/);
  for (const file of readdirSync(new URL('../components', import.meta.url))) {
    if (!file.endsWith('.tsx')) continue;
    const source = read(`../components/${file}`);
    assert.ok(!source.includes('tokenRequired'), `${file} has no operator-token empty state`);
  }
});

test('messages contain no operator token setup copy', () => {
  for (const messages of [en, vi]) {
    const serialized = JSON.stringify(messages);
    assert.ok(!/Operator token/i.test(serialized));
    assert.ok(!/token vận hành/i.test(serialized));
    assert.ok(!/auth\.token/.test(serialized));
    assert.ok(!/tokenRequired/.test(serialized));
    assert.ok(!('token' in messages.Nav));
    assert.ok(!('token' in messages.Providers));
    assert.ok(typeof messages.Shell.apiUnavailableTitle === 'string');
    assert.ok(typeof messages.Shell.apiUnavailableDescription === 'string');
  }
  assert.notEqual(en.Shell.apiUnavailableTitle, vi.Shell.apiUnavailableTitle);
  assert.notEqual(en.Shell.apiUnavailableDescription, vi.Shell.apiUnavailableDescription);
});

test('dev token never hits network bootstrap and keeps a stored token', async () => {
  const store = new Map([['rt_token', 'stored-operator-token']]);
  const saved = {window: globalThis.window, fetch: globalThis.fetch, env: {...process.env}};
  let fetches = 0;
  globalThis.window = {
    location: {origin: 'http://localhost:3100'},
    localStorage: {
      getItem: (key) => store.get(key) ?? null,
      setItem: (key, value) => store.set(key, value),
      removeItem: (key) => store.delete(key),
    },
    dispatchEvent: () => true,
  };
  globalThis.fetch = async () => {
    fetches += 1;
    return {ok: false};
  };
  process.env.NEXT_PUBLIC_DEV_TOKEN = 'dev-token';
  delete process.env.NEXT_PUBLIC_API_BASE; // same-origin API
  try {
    const {bootstrapToken} = await import('../lib/token.ts');
    assert.equal(await bootstrapToken(), 'stored-operator-token');
    assert.equal(fetches, 0);
    assert.equal(store.get('rt_token'), 'stored-operator-token');

    store.clear();
    assert.equal(await bootstrapToken(), 'dev-token');
    assert.equal(store.get('rt_token'), 'dev-token');
    assert.equal(fetches, 0);
  } finally {
    globalThis.window = saved.window;
    globalThis.fetch = saved.fetch;
    process.env = saved.env;
  }
});
