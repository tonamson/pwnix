import test from 'node:test';
import assert from 'node:assert/strict';

import {debounceSignal, livenessLabel} from '../lib/useLiveRefetch.mjs';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('debounceSignal coalesces a burst into one call', async () => {
  let calls = 0;
  const deb = debounceSignal(() => {
    calls += 1;
  }, 40);
  for (let i = 0; i < 5; i += 1) deb.trigger();
  assert.equal(calls, 0, 'not called synchronously');
  await sleep(70);
  assert.equal(calls, 1, 'burst collapsed to one call');

  deb.trigger();
  await sleep(70);
  assert.equal(calls, 2, 'a later trigger fires again');
});

test('debounceSignal cancel prevents a pending call', async () => {
  let calls = 0;
  const deb = debounceSignal(() => {
    calls += 1;
  }, 40);
  deb.trigger();
  deb.cancel();
  await sleep(70);
  assert.equal(calls, 0);
});

test('livenessLabel formats liveness', () => {
  const now = 1_000_000;
  assert.equal(livenessLabel(null, now), '—');
  assert.equal(livenessLabel(now - 500, now), 'vừa xong');
  assert.match(livenessLabel(now - 12_000, now), /12/);
});
