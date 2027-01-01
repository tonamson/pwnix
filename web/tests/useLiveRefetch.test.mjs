import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

import {debounceSignal, livenessLabel, shouldPollMessages} from '../lib/liveRefetch.mjs';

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
  const t = (key, values) => (values ? `${key}:${values.seconds}` : key);
  assert.equal(livenessLabel(null, now, t), '—');
  assert.equal(livenessLabel(now - 500, now, t), 'livenessFresh');
  assert.equal(livenessLabel(now - 12_000, now, t), 'livenessIdle:12');
});

test('messages poll while a reply is pending, even on a live stream', () => {
  assert.equal(shouldPollMessages(false, true), true);
  assert.equal(shouldPollMessages(true, false), true);
  // Reply landed (awaitingReply cleared) on a live stream: polling stops.
  assert.equal(shouldPollMessages(false, false), false);

  const chat = readFileSync(new URL('../components/SupervisorChat.tsx', import.meta.url), 'utf8');
  assert.match(chat, /const pollMessages = shouldPollMessages\(disconnected, awaitingReply\)/);
  assert.match(chat, /\(!pollMessages && !runInFlight\)/);
  assert.match(chat, /pollMessages \? listSupervisorMessages\(threadId\) : null/);
});
