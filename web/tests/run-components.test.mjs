import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const runView = readFileSync(new URL('../components/RunView.tsx', import.meta.url), 'utf8');
const runsClient = readFileSync(new URL('../components/RunsClient.tsx', import.meta.url), 'utf8');
const runLib = readFileSync(new URL('../lib/run.ts', import.meta.url), 'utf8');

test('RunView refreshes are guarded by a request sequence and abort controller', () => {
  assert.ok(runView.includes('refreshControllerRef'), 'RunView tracks an in-flight AbortController');
  assert.ok(runView.includes('refreshSeqRef'), 'RunView tracks a monotonic request sequence');
  assert.ok(
    runView.includes('refreshControllerRef.current?.abort()'),
    'a new refresh aborts the previous in-flight refresh',
  );
  assert.ok(
    runView.includes('requestId !== refreshSeqRef.current'),
    'stale responses are ignored by request id',
  );
  assert.ok(
    runView.includes('signal.aborted || requestId !== refreshSeqRef.current'),
    'aborted or superseded responses never apply state',
  );
  assert.ok(
    runView.includes('refreshSeqRef.current += 1'),
    'effect cleanup invalidates in-flight requests and aborts on unmount',
  );
});

test('RunView SSE, control and approval callbacks all use the guarded loadAll', () => {
  assert.ok(runView.includes('void loadAll(false);'), 'SSE/post-action/approval refresh path used');
  assert.ok(!runView.includes('loadAll(false, '), 'callers do not bypass the guard with a raw signal');
  assert.ok(runView.includes('onDecided={() => loadAll(false)}'), 'approval decision refreshes in order');
});

test('RunView does not render a report summary twice when markdown is absent', () => {
  assert.ok(
    runView.includes('reportContent.markdown && reportContent.summary'),
    'summary only renders separately when markdown body exists',
  );
  assert.ok(runView.includes(') : reportContent.summary ? ('), 'summary is a single fallback preview');
});

test('downloadJSON revokes the Blob URL after the click tick', () => {
  assert.match(
    runLib,
    /setTimeout\s*\(\s*\(\)\s*=>\s*URL\.revokeObjectURL\(url\)\s*,\s*\d+\s*\)/,
    'Blob URL revocation is deferred for Firefox/Safari',
  );
  assert.ok(!/finally\s*\{\s*URL\.revokeObjectURL\(url\);/.test(runLib), 'no synchronous revoke');
});

test('RunsClient waits for the first engagement fetch before showing the empty state', () => {
  assert.ok(runsClient.includes('engagementsLoaded'), 'tracks completion of the initial fetch');
  assert.ok(
    runsClient.includes('(engagementsLoading || !engagementsLoaded) && engagements.length === 0'),
    'loading skeleton renders until the engagement fetch finishes',
  );
});
