import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  ReconnectBackoff,
  buildSSEReconnectRequest,
  createSSEParser,
  isSequenceCursor,
  nextReconnectDelay,
  updateSSECursor,
} from '../lib/sse-core.mjs';

test('apiPaths encodes identifiers with encodeURIComponent', () => {
  assert.equal(
    apiPaths.provider('a/b c?d#e'),
    '/api/v1/providers/a%2Fb%20c%3Fd%23e',
  );
  assert.equal(
    apiPaths.engagementScopeRule('eng/1', 'rule 2?x'),
    '/api/v1/engagements/eng%2F1/scope-rules/rule%202%3Fx',
  );
  assert.equal(
    apiPaths.runAction('run/1', 'pause'),
    '/api/v1/runs/run%2F1/pause',
  );
  assert.equal(
    apiPaths.approvalDecision('appr/1', 'deny'),
    '/api/v1/approvals/appr%2F1/deny',
  );
  assert.equal(
    apiPaths.artifactContent('art/1'),
    '/api/v1/artifacts/art%2F1/content',
  );
  assert.equal(apiPaths.engagementMapMerge('e/1'), '/api/v1/engagements/e%2F1/map/merge');
  assert.equal(apiPaths.engagementMapSplit('e/1'), '/api/v1/engagements/e%2F1/map/split');
  assert.equal(
    apiPaths.engagementMapOverride('e/1', 'o/2'),
    '/api/v1/engagements/e%2F1/map/override/o%2F2',
  );
  assert.equal(apiPaths.providerTest('p/1'), '/api/v1/providers/p%2F1/test');
  assert.equal(apiPaths.engagementScopeRules('e/1'), '/api/v1/engagements/e%2F1/scope-rules');
  assert.equal(apiPaths.engagementPolicy('e/1'), '/api/v1/engagements/e%2F1/policy');
  assert.equal(apiPaths.engagementThreads('e/1'), '/api/v1/engagements/e%2F1/threads');
  assert.equal(apiPaths.engagementRuns('e/1'), '/api/v1/engagements/e%2F1/runs');
  assert.equal(
    apiPaths.supervisorThreadMessages('t/1'),
    '/api/v1/supervisor/threads/t%2F1/messages',
  );
  assert.equal(
    apiPaths.supervisorThreadEvents('t/1'),
    '/api/v1/supervisor/threads/t%2F1/events',
  );
  assert.equal(
    apiPaths.rateLimitRule('r/1'),
    '/api/v1/settings/rate-limits/rules/r%2F1',
  );
});

test('apiPaths builds query strings for list, stats and logs endpoints', () => {
  assert.equal(apiPaths.runsForEngagement('e/1'), '/api/v1/runs?engagement_id=e%2F1');
  assert.equal(apiPaths.runs({}), '/api/v1/runs');
  assert.equal(apiPaths.runs({engagement_id: 'e 1'}), '/api/v1/runs?engagement_id=e+1');

  assert.equal(apiPaths.approvals(), '/api/v1/approvals?status=pending');
  assert.equal(apiPaths.approvals('approved'), '/api/v1/approvals?status=approved');
  assert.equal(apiPaths.approvals(''), '/api/v1/approvals');

  assert.equal(apiPaths.statsUsage(), '/api/v1/stats/usage');
  assert.equal(
    apiPaths.statsUsage({
      model: 'claude x',
      agent_role: 'recon/lead',
      provider_profile_id: 'p&1',
      since: '2026-01-01T00:00:00Z',
      until: '',
    }),
    '/api/v1/stats/usage?model=claude+x&agent_role=recon%2Flead&provider_profile_id=p%261&since=2026-01-01T00%3A00%3A00Z',
  );

  assert.equal(apiPaths.logsEvents(), '/api/v1/logs/events');
  assert.equal(
    apiPaths.logsEvents({run_id: 'r/1', after_seq: 42, limit: 100}),
    '/api/v1/logs/events?run_id=r%2F1&after_seq=42&limit=100',
  );
  assert.equal(
    apiPaths.logsEvents({run_id: '', after_seq: undefined, limit: null}),
    '/api/v1/logs/events',
  );
});

test('apiPaths has complete route layout for every endpoint group', () => {
  assert.equal(apiPaths.health(), '/api/v1/health');
  assert.equal(apiPaths.providers(), '/api/v1/providers');
  assert.equal(apiPaths.engagements(), '/api/v1/engagements');
  assert.equal(apiPaths.engagementActivate('e'), '/api/v1/engagements/e/activate');
  assert.equal(apiPaths.engagementArchive('e'), '/api/v1/engagements/e/archive');
  assert.equal(apiPaths.engagementPolicy('e'), '/api/v1/engagements/e/policy');
  assert.equal(apiPaths.supervisorThreads(), '/api/v1/supervisor/threads');
  assert.equal(apiPaths.runGraph('r'), '/api/v1/runs/r/graph');
  assert.equal(apiPaths.engagementMap('e'), '/api/v1/engagements/e/map');
  assert.equal(apiPaths.runGraphSnapshots('r'), '/api/v1/runs/r/graph-snapshots');
  assert.equal(apiPaths.runCaseItems('r'), '/api/v1/runs/r/case-items');
  assert.equal(apiPaths.runReport('r'), '/api/v1/runs/r/report');
  assert.equal(apiPaths.runEvents('r'), '/api/v1/runs/r/events');
  assert.equal(apiPaths.rateLimitSettings(), '/api/v1/settings/rate-limits');
  assert.equal(apiPaths.rateLimitRules(), '/api/v1/settings/rate-limits/rules');
  assert.equal(apiPaths.tools(), '/api/v1/tools');
  assert.equal(apiPaths.artifact('a'), '/api/v1/artifacts/a');
});

test('updateSSECursor keeps the last non-empty id and ignores empty values', () => {
  assert.equal(updateSSECursor(undefined, undefined), undefined);
  assert.equal(updateSSECursor(undefined, ''), undefined);
  assert.equal(updateSSECursor(undefined, '   '), undefined);
  assert.equal(updateSSECursor(undefined, '7'), '7');
  assert.equal(updateSSECursor('7', '12'), '12');
  assert.equal(updateSSECursor('12', ''), '12');
  assert.equal(updateSSECursor('12', null), '12');
  assert.equal(updateSSECursor('12', ' 15 '), '15');
});

test('isSequenceCursor accepts only non-negative integers', () => {
  assert.equal(isSequenceCursor(0), true);
  assert.equal(isSequenceCursor(42), true);
  assert.equal(isSequenceCursor('42'), true);
  assert.equal(isSequenceCursor(' 0 '), true);
  assert.equal(isSequenceCursor(-1), false);
  assert.equal(isSequenceCursor('1.5'), false);
  assert.equal(isSequenceCursor('abc'), false);
  assert.equal(isSequenceCursor(''), false);
  assert.equal(isSequenceCursor(undefined), false);
  assert.equal(isSequenceCursor(null), false);
  assert.equal(isSequenceCursor(Number.NaN), false);
});

test('buildSSEReconnectRequest sends Last-Event-ID and after_seq fallback', () => {
  assert.deepEqual(buildSSEReconnectRequest('/api/v1/runs/r/events'), {
    url: '/api/v1/runs/r/events',
    headers: {},
  });
  assert.deepEqual(
    buildSSEReconnectRequest('/api/v1/runs/r/events', {base: 'http://api', cursor: '12'}),
    {
      url: 'http://api/api/v1/runs/r/events?after_seq=12',
      headers: {'Last-Event-ID': '12'},
    },
  );
  // Numeric afterSeq without a cursor only appends the query parameter.
  assert.deepEqual(
    buildSSEReconnectRequest('/api/v1/runs/r/events', {base: '', afterSeq: 0}),
    {url: '/api/v1/runs/r/events?after_seq=0', headers: {}},
  );
  // Existing query params are preserved and after_seq is never duplicated.
  assert.deepEqual(
    buildSSEReconnectRequest('/api/v1/logs/events?limit=10', {cursor: '4'}),
    {
      url: '/api/v1/logs/events?limit=10&after_seq=4',
      headers: {'Last-Event-ID': '4'},
    },
  );
  // An existing after_seq query value is overwritten by the current cursor.
  assert.deepEqual(
    buildSSEReconnectRequest('/api/v1/logs/events?after_seq=9', {cursor: '10'}),
    {
      url: '/api/v1/logs/events?after_seq=10',
      headers: {'Last-Event-ID': '10'},
    },
  );
  assert.deepEqual(
    buildSSEReconnectRequest('/api/v1/logs/events?limit=5&after_seq=9#frag', {cursor: 10}),
    {
      url: '/api/v1/logs/events?limit=5&after_seq=10#frag',
      headers: {'Last-Event-ID': '10'},
    },
  );
  // Non-numeric ids still travel in the header but omit the numeric fallback.
  assert.deepEqual(
    buildSSEReconnectRequest('/api/v1/logs/events', {cursor: 'abc'}),
    {
      url: '/api/v1/logs/events',
      headers: {'Last-Event-ID': 'abc'},
    },
  );
  assert.deepEqual(
    buildSSEReconnectRequest('/api/v1/logs/events', {cursor: '  ', afterSeq: 5}),
    {url: '/api/v1/logs/events?after_seq=5', headers: {}},
  );
});

test('createSSEParser parses CRLF, LF, multiline data, comments, id and event fields', () => {
  const parser = createSSEParser();
  const events = parser.feed(
    [
      ': ping',
      '',
      'id: 1',
      'event: node.status',
      'data: {"a":1}',
      '',
      'id: 2',
      'data: line one',
      'data: line two',
      '',
      ': keepalive',
      'data:no-space',
      '',
      '',
    ].join('\r\n'),
  );
  assert.deepEqual(events, [
    {id: '1', event: 'node.status', data: '{"a":1}'},
    {id: '2', data: 'line one\nline two'},
    {id: '2', data: 'no-space'},
  ]);
  assert.equal(parser.lastEventId, '2');
  // LF and lone CR line endings are also accepted.
  const mixedParser = createSSEParser();
  const mixed = mixedParser
    .feed('id: 3\ndata: lf\n\nid: 4\rdata: cr\r\r')
    .concat(mixedParser.flush());
  assert.deepEqual(mixed, [
    {id: '3', data: 'lf'},
    {id: '4', data: 'cr'},
  ]);
});

test('an id line only commits to lastEventId when its frame is dispatched', () => {
  const parser = createSSEParser();
  let cursor;
  // First chunk ends after the id line: the frame is incomplete and no event
  // is emitted, so neither parser state nor the reconnect cursor advances.
  const beforeDispatch = parser.feed('id: 7\n');
  assert.deepEqual(beforeDispatch, []);
  assert.equal(parser.lastEventId, undefined);
  assert.deepEqual(buildSSEReconnectRequest('/api/v1/runs/r/events', {cursor}), {
    url: '/api/v1/runs/r/events',
    headers: {},
  });
  // Even a partial data line without the blank-line terminator stays pending.
  assert.deepEqual(parser.feed('data: value\n'), []);
  assert.equal(parser.lastEventId, undefined);
  // Completing the frame dispatches the event and only then advances cursor.
  const frames = parser.feed('\n');
  assert.deepEqual(frames, [{id: '7', data: 'value'}]);
  assert.equal(parser.lastEventId, '7');
  cursor = updateSSECursor(cursor, frames[0].id);
  assert.equal(cursor, '7');
  assert.deepEqual(buildSSEReconnectRequest('/api/v1/runs/r/events', {cursor}), {
    url: '/api/v1/runs/r/events?after_seq=7',
    headers: {'Last-Event-ID': '7'},
  });
  // A later frame without an id inherits the last dispatched id.
  const inherited = parser.feed('data: next\n\n');
  assert.deepEqual(inherited, [{id: '7', data: 'next'}]);
  assert.equal(parser.flush().length, 0);
});

test('subscribeSSE never copies parser.lastEventId into the reconnect cursor early', () => {
  const source = readFileSync(new URL('../lib/sse.ts', import.meta.url), 'utf8');
  assert.ok(source.includes('emitFrame(frame)'), 'frames should update cursor via emitFrame');
  assert.ok(
    !source.includes('parser.lastEventId'),
    'cursor must only advance from dispatched frames, not parser state',
  );
});

test('createSSEParser handles chunks split mid-line and mid-CRLF', () => {
  const parser = createSSEParser();
  assert.deepEqual(parser.feed('id: 1\r'), []);
  assert.deepEqual(parser.feed('\ndata: one\r'), []);
  assert.deepEqual(parser.feed('\ndata: two\r\n'), []);
  assert.deepEqual(parser.feed('\r\n'), [
    {id: '1', data: 'one\ntwo'},
  ]);
  assert.deepEqual(parser.feed('id: 2\ndata: tail'), []);
  assert.deepEqual(parser.flush(), [{id: '2', data: 'tail'}]);
  assert.equal(parser.lastEventId, '2');
});

test('createSSEParser ignores heartbeat-only frames and handles a leading BOM', () => {
  const parser = createSSEParser();
  const events = parser.feed('\uFEFF: ping\n\ndata: first\n\n: ping\n\n');
  assert.deepEqual(events, [{data: 'first'}]);
  assert.equal(parser.lastEventId, undefined);
});

test('nextReconnectDelay doubles from 1s and caps at 30s', () => {
  const opts = {jitter: 0};
  const delays = [];
  for (let attempt = 0; attempt < 8; attempt += 1) {
    delays.push(nextReconnectDelay(attempt, opts));
  }
  assert.deepEqual(delays, [1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000]);
  assert.equal(nextReconnectDelay(100, opts), 30000);
  // Jitter stays within +/- jitter ratio and never exceeds the cap.
  assert.equal(nextReconnectDelay(0, {jitter: 0.2, random: () => 0}), 800);
  assert.equal(nextReconnectDelay(0, {jitter: 0.2, random: () => 1}), 1200);
  assert.equal(nextReconnectDelay(6, {jitter: 0.2, random: () => 1}), 30000);
});

test('ReconnectBackoff tracks attempts and resets after a successful open', () => {
  const backoff = new ReconnectBackoff({jitter: 0});
  assert.equal(backoff.attempt, 0);
  assert.equal(backoff.next(), 1000);
  assert.equal(backoff.attempt, 1);
  assert.equal(backoff.next(), 2000);
  assert.equal(backoff.next(), 4000);
  assert.equal(backoff.attempt, 3);
  backoff.reset();
  assert.equal(backoff.attempt, 0);
  assert.equal(backoff.next(), 1000);
});
