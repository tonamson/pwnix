import test from 'node:test';
import assert from 'node:assert/strict';
import {parseStreamProgress, formatToolName, streamPhaseKey} from '../lib/assistantStream.mjs';
import {parseAssistantContent} from '../lib/assistantUi.mjs';
import {apiPaths} from '../lib/apiPaths.mjs';

test('parseStreamProgress accepts a valid streaming frame', () => {
  const p = parseStreamProgress(
    JSON.stringify({
      status: 'streaming',
      answer: 'Hel',
      thinking: 'thinking',
      request_message_id: 'm1',
      version: 3,
    }),
  );
  assert.deepEqual(p, {
    status: 'streaming',
    answer: 'Hel',
    thinking: 'thinking',
    toolActivity: [],
    requestMessageId: 'm1',
    version: 3,
  });
});

test('parseStreamProgress rejects invalid frames', () => {
  assert.equal(parseStreamProgress(''), null);
  assert.equal(parseStreamProgress('not json'), null);
  assert.equal(parseStreamProgress('[]'), null);
  assert.equal(parseStreamProgress(JSON.stringify({status: 'bogus'})), null);
  assert.equal(parseStreamProgress(JSON.stringify({answer: 'x'})), null);
});

test('parseStreamProgress defaults missing optional fields', () => {
  const p = parseStreamProgress(JSON.stringify({status: 'done'}));
  assert.deepEqual(p, {
    status: 'done',
    answer: '',
    thinking: '',
    toolActivity: [],
    requestMessageId: '',
    version: 0,
  });
});

test('parseStreamProgress parses and sanitizes tool_activity', () => {
  const p = parseStreamProgress(
    JSON.stringify({
      status: 'streaming',
      tool_activity: ['propose_create_engagement', '', 42, 'propose_add_scope_rule'],
    }),
  );
  assert.deepEqual(p.toolActivity, [
    'propose_create_engagement',
    'propose_add_scope_rule',
  ]);
});

test('parseStreamProgress defaults non-array tool_activity to []', () => {
  const p = parseStreamProgress(
    JSON.stringify({status: 'streaming', tool_activity: 'nope'}),
  );
  assert.deepEqual(p.toolActivity, []);
});

test('formatToolName humanizes snake_case tool identifiers', () => {
  assert.equal(formatToolName('propose_create_engagement'), 'Propose create engagement');
  assert.equal(formatToolName('UpdateCampaignBrief'), 'UpdateCampaignBrief');
  assert.equal(formatToolName(''), 'tool');
  assert.equal(formatToolName('  '), 'tool');
});

test('parseAssistantContent surfaces reasoning', () => {
  const content = parseAssistantContent(
    JSON.stringify({text: 'hi', citations: [], reasoning: 'because'}),
  );
  assert.equal(content.text, 'hi');
  assert.equal(content.reasoning, 'because');
});

test('parseAssistantContent defaults reasoning to empty', () => {
  const content = parseAssistantContent(JSON.stringify({text: 'hi', citations: []}));
  assert.equal(content.reasoning, '');
});

test('stream api paths are thread scoped', () => {
  assert.equal(
    apiPaths.assistantThreadStream('t1'),
    '/api/v1/assistant/threads/t1/stream',
  );
  assert.equal(
    apiPaths.supervisorThreadStream('t1'),
    '/api/v1/supervisor/threads/t1/stream',
  );
});

test('streamPhaseKey tells two identically failed turns apart', () => {
  const failed = (id, version) =>
    parseStreamProgress(JSON.stringify({status: 'error', request_message_id: id, version}));
  assert.notEqual(streamPhaseKey(failed('m1', 2)), streamPhaseKey(failed('m2', 4)));
  assert.equal(streamPhaseKey(failed('m1', 2)), streamPhaseKey(failed('m1', 3)));
});
