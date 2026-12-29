import test from 'node:test';
import assert from 'node:assert/strict';
import {parseStreamProgress} from '../lib/assistantStream.mjs';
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
    requestMessageId: '',
    version: 0,
  });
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
