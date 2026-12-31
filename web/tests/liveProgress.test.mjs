import test from 'node:test';
import assert from 'node:assert/strict';

import {workerLines} from '../lib/liveProgress.mjs';

test('workerLines maps each worker to one coarse line', () => {
  const lines = workerLines([
    {
      agent_role: 'exploit',
      title: '/login SQLi',
      status: 'running',
      last_activity: {kind: 'tool_call', tool_name: 'http_request'},
    },
  ]);
  assert.equal(lines.length, 1);
  assert.equal(lines[0].role, 'exploit');
  assert.equal(lines[0].label, 'http_request');
  assert.equal(lines[0].status, 'running');
  assert.equal(lines[0].context, '/login SQLi');
});

test('workerLines labels a worker with no tool yet', () => {
  const [line] = workerLines([{agent_role: 'recon', title: 'scope', status: 'pending'}]);
  assert.equal(line.label, 'đang chuẩn bị');
});

test('workerLines never leaks LLM content fields', () => {
  const [line] = workerLines([
    {
      agent_role: 'analyst',
      title: 't',
      status: 'running',
      last_activity: {kind: 'assistant', tool_name: 'x', text: 'SECRET THOUGHTS', arguments: '{"q":"leak"}'},
      messages: [{content: 'SECRET'}],
      input: 'SECRET',
      output: 'SECRET',
    },
  ]);
  const blob = JSON.stringify(line);
  assert.doesNotMatch(blob, /SECRET/, 'no transcript/content leaks into the line');
  assert.deepEqual(Object.keys(line).sort(), ['context', 'label', 'role', 'status']);
});

test('workerLines tolerates non-array input', () => {
  assert.deepEqual(workerLines(null), []);
  assert.deepEqual(workerLines(undefined), []);
});
