import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {chainEscalationStats} from '../lib/chainsUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const readJSON = (relative) => JSON.parse(read(relative));
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');

const step = (finding_id, seq) => ({finding_id, seq, chain_id: 'c', step_role: 'step'});

test('chainEscalationStats summarises verified count, depth, findings and top severity', () => {
  const chains = [
    {
      id: 'c1',
      status: 'verified',
      chain_severity: 'high',
      steps: [step('f1', 1), step('f2', 2), step('f3', 3)],
    },
    {
      id: 'c2',
      status: 'candidate',
      chain_severity: 'critical',
      steps: [step('f2', 1), step('f4', 2)],
    },
  ];
  const stats = chainEscalationStats(chains);
  assert.equal(stats.totalChains, 2);
  assert.equal(stats.verifiedChains, 1);
  assert.equal(stats.maxSteps, 3);
  // f1,f2,f3,f4 — f2 is shared and counted once.
  assert.equal(stats.findingsInChains, 4);
  assert.equal(stats.topSeverity, 'critical');
});

test('chainEscalationStats is defensive on empty / malformed input', () => {
  const empty = chainEscalationStats([]);
  assert.deepEqual(empty, {
    totalChains: 0,
    verifiedChains: 0,
    maxSteps: 0,
    findingsInChains: 0,
    topSeverity: '',
  });
  const junk = chainEscalationStats([null, {}, {steps: 'nope'}]);
  assert.equal(junk.totalChains, 3);
  assert.equal(junk.maxSteps, 0);
  assert.equal(junk.findingsInChains, 0);
  assert.equal(junk.topSeverity, '');
  assert.equal(chainEscalationStats(undefined).totalChains, 0);
});

test('escalation microcopy keys exist and match across locales', () => {
  const keys = [
    'escalationTitle',
    'escalationSubtitle',
    'escChains',
    'escVerified',
    'escMaxSteps',
    'escFindingsChained',
    'escTopSeverity',
  ];
  for (const key of keys) {
    assert.ok(en.Chains[key], `en Chains.${key} missing`);
    assert.ok(vi.Chains[key], `vi Chains.${key} missing`);
  }
});
