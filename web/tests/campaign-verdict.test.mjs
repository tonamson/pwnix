import {test} from 'node:test';
import assert from 'node:assert/strict';

import {campaignVerdict} from '../lib/campaign.mjs';

test('verified findings => hacked with highest severity', () => {
  const v = campaignVerdict({
    state: 'converged',
    sections: {
      verified: [{severity: 'medium'}, {severity: 'critical'}, {severity: 'low'}],
      unverified: [],
      rejected: [],
    },
  });
  assert.equal(v.kind, 'hacked');
  assert.equal(v.verifiedCount, 3);
  assert.equal(v.topSeverity, 'critical');
});

test('terminal state with only unverified => inconclusive', () => {
  const v = campaignVerdict({
    state: 'completed',
    sections: {verified: [], unverified: [{severity: 'high'}], rejected: []},
  });
  assert.equal(v.kind, 'inconclusive');
  assert.equal(v.verifiedCount, 0);
});

test('terminal state with no findings => clean', () => {
  const v = campaignVerdict({
    state: 'completed',
    sections: {verified: [], unverified: [], rejected: [{severity: 'low'}]},
  });
  assert.equal(v.kind, 'clean');
});

test('running lifecycle state => running (even before report)', () => {
  assert.equal(campaignVerdict({state: 'iterating', sections: null}).kind, 'running');
  assert.equal(campaignVerdict({state: 'reporting', sections: null}).kind, 'running');
  assert.equal(campaignVerdict({state: 'planned', sections: null}).kind, 'running');
});

test('draft / empty state => pending', () => {
  assert.equal(campaignVerdict({state: 'draft', sections: null}).kind, 'pending');
  assert.equal(campaignVerdict({}).kind, 'pending');
});

test('paused and blocked map to their own kinds', () => {
  assert.equal(campaignVerdict({state: 'paused', sections: null}).kind, 'paused');
  assert.equal(campaignVerdict({state: 'blocked', sections: null}).kind, 'blocked');
});

test('terminal state but report not yet built => running (finalizing)', () => {
  assert.equal(campaignVerdict({state: 'converged', sections: null}).kind, 'running');
});

test('verified wins even while still iterating', () => {
  const v = campaignVerdict({
    state: 'iterating',
    sections: {verified: [{severity: 'high'}], unverified: [], rejected: []},
  });
  assert.equal(v.kind, 'hacked');
  assert.equal(v.topSeverity, 'high');
});

test('unknown lifecycle state with no report => unknown', () => {
  assert.equal(campaignVerdict({state: 'something-else', sections: null}).kind, 'unknown');
});
