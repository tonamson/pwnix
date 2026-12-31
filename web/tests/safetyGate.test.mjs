import test from 'node:test';
import assert from 'node:assert/strict';

import {canRunActions, isLab, isStoppable, activeRun} from '../lib/safetyGate.mjs';

test('canRunActions requires an active engagement', () => {
  assert.equal(canRunActions({status: 'active'}), true);
  assert.equal(canRunActions({status: 'draft'}), false);
  assert.equal(canRunActions({status: 'archived'}), false);
  assert.equal(canRunActions(null), false);
  assert.equal(canRunActions(undefined), false);
});

test('isLab reflects the environment field', () => {
  assert.equal(isLab({environment: 'lab'}), true);
  assert.equal(isLab({environment: 'production'}), false);
  assert.equal(isLab({}), false);
  assert.equal(isLab(null), false);
});

test('isStoppable covers in-flight statuses only', () => {
  for (const s of ['queued', 'running', 'pausing', 'paused', 'stopping']) {
    assert.equal(isStoppable(s), true, s);
  }
  for (const s of ['stopped', 'completed', 'failed']) {
    assert.equal(isStoppable(s), false, s);
  }
});

test('activeRun returns the newest in-flight run', () => {
  assert.equal(activeRun([]), null);
  assert.equal(activeRun(null), null);
  assert.equal(activeRun([{status: 'completed'}, {status: 'failed'}]), null);
  const runs = [{id: 'a', status: 'completed'}, {id: 'b', status: 'running'}];
  assert.equal(activeRun(runs).id, 'b');
});
