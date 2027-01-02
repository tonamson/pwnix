import test from 'node:test';
import assert from 'node:assert/strict';
import {planConfirmGate} from '../lib/campaignGate.mjs';

test('plan disabled until engagement active', () => {
  const g = planConfirmGate({engagementActive: false, briefApproved: false, campaignState: 'draft'});
  assert.equal(g.enabled, false);
  assert.equal(g.reasonKey, 'needsActiveEngagement');
});

test('plan disabled until brief approved', () => {
  const g = planConfirmGate({engagementActive: true, briefApproved: false, campaignState: 'draft'});
  assert.equal(g.enabled, false);
  assert.equal(g.reasonKey, 'needsApprovedBrief');
});

test('plan disabled until state planned', () => {
  const g = planConfirmGate({engagementActive: true, briefApproved: true, campaignState: 'draft'});
  assert.equal(g.enabled, false);
  assert.equal(g.reasonKey, 'needsPlannedState');
});

test('plan enabled when brief approved and state planned', () => {
  const g = planConfirmGate({engagementActive: true, briefApproved: true, campaignState: 'planned'});
  assert.equal(g.enabled, true);
  assert.equal(g.reasonKey, null);
});

test('initial plan still requires planned state, not iterating', () => {
  const g = planConfirmGate({engagementActive: true, briefApproved: true, campaignState: 'iterating', planKind: 'initial'});
  assert.equal(g.enabled, false);
  assert.equal(g.reasonKey, 'needsPlannedState');
});

test('followup plan enabled in iterating state', () => {
  const g = planConfirmGate({engagementActive: true, briefApproved: true, campaignState: 'iterating', planKind: 'followup'});
  assert.equal(g.enabled, true);
  assert.equal(g.reasonKey, null);
});

test('followup plan enabled in converged and blocked states', () => {
  for (const campaignState of ['converged', 'blocked']) {
    const g = planConfirmGate({engagementActive: true, briefApproved: true, campaignState, planKind: 'followup'});
    assert.equal(g.enabled, true, `followup should be enabled in ${campaignState}`);
  }
});

test('followup plan disabled while still planned (run not started)', () => {
  const g = planConfirmGate({engagementActive: true, briefApproved: true, campaignState: 'planned', planKind: 'followup'});
  assert.equal(g.enabled, false);
  assert.equal(g.reasonKey, 'needsIteratingState');
});

test('update plan enabled in iterating state, disabled in planned', () => {
  const ok = planConfirmGate({engagementActive: true, briefApproved: true, campaignState: 'iterating', planKind: 'update'});
  assert.equal(ok.enabled, true);
  const bad = planConfirmGate({engagementActive: true, briefApproved: true, campaignState: 'planned', planKind: 'update'});
  assert.equal(bad.enabled, false);
  assert.equal(bad.reasonKey, 'needsIteratingState');
});
