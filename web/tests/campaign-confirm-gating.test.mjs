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
