import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');

test('RunView exposes six sections, read-only approvals summary and status-gated controls', () => {
  const src = read('../components/RunView.tsx');
  assert.ok(src.includes('data-testid="run-tabs"'));
  for (const id of ['overview', 'graph', 'activity', 'findings', 'approvals', 'report']) {
    assert.ok(src.includes(`run-tab-${id}`), `run tab ${id}`);
  }
  assert.ok(src.includes('readOnly'));
  assert.ok(src.includes('data-testid="run-approvals-link"'));
  assert.ok(src.includes("pathname: '/approvals'"));
  assert.ok(src.includes("query: run.engagement_id ? {engagement_id: run.engagement_id} : undefined"));
  for (const key of ['pauseUnavailable', 'resumeUnavailable', 'stopUnavailable']) {
    assert.ok(src.includes(`t('${key}')`), `disabled reason ${key}`);
  }
  assert.ok(src.includes('confirmStopOpen'));
  assert.ok(src.includes('<ConfirmDialog'));
  // RunView itself must not call approval decision APIs.
  assert.ok(!src.includes('approveApproval('));
  assert.ok(!src.includes('denyApproval('));
});

test('ApprovalList supports read-only mode and detail exposes argv, scope, network, caps, digest and hash', () => {
  const list = read('../components/ApprovalList.tsx');
  assert.ok(list.includes('readOnly'));
  assert.ok(list.includes("t('readOnlyDecisionHint')"));
  assert.ok(list.includes('ApprovalProposalSummary'));
  assert.ok(list.includes("data-testid=\"approval-argv\""));
  assert.ok(list.includes('imageDigestLabel'));
  assert.ok(list.includes('scopeRulesLabel'));
  assert.ok(list.includes('networkModeLabel'));
  assert.ok(list.includes('effectiveCapsTitle'));
  const client = read('../components/ApprovalsClient.tsx');
  assert.ok(client.includes('approval-detail-hash'));
  assert.ok(client.includes('approval-detail-expiry'));
  assert.ok(client.includes('ApprovalProposalSummary'));
  assert.ok(client.includes('approveApproval(') && client.includes('denyApproval('));
  assert.ok(client.includes('ConfirmDialog'));
  assert.ok(client.includes('consumed_at') || client.includes('approval-detail-consumed-at'));
});

test('Findings connects verification, severity, confidence, evidence and chain/runs context', () => {
  const src = read('../components/FindingsClient.tsx');
  for (const marker of ['verification_policy', 'severity', 'confidenceLabel', 'listFindingEvidence', 'EvidenceValue']) {
    assert.ok(src.includes(marker), `findings includes ${marker}`);
  }
  assert.ok(src.includes('engagement_id'), 'filters/isolates by engagement');
});

test('Reports expose section strip, final/interim badge, export approval state and proof note', () => {
  const reports = read('../components/ReportsClient.tsx');
  assert.ok(reports.includes('data-testid="report-status-badge"'));
  assert.ok(reports.includes("t('reportFinalBadge')"));
  assert.ok(reports.includes("t('reportInterimBadge')"));
  assert.ok(reports.includes('reportLanguage'));
  assert.ok(reports.includes('EvidenceValue'));
  const profile = read('../components/ReportProfilePanel.tsx');
  assert.ok(profile.includes('data-testid="report-sections"'));
  for (const key of ["'summary'", "'findings'", "'evidence'", "'graph'", "'export'"]) {
    assert.ok(profile.includes(key), `report section ${key}`);
  }
  assert.ok(profile.includes('profile.section'), 'section copy keys wired');
  assert.ok(profile.includes('pendingApproval'));
  assert.ok(profile.includes("t('profile.approvalPending', {format: pendingApproval.format})"));
  assert.ok(profile.includes('data-testid="report-sharing-note"'));
  assert.ok(profile.includes('staleBadge'));
  const poc = read('../components/POCPackagePanel.tsx');
  assert.ok(poc.includes('poc-replay-approval'));
});
