import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  CHAIN_STATUSES,
  FINDING_STATUSES,
  chainStatusLabelKey,
  chainStatusTone,
  collectChainEvidence,
  findingStatusLabelKey,
  isChainSafeForScope,
  normalizeSteps,
  parseEvidenceRefs,
  parsePrerequisites,
  parseVerificationRecord,
  safeChainsForScope,
  severityLabelKey,
  stepRoleLabelKey,
} from '../lib/chainsUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');
const chainList = read('../components/ChainList.tsx');
const chainGraph = read('../components/ChainGraph.tsx');
const runView = read('../components/RunView.tsx');
const runsClient = read('../components/RunsClient.tsx');
const reportsClient = read('../components/ReportsClient.tsx');
const api = read('../lib/api.ts');
const types = read('../lib/types.ts');
const pathsDts = read('../lib/apiPaths.d.mts');
const spec = read('../e2e/chain-graph.spec.ts');

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flatten(value, path)
      : [path];
  });
}

const FINDINGS = [
  {
    id: 'f-1',
    engagement_id: 'eng-1',
    run_id: 'run-1',
    title: 'Open redirect',
    severity: 'low',
    status: 'verified',
  },
  {
    id: 'f-2',
    engagement_id: 'eng-1',
    run_id: 'run-1',
    title: 'Stored XSS',
    severity: 'medium',
    status: 'verified',
  },
  {
    id: 'f-foreign',
    engagement_id: 'eng-2',
    run_id: 'run-2',
    title: 'Foreign finding',
    severity: 'high',
    status: 'verified',
  },
];

function makeChain(overrides = {}) {
  return {
    id: 'ch-1',
    engagement_id: 'eng-1',
    run_id: 'run-1',
    title: 'Redirect to XSS chain',
    status: 'candidate',
    chain_severity: 'medium',
    proposed_severity: 'critical',
    summary: 'summary',
    prerequisites_json: '["attacker link"]',
    steps_json: '[]',
    impact: 'impact',
    remediation: 'fix',
    verification_record_json: '{}',
    verification_artifact_id: '',
    approval_id: '',
    provenance_agent: 'worker',
    provenance_node: 'node-1',
    created_at: '2026-12-22T00:00:00Z',
    updated_at: '2026-12-22T00:00:00Z',
    steps: [
      {
        id: 'st-2',
        chain_id: 'ch-1',
        seq: 2,
        finding_id: 'f-2',
        step_role: 'step',
        description: 'Second step',
        evidence_ref_json: '[{"finding_id":"f-2","evidence":"ev-ref-2"}]',
      },
      {
        id: 'st-1',
        chain_id: 'ch-1',
        seq: 1,
        finding_id: 'f-1',
        step_role: 'step',
        description: 'First step',
        evidence_ref_json:
          '[{"finding_id":"f-1","evidence":"ev-ref-1","artifact_id":"art-step-1"}]',
      },
    ],
    ...overrides,
  };
}

test('chain API paths encode ids and cover run/finding chains and verify/reject', () => {
  assert.equal(apiPaths.runChains('run/1'), '/api/v1/runs/run%2F1/chains');
  assert.equal(apiPaths.findingChains('f/1'), '/api/v1/findings/f%2F1/chains');
  assert.equal(apiPaths.chainVerify('ch/1'), '/api/v1/chains/ch%2F1/verify');
  assert.equal(apiPaths.chainReject('ch/1'), '/api/v1/chains/ch%2F1/reject');
  for (const [fn, endpoint] of [
    ['listRunChains', 'apiPaths.runChains(runId)'],
    ['listFindingChains', 'apiPaths.findingChains(findingId)'],
    ['createFindingChain', 'apiPaths.findingChains(findingId)'],
    ['verifyChain', 'apiPaths.chainVerify(id)'],
    ['rejectChain', 'apiPaths.chainReject(id)'],
  ]) {
    assert.ok(api.includes(`export function ${fn}(`), `api exports ${fn}`);
    assert.ok(api.includes(endpoint), `api uses ${endpoint}`);
  }
  assert.ok(pathsDts.includes('runChains:'));
  assert.ok(pathsDts.includes('findingChains:'));
  assert.ok(pathsDts.includes('chainVerify:'));
  assert.ok(pathsDts.includes('chainReject:'));
  for (const field of [
    'chain_severity',
    'proposed_severity',
    'verification_record_json',
    'verification_artifact_id',
    'steps:',
  ]) {
    assert.ok(types.includes(field), `types includes ${field}`);
  }
});

test('chain helpers normalize steps, guard engagement/run scope and parse evidence safely', () => {
  assert.deepEqual(CHAIN_STATUSES, ['candidate', 'verified', 'rejected']);
  assert.deepEqual(FINDING_STATUSES, ['candidate', 'unverified', 'verified', 'rejected']);

  const chain = makeChain();
  const steps = normalizeSteps(chain);
  assert.deepEqual(steps.map((step) => step.seq), [1, 2]);
  assert.ok(isChainSafeForScope(chain, FINDINGS, {engagementId: 'eng-1', runId: 'run-1'}));
  assert.equal(
    isChainSafeForScope(makeChain({engagement_id: 'eng-2'}), FINDINGS, {
      engagementId: 'eng-1',
      runId: 'run-1',
    }),
    false,
  );
  assert.equal(
    isChainSafeForScope(makeChain({run_id: 'run-2'}), FINDINGS, {engagementId: 'eng-1', runId: 'run-1'}),
    false,
  );
  const foreignStep = makeChain({
    steps: [
      {
        id: 'st-x',
        chain_id: 'ch-1',
        seq: 1,
        finding_id: 'f-foreign',
        step_role: 'step',
        description: 'foreign',
        evidence_ref_json: '[]',
      },
    ],
  });
  assert.equal(
    isChainSafeForScope(foreignStep, FINDINGS, {engagementId: 'eng-1', runId: 'run-1'}),
    false,
    'cross-engagement step finding is rejected',
  );
  assert.equal(
    isChainSafeForScope(makeChain({steps: []}), FINDINGS, {engagementId: 'eng-1', runId: 'run-1'}),
    false,
    'empty steps are not rendered',
  );
  assert.equal(
    isChainSafeForScope(
      makeChain({
        steps: [
          {
            id: 'st-missing',
            chain_id: 'other-chain',
            seq: 1,
            finding_id: 'f-1',
            step_role: 'step',
            description: 'mismatch',
            evidence_ref_json: '[]',
          },
        ],
      }),
      FINDINGS,
      {engagementId: 'eng-1', runId: 'run-1'},
    ),
    false,
    'cross-chain step id is rejected',
  );
  assert.equal(
    isChainSafeForScope(makeChain({run_id: ''}), FINDINGS, {engagementId: 'eng-1'}),
    true,
  );
  assert.deepEqual(
    safeChainsForScope(
      [chain, makeChain({id: 'ch-foreign', engagement_id: 'eng-2'}), foreignStep],
      FINDINGS,
      {engagementId: 'eng-1', runId: 'run-1'},
    ).map((item) => item.id),
    ['ch-1'],
  );

  assert.deepEqual(parseEvidenceRefs(chain.steps[1]), {
    refs: ['ev-ref-1'],
    artifactIds: ['art-step-1'],
  });
  assert.deepEqual(parseEvidenceRefs(chain.steps[0]), {
    refs: ['ev-ref-2'],
    artifactIds: [],
  });
  assert.deepEqual(parseEvidenceRefs({evidence_ref_json: 'not-json'}), {
    refs: [],
    artifactIds: [],
  });
  assert.deepEqual(parsePrerequisites(chain), ['attacker link']);
  assert.deepEqual(parsePrerequisites({prerequisites_json: '{}'}), []);

  const verified = makeChain({
    status: 'verified',
    chain_severity: 'critical',
    verification_artifact_id: 'art-verify-1',
    verification_record_json: JSON.stringify({
      member_finding_ids: ['f-1', 'f-2'],
      replay_poc_run_ids: ['pr-1'],
      replay_artifact_ids: ['art-replay-1', 'art-replay-1'],
      evidence_ids: ['ev-1'],
      reproduction_artifact_ids: ['art-repro-1'],
      mode: 'lab_replica',
      demonstrated_impact: 'Account takeover',
      demonstrated_severity: 'critical',
      verified_by: 'verifier',
      approval_id: 'appr-1',
      approval_hash: 'hash-1',
      verified_at: '2026-12-22T00:00:00Z',
      replay_passes: [
        {
          finding_id: 'f-1',
          poc_run_id: 'pr-1',
          artifact_id: 'art-replay-1',
          mode: 'lab_replica',
        },
      ],
    }),
  });
  const record = parseVerificationRecord(verified);
  assert.equal(record.valid, true);
  assert.equal(record.demonstratedImpact, 'Account takeover');
  assert.equal(record.demonstratedSeverity, 'critical');
  assert.equal(record.verifiedBy, 'verifier');
  assert.deepEqual(record.replayArtifactIDs, ['art-replay-1']);
  assert.deepEqual(record.evidenceIDs, ['ev-1']);
  assert.equal(record.replayPasses.length, 1);
  assert.equal(parseVerificationRecord({verification_record_json: 'bad'}).valid, false);

  const evidence = collectChainEvidence(verified, steps);
  assert.deepEqual(evidence.artifactIds, [
    'art-verify-1',
    'art-replay-1',
    'art-repro-1',
    'art-step-1',
  ]);
  assert.deepEqual(evidence.evidenceIds, ['ev-1']);

  assert.equal(chainStatusLabelKey('candidate'), 'statusCandidate');
  assert.equal(chainStatusLabelKey('verified'), 'statusVerified');
  assert.equal(chainStatusLabelKey('rejected'), 'statusRejected');
  assert.equal(findingStatusLabelKey('unverified'), 'findingStatusUnverified');
  assert.equal(severityLabelKey('high'), 'severityHigh');
  assert.equal(stepRoleLabelKey('step'), 'roleStep');
  assert.equal(stepRoleLabelKey('member'), 'roleMember');
  assert.equal(chainStatusTone('verified'), 'success');
  assert.equal(chainStatusTone('candidate'), 'warning');
  assert.equal(chainStatusTone('rejected'), 'danger');
});

test('ChainList renders badges, ordered steps, verification evidence, verify step-up and reject controls', () => {
  assert.ok(chainList.startsWith("'use client';"));
  for (const marker of [
    "useTranslations('Chains')",
    'normalizeSteps(',
    'isChainSafeForScope(',
    'parseEvidenceRefs(',
    'parseVerificationRecord(',
    'parsePrerequisites(',
    'collectChainEvidence(',
    'verifyChain(',
    'rejectChain(',
    'ApiError',
    "err.code === 'step_up_required'",
    'approvalId',
    'approvalHash',
    'requiredClasses',
    "pathname: '/approvals'",
    'data-testid="chain-list"',
    'data-testid="chain-card"',
    'data-testid="chain-status-badge"',
    'data-testid="chain-severity-badge"',
    'data-testid="chain-proposed-severity-badge"',
    'data-testid="chain-step"',
    'data-testid="chain-evidence-link"',
    'data-testid="chain-verification-artifact"',
    'data-testid="chain-verify-button"',
    'data-testid="chain-reject-button"',
    'data-testid="chain-view-graph-button"',
    'data-testid="chain-step-up-required"',
    'data-testid="chain-step-up-approval-id"',
    'data-testid="chain-step-up-approval-hash"',
    'data-testid="chain-step-up-approvals-link"',
    'data-testid="chain-step-up-retry"',
    'data-testid="chain-reject-form"',
    'Modal',
    'ConfirmDialog',
    'apiPaths.artifact(',
    'severityTone(',
    'statusTone(',
  ]) {
    assert.ok(chainList.includes(marker), `ChainList includes ${marker}`);
  }
  assert.ok(chainList.includes("queryParam('chain')") || chainList.includes('onSelectChain'));
  assert.ok(!chainList.includes('dangerouslySetInnerHTML'));
  assert.ok(!chainList.includes('localStorage'));
  assert.ok(!chainList.includes('console.log'));
  assert.ok(!chainList.includes('html-react-parser'));
});

test('ChainGraph renders bounded SVG step graph with guard, severity badges, links and no raw HTML', () => {
  assert.ok(chainGraph.startsWith("'use client';"));
  for (const marker of [
    "useTranslations('Chains')",
    'isChainSafeForScope(',
    'normalizeSteps(',
    'parseEvidenceRefs(',
    'parseVerificationRecord(',
    'collectChainEvidence(',
    'severityTone(',
    'statusTone(',
    'chainStatusTone(',
    '<svg',
    'markerEnd',
    'data-testid="chain-graph"',
    'data-testid="chain-graph-status"',
    'data-testid="chain-graph-severity"',
    'data-testid="chain-graph-proposed-severity"',
    'data-testid="chain-graph-node"',
    'data-testid="chain-edge"',
    'data-testid="chain-node-finding-link"',
    'data-testid="chain-evidence-link"',
    'data-testid="chain-graph-verification-artifact"',
    'apiPaths.artifact(',
    "pathname: '/findings'",
    'finding_id:',
    'run_id:',
    'engagement_id:',
    'return null;',
  ]) {
    assert.ok(chainGraph.includes(marker), `ChainGraph includes ${marker}`);
  }
  assert.ok(chainGraph.includes('data-chain-status={chain.status}'));
  assert.ok(chainGraph.includes('border-success'), 'verified styling');
  assert.ok(chainGraph.includes('border-warning'), 'candidate styling');
  assert.ok(chainGraph.includes('border-danger'), 'rejected styling');
  assert.ok(!chainGraph.includes('dangerouslySetInnerHTML'));
  assert.ok(!chainGraph.includes('useSearchParams'));
  assert.ok(!chainGraph.includes('localStorage'));
  assert.ok(!chainGraph.includes('console.log'));
  assert.ok(!chainGraph.includes('from \'reactflow') && !chainGraph.includes('from \'@xyflow'));
});

test('RunView, RunsClient and ReportsClient integrate chain fetching, query selection and rendering', () => {
  for (const source of [runView, reportsClient]) {
    assert.ok(source.includes('listRunChains('), 'fetches run chains');
    assert.ok(source.includes('listRunFindings('), 'fetches run findings for member titles/guard');
    assert.ok(source.includes("from '@/components/ChainList'"));
    assert.ok(source.includes("from '@/components/ChainGraph'"));
    assert.ok(source.includes('safeChainsForScope('), 'filters unsafe cross-engagement chains');
    assert.ok(source.includes("queryParam('chain')"), 'selection comes from ?chain=');
    assert.ok(source.includes('history.replaceState'), 'chain selection updates query params');
    assert.ok(!source.includes('dangerouslySetInnerHTML'));
    assert.ok(!source.includes('useSearchParams'));
  }
  assert.ok(runView.includes('data-testid="run-chains-card"'));
  assert.ok(runView.includes('setSelectedChainId'));
  assert.ok(reportsClient.includes('data-testid="report-chains-card"'));
  assert.ok(runsClient.includes("queryParam('run')"), 'run view accepts ?run= alias');
  assert.ok(runsClient.includes("queryParam('id')"), 'legacy ?id= remains supported');
  assert.ok(runsClient.includes("params.get('chain')"), 'chain query param is preserved');
  assert.ok(runsClient.includes("params.delete('chain')"), 'chain is cleared when switching runs');
});

test('chain EN/VI keys have parity and independent translations', () => {
  assert.ok(en.Chains && typeof en.Chains === 'object');
  assert.ok(vi.Chains && typeof vi.Chains === 'object');
  assert.deepEqual(flatten(vi.Chains).sort(), flatten(en.Chains).sort());
  for (const key of [
    'title',
    'subtitle',
    'statusCandidate',
    'statusVerified',
    'statusRejected',
    'chainSeverity',
    'proposedSeverity',
    'verify',
    'reject',
    'rejectReason',
    'stepUpTitle',
    'stepUpDescription',
    'openApprovals',
    'graphTitle',
    'graphNodesLabel',
    'evidenceArtifacts',
    'verificationArtifact',
    'demonstratedImpact',
  ]) {
    assert.ok(typeof en.Chains[key] === 'string' && en.Chains[key].trim() !== '');
    assert.ok(typeof vi.Chains[key] === 'string' && vi.Chains[key].trim() !== '');
    assert.notEqual(en.Chains[key], vi.Chains[key], `${key} translated`);
  }
});

test('chain graph Playwright spec covers EN/VI run graphs, styling, guard, evidence and 409 approval prompt', () => {
  for (const marker of [
    "from '@playwright/test'",
    "page.route('**/api/v1/**'",
    'PWNIX_WEB_BROWSER_SMOKE',
    'EXPORT_READY',
    '/en/runs?',
    '/vi/runs?',
    'run=run-1',
    'chain=ch-verified',
    'chain=ch-candidate',
    '/api/v1/runs/run-1/chains',
    '/api/v1/chains/ch-candidate/verify',
    'step_up_required',
    'appr-chain-verify-1',
    'chain-graph-node',
    'chain-edge',
    'chain-evidence-link',
    'data-chain-status',
    'FOREIGN_ENGAGEMENT_CHAIN_SENTINEL',
    "not.toContain",
    "toHaveAttribute('href'",
  ]) {
    assert.ok(spec.includes(marker), `chain-graph.spec.ts includes ${marker}`);
  }
});
