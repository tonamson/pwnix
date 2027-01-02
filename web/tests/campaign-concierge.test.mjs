import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {existsSync, readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  LAB_SEED_MASK,
  briefField,
  buildLabPromotePayload,
  closeSSESubscription,
  convergenceSummary,
  coverageCounts,
  createAbortableTask,
  filterCoverageItems,
  isAbortError,
  maskSeedRows,
  planGoalText,
  validateLabCreateInput,
} from '../lib/campaign.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([k, v]) => {
    const key = prefix ? `${prefix}.${k}` : k;
    return v && typeof v === 'object' && !Array.isArray(v) ? flatten(v, key) : [key];
  });
}

test('campaign api paths encode ids and confirm payloads', () => {
  assert.equal(apiPaths.campaigns(), '/api/v1/campaigns');
  assert.equal(apiPaths.campaign('eng/1'), '/api/v1/campaigns/eng%2F1');
  assert.equal(apiPaths.campaignBriefs('eng-1'), '/api/v1/campaigns/eng-1/briefs');
  assert.equal(apiPaths.campaignBriefConfirm('eng-1', 2), '/api/v1/campaigns/eng-1/briefs/2/confirm');
  assert.equal(apiPaths.campaignPlans('eng-1'), '/api/v1/campaigns/eng-1/plans');
  assert.equal(
    apiPaths.campaignPlanConfirm('eng-1', 'plan/1'),
    '/api/v1/campaigns/eng-1/plans/plan%2F1/confirm',
  );
  assert.equal(
    apiPaths.campaignScopeProposalConfirm('eng-1', 'prop/1'),
    '/api/v1/campaigns/eng-1/scope-proposals/prop%2F1/confirm',
  );
  assert.equal(apiPaths.campaignReportWaiver('eng-1'), '/api/v1/campaigns/eng-1/report-waiver');
  assert.equal(
    apiPaths.campaignCoverage('eng-1', {kind: 'endpoint', status: 'untested', run_id: 'run-1'}),
    '/api/v1/campaigns/eng-1/coverage?kind=endpoint&status=untested&run_id=run-1',
  );
  assert.equal(apiPaths.campaignIterations('eng-1'), '/api/v1/campaigns/eng-1/iterations');
  assert.equal(apiPaths.campaignLabs('eng-1'), '/api/v1/campaigns/eng-1/labs');
  assert.equal(apiPaths.campaignLabSource('eng/1'), '/api/v1/campaigns/eng%2F1/labs/source');
  assert.equal(
    apiPaths.campaignLabPromote('eng-1', 'lab/1'),
    '/api/v1/campaigns/eng-1/labs/lab%2F1/promote',
  );
  assert.equal(
    apiPaths.campaignLabAction('eng-1', 'lab-1', 'replay'),
    '/api/v1/campaigns/eng-1/labs/lab-1/replay',
  );
  assert.equal(apiPaths.campaignTriggers('eng-1'), '/api/v1/campaigns/eng-1/triggers');
  assert.equal(apiPaths.campaignEvents('eng-1'), '/api/v1/campaigns/eng-1/events');
  assert.equal(apiPaths.agentSkills(), '/api/v1/agents/skills');
});

test('campaign api client exports strict confirmation helpers', () => {
  const api = read('../lib/api.ts');
  for (const fn of [
    'listCampaigns',
    'createCampaign',
    'getCampaign',
    'listCampaignBriefs',
    'confirmCampaignBrief',
    'listCampaignPlans',
    'confirmCampaignPlan',
    'confirmCampaignScopeProposal',
    'waiveCampaignReport',
    'listCampaignCoverage',
    'listCampaignIterations',
    'listCampaignLabs',
    'createCampaignLab',
    'uploadCampaignLabSource',
    'promoteCampaignLab',
    'campaignLabAction',
    'listCampaignTriggers',
    'listAgentSkills',
  ]) {
    assert.match(api, new RegExp(`export (async )?function ${fn}\\(`), `api exports ${fn}`);
  }
  assert.ok(api.includes('apiPaths.campaignBriefConfirm(id, version)'));
  assert.ok(api.includes('apiPaths.campaignPlanConfirm(id, planId)'));
  assert.ok(api.includes('apiPaths.campaignLabAction(id, labId, action)'));
  assert.ok(api.includes('apiPaths.campaignLabSource(id)'));
  assert.ok(api.includes('apiPaths.campaignLabPromote(id, labId)'));
  assert.ok(api.includes('apiPaths.campaignReportWaiver(id)'));
});

test('legacy campaign routes redirect into engagements without a dynamic id segment', () => {
  // Campaigns are merged into engagements: the old /campaigns and
  // /campaigns/new routes now redirect so bookmarks keep working, and the
  // workflow itself is embedded in the engagement detail page.
  assert.ok(exists('../app/[locale]/campaigns/page.tsx'), 'campaigns route still exists (redirect)');
  assert.ok(exists('../app/[locale]/campaigns/new/page.tsx'), 'new campaign route still exists (redirect)');
  const page = read('../app/[locale]/campaigns/page.tsx');
  const newPage = read('../app/[locale]/campaigns/new/page.tsx');
  assert.ok(page.includes('router.replace(') && page.includes("'/engagements'"), 'campaigns list redirects to engagements');
  assert.ok(newPage.includes('router.replace(') && newPage.includes("router.replace('/')"), 'new campaign redirects to the new-pentest page');
  assert.ok(!page.includes('CampaignChat'), 'campaigns list no longer renders the concierge directly');
  assert.ok(!exists('../app/[locale]/campaigns/[id]/page.tsx'), 'no dynamic [id] campaign route');
});

test('campaign UI has no contract/scope form and no dangerous HTML/secret storage', () => {
  const src = read('../components/CampaignChat.tsx');
  assert.ok(src.includes('confirmCampaignBrief'));
  assert.ok(src.includes('confirmCampaignPlan'));
  assert.ok(src.includes('confirmCampaignScopeProposal'));
  assert.ok(src.includes('waiveCampaignReport'));
  assert.ok(!src.includes('dangerouslySetInnerHTML'));
  assert.ok(!/localStorage\.setItem\([^\n]*(secret|token|password)/i.test(src));
  assert.ok(src.includes('SecretClassTargetEvidence') || src.includes('evidenceReveal'), 'target evidence viewer exposes protected proof values');
  assert.ok(src.includes('SecretClassOperator'));
  assert.ok(src.includes('SecretClassLabSeed'));
  assert.ok(src.includes('EvidenceViewer'));
  assert.ok(!src.includes('EngagementFormModal'), 'new campaign does not use the legacy contract/scope wizard');
});

test('campaign lab, coverage, trigger and skills panels keep masking and read-only semantics', () => {
  const lab = read('../components/LabReplayPanel.tsx');
  const campaignHelpers = read('../lib/campaign.mjs');
  assert.ok(campaignHelpers.includes('LAB_SEED_MASK = \'[MASKED:lab_seed]\''));
  assert.ok(lab.includes('maskSeedRows('), 'lab panel masks seeded accounts through the pure helper');
  assert.ok(lab.includes("lab.status !== 'verified'"), 'promote-to-live gated on verified lab');
  assert.ok(lab.includes('createCampaignLab(engagementId'), 'lab panel sends V3 create-lab request');
  assert.ok(lab.includes('validateLabCreateInput('), 'create-lab builds a validated source_artifact_id payload');
  assert.ok(lab.includes('uploadCampaignLabSource(engagementId, file)'), 'lab panel wires source archive upload');
  assert.ok(lab.includes('promoteCampaignLab(engagementId, lab.id, payload)'), 'promote-to-live proposes a real live plan');
  assert.ok(lab.includes('buildLabPromotePayload('), 'promote sends a real OPSEC plan payload');
  assert.ok(lab.includes('labPromoteRequiresVerified'), 'non-verified promote has a truthful reason');
  assert.ok(!lab.includes('dangerouslySetInnerHTML'));
  const coverage = read('../components/CoveragePanel.tsx');
  assert.ok(coverage.includes('listCampaignCoverage'));
  assert.ok(coverage.includes('impact_goal'));
  assert.ok(coverage.includes('chain_candidate'));
  assert.ok(coverage.includes('href="#evidence-viewer"'), 'coverage evidence refs are real accessible links');
  assert.ok(coverage.includes('onEvidenceSelect'), 'coverage evidence links target the evidence viewer');
  assert.ok(read('../components/EvidenceViewer.tsx').includes('id="evidence-viewer"'));
  assert.ok(read('../components/CampaignChat.tsx').includes('focusEvidenceId={focusEvidenceId}'));
  const triggers = read('../components/TriggerPanel.tsx');
  assert.ok(triggers.includes('listCampaignTriggers'));
  assert.ok(triggers.includes('triggerLive'));
  const skills = read('../components/CampaignSkillsPanel.tsx');
  assert.ok(skills.includes('listAgentSkills'));
  assert.ok(skills.includes('skillsReadOnly'));
  assert.ok(!skills.includes('fetch('), 'skills panel uses typed API helper only');
});

test('campaign workflow is merged into the engagement detail, not a separate nav entry', () => {
  const sidebar = read('../components/Sidebar.tsx');
  // No standalone campaigns nav item anymore: one concept, "project".
  assert.ok(!sidebar.includes("href: '/campaigns'"), 'campaigns is no longer a nav destination');
  const detail = read('../components/EngagementDetail.tsx');
  // The concierge is embedded in the engagement's own tab, driven by its id.
  assert.ok(detail.includes('tabCampaign'), 'engagement keeps a workflow tab');
  assert.ok(detail.includes('CampaignChat'), 'engagement embeds the concierge');
  assert.ok(detail.includes('embedded'), 'concierge is rendered in embedded mode');
  assert.ok(detail.includes('initialEngagementId={engagement.id}'), 'concierge is pinned to this engagement');
});

test('campaign EN/VI keys include campaign namespace with parity', () => {
  const en = readJSON('../messages/en.json');
  const vi = readJSON('../messages/vi.json');
  assert.ok(en.campaign && vi.campaign);
  assert.deepEqual(flatten(en.campaign).sort(), flatten(vi.campaign).sort());
  assert.ok(en.Nav.campaigns && vi.Nav.campaigns);
  assert.notEqual(en.Nav.campaigns, vi.Nav.campaigns);
  assert.ok(en.Engagements.tabCampaign && vi.Engagements.tabCampaign);
  for (const key of ['title', 'newCampaign', 'briefTitle', 'planTitle', 'coverageTitle', 'labTitle', 'triggersTitle', 'skillsTitle', 'evidenceTitle']) {
    assert.ok(en.campaign[key] && vi.campaign[key], `campaign.${key} exists`);
    assert.notEqual(en.campaign[key], vi.campaign[key], `campaign.${key} localized in VI`);
  }
});


test('campaign pure helpers filter coverage, mask seeds and build valid lab payloads', () => {
  const items = [
    {id: 'e1', kind: 'endpoint', status: 'untested', run_id: 'run-1'},
    {id: 'e2', kind: 'impact_goal', status: 'verified', run_id: 'run-1'},
    {id: 'e3', kind: 'chain_candidate', status: 'in_progress', run_id: 'run-2'},
    {id: 'e4', kind: 'recon_lead', status: 'blocked', run_id: 'run-1'},
  ];
  assert.deepEqual(
    filterCoverageItems(items, {kind: 'endpoint', status: 'untested', runId: 'run-1'}).map((i) => i.id),
    ['e1'],
  );
  assert.deepEqual(filterCoverageItems(items, {status: 'verified'}).map((i) => i.id), ['e2']);
  assert.deepEqual(filterCoverageItems(items, {runId: 'run-2'}).map((i) => i.id), ['e3']);
  assert.deepEqual(coverageCounts(items), {total: 4, openGaps: 3, chains: 1, goals: 1, leads: 1});

  const masked = maskSeedRows({
    seed_accounts: [
      {role: 'admin', username: 'admin', credential_ref: 'cred-secret-ref'},
      {role: 'user', username: 'viewer', credential_ref: 'cred-user-ref'},
    ],
  });
  assert.deepEqual(masked, [
    {role: 'admin', username: LAB_SEED_MASK, credential: LAB_SEED_MASK},
    {role: 'user', username: LAB_SEED_MASK, credential: LAB_SEED_MASK},
  ]);
  assert.ok(!JSON.stringify(masked).includes('cred-secret-ref'));

  assert.deepEqual(validateLabCreateInput({sourceArtifactId: ' art-1 ', serviceName: ' web ', port: '8080'}), {
    ok: true,
    payload: {kind: 'source_build', source_artifact_id: 'art-1', service_name: 'web', port: 8080},
  });
  assert.deepEqual(validateLabCreateInput({sourceArtifactId: '', serviceName: 'web', port: 8080}), {
    ok: false,
    errorKey: 'labCreateRequiresSource',
  });
  assert.deepEqual(validateLabCreateInput({sourceArtifactId: 'a', serviceName: 'web', port: 70000}), {
    ok: false,
    errorKey: 'labPortInvalid',
  });
  assert.equal(buildLabPromotePayload('  '), null);
  assert.deepEqual(buildLabPromotePayload(' single low-noise check '), {opsec_plan: 'single low-noise check'});
});

test('campaign card helpers render brief, plan and convergence data safely', () => {
  const brief = {
    brief: {
      objective: 'prove impact',
      targets: [{kind: 'url', value: 'http://target'}],
      scope: [{type: 'url', value: 'http://target'}],
      lab_spec: {kind: 'source_build'},
    },
  };
  assert.equal(briefField(brief, 'objective'), 'prove impact');
  assert.ok(briefField(brief, 'targets').includes('http://target'));
  assert.ok(briefField(brief, 'lab_spec').includes('source_build'));
  assert.equal(briefField(brief, 'missing'), '');
  assert.equal(planGoalText({reason: {goal_summary: 'follow up'}, plan: {objective: 'first'}}), 'follow up');
  assert.equal(planGoalText({reason: {}, plan: {objective: 'direct objective'}}), 'direct objective');
  assert.equal(planGoalText({reason: {}, plan: {}}), '');
  assert.deepEqual(convergenceSummary({passed: true, gaps: [], audit_hash: 'sha256:x'}), {
    passed: true,
    gaps: 0,
    hash: 'sha256:x',
  });
  assert.equal(convergenceSummary({}), null);
  assert.deepEqual(convergenceSummary({passed: false, gaps: [{kind: 'impact_goal_open'}, {kind: 'endpoint_open'}]}), {
    passed: false,
    gaps: 2,
    hash: '',
  });
});

test('campaign abortable tasks and SSE cleanup are idempotent and never leak rejections', async () => {
  let seenSignal = null;
  const task = createAbortableTask(
    (signal) =>
      new Promise((_, reject) => {
        seenSignal = signal;
        signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), {name: 'AbortError'})));
      }),
  );
  assert.ok(seenSignal instanceof AbortSignal);
  assert.equal(task.signal.aborted, false);
  task.abort();
  task.abort();
  assert.equal(task.signal.aborted, true);
  assert.equal(isAbortError(new Error('aborted'), task.signal), true);
  assert.equal(isAbortError(Object.assign(new Error('x'), {name: 'AbortError'})), true);
  assert.equal(isAbortError(new Error('network')), false);
  await task.promise;
  assert.equal(task.isSettled(), true);

  let closes = 0;
  const subscription = {close: () => { closes += 1; }};
  assert.equal(closeSSESubscription(subscription), true);
  assert.equal(closeSSESubscription({close: () => { closes += 1; }}), true);
  assert.equal(closes, 2);
  assert.equal(closeSSESubscription(null), false);
  const supervisor = read('../components/SupervisorChat.tsx');
  assert.ok(supervisor.includes('closeSSESubscription(events)'), 'events stream is closed on cleanup');
  assert.ok(supervisor.includes('closeSSESubscription(stream)'), 'token stream is closed on cleanup');
  assert.ok(supervisor.includes('refetch.cancel()'), 'pending SSE refetch is cancelled on cleanup');
});

test('campaign timestamps are UTC deterministic and do not hydrate with browser timezone', () => {
  for (const file of ['CampaignChat.tsx', 'LabReplayPanel.tsx', 'TriggerPanel.tsx']) {
    const source = read(`../components/${file}`);
    assert.ok(source.includes('formatDateTimeUTC('), `${file} uses deterministic UTC formatting`);
    assert.ok(!source.includes('formatDateTimeLocal('), `${file} avoids timezone-dependent SSR output`);
  }
  const formatPath = fileURLToPath(new URL('../lib/format.ts', import.meta.url));
  const script = `import {formatDateTimeUTC} from ${JSON.stringify(formatPath)}; process.stdout.write(formatDateTimeUTC('2026-12-20T12:00:00Z','en'));`;
  const render = (tz) =>
    execFileSync(process.execPath, ['--input-type=module', '-e', script], {
      env: {...process.env, TZ: tz},
      encoding: 'utf8',
    });
  const utc = render('UTC');
  const vietnam = render('Asia/Ho_Chi_Minh');
  assert.ok(utc.trim().length > 0);
  assert.equal(utc, vietnam, 'UTC formatting is identical regardless of server/browser TZ');
});

test('coverage guide claims are backed by UI', () => {
  const coverage = read('../components/CoveragePanel.tsx');
  assert.ok(coverage.includes('href="#evidence-viewer"'), 'coverage evidence refs are clickable links');
  assert.ok(read('../components/EvidenceViewer.tsx').includes('id="evidence-viewer"'));
});
