import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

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
    'campaignLabAction',
    'listCampaignTriggers',
    'listAgentSkills',
  ]) {
    assert.ok(api.includes(`export function ${fn}(`), `api exports ${fn}`);
  }
  assert.ok(api.includes('apiPaths.campaignBriefConfirm(id, version)'));
  assert.ok(api.includes('apiPaths.campaignPlanConfirm(id, planId)'));
  assert.ok(api.includes('apiPaths.campaignLabAction(id, labId, action)'));
  assert.ok(api.includes('apiPaths.campaignReportWaiver(id)'));
});

test('campaign pages are static routes without dynamic id segments', () => {
  assert.ok(exists('../app/[locale]/campaigns/page.tsx'), 'campaigns page exists');
  assert.ok(exists('../app/[locale]/campaigns/new/page.tsx'), 'new campaign page exists');
  const page = read('../app/[locale]/campaigns/page.tsx');
  const newPage = read('../app/[locale]/campaigns/new/page.tsx');
  assert.ok(page.includes('CampaignChat'));
  assert.ok(newPage.includes('CampaignChat'));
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
  assert.ok(lab.includes('[MASKED:lab_seed]'));
  assert.ok(lab.includes("lab.status !== 'verified'"), 'promote-to-live gated on verified lab');
  assert.ok(!lab.includes('dangerouslySetInnerHTML'));
  const coverage = read('../components/CoveragePanel.tsx');
  assert.ok(coverage.includes('listCampaignCoverage'));
  assert.ok(coverage.includes('impact_goal'));
  assert.ok(coverage.includes('chain_candidate'));
  const triggers = read('../components/TriggerPanel.tsx');
  assert.ok(triggers.includes('listCampaignTriggers'));
  assert.ok(triggers.includes('triggerLive'));
  const skills = read('../components/CampaignSkillsPanel.tsx');
  assert.ok(skills.includes('listAgentSkills'));
  assert.ok(skills.includes('skillsReadOnly'));
  assert.ok(!skills.includes('fetch('), 'skills panel uses typed API helper only');
  assert.ok(exists('../components/CampaignSkillsViewer.tsx'));
});

test('campaign navigation and engagement detail are additive', () => {
  const sidebar = read('../components/Sidebar.tsx');
  assert.ok(sidebar.includes("{href: '/campaigns', labelKey: 'campaigns', icon: 'campaigns'}"));
  assert.ok(sidebar.includes("case 'campaigns':"));
  const detail = read('../components/EngagementDetail.tsx');
  assert.ok(detail.includes('tabCampaign'));
  assert.ok(detail.includes("/campaigns"));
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
