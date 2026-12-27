import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');

test('dashboard leads with action queue, then active campaigns, with degraded banner last and no metric wall', () => {
  const src = read('../components/DashboardClient.tsx');
  const queue = src.indexOf('dashboard-queue-heading');
  const running = src.indexOf('dashboard-running-heading');
  const health = src.indexOf('{healthWarning ? (');
  assert.ok(queue > 0 && running > queue, 'queue before active campaigns/running section');
  assert.ok(health > running, 'degraded health banner after action queue/active campaigns');
  assert.ok(!src.includes('StatCard'), 'no metric-card wall');
  assert.ok(!/quickActions|quick-action/i.test(src), 'no duplicate quick actions');
  assert.ok(src.includes('data-section="active-campaigns"'));
  assert.ok(src.includes("href: '/approvals'") || src.includes("pathname: '/approvals'"));
});

test('campaign page exposes five section tabs and confirm cards with canonical hashes/consequences', () => {
  const src = read('../components/CampaignChat.tsx');
  for (const tab of ["'concierge'", "'coverage'", "'labs'", "'triggers'", "'plans'"]) {
    assert.ok(src.includes(tab), `tab ${tab} present`);
  }
  assert.ok(src.includes('role="tablist"'));
  assert.ok(src.includes('data-testid="campaign-tabs"'));
  for (const id of ['campaign-brief-confirm', 'campaign-plan-confirm', 'campaign-scope-confirm']) {
    assert.ok(src.includes(`data-testid="${id}"`), `${id} present`);
  }
  for (const marker of ['proposalHash', 'targetSnapshotHash', 'scopeDelta', 'confirmConsequences']) {
    assert.ok(src.includes(marker), `confirm card exposes ${marker}`);
  }
  assert.ok(src.includes("t('confirmConsequences')"));
  // New campaign flow stays chat-first without legacy contract wizard fields.
  const newPage = read('../app/[locale]/campaigns/new/page.tsx');
  assert.ok(newPage.includes('CampaignChat'));
  assert.ok(!src.includes('EngagementFormModal'));
});

test('engagement detail has required tabs and legacy authorization fields stay under Advanced', () => {
  const detail = read('../components/EngagementDetail.tsx');
  for (const tab of ['overview', 'scope', 'supervisor', 'runs', 'evidence']) {
    assert.ok(detail.includes(`value="${tab}"`) || detail.includes(`setActiveTab('${tab}')`), `tab ${tab}`);
  }
  assert.ok(detail.includes("t('tabEvidence')"));
  const form = read('../components/EngagementFormModal.tsx');
  assert.ok(form.includes('<details'));
  assert.ok(form.includes("t('advancedLegend')"));
  assert.ok(form.includes("t('contractRef')") && form.includes("t('authorizedBy')"));
  const list = read('../components/EngagementsClient.tsx');
  assert.ok(list.includes("pathname: '/campaigns'"));
  assert.ok(list.includes('validFromLabel') && list.includes('validToLabel'));
});

test('vault separates credentials (SecretField) from loot (EvidenceValue) and never reveals credentials', () => {
  const vault = read('../components/VaultClient.tsx');
  assert.ok(vault.includes('SecretField'));
  assert.ok(vault.includes('EvidenceValue'));
  assert.ok(vault.includes('data-testid="vault-credentials"'));
  assert.ok(vault.includes('data-testid="vault-loot"'));
  const secret = read('../components/ui/SecretField.tsx');
  assert.ok(!/value\??\s*:/.test(secret), 'SecretField has no plaintext value prop');
  assert.ok(secret.includes('masked'));
  assert.ok(vault.includes("t('evidenceNotLinked')"));
});

test('topology graph has keyboard nodes, arrow/Enter handling, inspector and Fit button', () => {
  const src = read('../components/TopologyClient.tsx');
  assert.ok(src.includes('data-testid="topology-graph"'));
  assert.ok(src.includes('topology-node-'));
  assert.ok(src.includes('tabIndex={0}'));
  assert.ok(src.includes('handleGraphNodeKeyDown'));
  assert.ok(src.includes("event.key === 'ArrowRight'") && src.includes("event.key === 'ArrowDown'"));
  assert.ok(src.includes("event.key === 'Enter'"));
  assert.ok(src.includes('data-testid="topology-fit-button"'));
  assert.ok(src.includes('data-testid="topology-inspector"'));
  assert.ok(!src.includes('draggable'));
});
