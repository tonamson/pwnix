import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

const topologyPage = read('../app/[locale]/topology/page.tsx');
const vaultPage = read('../app/[locale]/vault/page.tsx');
const findingsPage = read('../app/[locale]/findings/page.tsx');
const policyPage = read('../app/[locale]/policy/page.tsx');
const topology = read('../components/TopologyClient.tsx');
const vault = read('../components/VaultClient.tsx');
const findings = read('../components/FindingsClient.tsx');
const policy = read('../components/PolicyClient.tsx');
const approvals = read('../components/ApprovalsClient.tsx');
const approvalList = read('../components/ApprovalList.tsx');
const sidebar = read('../components/Sidebar.tsx');
const api = read('../lib/api.ts');
const types = read('../lib/types.ts');
const pathsDts = read('../lib/apiPaths.d.mts');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');
const spec = read('../e2e/v2-pages.spec.ts');
const playwrightConfig = read('../playwright.config.ts');

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([k, v]) => {
    const key = prefix ? `${prefix}.${k}` : k;
    return v && typeof v === 'object' && !Array.isArray(v) ? flatten(v, key) : [key];
  });
}

test('apiPaths builds encoded V2 topology, vault, policy, approvals and findings routes', () => {
  assert.equal(apiPaths.engagementTopology('eng/1'), '/api/v1/engagements/eng%2F1/topology');
  assert.equal(apiPaths.engagementAssets('eng 1'), '/api/v1/engagements/eng%201/assets');
  assert.equal(apiPaths.engagementSegments('eng/1'), '/api/v1/engagements/eng%2F1/segments');
  assert.equal(
    apiPaths.engagementCredentials('eng/1'),
    '/api/v1/engagements/eng%2F1/credentials',
  );
  assert.equal(apiPaths.credentialRevoke('cred/1'), '/api/v1/credentials/cred%2F1/revoke');
  assert.equal(apiPaths.lootList(), '/api/v1/loot');
  assert.equal(apiPaths.lootList({engagement_id: 'eng 1'}), '/api/v1/loot?engagement_id=eng+1');
  assert.equal(
    apiPaths.lootItem('loot/1', {engagement_id: 'eng/1'}),
    '/api/v1/loot/loot%2F1?engagement_id=eng%2F1',
  );
  assert.equal(
    apiPaths.engagementCampaignPolicy('eng/1'),
    '/api/v1/engagements/eng%2F1/policy/campaign',
  );
  assert.equal(
    apiPaths.approvalsList({status: 'pending', engagement_id: 'eng/1'}),
    '/api/v1/approvals?status=pending&engagement_id=eng%2F1',
  );
  assert.equal(apiPaths.runFindings('run/1'), '/api/v1/runs/run%2F1/findings');
  assert.equal(apiPaths.findings(), '/api/v1/findings');
  assert.equal(apiPaths.findingEvidence('fin/1'), '/api/v1/findings/fin%2F1/evidence');
  for (const key of [
    'engagementTopology',
    'engagementAssets',
    'engagementSegments',
    'engagementCredentials',
    'credentialRevoke',
    'lootList',
    'lootItem',
    'engagementCampaignPolicy',
    'approvalsList',
    'runFindings',
    'findings',
    'findingEvidence',
  ]) {
    assert.ok(pathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }
  assert.ok(pathsDts.includes('ApprovalsListQuery'), 'ApprovalsListQuery declared');
});

test('API client exports V2 clients and parses flat 409 step-up/cap envelopes', () => {
  for (const fn of [
    'getTopology',
    'listAssets',
    'createAsset',
    'listSegments',
    'createSegment',
    'listCredentials',
    'createCredential',
    'revokeCredential',
    'listLoot',
    'createLoot',
    'updateLoot',
    'getCampaignPolicy',
    'updateCampaignPolicy',
    'listRunFindings',
    'listFindingEvidence',
  ]) {
    assert.ok(api.includes(`export function ${fn}(`), `api exports ${fn}`);
  }
  assert.ok(api.includes('apiPaths.engagementTopology(engagementId)'));
  assert.ok(api.includes('apiPaths.credentialRevoke(id)'));
  assert.ok(api.includes('apiPaths.lootItem(id'));
  assert.ok(api.includes('apiPaths.engagementCampaignPolicy(engagementId)'));
  assert.ok(api.includes('apiPaths.runFindings(runId)'));
  assert.ok(api.includes('apiPaths.findingEvidence(findingId)'));
  assert.ok(api.includes('export type ApiErrorDetails = {'));
  assert.ok(api.includes('details: ApiErrorDetails;'));
  assert.ok(api.includes("stringField(record, 'approval_id')"));
  assert.ok(api.includes('approval_hash'));
  assert.ok(api.includes('approvalHash: approvalHash || undefined'));
  assert.ok(api.includes('required_classes'));
  assert.ok(api.includes("code === 'cap_reached'"));
  assert.ok(api.includes('code = error;'), 'flat string error envelopes are parsed');
  assert.ok(api.includes('new ApiError(status, code, message, details)'));
});

test('types cover V2 topology, vault/loot, campaign policy, findings and approval fields', () => {
  for (const typeName of [
    'Segment',
    'Asset',
    'Service',
    'AssetEdge',
    'Topology',
    'MaskedCredential',
    'CredentialInput',
    'LootItem',
    'LootCreateInput',
    'LootUpdateInput',
    'CampaignPolicy',
    'CampaignPolicyInput',
    'Finding',
    'Evidence',
  ]) {
    assert.ok(types.includes(`export type ${typeName} = {`), `types declare ${typeName}`);
  }
  for (const field of [
    'secret_masked',
    'has_secret',
    'services_by_asset',
    'verification_policy',
    'campaign_rules',
    'step_up_classes',
    'allowed_capabilities',
    'secret_kind',
  ]) {
    assert.ok(types.includes(field), `types include ${field}`);
  }
  for (const field of [
    'approval_kind',
    'approval_id',
    'approval_hash',
    'required_classes',
    'session_id',
    'session_action_id',
    'consumed_at',
    'consumed_ref',
  ]) {
    assert.ok(types.includes(field), `Approval type includes ${field}`);
  }
});

test('V2 pages are static client-component routes without dynamic segments', () => {
  for (const [name, source, component] of [
    ['topology', topologyPage, 'TopologyClient'],
    ['vault', vaultPage, 'VaultClient'],
    ['findings', findingsPage, 'FindingsClient'],
    ['policy', policyPage, 'PolicyClient'],
  ]) {
    assert.ok(exists(`../app/[locale]/${name}/page.tsx`), `${name} page exists`);
    assert.ok(source.includes(`from '@/components/${component}'`), `${name} renders ${component}`);
    assert.ok(source.includes('setRequestLocale(locale)'), `${name} sets request locale`);
    assert.ok(!source.includes('useSearchParams'), `${name} avoids useSearchParams for static export`);
    assert.ok(!/\[[a-zA-Z]+\]/.test(source.replace('[locale]', '')), `${name} has no dynamic route param`);
    assert.ok(!source.includes('fetch('), `${name} performs no build-time fetch`);
  }
  for (const component of [topology, vault, findings, policy]) {
    assert.ok(component.startsWith("'use client';"), 'client component boundary');
    assert.ok(!component.includes('dangerouslySetInnerHTML'), 'no raw HTML rendering');
    assert.ok(!component.includes('console.log'), 'no secret/data logging via console');
    assert.ok(!component.includes('localStorage'), 'no direct localStorage persistence');
    assert.ok(!component.includes('useSearchParams'), 'query params read from window.location');
  }
});

test('Sidebar exposes Topology, Vault, Findings and Policy navigation', () => {
  for (const [href, labelKey] of [
    ['/topology', 'topology'],
    ['/vault', 'vault'],
    ['/findings', 'findings'],
    ['/policy', 'policy'],
  ]) {
    assert.ok(sidebar.includes(`href: '${href}'`), `Sidebar links ${href}`);
    assert.ok(sidebar.includes(`labelKey: '${labelKey}'`), `Sidebar label key ${labelKey}`);
    assert.ok(en.Nav[labelKey] && vi.Nav[labelKey], `Nav.${labelKey} translated`);
    assert.notEqual(en.Nav[labelKey], vi.Nav[labelKey], `Nav.${labelKey} localized in VI`);
  }
  assert.ok(sidebar.includes("case 'topology':"));
  assert.ok(sidebar.includes("case 'vault':"));
  assert.ok(sidebar.includes("case 'findings':"));
  assert.ok(sidebar.includes("case 'policy':"));
});

test('TopologyClient lists topology and posts validated segment/asset forms', () => {
  assert.ok(topology.includes('getTopology('));
  assert.ok(topology.includes('createAsset('));
  assert.ok(topology.includes('createSegment('));
  assert.ok(topology.includes('listEngagements('));
  assert.ok(topology.includes('engagement_id'));
  assert.ok(topology.includes('asset_id'));
  assert.ok(topology.includes('data-testid="topology-segments"'));
  assert.ok(topology.includes('data-testid="topology-assets"'));
  assert.ok(topology.includes('data-testid="topology-services"'));
  assert.ok(topology.includes('data-testid="topology-edges"'));
  assert.ok(topology.includes('data-testid="segment-form"'));
  assert.ok(topology.includes('data-testid="asset-form"'));
  assert.ok(topology.includes('data-testid="topology-cap-reached"'));
  assert.ok(topology.includes("case 'cap_reached'") || topology.includes("code === 'cap_reached'"));
  assert.ok(topology.includes('validationCidr'));
  assert.ok(topology.includes('validationJsonObject'));
  assert.ok(topology.includes('services_by_asset'));
  assert.ok(topology.includes('EmptyState'));
  assert.ok(topology.includes('ErrorState'));
  assert.ok(topology.includes('Skeleton'));
  assert.ok(topology.includes('paginationInfo'));
});

test('VaultClient keeps secrets write-only via refs, masks **** and handles step-up/cap', () => {
  assert.ok(vault.includes('listCredentials('));
  assert.ok(vault.includes('createCredential('));
  assert.ok(vault.includes('revokeCredential('));
  assert.ok(vault.includes('listLoot('));
  assert.ok(vault.includes('createLoot('));
  assert.ok(vault.includes('updateLoot('));
  assert.ok(vault.includes('useRef<HTMLInputElement>'));
  assert.ok(vault.includes('ref={credentialSecretRef}'));
  assert.ok(vault.includes('ref={lootSecretRef}'));
  assert.ok(vault.includes('ref={lootEditSecretRef}'));
  assert.ok(vault.includes('type="password"'));
  assert.ok(vault.includes("value = ''"), 'secret inputs are cleared after save/update');
  assert.ok(vault.includes('secret_masked'));
  assert.ok(vault.includes("'****'"), 'masked fallback is ****');
  assert.ok(!/type (CredentialForm|LootForm|LootEditForm) = \{[^}]*secret: string/s.test(vault),
    'secret values are not part of component form state types');
  assert.ok(!vault.includes('localStorage'));
  assert.ok(!vault.includes('console.log'));
  assert.ok(vault.includes("err.code === 'step_up_required'"));
  assert.ok(vault.includes("err.code === 'cap_reached'"));
  assert.ok(vault.includes('approvalId'));
  assert.ok(vault.includes('approvalHash'));
  assert.ok(vault.includes('requiredClasses'));
  assert.ok(vault.includes('data-testid="step-up-required"'));
  assert.ok(vault.includes('data-testid="cap-reached"'));
  assert.ok(vault.includes("pathname: '/approvals'"), 'links to approvals page');
  assert.ok(vault.includes("secret: ''"), 'loot update can clear stored secret');
  assert.ok(vault.includes('clearSecret'));
  assert.ok(vault.includes('value = expected') || vault.includes('credentialSecretRef.current.value = \'\''));
  assert.ok(vault.includes('validationSecretKindRequired'));
  assert.ok(vault.includes('lootNotFound'));
});

test('FindingsClient loads run findings, applies query filters and shows evidence', () => {
  assert.ok(findings.includes('listRunFindings('));
  assert.ok(findings.includes('listRunsByEngagement('));
  assert.ok(findings.includes('listFindingEvidence('));
  assert.ok(findings.includes('queryParam(\'severity\')'));
  assert.ok(findings.includes('queryParam(\'status\')'));
  assert.ok(findings.includes('queryParam(\'verification_policy\')'));
  assert.ok(findings.includes('queryParam(\'run_id\')'));
  assert.ok(findings.includes('updateQuery({severity'));
  assert.ok(findings.includes('data-testid="findings-list"'));
  assert.ok(findings.includes('data-testid="finding-card"'));
  assert.ok(findings.includes('data-testid="finding-evidence-count"'));
  assert.ok(findings.includes('data-testid="finding-evidence-button"'));
  assert.ok(findings.includes('data-testid="finding-detail"'));
  assert.ok(findings.includes('evidenceCounts'));
  assert.ok(findings.includes('EmptyState'));
  assert.ok(findings.includes('ErrorState'));
  assert.ok(findings.includes('verification_policy'));
  assert.ok(findings.includes('isSafeUrl'));
  assert.ok(!findings.includes('dangerouslySetInnerHTML'));
});

test('PolicyClient edits campaign policy fields and embeds approvals tab', () => {
  assert.ok(policy.includes('getCampaignPolicy('));
  assert.ok(policy.includes('updateCampaignPolicy('));
  assert.ok(policy.includes('campaign_rules'));
  assert.ok(policy.includes('step_up_classes'));
  assert.ok(policy.includes('allowed_capabilities'));
  assert.ok(policy.includes('NET_RAW'));
  assert.ok(policy.includes('NET_ADMIN'));
  assert.ok(policy.includes('data-testid="policy-campaign-rules"'));
  assert.ok(policy.includes('data-testid="policy-caps"'));
  assert.ok(policy.includes('data-testid="policy-step-up-classes"'));
  assert.ok(policy.includes('data-testid="policy-save"'));
  assert.ok(policy.includes('data-testid="policy-error"'));
  assert.ok(policy.includes('validationJson'));
  assert.ok(policy.includes('validationArray'));
  assert.ok(policy.includes('validationObject'));
  assert.ok(policy.includes('validationStepUpClasses'));
  assert.ok(policy.includes('<ApprovalsClient embedded engagementId={selectedEngagementId} />'));
  assert.ok(policy.includes("queryParam('tab')"));
  assert.ok(policy.includes("updateQuery({tab: tab === 'approvals' ? 'approvals' : null})"));
  assert.ok(!policy.includes('dangerouslySetInnerHTML'));
});

test('ApprovalsClient/ApprovalList render Task 14 approval fields and approve/deny refresh', () => {
  for (const field of [
    'approval_kind',
    'approval_id',
    'approval_hash',
    'required_classes',
    'session_id',
    'session_action_id',
    'consumed_at',
    'consumed_ref',
  ]) {
    assert.ok(approvals.includes(field), `ApprovalsClient references ${field}`);
  }
  for (const field of [
    'approval_kind',
    'approval_id',
    'approval_hash',
    'required_classes',
    'consumed_at',
    'consumed_ref',
  ]) {
    assert.ok(approvalList.includes(field), `ApprovalList references ${field}`);
  }
  assert.ok(approvals.includes('approveApproval('));
  assert.ok(approvals.includes('denyApproval('));
  assert.ok(approvals.includes('void load(false)'));
  assert.ok(approvals.includes('data-testid="approval-approve"'));
  assert.ok(approvals.includes('data-testid="approval-deny"'));
  assert.ok(approvals.includes('data-testid="approval-detail-id"'));
  assert.ok(approvals.includes('data-testid="approval-detail-kind"'));
  assert.ok(approvals.includes('data-testid="approval-detail-required-classes"'));
  assert.ok(approvals.includes('data-testid="approval-detail-consumed-at"'));
  assert.ok(approvals.includes('data-testid="approval-detail-consumed-ref"'));
  assert.ok(approvals.includes("queryParam('engagement_id')"));
  assert.ok(approvals.includes("listApprovals('pending', listOptions)"));
  assert.ok(approvals.includes('embedded'));
  assert.ok(approvals.includes('onDecided'));
  assert.ok(approvals.includes('updateQueryParam(\'id\''));
});

test('EN and VI V2 message namespaces have exact parity and independent translations', () => {
  for (const namespace of ['Topology', 'Vault', 'Findings', 'Policy']) {
    assert.ok(en[namespace], `en.${namespace} exists`);
    assert.ok(vi[namespace], `vi.${namespace} exists`);
    assert.deepEqual(
      flatten(vi[namespace]).sort(),
      flatten(en[namespace]).sort(),
      `${namespace} key parity`,
    );
  }
  for (const key of ['title', 'subtitle', 'loading', 'tokenRequired', 'retry', 'refresh']) {
    for (const namespace of ['Topology', 'Vault', 'Findings', 'Policy']) {
      assert.equal(typeof en[namespace][key], 'string', `en.${namespace}.${key}`);
      assert.equal(typeof vi[namespace][key], 'string', `vi.${namespace}.${key}`);
      assert.ok(en[namespace][key].trim().length > 0, `en.${namespace}.${key} non-empty`);
      assert.ok(vi[namespace][key].trim().length > 0, `vi.${namespace}.${key} non-empty`);
      assert.notEqual(
        en[namespace][key],
        vi[namespace][key],
        `${namespace}.${key} independently translated`,
      );
    }
  }
  assert.ok(en.Vault.securityNotice.includes('****'));
  assert.ok(vi.Vault.securityNotice.includes('****'));
  for (const key of [
    'approvalKind',
    'requiredClasses',
    'approvalId',
    'approvalHash',
    'consumedAt',
    'consumedRef',
    'kindSessionAction',
  ]) {
    assert.ok(en.Approvals[key] && vi.Approvals[key], `Approvals.${key} present`);
    assert.notEqual(en.Approvals[key], vi.Approvals[key], `Approvals.${key} translated`);
  }
});

test('Playwright spec and config cover EN/VI pages, masks, approve/deny and console errors', () => {
  assert.ok(spec.includes("from '@playwright/test'"));
  for (const route of [
    '/en/topology',
    '/en/vault',
    '/en/findings',
    '/en/policy',
    '/vi/topology',
    '/vi/vault',
    '/vi/findings',
    '/vi/policy',
  ]) {
    assert.ok(spec.includes(route), `spec navigates ${route}`);
  }
  assert.ok(spec.includes('page.route('));
  assert.ok(spec.includes('/api/v1/engagements/eng-1/credentials'));
  assert.ok(spec.includes('/api/v1/loot'));
  assert.ok(spec.includes('/api/v1/runs/run-1/findings'));
  assert.ok(spec.includes('/api/v1/approvals'));
  assert.ok(spec.includes('step_up_required'));
  assert.ok(spec.includes('cap_reached'));
  assert.ok(spec.includes('****'));
  assert.ok(spec.includes('SuperSecret!456'));
  assert.ok(spec.includes('not.toContainText'));
  assert.ok(spec.includes('approve') && spec.includes('deny'));
  assert.ok(spec.includes('(approve|deny)'));
  assert.ok(spec.includes("action === 'approve'"));
  assert.ok(spec.includes('pageerror'));
  assert.ok(spec.includes("msg.type() !== 'error'"));
  assert.ok(spec.includes('expect(errors).toEqual([])'));
  assert.ok(spec.includes('SKIP:'), 'truthful skip when static export missing');
  assert.ok(spec.includes('RT_V2_SCREENSHOT_DIR'));
  assert.ok(playwrightConfig.includes("from '@playwright/test'"));
  assert.ok(playwrightConfig.includes('testMatch:'));
  assert.ok(playwrightConfig.includes('e2e/**/*.spec.ts'));
  assert.ok(playwrightConfig.includes('tests/browser/**/*.spec.mjs'));
});
