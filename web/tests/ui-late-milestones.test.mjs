import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const exists = (rel) => existsSync(new URL(rel, import.meta.url));
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('Attack Coverage exposes a matrix legend, distinct mapped semantics, skip reasons and API Navigator exports', () => {
  const client = read('../components/AttackCoverageClient.tsx');
  for (const marker of [
    'data-testid="coverage-status-legend"',
    'data-testid="coverage-techniques-table"',
    'data-testid="platform-coverage-table"',
    'data-testid="platform-techniques-table"',
    'data-testid="coverage-skip-reasons"',
    'data-testid="platform-navigator-export"',
    'data-testid="coverage-reports-table"',
    'downloadAttackCoveragePlatformNavigator',
    'downloadAttackCoverageReportNavigator',
    'normalizeTechnique',
    "t('legendMappedNote')",
    "t('skipReasonsTitle')",
    'statusMapped',
  ]) {
    assert.ok(client.includes(marker), `AttackCoverageClient includes ${marker}`);
  }
  assert.ok(!client.includes('attackCoveragePlatformNavigator({matrix})}'), 'no raw auth-less anchor export');
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.match(en.AttackCoverage.legendMappedNote, /never increment executable or covered counts/i);
  assert.notEqual(en.AttackCoverage.legendMappedNote, vi.AttackCoverage.legendMappedNote);
  const api = read('../lib/api.ts');
  assert.ok(api.includes('downloadAttackCoveragePlatformNavigator'));
  assert.ok(api.includes('downloadAttackCoverageReportNavigator'));
  assert.equal(apiPaths.attackCoveragePlatformNavigator({matrix: 'mobile'}), '/api/v1/attack-coverage/platform/navigator?matrix=mobile');
});

test('Partner surfaces evidence, captures, custody, flags, reports and bounded anonymity claims', () => {
  const client = read('../components/PartnerClient.tsx');
  for (const marker of [
    'EvidencePanel',
    'data-testid="partner-evidence"',
    'data-testid="partner-collections"',
    'data-testid="partner-flags"',
    'data-testid="partner-reports"',
    'data-testid="partner-anonymity-limits"',
    'partnerCollections',
    'partnerReports',
    'partnerOperationFlags',
    'partner-flag-raw-',
    'custodyNotReturned',
    'SecretField',
    'type="password"',
  ]) {
    assert.ok(client.includes(marker), `PartnerClient includes ${marker}`);
  }
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.match(en.Partner.anonymityLimits, /does not make activity invisible/i);
  assert.notEqual(en.Partner.anonymityLimits, vi.Partner.anonymityLimits);
  for (const key of ['evidenceTitle', 'collectionsTitle', 'flagsTitle', 'reportsTitle', 'custodyNotReturned']) {
    assert.ok(en.Partner[key] && vi.Partner[key], `Partner.${key} parity`);
    assert.notEqual(en.Partner[key], vi.Partner[key], `Partner.${key} translated`);
  }
  assert.equal(apiPaths.partnerCollections('e 1'), '/api/v1/engagements/e%201/partner/collections');
  assert.equal(apiPaths.partnerReports('e1'), '/api/v1/engagements/e1/partner/reports');
  assert.equal(apiPaths.partnerOperationFlags('op/1'), '/api/v1/partner/operations/op%2F1/flags');
});

test('every landed late-milestone route has a page entry and its component evidence/approval contracts', () => {
  const routes = [
    ['attack-coverage', 'AttackCoverageClient', ['attackCoveragePlatform', 'coverage-status-legend']],
    ['partner', 'PartnerClient', ['EvidencePanel', 'settingsTitle']],
    ['sessions', 'SessionsClient', ['data-testid="sessions-page"', 'approvalId', 'stopConfirm']],
    ['cloud', 'CloudClient', ['data-testid="cloud-page"', 'confirmRevokeCredential', 'resourcesTitle']],
    ['research', 'ResearchClient', ['SourcePanel', 'PatchesPanel', 'FindingsPanel', 'ExperimentPanel', 'FuzzPanel', 'OASTPanel', 'MetricsPanel']],
    ['system', 'SystemMetricsClient', ['data-testid="system-metrics"', 'sectionSecurity', 'sectionStorage']],
    ['crypto', 'CryptoProofClient', ['data-testid="crypto-proof"', 'EvidencePanel', 'dryRun', 'approvalRequest']],
    ['impact', 'ImpactCampaignClient', ['data-testid="impact-page"', 'approval_id', 'approval_hash', 'impact-step-up']],
    ['autonomous-apt', 'AutonomousAPTClient', ['m12Campaigns', 'killSwitch']],
    ['implants', 'ImplantClient', ['m12Implants', 'm12ImplantSessions', 'm12Persistence']],
    ['playbooks', 'PlaybooksClient', ['PlaybooksClient']],
    ['policy', 'PolicyClient', ['Approvals']],
  ];
  for (const [route, component, markers] of routes) {
    const pagePath = `../app/[locale]/${route}/page.tsx`;
    assert.ok(exists(pagePath), `route page exists: ${route}`);
    const page = read(pagePath);
    assert.ok(page.includes(component), `${route} mounts ${component}`);
    assert.ok(page.includes('setRequestLocale(locale)'), `${route} localizes`);
    const componentPath = `../components/${component}.tsx`;
    if (exists(componentPath)) {
      const src = read(componentPath);
      for (const marker of markers) {
        assert.ok(src.includes(marker), `${component} includes ${marker}`);
      }
      assert.ok(!src.includes('dangerouslySetInnerHTML'), `${component} avoids raw HTML`);
      assert.ok(!/<h4[\s>]/.test(src), `${component} avoids skipped h4 headings`);
    }
  }
});

test('V4/V5 combo proof pages keep target evidence readable and gated execution honest', () => {
  const crypto = read('../components/CryptoProofClient.tsx');
  assert.ok(crypto.includes('EvidencePanel'));
  assert.ok(crypto.includes('capabilitySkipRows'));
  assert.ok(crypto.includes('approvalRequest'));
  assert.ok(crypto.includes('dryRun'));
  assert.ok(crypto.includes("t('verificationMode')"));
  const impact = read('../components/ImpactCampaignClient.tsx');
  assert.ok(impact.includes('gapReasonSkipped'));
  assert.ok(impact.includes('approval_id') && impact.includes('approval_hash'));
  assert.ok(impact.includes('evidence_refs'));
  assert.ok(impact.includes('pending_approval'));
  const appArtifact = read('../components/AppArtifactPanel.tsx');
  assert.ok(appArtifact.includes('AppArtifactPanel'));
  const system = read('../components/SystemMetricsClient.tsx');
  assert.ok(system.includes("t('approvalsTotal')"));
  assert.ok(system.includes('sectionCapture'));
  assert.ok(system.includes('sectionStorage'));
});
