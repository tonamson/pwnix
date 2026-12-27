import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync, readdirSync, statSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const WEB_ROOT = fileURLToPath(new URL('..', import.meta.url));
const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (/\.(tsx|ts|mjs)$/.test(entry)) out.push(full);
  }
  return out;
}

function productionFiles() {
  return [
    ...walk(join(WEB_ROOT, 'components')),
    ...walk(join(WEB_ROOT, 'app')),
  ];
}

test('regression: settings never invent numeric defaults the server did not return', () => {
  const rate = read('../components/RateLimitsClient.tsx');
  assert.doesNotMatch(rate, /\?\?\s*(100|200|60|10|2)\b/);
  assert.ok(rate.includes('serverInputValue(') && rate.includes('serverDisplayValue('));
  const cloud = read('../components/CloudLabClient.tsx');
  const cloudForm = cloud.slice(cloud.indexOf('function settingsToForm('), cloud.indexOf('const EMPTY', cloud.indexOf('function settingsToForm(')));
  assert.doesNotMatch(cloudForm, /\?\?\s*\d+/);
  assert.ok(cloudForm.includes('serverInputValue('));
  const cve = read('../components/CveResearchClient.tsx');
  const curatorForm = cve.slice(cve.indexOf('function curatorSettingsToForm('), cve.indexOf('type ProviderFormValues'));
  assert.doesNotMatch(curatorForm, /\?\?\s*\d+/);
  const intelForm = cve.slice(cve.indexOf('function settingsToForm('), cve.indexOf('function ProviderModal'));
  assert.doesNotMatch(intelForm, /\?\?\s*\d+/);
  assert.ok(curatorForm.includes('serverInputValue(') && intelForm.includes('serverInputValue('));
  // Dead Stats overview keys are removed once duplicate cards were removed.
  assert.ok(!('overviewTitle' in en.Stats));
  assert.ok(!('roleBreakdownTitle' in en.Stats));
  assert.ok(!('overviewTitle' in vi.Stats));
});

test('regression: production components avoid fake hrefs, placeholder copy, raw HTML and blanket masks', () => {
  assert.ok(productionFiles().length > 40);
  for (const file of productionFiles()) {
    const src = readFileSync(file, 'utf8');
    const rel = file.slice(WEB_ROOT.length);
    assert.ok(!/href="#"/.test(src), `${rel} has href="#"`);
    assert.ok(!/dangerouslySetInnerHTML/.test(src), `${rel} uses dangerouslySetInnerHTML`);
    assert.ok(!/\b(?:alwaysMask|redactAll|maskAllSecrets)\b/.test(src), `${rel} uses a blanket mask helper`);
    assert.ok(!/TODO|FIXME|coming soon|placeholder data|mock data/i.test(src), `${rel} contains placeholder copy`);
    assert.ok(!/<h4[\s>]/.test(src), `${rel} skips heading level with h4`);
  }
});

test('regression: disabled primary controls carry a reason or explicit state gate', () => {
  const runView = read('../components/RunView.tsx');
  for (const key of ['pauseUnavailable', 'resumeUnavailable', 'stopUnavailable']) {
    assert.ok(runView.includes(`t('${key}')`), `RunView disabled reason ${key}`);
  }
  assert.ok(runView.includes('title={!canPause'));
  assert.ok(runView.includes('title={!canResume'));
  assert.ok(runView.includes('title={!canStop'));
  const reports = read('../components/ReportProfilePanel.tsx');
  assert.ok(reports.includes('title={pendingApproval ? t(\'profile.approvalPending\''));
  const retention = read('../components/RetentionClient.tsx');
  assert.ok(retention.includes("disabled={confirmText.trim() !== 'PURGE'}"));
  assert.ok(retention.includes('confirmInputLabel'));
  const notifications = read('../components/NotificationsClient.tsx');
  assert.ok(notifications.includes('tokenHintCreate') && notifications.includes('tokenHintEdit'));
});

test('regression: duplicate decisions/status surfaces link to one canonical surface', () => {
  const runView = read('../components/RunView.tsx');
  assert.ok(runView.includes('<ApprovalList') && runView.includes('readOnly'));
  assert.ok(runView.includes('data-testid="run-approvals-link"'));
  assert.ok(!runView.includes('approveApproval(') && !runView.includes('denyApproval('));
  const curator = read('../components/CuratorClient.tsx');
  assert.ok(curator.includes('data-testid="curator-settings-readonly"'));
  assert.ok(curator.includes('data-testid="curator-settings-link"'));
  const stats = read('../components/StatsClient.tsx');
  assert.ok(stats.includes('stats-totals-row') && !stats.includes('getStatsOverview('));
  const logs = read('../components/LogsClient.tsx');
  assert.ok(logs.includes('logs-verify-failed') && !logs.includes('verify: {ok: verifyOk === true}'));
});

test('regression: evidence masking is scoped and never blanket; target reveal stays explicit', () => {
  const evidence = read('../components/EvidenceValue.tsx');
  assert.ok(evidence.includes('displayPolicy(') && evidence.includes('maskEvidence('));
  assert.ok(evidence.includes('policy.maskedByDefault'));
  assert.ok(evidence.includes('evidence-restricted-'));
  const panel = read('../components/EvidencePanel.tsx');
  assert.ok(panel.includes('evidenceCanReveal(row)'));
  assert.ok(panel.includes('disabled={!canReveal || busy}'));
  assert.ok(!panel.includes('getEvidenceRaw(row.id)'));
  const vault = read('../components/VaultClient.tsx');
  assert.ok(vault.includes('SecretField') && vault.includes('EvidenceValue'));
  assert.ok(!vault.includes('alwaysMask'));
});

test('regression: route graph stays static-export safe with no dynamic id segment besides locale', () => {
  const appDir = join(WEB_ROOT, 'app');
  const dynamic = [];
  function visit(dir) {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      if (!statSync(full).isDirectory()) continue;
      if (entry.startsWith('[') && entry !== '[locale]') dynamic.push(full);
      visit(full);
    }
  }
  visit(appDir);
  assert.deepEqual(dynamic, [], 'no dynamic [id] routes');
  const nextConfig = read('../next.config.ts');
  assert.ok(nextConfig.includes("output: 'export'"));
});

test('regression: EN and VI message catalogs stay in key parity after dead-key cleanup', () => {
  const flatten = (obj, prefix = '') => Object.entries(obj).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value) ? flatten(value, path) : [path];
  });
  assert.deepEqual(flatten(en).sort(), flatten(vi).sort());
  assert.ok(!('overviewTitle' in en.Stats) && !('roleBreakdownTitle' in en.Stats));
  assert.ok(!('testTor' in en.Anonymity) && !('testTor' in vi.Anonymity));
  assert.ok(!('checkTor' in en.Partner) && !('checkTor' in vi.Partner));
  for (const key of [
    'probeProvider', 'probingProvider', 'providerProbed', 'providerProbeError',
    'probeCapability', 'probingCapability', 'capabilityProbed', 'capabilityProbeError',
    'verifyToolProfile', 'verifyingToolProfile', 'toolProfileVerified', 'toolProfileVerifyError',
  ]) {
    assert.ok(!(key in en.Platforms) && !(key in vi.Platforms), `Platforms.${key} pruned`);
  }
  for (const key of ['createTitle', 'artifactId', 'enqueue', 'enqueueing', 'enqueued', 'enqueueError', 'queuedJob']) {
    assert.ok(!(key in en.PlatformREA) && !(key in vi.PlatformREA), `PlatformREA.${key} pruned`);
  }
  for (const key of ['mitmStart', 'mitmStarting', 'mitmStarted', 'mitmStartError', 'mitmStop', 'mitmStopping', 'mitmStopped', 'mitmStopError']) {
    assert.ok(!(key in en.PlatformLabs) && !(key in vi.PlatformLabs), `PlatformLabs.${key} pruned`);
  }
});

test('regression: evidence class comes from artifact metadata and proof stays visible in Simple', () => {
  const evidence = read('../components/EvidenceValue.tsx');
  assert.ok(evidence.includes('getArtifact(artifactId)'));
  assert.ok(evidence.includes('meta.secret_class'));
  assert.ok(evidence.includes('metaResolved'), 'reveal and auto-reveal wait for class resolution');
  assert.ok(evidence.includes('if (!metaResolved)'));
  assert.ok(!evidence.includes('secretClass="target_evidence"'));
  for (const file of ['VaultClient.tsx', 'FindingsClient.tsx', 'ReportsClient.tsx']) {
    const src = read(`../components/${file}`);
    assert.ok(!src.includes('secretClass="target_evidence"'), `${file} does not hardcode target_evidence`);
  }
  const findings = read('../components/FindingsClient.tsx');
  const artifactHeader = findings.indexOf("{t('evidenceArtifact')}");
  assert.ok(artifactHeader > 0);
  assert.ok(!findings.slice(Math.max(0, artifactHeader - 240), artifactHeader).includes("mode === 'advanced'"), 'findings artifact evidence column is not advanced-gated');
  assert.ok(findings.includes('<EvidenceValue'));
  const reports = read('../components/ReportsClient.tsx');
  const snapshotsTitle = reports.indexOf("{t('snapshotsTitle')}");
  assert.ok(snapshotsTitle > 0);
  assert.ok(!reports.slice(Math.max(0, snapshotsTitle - 400), snapshotsTitle).includes("mode === 'advanced'"), 'snapshot/proof card is not advanced-gated');
  assert.ok(reports.includes('<EvidenceValue'));
});

test('regression: default views route enums, dates and numbers through shared helpers', () => {
  const anonymity = read('../components/AnonymityClient.tsx');
  assert.ok(anonymity.includes('oastModeText(settings.oast_mode)'));
  assert.ok(!/[^=]\{settings\.oast_mode\}/.test(anonymity), 'raw oast_mode is never interpolated as text');
  assert.ok(anonymity.includes('formatNumber('));

  const partner = read('../components/PartnerClient.tsx');
  for (const helper of [
    'targetKindText(', 'egressModeText(', 'telemetryText(', 'operationKindText(',
    'operationStatusText(', 'proofStatusText(', 'custodyText(', 'formatDateTimeLocal(',
    'formatNumber(', 'humanizeEnum(', 'statusLabelKey(',
  ]) {
    assert.ok(partner.includes(helper), `PartnerClient uses ${helper}`);
  }
  for (const raw of [
    '{target.kind}', '{target.fingerprint_kind}', '{op.kind}', '{op.status}',
    '{proof.status}', '{scorecard.status}', '{row.custody_status}', '{row.retention_until}',
    '{report.created_at}', '{report.size',
  ]) {
    assert.ok(!partner.includes(raw), `PartnerClient does not interpolate raw ${raw}`);
  }
  assert.ok(!/\{[a-zA-Z_$][\w$]*\.status\}/.test(partner), 'PartnerClient has no raw status interpolation');

  const m10 = read('../components/M10AssignedTargetsPanel.tsx');
  for (const raw of ['{row.status}', '{device.status}', '{app.status}']) {
    assert.ok(!m10.includes(raw), `M10AssignedTargetsPanel does not interpolate raw ${raw}`);
  }
  for (const marker of ['statusText(row.status)', 'statusText(device.status)', 'statusText(app.status)', 'statusLabelKey(', 'statusTone(', 'humanizeEnum(']) {
    assert.ok(m10.includes(marker), `M10AssignedTargetsPanel uses ${marker}`);
  }
});

test('regression: phantom menu entries and unwired controls stay removed', () => {
  const sidebar = read('../components/Sidebar.tsx');
  for (const href of ['/autonomous-apt', '/implants']) {
    assert.ok(!sidebar.includes(`href: '${href}'`), `phantom nav href ${href} removed`);
    const page = join(WEB_ROOT, 'app', '[locale]', href.slice(1), 'page.tsx');
    assert.equal(existsSync(page), false, `phantom page ${href} removed`);
  }
  assert.ok(!existsSync(join(WEB_ROOT, 'components', 'AutonomousAPTClient.tsx')));
  assert.ok(!existsSync(join(WEB_ROOT, 'components', 'ImplantClient.tsx')));
  assert.ok(!en.Nav.autonomousAPT && !vi.Nav.autonomousAPT && !en.Nav.implants && !vi.Nav.implants);
  assert.ok(!en.AutonomousAPT && !vi.AutonomousAPT && !en.Implants && !vi.Implants);

  const platforms = read('../components/PlatformSettingsClient.tsx');
  for (const dead of ['probeREAProvider(', 'probeCapability(', 'verifyToolProfile(', 'probeProvider(', 'verifyProfile(', 'probeOneCapability(']) {
    assert.ok(!platforms.includes(dead), `PlatformSettingsClient has no unwired probe control ${dead}`);
  }
  assert.ok(platforms.includes("t('readOnlyNote')"));

  const m10 = read('../components/M10AssignedTargetsPanel.tsx');
  assert.ok(!m10.includes('k8sBootstrap'), 'M10 has no unwired kubeconfig bootstrap control');
  assert.ok(!m10.includes('target_mode:'), 'M10 omits unknown target_mode request field');
  assert.ok(m10.includes('useToken'), 'M10 waits for operator token bootstrap');

  const anonymity = read('../components/AnonymityClient.tsx');
  const partner = read('../components/PartnerClient.tsx');
  assert.ok(!anonymity.includes('testAnonymityTor'));
  assert.ok(!partner.includes('testAnonymityTor'));
  assert.ok(partner.includes('listEngagements'), 'Partner loads engagements from the real list wrapper');
  assert.ok(anonymity.includes('useToken') && partner.includes('useToken'));
  assert.ok(!partner.includes('apiFetch<Engagement[]>'));

  const mitm = read('../components/MITMPanel.tsx');
  assert.ok(!mitm.includes('createMITMSession') && !mitm.includes('stopMITMSession'));
  assert.ok(mitm.includes("t('mitmUnavailable')"));

  const rea = read('../components/REAAnalysisPanel.tsx');
  assert.ok(!rea.includes('createREAAnalysis'), 'REA panel has no dead enqueue control');
  assert.ok(rea.includes("t('enqueueUnavailable')"));

  const coverage = read('../components/AttackCoverageClient.tsx');
  assert.ok(coverage.includes('useToken'));
  assert.ok(/\{platform \? \([\s\S]{0,400}platform-navigator-export/.test(coverage), 'platform export is gated on loaded data');
});
