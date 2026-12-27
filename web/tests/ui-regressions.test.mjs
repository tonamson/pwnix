import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, readdirSync, statSync} from 'node:fs';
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
});
