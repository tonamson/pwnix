import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('Stats is consolidated: one filter/chart/table with unit, totals and estimated flag, no duplicate overview cards', () => {
  const src = read('../components/StatsClient.tsx');
  assert.ok(src.includes('getStatsUsageBreakdown('));
  assert.ok(!src.includes('getStatsOverview('), 'duplicate overview fetch removed');
  assert.ok(!src.includes("t('overviewTitle')"));
  assert.ok(!src.includes("t('roleBreakdownTitle')"));
  assert.ok(src.includes('data-testid="stats-chart-unit"'));
  assert.ok(src.includes('data-testid="stats-estimated-badge"'));
  assert.ok(src.includes('data-testid="stats-totals-row"'));
  assert.ok(src.includes("t('chartUnit')"));
  assert.ok(src.includes("t('estimatedFlag')"));
  assert.ok(src.includes("t('totalsRowLabel')"));
  const forms = src.match(/<form\b/g) ?? [];
  assert.equal(forms.length, 1, 'one filter bar');
  for (const key of ['chartUnit', 'estimatedFlag', 'estimatedHint', 'totalsRowLabel']) {
    assert.ok(en.Stats[key] && vi.Stats[key], `Stats.${key} parity`);
    assert.notEqual(en.Stats[key], vi.Stats[key], `Stats.${key} translated`);
  }
});

test('Logs has audit/system tabs, exact chain verification states and JSONL export', () => {
  const src = read('../components/LogsClient.tsx');
  assert.ok(src.includes('data-testid="logs-verify-status"'));
  assert.ok(src.includes('data-testid="logs-verify-failed"'));
  assert.ok(src.includes("t('verifyFailed')"));
  assert.ok(src.includes("t('verifyFailedHint')"));
  assert.ok(src.includes('verify: verify ?? null'), 'unknown verify state preserved');
  assert.ok(src.includes('exportAuditLogs('));
  assert.ok(src.includes('auditExportQuery(applied)'));
  assert.ok(src.includes('triggerBlobDownload('));
  assert.ok(src.includes('TabsContent'));
  assert.ok(src.includes("t('tabAudit')") && src.includes("t('tabSystem')"));
  assert.ok(src.includes('getSystemLogs('));
  assert.ok(src.includes('eventKindText(ev.kind)'));
  assert.ok(src.includes('actorTypeText(ev.actor_type)'));
  const chat = en.Logs.verifyFailed;
  assert.match(chat, /changed|broken/i);
  assert.notEqual(chat, vi.Logs.verifyFailed);
});

test('Providers render a table, write-only masked keys, and honest test/probe results', () => {
  const src = read('../components/ProvidersClient.tsx');
  assert.ok(src.includes('<Table'));
  assert.ok(src.includes('data-testid="providers-table"'));
  assert.ok(src.includes('SecretField'));
  assert.ok(src.includes('provider.api_key_masked'));
  assert.ok(src.includes('type="password"'));
  assert.ok(!/value=\{provider\.api_key\b/.test(src), 'saved provider keys are never echoed into inputs');
  assert.ok(src.includes('data-testid="provider-probe-result"'));
  assert.ok(src.includes('data-testid="provider-probe-warnings"'));
  assert.ok(src.includes('probeProvider(provider.id)'));
  assert.ok(src.includes('testProvider(provider.id)'));
  assert.ok(src.includes("t('roleRoutingNote')"));
  assert.ok(!src.includes('model_routing'), 'provider profiles expose no unsupported role routing');
  for (const key of ['listTitle', 'roleRoutingNote', 'actions', 'name', 'protocol', 'status']) {
    assert.ok(en.Providers[key] && vi.Providers[key], `Providers.${key} parity`);
  }
  assert.match(en.Providers.roleRoutingNote, /campaign policy/i);
});

test('CVE Library detail shows provenance, license and read-only code with no execute control', () => {
  const src = read('../components/CveLibraryClient.tsx');
  assert.ok(src.includes('data-testid="cve-detail"'));
  assert.ok(src.includes("t('detailProvenanceTitle')"));
  assert.ok(src.includes("t('sourceLicense')"));
  assert.ok(src.includes("t('pocLicense')"));
  assert.ok(src.includes("t('pocReadonlyNote')"));
  assert.ok(src.includes("t('pocExecutedFalse')"));
  assert.ok(src.includes('<code>{view.code_text}</code>'));
  assert.ok(!/executePoc|runPoc|onClick=\{?[^}]*execut/i.test(src));
  assert.ok(!src.includes('dangerouslySetInnerHTML'));
  assert.ok(src.includes("t('detailSummaryTitle')"));
  assert.ok(src.includes("t('detailAffectedTitle')"));
});

test('Curator keeps a read-only settings summary linking to the single CVE Research editor', () => {
  const src = read('../components/CuratorClient.tsx');
  assert.ok(src.includes('data-testid="curator-settings-readonly"'));
  assert.ok(src.includes('data-testid="curator-settings-link"'));
  assert.ok(src.includes('href="/settings/cve-research"'));
  assert.ok(src.includes("t('readOnlySummary')"));
  assert.ok(src.includes("t('editSettings')"));
  const start = src.indexOf('data-testid="curator-settings-readonly"');
  const end = src.indexOf('data-testid="statsTitle"', start);
  assert.ok(start > 0);
  assert.ok(!/<Input|<Select|<form|updateCuratorSettings/.test(src.slice(start, end > start ? end : start + 4000)), 'settings summary is read-only');
  for (const key of ['readOnlySummary', 'settingsTitle', 'editSettings', 'settingsHint']) {
    assert.ok(en.Curator[key] && vi.Curator[key], `Curator.${key} parity`);
    assert.notEqual(en.Curator[key], vi.Curator[key], `Curator.${key} translated`);
  }
});

test('Knowledge page copy is translated with placeholder parity', () => {
  const placeholders = (value) => [...String(value).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
  for (const ns of ['Stats', 'Providers', 'Curator']) {
    for (const key of Object.keys(en[ns])) {
      assert.ok(typeof vi[ns][key] === 'string', `vi.${ns}.${key} missing`);
      if (typeof en[ns][key] === 'string') {
        assert.deepEqual(placeholders(vi[ns][key]), placeholders(en[ns][key]), `${ns}.${key} placeholders`);
      }
    }
  }
});
