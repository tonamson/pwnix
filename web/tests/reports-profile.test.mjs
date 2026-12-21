import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  REPORT_LANGUAGES,
  REPORT_PROFILES,
  buildPOCPackagePayload,
  buildPOCReplayApprovalPayload,
  buildPOCReplayRequestPayload,
  buildReportExportApprovalPayload,
  buildReportProfilePayload,
  buildReportProfileQuery,
  buildSupervisorReportLink,
  isValidReportLanguage,
  isValidReportProfile,
  parseReplayArgsInput,
  reportLanguageIndependent,
  reportPreviewSummary,
} from '../lib/reportProfile.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');

test('apiPaths encodes U4 report and PoC routes and query params', () => {
  assert.equal(apiPaths.reportsCreate(), '/api/v1/reports');
  assert.equal(apiPaths.reportProfile('rr/1'), '/api/v1/reports/rr%2F1');
  assert.equal(
    apiPaths.reportProfileExport('rr/1', {
      format: 'zip',
      lang: 'vi',
      include_evidence: true,
      redact_pii: 'true',
    }),
    '/api/v1/reports/rr%2F1/export?format=zip&lang=vi&include_evidence=true&redact_pii=true',
  );
  assert.equal(apiPaths.pocPackage('poc/1'), '/api/v1/pocs/poc%2F1/package');
  assert.equal(apiPaths.pocReplays('poc/1'), '/api/v1/pocs/poc%2F1/replays');
  assert.equal(
    apiPaths.pocRuns({poc_id: 'poc 1', finding_id: 'f/1', limit: 5}),
    '/api/v1/poc-runs?finding_id=f%2F1&poc_id=poc+1&limit=5',
  );
  assert.equal(apiPaths.pocs({finding_id: 'f/1'}), '/api/v1/pocs?finding_id=f%2F1');
  assert.equal(
    apiPaths.reportsList({
      source: 'profile',
      engagement_id: 'eng/1',
      run_id: 'run 1',
      profile: 'apt_attack',
      language: 'vi',
      limit: 20,
      offset: 0,
    }),
    '/api/v1/reports?engagement_id=eng%2F1&limit=20&offset=0&source=profile&run_id=run+1&profile=apt_attack&language=vi',
  );
  // Legacy list shape remains unchanged.
  assert.equal(
    apiPaths.reportsList({engagement_id: 'e/1', limit: 20, offset: 40}),
    '/api/v1/reports?engagement_id=e%2F1&limit=20&offset=40',
  );
});

test('profile and language payload builders validate and stay independent', () => {
  assert.deepEqual(REPORT_PROFILES, [
    'bug_bounty',
    'client_redteam',
    'apt_attack',
    'technical_writeup',
  ]);
  assert.deepEqual(REPORT_LANGUAGES, ['en', 'vi']);
  assert.equal(isValidReportProfile('bug_bounty'), true);
  assert.equal(isValidReportProfile('pdf'), false);
  assert.equal(isValidReportLanguage('vi'), true);
  assert.equal(isValidReportLanguage('fr'), false);
  assert.deepEqual(
    buildReportProfilePayload({
      engagement_id: 'e1',
      profile: 'client_redteam',
      language: 'vi',
      require_narrative: false,
    }),
    {
      engagement_id: 'e1',
      profile: 'client_redteam',
      language: 'vi',
      require_narrative: false,
    },
  );
  assert.deepEqual(
    buildReportProfilePayload({engagement_id: 'e1', run_id: '', profile: 'bogus', language: 'fr'}),
    {
      engagement_id: 'e1',
      profile: 'bug_bounty',
      language: 'en',
      require_narrative: false,
    },
  );
  assert.equal(reportLanguageIndependent('vi', 'en'), 'en');
  assert.equal(reportLanguageIndependent('en', 'vi'), 'vi');
  assert.deepEqual(
    buildReportProfileQuery({
      engagement_id: 'e/1',
      run_id: 'r 1',
      report_run_id: 'rr-1',
      profile: 'apt_attack',
      language: 'vi',
    }),
    '/reports?engagement_id=e%2F1&run_id=r+1&report_run_id=rr-1&profile=apt_attack&language=vi',
  );
});

test('approval and replay payload builders require approval hash and canonical kinds', () => {
  assert.deepEqual(
    buildReportExportApprovalPayload({
      report_run_id: 'rr-1',
      format: 'zip',
      language: 'en',
      include_evidence: true,
      redact_pii: true,
    }),
    {
      approval_kind: 'report_export',
      report_run_id: 'rr-1',
      format: 'zip',
      language: 'en',
      include_evidence: true,
      redact_pii: true,
    },
  );
  assert.deepEqual(
    buildPOCReplayApprovalPayload({
      poc_id: 'poc-1',
      finding_id: 'f-1',
      mode: 'in_scope_target',
      interpreter: 'curl',
      target_ref: 'https://example.test/x',
      timeout_s: 30,
    }),
    {
      approval_kind: 'poc_replay',
      poc_id: 'poc-1',
      finding_id: 'f-1',
      mode: 'in_scope_target',
      interpreter: 'curl',
      args: [],
      target_ref: 'https://example.test/x',
      timeout_s: 30,
    },
  );
  assert.throws(
    () => buildPOCReplayRequestPayload({mode: 'lab_replica', interpreter: 'python3'}),
    /approval_required/,
  );
  assert.throws(
    () =>
      buildPOCReplayRequestPayload({
        mode: 'lab_replica',
        interpreter: 'python3',
        approval_id: 'a1',
        approval_hash: '',
      }),
    /approval_required/,
  );
  assert.deepEqual(
    buildPOCReplayRequestPayload({
      mode: 'lab_replica',
      interpreter: 'python3',
      args: ['--check'],
      approval_id: 'a1',
      approval_hash: 'h1',
    }),
    {
      mode: 'lab_replica',
      interpreter: 'python3',
      args: ['--check'],
      approval_id: 'a1',
      approval_hash: 'h1',
    },
  );
  assert.deepEqual(buildPOCPackagePayload({redact_pii: true}), {redact_pii: true});
  assert.deepEqual(buildPOCPackagePayload({}), {redact_pii: true});
  assert.deepEqual(parseReplayArgsInput(''), []);
  assert.deepEqual(parseReplayArgsInput('--a --b'), ['--a', '--b']);
  assert.deepEqual(parseReplayArgsInput('["--a","--b"]'), ['--a', '--b']);
  assert.equal(parseReplayArgsInput('[bad'), null);
});

test('Supervisor report card link builder uses static reports query params', () => {
  assert.equal(
    buildSupervisorReportLink('eng/1', 'rr 1'),
    '/reports?engagement_id=eng%2F1&report_run_id=rr+1',
  );
  assert.equal(buildSupervisorReportLink('eng-1', ''), '/reports?engagement_id=eng-1');
});

test('preview summary bounds blocks/headings and exposes counts', () => {
  const summary = reportPreviewSummary({
    verified_findings: 2,
    unverified_findings: 1,
    headings: ['Title', 3, 'Impact'],
    blocks: [{kind: 'paragraph', text: 'hello'}],
    summary: 'done',
    narrative_status: 'deterministic_only',
    input_hash: 'abc',
  });
  assert.equal(summary.verified_findings, 2);
  assert.equal(summary.unverified_findings, 1);
  assert.deepEqual(summary.headings, ['Title', 'Impact']);
  assert.equal(summary.blocks.length, 1);
  assert.equal(summary.narrative_status, 'deterministic_only');
  assert.deepEqual(reportPreviewSummary(null).headings, []);
});

test('U4 components avoid raw HTML injection and dynamic report routes', () => {
  const files = [
    '../components/ReportProfilePanel.tsx',
    '../components/POCPackagePanel.tsx',
    '../components/ReportsClient.tsx',
    '../components/SupervisorChat.tsx',
  ];
  for (const file of files) {
    const source = read(file);
    assert.equal(source.includes('dangerouslySetInnerHTML'), false, `${file} must not use dangerouslySetInnerHTML`);
    assert.equal(source.includes('innerHTML'), false, `${file} must not assign innerHTML`);
  }
  assert.equal(existsSync(new URL('../app/[locale]/reports/[id]', import.meta.url)), false);
  assert.equal(existsSync(new URL('../app/[locale]/reports/[reportId]', import.meta.url)), false);
  const profile = read('../components/ReportProfilePanel.tsx');
  assert.ok(profile.includes('SafeMarkdown'), 'profile preview uses SafeMarkdown');
  assert.ok(profile.includes("'X-RT-Approval-Id'") || read('../lib/api.ts').includes("'X-RT-Approval-Id'"));
  assert.ok(profile.includes('report-profile-panel'));
  const poc = read('../components/POCPackagePanel.tsx');
  assert.ok(poc.includes('poc-package-panel'));
  assert.ok(poc.includes('requestReplayApproval'));
  const supervisor = read('../components/SupervisorChat.tsx');
  assert.ok(supervisor.includes('report_run_id'));
  assert.ok(supervisor.includes("t('openReport')"));
});

test('EN/VI U4 message keys have parity and translated copy', () => {
  const en = JSON.parse(read('../messages/en.json'));
  const vi = JSON.parse(read('../messages/vi.json'));
  const flatten = (obj, prefix = '') =>
    Object.entries(obj).flatMap(([key, value]) => {
      const full = prefix ? `${prefix}.${key}` : key;
      return value && typeof value === 'object' && !Array.isArray(value)
        ? flatten(value, full)
        : [full];
    });
  for (const section of ['profile', 'poc']) {
    assert.deepEqual(
      flatten(vi.Reports[section]).sort(),
      flatten(en.Reports[section]).sort(),
      `Reports.${section} key parity`,
    );
    for (const key of ['title', 'subtitle', 'openApprovals']) {
      assert.ok(en.Reports[section][key]);
      assert.notEqual(
        vi.Reports[section][key],
        en.Reports[section][key],
        `Reports.${section}.${key} translated`,
      );
    }
  }
  assert.ok(en.Supervisor.openReport && vi.Supervisor.openReport);
  assert.notEqual(en.Supervisor.openReport, vi.Supervisor.openReport);
  for (const key of ['approvalPending', 'exportSuccess']) {
    const placeholders = (value) => [...value.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
    assert.deepEqual(
      placeholders(vi.Reports.profile[key]),
      placeholders(en.Reports.profile[key]),
      `Reports.profile.${key} placeholder parity`,
    );
  }
});
