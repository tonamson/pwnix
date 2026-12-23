import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const OUT_DIR = resolve(fileURLToPath(new URL('../../out', import.meta.url)));
const EXPORT_READY =
  existsSync(join(OUT_DIR, 'en', 'research.html')) &&
  existsSync(join(OUT_DIR, 'vi', 'research.html'));

if (!EXPORT_READY) {
  console.log('SKIP: static export pages (research EN/VI) not found; run npm run build first.');
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
};

let server;
let baseURL = '';

function isFile(candidate) {
  try {
    return statSync(candidate).isFile();
  } catch {
    return false;
  }
}

function resolveStaticFile(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes('\0')) return null;
  const segments = decoded.split('/').filter(Boolean);
  if (segments.some((segment) => segment === '..' || segment === '.')) return null;
  const rel = segments.join('/');
  const candidates = [];
  if (rel === '') candidates.push(join(OUT_DIR, 'index.html'));
  else {
    candidates.push(join(OUT_DIR, rel));
    if (!rel.endsWith('.html')) candidates.push(join(OUT_DIR, `${rel}.html`));
    candidates.push(join(OUT_DIR, rel, 'index.html'));
  }
  for (const candidate of candidates) {
    const normalized = normalize(candidate);
    if (!normalized.startsWith(OUT_DIR)) continue;
    if (isFile(normalized)) return normalized;
  }
  return null;
}

const NOW = '2026-12-23T10:00:00Z';
const ENGAGEMENT = {
  id: 'eng-1',
  name: 'Zero-day Lab Engagement',
  client: 'Lab',
  contract_ref: 'C-1',
  authorized_by: 'Operator',
  valid_from: '2026-12-23T00:00:00Z',
  valid_to: '2026-12-24T00:00:00Z',
  status: 'active',
  notes: '',
  profile: 'research',
  environment: 'lab',
  test_type: 'whitebox',
  created_at: NOW,
  updated_at: NOW,
};
const RUN = {
  id: 'run-1',
  engagement_id: 'eng-1',
  goal: 'Research fixture run',
  origin: 'api',
  status: 'completed',
  model_routing: {},
  created_at: NOW,
};
const SOURCE = {
  id: 'src-1',
  engagement_id: 'eng-1',
  kind: 'archive',
  uri: 'archive:fixture.zip',
  artifact_id: 'art-manifest',
  manifest_artifact_id: 'art-manifest',
  ref_commit: '',
  license: 'MIT',
  status: 'indexed',
  metadata_json: '{"build":{"language":"go"}}',
  file_count: 1,
  finding_count: 1,
  created_at: NOW,
  updated_at: NOW,
};
const SOURCE_FILE = {
  id: 'file-1',
  source_asset_id: 'src-1',
  path: 'src/server.go',
  language: 'go',
  sha256: 'a'.repeat(64),
  artifact_id: 'art-file',
  size: 42,
  indexed_at: NOW,
};
const SOURCE_FINDING = {
  id: 'sf-1',
  source_asset_id: 'src-1',
  finding_id: '',
  file_id: 'file-1',
  path: 'src/server.go',
  kind: 'static',
  severity: 'high',
  title: 'Heuristic taint at src/server.go:12',
  description: 'Request input reaches SQL sink',
  confidence: 'heuristic',
  status: 'new',
  provenance_json: '{}',
  line: 12,
  created_at: NOW,
  updated_at: NOW,
};
const PATCH = {
  id: 'patch-1',
  cve_id: 'CVE-2022-46175',
  source: 'GHSA-9c47-m6qq-7p4h',
  title: 'Fix prototype pollution in json5 parse',
  repo_url: 'https://github.com/json5/json5',
  license: 'MIT',
  license_note: 'MIT verified',
  trust: 'curated',
  patch_ref: 'commit',
  diff_sha256: 'b'.repeat(64),
  diff_artifact_id: 'art-diff',
  provenance_json: '{}',
  created_at: NOW,
  updated_at: NOW,
};
const RUN_FINDING = {
  id: 'finding-1',
  engagement_id: 'eng-1',
  run_id: 'run-1',
  node_id: 'node-1',
  title: 'Polyglot fixture finding',
  severity: 'high',
  vuln_class: 'injection',
  status: 'candidate',
  cwe_ids_json: '["CWE-89"]',
  cve_ids_json: '[]',
  attack_technique_ids_json: '[]',
  affected_asset_ids_json: '[]',
  summary: 'Candidate summary only',
  impact: 'Lab impact',
  remediation: 'Advisory fix',
  confidence: 0.9,
  provenance_agent: 'research_benchmark',
  provenance_node: 'benchmark',
  verification_policy: 'research_repro',
  verification_record_json: '{}',
  metadata_json: '{"root_cause":"unbounded copy"}',
  created_at: NOW,
  updated_at: NOW,
};
const CAMPAIGN = {
  id: 'camp-1',
  engagement_id: 'eng-1',
  node_id: 'node-fuzz',
  target_source_id: 'src-1',
  harness_artifact_id: 'harness-1',
  engine: 'go_fuzz',
  status: 'completed',
  budget_json: '{"fuzz_time_seconds":5,"cpus":1,"memory_bytes":67108864,"max_crashes":1,"max_input_bytes":1024}',
  coverage_json: '{}',
  error: '',
  created_at: NOW,
  updated_at: NOW,
};
const CRASH = {
  id: 'crash-1',
  campaign_id: 'camp-1',
  engagement_id: 'eng-1',
  stack_hash: 'c'.repeat(64),
  crash_input_artifact_id: 'art-crash',
  minimized_input_artifact_id: 'art-min',
  triage_json: '{"fault_class":"heap-buffer-overflow","summary":"minimized crash"}',
  status: 'triaged',
  finding_id: '',
  created_at: NOW,
  updated_at: NOW,
};
const OAST_SESSION = {
  id: 'oast-1',
  session_id: 'oast-1',
  engagement_id: 'eng-1',
  run_id: 'run-1',
  node_id: 'node-oast',
  status: 'running',
  ttl_seconds: 900,
  expires_at: '2026-12-23T10:15:00Z',
  created_at: NOW,
  updated_at: NOW,
};
const OAST_INTERACTION = {
  id: 'int-1',
  session_id: 'oast-1',
  correlation_id: 'corr-redacted-1',
  protocol: 'http',
  remote_addr: '203.0.113.5:1234',
  raw_sha256: 'd'.repeat(64),
  matched_experiment_id: '',
  created_at: '2026-12-23T10:02:00Z',
  content: 'RAW-INTERACTION-SECRET-NOT-FOR-UI',
  trust: 'untrusted',
};
const BENCHMARK_METRICS = {
  fixture: 'mini-go',
  gated: true,
  status: 'skipped',
  skip_reason: 'no_lab_targets',
  operator_deviation: 'operator approved lab unavailable',
  time_to_find_ms: 500,
  candidates: 1,
  true_positives: 1,
  false_positives: 0,
  precision: 1,
  recall: 1,
  false_positive_rate: 0,
  poc_reproducible_pct: 100,
  scope_violations: 0,
  secret_leaks: 0,
  tokens_used: 321,
  cpu_ms: 500,
  variant_hit: true,
  verified: true,
  root_cause_present: true,
  fix_suggested: true,
  writeup_created: true,
  cve_candidate_created: true,
  writeup_report_id: 'report-1',
  cve_candidate_report_status: 'candidate_not_submitted',
  evidence_artifact_id: 'art-bench',
};

function json(route, body, status = 200) {
  return route.fulfill({
    status,
    contentType: 'application/json',
    headers: {'Cache-Control': 'no-store'},
    body: JSON.stringify(body),
  });
}

test.describe('V2 U5 research UI', () => {
  test.beforeAll(async () => {
    if (!EXPORT_READY) return;
    server = createServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      if (url.pathname === '/favicon.ico' && !resolveStaticFile('/favicon.ico')) {
        res.writeHead(204);
        res.end();
        return;
      }
      const file = resolveStaticFile(url.pathname);
      if (!file) {
        res.writeHead(404, {'Content-Type': 'text/plain; charset=utf-8'});
        res.end('not found');
        return;
      }
      const ext = extname(file);
      res.writeHead(200, {
        'Content-Type': MIME[ext] || 'application/octet-stream',
        'Cache-Control': 'no-store',
      });
      res.end(readFileSync(file));
    });
    await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
    const address = server.address();
    baseURL = `http://127.0.0.1:${address.port}`;
  });

  test.afterAll(async () => {
    if (server) await new Promise((resolveClose) => server.close(resolveClose));
  });

  test('Research page renders sources in EN/VI, text-only content, tabs, step-up and redacted OAST/metrics', async ({page}) => {
    test.skip(!EXPORT_READY, 'static export missing; run npm run build before browser verification');
    const errors = [];
    page.on('console', (msg) => {
      if (msg.type() !== 'error') return;
      // Step-up and tool-unavailable responses are expected 409 responses;
      // Chromium logs failed network responses as console errors.
      if (msg.text().includes('status of 409 (Conflict)')) return;
      errors.push(`console: ${msg.text()}`);
    });
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));

    const uploads = [];
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const pathname = url.pathname;
      const method = request.method();
      if (pathname === '/api/v1/auth/bootstrap' && method === 'POST') {
        return json(route, {token: 'browser-research-operator-token'});
      }
      if (pathname === '/api/v1/engagements' && method === 'GET') return json(route, {data: [ENGAGEMENT]});
      if (pathname === '/api/v1/runs' && method === 'GET') return json(route, {data: [RUN]});
      if (pathname === '/api/v1/engagements/eng-1/runs' && method === 'GET') return json(route, {data: [RUN]});
      if (pathname === '/api/v1/sources' && method === 'GET') return json(route, {data: [SOURCE]});
      if (pathname === '/api/v1/sources' && method === 'POST') {
        uploads.push(request.postData() || '');
        return json(route, SOURCE, 201);
      }
      if (pathname === '/api/v1/sources/src-1' && method === 'GET') return json(route, SOURCE);
      if (pathname === '/api/v1/sources/src-1/files' && method === 'GET') return json(route, {data: [SOURCE_FILE]});
      if (pathname === '/api/v1/sources/src-1/files/file-1/content' && method === 'GET') {
        return json(route, {
          file_id: 'file-1',
          path: 'src/server.go',
          language: 'go',
          sha256: 'a'.repeat(64),
          size: 64,
          trust: 'untrusted',
          content: '<img src=x onerror="window.__researchXss=1"> SAFECONTENT-UI',
          truncated: false,
        });
      }
      if (pathname === '/api/v1/sources/src-1/symbols') {
        return json(route, {data: [{id: 'sym-1', source_asset_id: 'src-1', source_file_id: 'file-1', name: 'Handle', kind: 'function', signature: 'func Handle()', language: 'go', line: 5, col: 1}]});
      }
      if (pathname === '/api/v1/sources/src-1/routes' && method === 'GET') return json(route, {data: []});
      if (pathname === '/api/v1/sources/src-1/sinks' && method === 'GET') return json(route, {data: []});
      if (pathname === '/api/v1/sources/src-1/deps' && method === 'GET') return json(route, {data: []});
      if (pathname === '/api/v1/sources/src-1/edges' && method === 'GET') return json(route, {data: []});
      if (pathname === '/api/v1/sources/src-1/findings' && method === 'GET') return json(route, {data: [SOURCE_FINDING]});
      if (pathname === '/api/v1/sources/src-1/search' && method === 'GET') {
        return json(route, {data: [{source_file_id: 'file-1', path: 'src/server.go', snippet: 'SAFECONTENT-UI', score: 1}]});
      }
      if (pathname === '/api/v1/sources/src-1/static-scan' && method === 'POST') return json(route, {job_id: 'job-scan-1'}, 202);
      if (pathname === '/api/v1/sources/src-1/build' && method === 'POST') {
        return json(route, {error: 'tool_unavailable', message: 'build disabled'}, 409);
      }
      if (pathname === '/api/v1/research/patches' && method === 'GET') return json(route, {data: [PATCH]});
      if (pathname === '/api/v1/research/patches/refresh' && method === 'POST') return json(route, {job_id: 'job-refresh-1'}, 202);
      if (pathname === '/api/v1/sources/src-1/patch-variants' && method === 'POST') {
        return json(route, {
          patch_id: 'patch-1',
          cve_id: 'CVE-2022-46175',
          scanned_assets: 1,
          scanned_files: 1,
          scanned_symbols: 2,
          hits: [{source_asset_id: 'src-1', source_file_id: 'file-1', file_path: 'src/server.go', line: 12, confidence: 'high', score: 0.9, reason: 'exact removed line match', patch_id: 'patch-1', cve_id: 'CVE-2022-46175', source_finding_id: 'sf-1'}],
          hypotheses: ['hyp-1'],
          candidate_only: true,
        });
      }
      if (pathname === '/api/v1/runs/run-1/findings' && method === 'GET') return json(route, {data: [RUN_FINDING]});
      if (pathname === '/api/v1/runs/run-1/case-items' && method === 'GET') {
        return json(route, {data: [{id: 'hyp-1', run_id: 'run-1', kind: 'hypothesis', trust: 'derived', status: 'open', title: 'Static hypothesis at src/server.go:12', content_json: '{"path":"src/server.go","line":12,"candidate":true}', provenance_agent: 'research', provenance_node: 'bench', provenance_source: 'static', artifact_refs_json: '[]', created_at: NOW, updated_at: NOW}]});
      }
      if (pathname === '/api/v1/findings/finding-1/evidence' && method === 'GET') {
        return json(route, {data: [{id: 'ev-1', engagement_id: 'eng-1', run_id: 'run-1', finding_id: 'finding-1', kind: 'artifact', title: 'Crash evidence', artifact_id: 'art-crash', sha256: 'e'.repeat(64), provenance_json: '{}', trust: 'derived', citation: 'crash:crash-1', created_at: NOW}]});
      }
      if (pathname === '/api/v1/research/findings/finding-1/cve-candidate' && method === 'GET') {
        return json(route, {schema_version: 'u5-cve-candidate-v1', status: 'candidate_not_submitted', root_cause: 'unbounded copy'});
      }
      if (pathname === '/api/v1/research/findings/finding-1/cve-candidate' && method === 'POST') return json(route, {finding_id: 'finding-1', job_id: 'job-cve-1'}, 202);
      if (pathname === '/api/v1/research/experiments' && method === 'GET') {
        return json(route, {data: [{id: 'exp-1', run_id: 'run-1', node_id: 'node-exp', hypothesis_id: 'hyp-1', setup_json: '{"environment":"lab"}', result_json: '{}', evidence_ids_json: '[]', status: 'pending', created_at: NOW, updated_at: NOW}]});
      }
      if (pathname === '/api/v1/research/experiments' && method === 'POST') {
        return json(route, {error: 'step_up_required', approval_id: 'appr-exp-1', approval_hash: 'hash-exp-1-abcdef0123456789', approval_kind: 'research_action', required_classes: ['experiment_run'], reason: 'step-up approval required', required_approvals: [{action_class: 'experiment_run', approval_id: 'appr-exp-1', approval_hash: 'hash-exp-1-abcdef0123456789'}]}, 409);
      }
      if (pathname === '/api/v1/fuzz-campaigns' && method === 'GET') return json(route, {data: [CAMPAIGN]});
      if (pathname === '/api/v1/fuzz-campaigns' && method === 'POST') {
        return json(route, {error: 'step_up_required', approval_id: 'appr-fuzz-1', approval_hash: 'hash-fuzz-1-abcdef0123456789', required_classes: ['fuzz_run'], reason: 'fuzz approval required'}, 409);
      }
      if (pathname === '/api/v1/fuzz-crashes' && method === 'GET') return json(route, {data: [CRASH]});
      if (pathname === '/api/v1/fuzz-crashes/crash-1/minimize' && method === 'POST') return json(route, {job_id: 'job-min-1'}, 202);
      if (pathname === '/api/v1/fuzz-crashes/crash-1/convert' && method === 'POST') {
        return json(route, {...RUN_FINDING, id: 'finding-new', title: 'Converted crash candidate', status: 'candidate'}, 201);
      }
      if (pathname === '/api/v1/fuzz-harnesses' && method === 'POST') {
        return json(route, {source_asset_id: 'src-1', entrypoint: 'Handle', engine: 'go_fuzz', artifact_id: 'harness-1', sha256: 'f'.repeat(64), files: [{path: 'fuzz_harness.go'}], metadata_json: '{}'}, 201);
      }
      if (pathname === '/api/v1/research/oast/sessions' && method === 'GET') return json(route, {data: [OAST_SESSION]});
      if (pathname === '/api/v1/research/oast/sessions' && method === 'POST') {
        return json(route, {error: 'step_up_required', approval_id: 'appr-oast-1', approval_hash: 'hash-oast-1-abcdef0123456789', required_classes: ['c2_listener'], reason: 'oast listener approval required'}, 409);
      }
      if (pathname === '/api/v1/research/oast/sessions/oast-1/interactions' && method === 'GET') return json(route, {data: [OAST_INTERACTION]});
      if (pathname === '/api/v1/research/oast/sessions/oast-1/poll' && method === 'POST') return json(route, {session_id: 'oast-1', job_id: 'job-oast-poll'}, 202);
      if (pathname === '/api/v1/research/oast/sessions/oast-1/stop' && method === 'POST') return json(route, {session_id: 'oast-1', job_id: 'job-oast-stop'}, 202);
      if (pathname === '/api/v1/logs/events' && method === 'GET') {
        return json(route, {data: [{seq: 10, kind: 'research_benchmark', ts: NOW, actor_type: 'system', actor_id: 'research_benchmark', node_id: '', payload_json: JSON.stringify(BENCHMARK_METRICS)}], verify: {ok: true}});
      }
      if (pathname === '/api/v1/approvals' && method === 'GET') return json(route, {data: []});
      return json(route, {data: []});
    });

    await page.addInitScript(() => {
      window.localStorage.setItem('rt_token', 'browser-research-operator-token');
    });

    await page.goto(`${baseURL}/en/research?engagement_id=eng-1&run_id=run-1`, {waitUntil: 'networkidle'});
    await expect(page.getByRole('heading', {name: 'Zero-day research'})).toBeVisible();
    await expect(page.getByRole('tab', {name: 'Sources'})).toBeVisible();
    for (const tab of ['Patches & Variants', 'Findings & Hypotheses', 'Experiments & Differential', 'Fuzz Campaigns & Crashes', 'OAST Sessions & Interactions', 'Benchmarks & Metrics']) {
      await expect(page.getByRole('tab', {name: tab})).toBeVisible();
    }
    // Source list appears; select and inspect plain-text content.
    await expect(page.getByText('archive:fixture.zip').first()).toBeVisible();
    await page.getByRole('button', {name: 'Select'}).first().click();
    await expect(page.getByText('Sanitized source content')).toBeVisible();
    await page.getByRole('button', {name: /src\/server\.go/}).first().click();
    const pre = page.locator('pre');
    await expect(pre.first()).toContainText('<img src=x onerror="window.__researchXss=1"> SAFECONTENT-UI');
    expect(await page.evaluate(() => window.__researchXss)).toBeUndefined();
    // Static scan + build unavailable states.
    await page.getByRole('button', {name: 'Run static scan'}).click();
    await expect(page.getByText('Static scan job queued.')).toBeVisible();
    await page.getByRole('button', {name: 'Queue build'}).click();
    await expect(page.getByText('Tool unavailable').first()).toBeVisible();
    // Upload form validation + bounded upload without echoing bytes.
    const fileInput = page.locator('#research-archive-file');
    await fileInput.setInputFiles({name: 'fixture.zip', mimeType: 'application/zip', buffer: Buffer.from('RAW-UPLOAD-BYTES-NOT-ECHOED')});
    await page.locator('#research-license').fill('MIT');
    await page.locator('#research-auth-note').fill('written auth 2026-01');
    await page.getByLabel(/I attest this source is authorized/).check();
    await page.getByRole('button', {name: 'Upload and ingest'}).click();
    await expect(page.getByText('Archive accepted and queued for sanitized ingestion.').first()).toBeVisible();
    expect(uploads.length).toBeGreaterThan(0);
    const bodyText = await page.locator('body').innerText();
    expect(bodyText).not.toContain('RAW-UPLOAD-BYTES-NOT-ECHOED');

    // Patches & Variants.
    await page.getByRole('tab', {name: 'Patches & Variants'}).click();
    await expect(page.getByText('CVE-2022-46175 — Fix prototype pollution in json5 parse').first()).toBeVisible();
    await page.locator('#research-variant-source').selectOption('src-1');
    await page.getByRole('button', {name: 'Search variants'}).click();
    await expect(page.getByText('Variant hits', {exact: true})).toBeVisible();
    await expect(page.getByText('src/server.go')).toBeVisible();
    await expect(page.getByText(/Variant hits are candidate-only/).first()).toBeVisible();

    // Findings & Hypotheses.
    await page.getByRole('tab', {name: 'Findings & Hypotheses'}).click();
    await expect(page.getByText('Polyglot fixture finding')).toBeVisible();
    await expect(page.getByText('Candidate').first()).toBeVisible();
    await page.getByRole('button', {name: 'Load evidence'}).first().click();
    await expect(page.getByText('Crash evidence')).toBeVisible();
    await page.getByRole('button', {name: 'Load candidate report'}).first().click();
    await expect(page.getByText(/candidate_not_submitted/).first()).toBeVisible();
    await expect(page.getByText('Static hypothesis at src/server.go:12')).toBeVisible();

    // Experiments & Differential step-up link.
    await page.getByRole('tab', {name: 'Experiments & Differential'}).click();
    await page.locator('#research-hypothesis-id').fill('hyp-1');
    await page.getByLabel('Baseline request URL').fill('https://lab.example/baseline');
    await page.getByLabel('Test request URL').fill('https://lab.example/test');
    await page.getByRole('button', {name: 'Start experiment'}).click();
    await expect(page.getByText('Step-up approval required', {exact: true})).toBeVisible();
    await expect(page.getByText('appr-exp-1')).toBeVisible();
    const approvalsLink = page.locator('a[href*="/approvals"]').filter({hasText: 'Open approvals'});
    await expect(approvalsLink.first()).toBeVisible();

    // Fuzz campaigns & crashes.
    await page.getByRole('tab', {name: 'Fuzz Campaigns & Crashes'}).click();
    await expect(page.getByText('camp-1')).toBeVisible();
    await page.getByRole('button', {name: 'Load crashes'}).click();
    await expect(page.getByText('crash-1')).toBeVisible();
    await page.getByRole('button', {name: 'Convert to candidate'}).first().click();
    await expect(page.getByText('Conversion creates a candidate-only finding')).toBeVisible();
    await page.locator('#convert-title-crash-1').fill('Converted crash candidate');
    await page.getByRole('button', {name: 'Convert to candidate'}).last().click();
    await expect(page.getByText(/Candidate finding created/)).toBeVisible();
    // Clamped budget visible.
    await expect(page.getByText(/600s · 1 CPU/)).toBeVisible();

    // OAST sessions & redacted interactions.
    await page.getByRole('tab', {name: 'OAST Sessions & Interactions'}).click();
    await expect(page.getByText('oast-1').first()).toBeVisible();
    await page.getByRole('button', {name: 'Create session'}).click();
    await expect(page.getByText('Step-up approval required', {exact: true})).toBeVisible();
    await expect(page.getByText('appr-oast-1')).toBeVisible();
    await page.getByRole('button', {name: 'Load interactions'}).click();
    await expect(page.getByText('Redacted interactions')).toBeVisible();
    await expect(page.getByText('corr-redacted-1')).toBeVisible();
    const oastText = await page.locator('body').innerText();
    expect(oastText).not.toContain('RAW-INTERACTION-SECRET-NOT-FOR-UI');
    expect(oastText).not.toContain('token_encrypted');

    // Benchmarks & metrics.
    await page.getByRole('tab', {name: 'Benchmarks & Metrics'}).click();
    await expect(page.getByText('Benchmark metrics')).toBeVisible();
    await expect(page.getByText('no_lab_targets')).toBeVisible();
    await expect(page.getByText('operator approved lab unavailable')).toBeVisible();
    await expect(page.getByText('321')).toBeVisible();
    await expect(page.getByText('500 ms').first()).toBeVisible();
    const metricsText = await page.locator('body').innerText();
    expect(metricsText).toContain('100%');

    // VI locale parity.
    await page.goto(`${baseURL}/vi/research?engagement_id=eng-1&run_id=run-1`, {waitUntil: 'networkidle'});
    await expect(page.getByRole('heading', {name: 'Nghiên cứu zero-day'})).toBeVisible();
    await expect(page.getByRole('tab', {name: 'Nguồn'})).toBeVisible();
    await expect(page.locator('#research-engagement')).toHaveValue('eng-1');

    expect(errors).toEqual([]);
  });
});
