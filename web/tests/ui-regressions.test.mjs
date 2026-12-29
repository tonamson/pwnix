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
});

test('regression: duplicate decisions/status surfaces link to one canonical surface', () => {
  const runView = read('../components/RunView.tsx');
  assert.ok(runView.includes('<ApprovalList') && runView.includes('readOnly'));
  assert.ok(runView.includes('data-testid="run-approvals-link"'));
  assert.ok(!runView.includes('approveApproval(') && !runView.includes('denyApproval('));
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
  // Removed-feature namespaces (Stats, Anonymity, Partner, …) are fully deleted
  // from both catalogs; their absence is covered by the parity check above.
  for (const ns of ['Stats', 'Anonymity', 'Partner', 'Vault', 'Cloud', 'Logs']) {
    assert.ok(!(ns in en) && !(ns in vi), `dead namespace ${ns} removed`);
  }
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
  for (const file of ['FindingsClient.tsx', 'ReportsClient.tsx']) {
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

  const mitm = read('../components/MITMPanel.tsx');
  assert.ok(!mitm.includes('createMITMSession') && !mitm.includes('stopMITMSession'));
  assert.ok(mitm.includes("t('mitmUnavailable')"));

  const rea = read('../components/REAAnalysisPanel.tsx');
  assert.ok(!rea.includes('createREAAnalysis'), 'REA panel has no dead enqueue control');
  assert.ok(rea.includes("t('enqueueUnavailable')"));
});
