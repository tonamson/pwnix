import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {
  confidenceBucket,
  cweUrl,
  cveUrl,
  attackUrl,
  trustLabelKey,
  compareFindings,
} from '../lib/findingsUi.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('confidenceBucket maps a raw score to a plain bucket', () => {
  assert.equal(confidenceBucket(0.95), 'high');
  assert.equal(confidenceBucket(0.8), 'high');
  assert.equal(confidenceBucket(0.6), 'medium');
  assert.equal(confidenceBucket(0.5), 'medium');
  assert.equal(confidenceBucket(0.2), 'low');
  assert.equal(confidenceBucket(0), null);
  assert.equal(confidenceBucket(undefined), null);
  assert.equal(confidenceBucket(Number.NaN), null);
});

test('reference URL builders produce safe https links or null', () => {
  assert.equal(cweUrl('CWE-89'), 'https://cwe.mitre.org/data/definitions/89.html');
  assert.equal(cweUrl('cwe-79'), 'https://cwe.mitre.org/data/definitions/79.html');
  assert.equal(cweUrl('nonsense'), null);

  assert.equal(cveUrl('CVE-2021-44228'), 'https://www.cve.org/CVERecord?id=CVE-2021-44228');
  assert.equal(cveUrl('cve-2021-44228'), 'https://www.cve.org/CVERecord?id=CVE-2021-44228');
  assert.equal(cveUrl('CVE-bad'), null);

  assert.equal(attackUrl('T1190'), 'https://attack.mitre.org/techniques/T1190/');
  assert.equal(attackUrl('T1190.001'), 'https://attack.mitre.org/techniques/T1190/001/');
  assert.equal(attackUrl('bad'), null);

  // Every produced URL is https and points at a canonical registry host.
  for (const url of [cweUrl('CWE-1'), cveUrl('CVE-2020-0001'), attackUrl('T1059.004')]) {
    assert.ok(url && url.startsWith('https://'), 'https only');
  }
});

test('trustLabelKey maps known trust levels only', () => {
  assert.equal(trustLabelKey('verified'), 'trustVerified');
  assert.equal(trustLabelKey('derived'), 'trustDerived');
  assert.equal(trustLabelKey('untrusted'), 'trustUntrusted');
  assert.equal(trustLabelKey('mystery'), null);
});

test('FindingsClient uses the plain-language and mode-aware building blocks', () => {
  const src = read('../components/FindingsClient.tsx');
  assert.ok(src.includes("from '@/lib/findingsUi.mjs'"), 'imports the ui helpers');
  assert.ok(src.includes('confidenceBucket'), 'shows confidence as a bucket');
  assert.ok(src.includes('useUiMode'), 'is aware of Simple/Advanced mode');
  // Severity is a set of quick chips, and the deep filters live under a
  // disclosure rather than three always-visible dropdowns.
  assert.ok(src.includes('findings-severity-chips'), 'has severity quick chips');
  assert.ok(/<details/.test(src), 'advanced filters live under a disclosure');
});

test('a failed runs list does not hide findings', () => {
  const src = read('../components/FindingsClient.tsx');
  assert.ok(!/if \(runsError\) \{\s*setLoadingFindings\(false\)/.test(src), 'fetch is not gated on runs');
  assert.ok(!/\) : findingsError \?/.test(src), 'list is not replaced by the runs error');
});

test('new Findings microcopy exists in both languages with no stiff dashes', () => {
  const keys = [
    'confidenceHigh', 'confidenceMedium', 'confidenceLow', 'confidenceLabel',
    'advancedFilters', 'technicalRefs',
    'trustVerified', 'trustDerived', 'trustUntrusted',
    'emptyHint',
  ];
  for (const key of keys) {
    assert.ok(en.Findings[key], `en Findings.${key} missing`);
    assert.ok(vi.Findings[key], `vi Findings.${key} missing`);
    assert.notEqual(en.Findings[key], vi.Findings[key], `Findings.${key} not translated`);
    assert.ok(!/[—–]/.test(en.Findings[key]), `en Findings.${key} has em/en dash`);
    assert.ok(!/[—–]/.test(vi.Findings[key]), `vi Findings.${key} has em/en dash`);
  }
});

test('compareFindings triages verified+runnable, then verified, then unverified, inactive last', () => {
  const f = (id, status, severity, extra = {}) => ({id, status, severity, active: true, runnable_poc: false, ...extra});
  const mixed = [
    f('unv-crit', 'unverified', 'critical'),
    f('fixed', 'verified', 'critical', {active: false, runnable_poc: true, lifecycle: 'fixed'}),
    f('ver-low', 'verified', 'low'),
    f('ver-crit', 'verified', 'critical'),
    f('run-med', 'verified', 'medium', {runnable_poc: true}),
    f('cand-high', 'candidate', 'high', {runnable_poc: true}),
    f('rejected', 'rejected', 'critical', {active: false, lifecycle: 'rejected'}),
    f('ver-high', 'verified', 'high'),
    f('ver-med', 'verified', 'medium'),
    f('run-low', 'verified', 'low', {runnable_poc: true}),
    f('absent', 'unverified', 'low', {active: false, lifecycle: 'absent'}),
  ];
  assert.deepEqual(mixed.sort(compareFindings).map((x) => x.id), [
    'run-med', 'run-low',
    'ver-crit', 'ver-high', 'ver-med', 'ver-low',
    'unv-crit', 'cand-high',
    'fixed', 'rejected', 'absent',
  ]);
});

test('lifecycle and retest microcopy exists in both languages with no stiff dashes', () => {
  for (const key of [
    'lifecycleFixed', 'lifecycleAbsent', 'technicalDetails', 'retest', 'retestRunning',
    'retestPending', 'retestDone', 'retestNoPoc', 'retestNotHttp', 'retestNoTarget',
  ]) {
    assert.ok(en.Findings[key] && vi.Findings[key], `Findings.${key} missing`);
    assert.ok(!/[—–]/.test(en.Findings[key] + vi.Findings[key]), `Findings.${key} has em/en dash`);
  }
});
