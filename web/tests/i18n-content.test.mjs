import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {
  STATUS_DOMAINS,
  STATUS_DEFINITIONS,
  statusLabel,
} from '../lib/status.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flatten(value, path)
      : [[path, value]];
  });
}
const placeholders = (value) => [...String(value).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

test('i18n catalog: key parity, placeholder parity, no empty strings and VI copy keeps diacritics', () => {
  const enFlat = flatten(en);
  const viFlat = flatten(vi);
  assert.deepEqual(enFlat.map(([key]) => key).sort(), viFlat.map(([key]) => key).sort());
  const enMap = new Map(enFlat);
  const viMap = new Map(viFlat);
  let viAccented = 0;
  for (const [key, enValue] of enMap) {
    const viValue = viMap.get(key);
    assert.equal(typeof enValue, typeof viValue, `${key} type parity`);
    if (typeof enValue !== 'string') continue;
    assert.ok(enValue.trim() !== '', `${key} en non-empty`);
    assert.ok(String(viValue).trim() !== '', `${key} vi non-empty`);
    assert.deepEqual(placeholders(viValue), placeholders(enValue), `${key} placeholder parity`);
  }
  for (const key of ['Nav.campaigns', 'Nav.approvals', 'Nav.runs', 'Nav.findings', 'Nav.evidence', 'Settings.title', 'Runs.tabOverview', 'Findings.title']) {
    assert.ok(viMap.has(key), `${key} exists`);
    assert.match(String(viMap.get(key)), /[à-ỹ]/i, `${key} Vietnamese diacritics`);
    viAccented += 1;
  }
  assert.ok(viAccented >= 8);
});

test('every status value has EN and VI copy, never a raw enum', () => {
  const enT = (key) => {
    const value = key.split('.').reduce((obj, part) => obj?.[part], {Common: {status: en.Common.status}});
    return typeof value === 'string' ? value : '';
  };
  const viT = (key) => {
    const value = key.split('.').reduce((obj, part) => obj?.[part], {Common: {status: vi.Common.status}});
    return typeof value === 'string' ? value : '';
  };
  for (const domain of STATUS_DOMAINS) {
    for (const value of Object.keys(STATUS_DEFINITIONS[domain])) {
      const enLabel = statusLabel(domain, value, enT);
      const viLabel = statusLabel(domain, value, viT);
      assert.ok(enLabel.label && enLabel.label !== keyFor(domain, value), `en status ${domain}/${value}`);
      assert.ok(viLabel.label && viLabel.label !== keyFor(domain, value), `vi status ${domain}/${value}`);
      assert.ok(enLabel.label !== value && !enLabel.label.includes('_'), `${domain}/${value} not raw en enum`);
      assert.ok(viLabel.label !== value && !viLabel.label.includes('_'), `${domain}/${value} not raw vi enum`);
      assert.equal(enLabel.unknown, false);
    }
  }
  const unknown = statusLabel('run', 'unexpected_state', enT);
  assert.equal(unknown.unknown, true);
  assert.equal(unknown.label, en.Common.status.unknown);
  assert.match(unknown.auditWarning, /^unknown_status:run:unexpected_state$/);
});

function keyFor(domain, value) {
  return `status.${domain}.${value}`;
}

test('glossary terms exist in the guide and match EN/VI navigation vocabulary', () => {
  const glossary = read('../../docs/guides/ui-glossary.md');
  const terms = [
    ['Workflow', 'Workflow', 'Quy trình'],
    ['Engagement', 'Engagement', 'Dự án'],
    ['Run', 'Run', 'Lượt chạy'],
    ['Approval', 'Approval', 'Phê duyệt'],
    ['Finding', 'Finding', 'Phát hiện'],
    ['Evidence', 'Evidence', 'Bằng chứng'],
    ['Settings', 'Settings', 'Cài đặt'],
  ];
  for (const [concept, enTerm, viTerm] of terms) {
    assert.ok(glossary.includes(concept), `glossary includes ${concept}`);
    assert.ok(glossary.includes(enTerm) && glossary.includes(viTerm), `glossary pairs ${enTerm}/${viTerm}`);
  }
  // Campaign is merged into engagements: the workflow is reached from the
  // engagement's own tab, which carries the canonical Workflow / Quy trình term.
  assert.ok(en.Engagements.tabCampaign === 'Workflow' && vi.Engagements.tabCampaign === 'Quy trình');
  assert.ok(en.Nav.approvals === 'Approvals' && vi.Nav.approvals === 'Phê duyệt');
  assert.ok(en.Nav.runs === 'Runs' && vi.Nav.runs === 'Lượt chạy');
  assert.ok(en.Nav.findings === 'Findings' && vi.Nav.findings === 'Phát hiện');
  assert.ok(en.Nav.evidence === 'Evidence' && vi.Nav.evidence === 'Bằng chứng');
  assert.ok(en.Nav.settings === 'Settings' && vi.Nav.settings === 'Cài đặt');
  assert.match(glossary, /Never claim invisibility/i);
  assert.match(glossary, /never render raw API enum values/i);
});

test('i18n copy avoids empty fragments, unpaired braces and raw boolean/text enum leaks', () => {
  for (const [catalog, name] of [[en, 'en'], [vi, 'vi']]) {
    for (const [key, value] of flatten(catalog)) {
      if (typeof value !== 'string') continue;
      if (key.includes('.')) {
        assert.ok(!/^[\s,.:;]+$/.test(value), `${name}.${key} is not punctuation-only`);
        assert.equal((value.match(/\{/g) ?? []).length, (value.match(/\}/g) ?? []).length, `${name}.${key} balanced braces`);
      }
    }
  }
  assert.ok(!JSON.stringify(en).includes('[[missing'));
  assert.ok(!JSON.stringify(vi).includes('[[missing'));
});
