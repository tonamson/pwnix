import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([k, v]) => {
    const key = prefix ? `${prefix}.${k}` : k;
    return v && typeof v === 'object' && !Array.isArray(v) ? flatten(v, key) : [key];
  });
}

test('en and vi messages have identical keys', () => {
  const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
  const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));
  assert.deepEqual(flatten(vi).sort(), flatten(en).sort());
});


test('all message values are non-empty and keep matching placeholders', () => {
  const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
  const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));

  function flattenValues(obj, prefix = '') {
    return Object.entries(obj).flatMap(([k, v]) => {
      const key = prefix ? `${prefix}.${k}` : k;
      return v && typeof v === 'object' && !Array.isArray(v)
        ? flattenValues(v, key)
        : [[key, v]];
    });
  }

  const placeholders = (value) => [...value.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

  for (const [key, value] of flattenValues(en)) {
    assert.equal(typeof value, 'string', `${key} should be a string`);
    assert.ok(value.trim().length > 0, `${key} should not be empty`);
  }
  for (const [key, value] of flattenValues(vi)) {
    assert.equal(typeof value, 'string', `${key} should be a string`);
    assert.ok(value.trim().length > 0, `${key} should not be empty`);
  }
  const viMap = new Map(flattenValues(vi));
  for (const [key, value] of flattenValues(en)) {
    assert.deepEqual(
      placeholders(viMap.get(key) ?? ''),
      placeholders(value),
      `placeholders for ${key} should match`,
    );
  }
});

test('CveLibrary distiller copy has EN/VI parity and independent translations', () => {
  const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
  const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));
  assert.ok(en.CveLibrary.distiller, 'en.CveLibrary.distiller exists');
  assert.ok(vi.CveLibrary.distiller, 'vi.CveLibrary.distiller exists');
  assert.deepEqual(
    flatten(vi.CveLibrary.distiller).sort(),
    flatten(en.CveLibrary.distiller).sort(),
    'CveLibrary.distiller key parity',
  );
  for (const key of ['docTitle', 'ideasTitle', 'compileKnowledge', 'readOnlyNotice', 'riskLow']) {
    assert.notEqual(
      vi.CveLibrary.distiller[key],
      en.CveLibrary.distiller[key],
      `CveLibrary.distiller.${key} has independent VI copy`,
    );
  }
});


test('V2 V1 namespaces are present in both locales with independent copy', () => {
  const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
  const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));
  for (const namespace of ['Topology', 'Vault', 'Findings', 'Policy']) {
    assert.ok(en[namespace] && typeof en[namespace] === 'object', `en.${namespace} exists`);
    assert.ok(vi[namespace] && typeof vi[namespace] === 'object', `vi.${namespace} exists`);
    assert.deepEqual(
      flatten(vi[namespace]).sort(),
      flatten(en[namespace]).sort(),
      `${namespace} key parity`,
    );
    for (const key of ['title', 'subtitle', 'loading', 'retry']) {
      assert.notEqual(
        en[namespace][key],
        vi[namespace][key],
        `${namespace}.${key} has independent VI copy`,
      );
    }
  }
  for (const key of ['topology', 'vault', 'findings', 'policy']) {
    assert.ok(en.Nav[key] && vi.Nav[key], `Nav.${key} exists`);
    assert.notEqual(en.Nav[key], vi.Nav[key], `Nav.${key} translated`);
  }
  for (const key of ['approvalKind', 'requiredClasses', 'approvalId', 'approvalHash', 'consumedAt', 'consumedRef']) {
    assert.ok(en.Approvals[key] && vi.Approvals[key], `Approvals.${key} exists`);
    assert.notEqual(en.Approvals[key], vi.Approvals[key], `Approvals.${key} translated`);
  }
});

test('auto-verify settings and verification provenance copy have EN/VI parity', () => {
  const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
  const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));
  assert.ok(en.CveResearch.autoVerify, 'en.CveResearch.autoVerify exists');
  assert.ok(vi.CveResearch.autoVerify, 'vi.CveResearch.autoVerify exists');
  assert.deepEqual(
    flatten(vi.CveResearch.autoVerify).sort(),
    flatten(en.CveResearch.autoVerify).sort(),
    'CveResearch.autoVerify key parity',
  );
  for (const key of [
    'title',
    'enabled',
    'sameAsResearch',
    'save',
    'runNow',
    'statusVerifiedAI',
    'statusVerifiedOperator',
    'advancedSummary',
  ]) {
    assert.ok(en.CveResearch.autoVerify[key], `en CveResearch.autoVerify.${key} exists`);
    assert.ok(vi.CveResearch.autoVerify[key], `vi CveResearch.autoVerify.${key} exists`);
    assert.notEqual(
      vi.CveResearch.autoVerify[key],
      en.CveResearch.autoVerify[key],
      `CveResearch.autoVerify.${key} has independent VI copy`,
    );
  }
  for (const key of ['trustVerifiedAI', 'trustVerifiedOperator', 'aiCheckLine', 'verificationProvenance']) {
    assert.ok(en.CveLibrary.distiller[key], `en CveLibrary.distiller.${key} exists`);
    assert.ok(vi.CveLibrary.distiller[key], `vi CveLibrary.distiller.${key} exists`);
    assert.notEqual(
      vi.CveLibrary.distiller[key],
      en.CveLibrary.distiller[key],
      `CveLibrary.distiller.${key} has independent VI copy`,
    );
  }
});

test('U8 notifications and chains namespaces have EN/VI parity and independent copy', () => {
  const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
  const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));
  for (const namespace of ['Notifications', 'Chains']) {
    assert.ok(en[namespace] && typeof en[namespace] === 'object', `en.${namespace} exists`);
    assert.ok(vi[namespace] && typeof vi[namespace] === 'object', `vi.${namespace} exists`);
    assert.deepEqual(
      flatten(vi[namespace]).sort(),
      flatten(en[namespace]).sort(),
      `${namespace} key parity`,
    );
  }
  for (const [namespace, key] of [
    ['Settings', 'tabNotifications'],
    ['Notifications', 'title'],
    ['Notifications', 'deliveriesTitle'],
    ['Notifications', 'statusSent'],
    ['Notifications', 'eventChainUpgraded'],
    ['Chains', 'title'],
    ['Chains', 'statusVerified'],
    ['Chains', 'stepUpTitle'],
    ['Chains', 'graphTitle'],
  ]) {
    assert.ok(en[namespace][key], `en ${namespace}.${key} exists`);
    assert.ok(vi[namespace][key], `vi ${namespace}.${key} exists`);
    assert.notEqual(en[namespace][key], vi[namespace][key], `${namespace}.${key} translated`);
  }
});

test('campaign concierge namespace and nav keys have EN/VI parity', () => {
  const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
  const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));
  assert.ok(en.campaign && typeof en.campaign === 'object');
  assert.ok(vi.campaign && typeof vi.campaign === 'object');
  assert.deepEqual(flatten(vi.campaign).sort(), flatten(en.campaign).sort());
  assert.ok(en.Nav.campaigns && vi.Nav.campaigns);
  assert.notEqual(en.Nav.campaigns, vi.Nav.campaigns);
  assert.ok(en.Engagements.tabCampaign && vi.Engagements.tabCampaign);
  assert.notEqual(en.Engagements.tabCampaign, vi.Engagements.tabCampaign);
});
