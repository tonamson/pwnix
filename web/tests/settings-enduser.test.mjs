import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

function detailsBlocks(source) {
  return [...source.matchAll(/<details(?:\s[^>]*)?>[\s\S]*?<\/details>/g)].map((m) => m[0]);
}

// Every new key must exist in both locales, be translated, and carry no em/en dash.
function assertParityKeys(namespace, keys) {
  for (const key of keys) {
    assert.ok(en[namespace][key], `en ${namespace}.${key} missing`);
    assert.ok(vi[namespace][key], `vi ${namespace}.${key} missing`);
    assert.notEqual(en[namespace][key], vi[namespace][key], `${namespace}.${key} not translated`);
    assert.ok(!/[—–]/.test(en[namespace][key]), `en ${namespace}.${key} has em/en dash`);
    assert.ok(!/[—–]/.test(vi[namespace][key]), `vi ${namespace}.${key} has em/en dash`);
  }
}

test('RateLimits leads with plain-language defaults and hides L3 behind Advanced', () => {
  const c = read('../components/RateLimitsClient.tsx');
  assertParityKeys('RateLimits', [
    'defaultsIntro',
    'defaultRequestsPerMinuteHelp',
    'defaultBurstHelp',
    'defaultMaxConcurrentHelp',
    'defaultDNSQueriesPerMinuteHelp',
    'defaultMaxRequestsPerRunPerDomainHelp',
    'advancedSummary',
    'advancedHint',
  ]);
  // Plain helper under the visible default fields, before any advanced block.
  const firstDetails = c.indexOf('<details');
  assert.ok(firstDetails > 0, 'has an Advanced details block');
  assert.ok(c.indexOf("t('defaultRequestsPerMinuteHelp')") < firstDetails, 'helpers are up front');
  // The packet-level (L3) knobs live inside the Advanced details.
  const block = detailsBlocks(c).find((b) => b.includes("t('advancedSummary')"));
  assert.ok(block, 'advanced block exists');
  assert.ok(block.includes("t('l3Title')"), 'L3 config lives in Advanced');
  assert.ok(block.includes('L3_FIELD_CONFIG.map'), 'L3 fields preserved in Advanced');
  assert.ok(block.includes("t('saveL3Defaults')"), 'L3 save stays in Advanced');
});

test('CloudLab leads with endpoint allowlist and hides rate/TTL knobs behind Advanced', () => {
  const c = read('../components/CloudLabClient.tsx');
  assertParityKeys('CloudLab', ['settingsPlainIntro', 'advancedSummary', 'advancedHint']);
  const block = detailsBlocks(c).find((b) => b.includes("t('advancedSummary')"));
  assert.ok(block, 'advanced block exists');
  assert.ok(block.includes('cloud-rpm'), 'rate limit knobs moved to Advanced');
  assert.ok(block.includes('cloud-ttl'), 'credential TTL moved to Advanced');
  // Allowlist stays visible (outside Advanced).
  assert.ok(c.indexOf('cloud-allow-aws') < c.indexOf('<details'), 'allowlist is up front');
});

test('Lab leads with simple enable and hides runner/image status behind Advanced', () => {
  const c = read('../components/LabClient.tsx');
  assertParityKeys('Lab', [
    'settingsPlainIntro',
    'advancedAvailabilitySummary',
    'advancedAvailabilityHint',
  ]);
  const block = detailsBlocks(c).find((b) => b.includes("t('advancedAvailabilitySummary')"));
  assert.ok(block, 'advanced availability block exists');
  assert.ok(block.includes("t('imagesTitle')"), 'image build status moved to Advanced');
  assert.ok(block.includes("t('runnersTitle')"), 'runner availability moved to Advanced');
});

test('CveResearch explains what a CVE is in plain language', () => {
  const c = read('../components/CveResearchClient.tsx');
  assertParityKeys('CveResearch', ['curatorPlainIntro']);
  assert.match(en.CveResearch.curatorPlainIntro, /security flaw/i);
  assert.ok(c.includes("t('curatorPlainIntro')"));
});
