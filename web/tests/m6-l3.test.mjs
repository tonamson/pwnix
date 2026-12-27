import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (relative) =>
  readFileSync(new URL(relative, import.meta.url), 'utf8');

const rateLimits = read('../components/RateLimitsClient.tsx');
const scopePolicy = read('../components/ScopePolicyPanel.tsx');
const engagementDetail = read('../components/EngagementDetail.tsx');
const types = read('../lib/types.ts');
const api = read('../lib/api.ts');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));
const nextConfig = read('../next.config.ts');

const L3_RATE_FIELDS = [
  'default_l3_packets_per_second',
  'default_l3_packet_burst',
  'default_l3_connections_per_minute',
  'default_l3_connection_burst',
  'default_l3_max_concurrent',
  'default_l3_dns_queries_per_minute',
  'default_l3_dns_burst',
];

const L3_POLICY_FIELDS = [
  'l3_gateway_enabled',
  'l3_max_packets_per_second',
  'l3_max_packet_burst',
  'l3_max_connections_per_minute',
  'l3_max_connection_burst',
  'l3_max_concurrent',
  'l3_dns_queries_per_minute',
  'l3_dns_burst',
];

const L3_MESSAGE_KEYS = {
  RateLimits: [
    'l3Title',
    'l3Hint',
    'l3Warning',
    'l3PacketsPerSecond',
    'l3PacketBurst',
    'l3ConnectionsPerMinute',
    'l3ConnectionBurst',
    'l3MaxConcurrent',
    'l3DNSQueriesPerMinute',
    'l3DNSBurst',
    'l3LimitsHint',
    'l3RangeInvalid',
    'saveL3Defaults',
  ],
  Engagements: [
    'l3GatewayTitle',
    'l3GatewayEnabled',
    'l3GatewayHint',
    'l3OverridesHint',
    'l3MaxPacketsPerSecond',
    'l3MaxPacketBurst',
    'l3MaxConnectionsPerMinute',
    'l3MaxConnectionBurst',
    'l3MaxConcurrent',
    'l3DNSQueriesPerMinute',
    'l3DNSBurst',
    'l3OverrideAboveGlobal',
    'l3EffectivePreview',
    'l3EffectivePacketsPerSecond',
    'l3EffectivePacketBurst',
    'l3EffectiveConnectionsPerMinute',
    'l3EffectiveConnectionBurst',
    'l3EffectiveMaxConcurrent',
    'l3EffectiveDNSQueriesPerMinute',
    'l3EffectiveDNSBurst',
    'l3ClampedNotice',
    'scopePolicyL3Notice',
  ],
};

test('apiPaths builds the effective L3 rate endpoint with encoded engagement_id', () => {
  assert.equal(
    apiPaths.effectiveL3Rate('eng/1'),
    '/api/v1/settings/rate-limits/effective-l3?engagement_id=eng%2F1',
  );
  assert.equal(
    apiPaths.effectiveL3Rate('eng 1'),
    '/api/v1/settings/rate-limits/effective-l3?engagement_id=eng+1',
  );
});

test('RateLimitsClient exposes the L3 Gateway Rate Caps form with seven fields and warning', () => {
  assert.ok(rateLimits.includes("t('l3Title')"), 'L3 card title uses translation key');
  assert.ok(rateLimits.includes("useTranslations('RateLimits')"), 'rate limits translations loaded');
  assert.equal(en.RateLimits.l3Title, 'L3 gateway limits');
  assert.ok(rateLimits.includes("t('l3Warning')"), 'warning about clamping and approvals present');
  assert.ok(rateLimits.includes("t('l3LimitsHint')"), 'range help present');
  assert.ok(rateLimits.includes("t('saveL3Defaults')"), 'save L3 defaults action present');
  for (const field of L3_RATE_FIELDS) {
    assert.ok(rateLimits.includes(field), `RateLimitsClient references ${field}`);
  }
  for (const token of ["'100'", "'200'", "'60'", "'10'", "'2'"]) {
    assert.ok(!rateLimits.includes(token), `no client fallback default ${token}`);
  }
  assert.ok(rateLimits.includes('serverInputValue'), 'form values come from the server response');
  assert.ok(rateLimits.includes('serverDisplayValue'), 'display values render exact server values');
  assert.ok(
    rateLimits.includes('as="h3"') && rateLimits.includes('<CardTitle as="h3">{t(\'l3Title\')}</CardTitle>'),
    'L3 card nests under the page h2',
  );
  assert.ok(rateLimits.includes('default_l3_packets_per_second'), 'payload includes L3 pps');
  assert.ok(rateLimits.includes('default_l3_dns_burst'), 'payload includes L3 DNS burst');
});

test('ScopePolicyPanel exposes the L3 gateway toggle, seven overrides and effective preview', () => {
  assert.ok(scopePolicy.includes("t('l3GatewayEnabled')"), 'gateway toggle label translated');
  assert.ok(scopePolicy.includes("t('l3OverridesHint')"), '0 = inherit help present');
  assert.ok(scopePolicy.includes("t('l3EffectivePreview')"), 'effective preview translated');
  assert.ok(scopePolicy.includes('getEffectiveL3Rate'), 'effective preview is sourced from effective-l3 endpoint');
  assert.ok(scopePolicy.includes('l3_gateway_enabled'), 'policy form includes gateway toggle');
  assert.ok(scopePolicy.includes("t('l3OverrideAboveGlobal'"), 'above-global override validation present');
  assert.ok(scopePolicy.includes('l3OverrideAboveGlobal'), 'override validation key present');
  for (const field of L3_POLICY_FIELDS) {
    assert.ok(scopePolicy.includes(field), `ScopePolicyPanel references ${field}`);
  }
  for (const override of L3_POLICY_FIELDS.filter((field) => field !== 'l3_gateway_enabled')) {
    assert.ok(scopePolicy.includes(override), `override field ${override} present`);
  }
  assert.ok(
    scopePolicy.includes("useTranslations('Engagements')"),
    'scope policy uses Engagements messages',
  );
});

test('EngagementDetail wires the scope policy panel and L3 notice', () => {
  assert.ok(engagementDetail.includes('ScopePolicyPanel'), 'scope policy panel rendered');
  assert.ok(engagementDetail.includes("t('scopePolicyL3Notice')"), 'L3 notice rendered in scope tab');
  assert.ok(engagementDetail.includes('<h1'), 'page heading preserved');
});

test('L3 types and API client are wired', () => {
  for (const field of [...L3_RATE_FIELDS, ...L3_POLICY_FIELDS]) {
    assert.ok(types.includes(field), `types.ts includes ${field}`);
  }
  assert.ok(types.includes('export type L3RateCaps'), 'L3RateCaps type exported');
  assert.ok(types.includes('export type EffectiveL3Rate'), 'EffectiveL3Rate type exported');
  assert.ok(types.includes('export type L3RateSource'), 'L3RateSource type exported');
  assert.ok(api.includes('getEffectiveL3Rate'), 'api client exports getEffectiveL3Rate');
  assert.ok(api.includes('apiPaths.effectiveL3Rate'), 'api client uses effectiveL3Rate path');
  assert.ok(api.includes('EffectiveL3Rate'), 'api client imports EffectiveL3Rate type');
});

test('L3 message keys exist in both EN and VI locales with non-empty values', () => {
  for (const section of Object.keys(L3_MESSAGE_KEYS)) {
    for (const key of L3_MESSAGE_KEYS[section]) {
      assert.equal(typeof en[section][key], 'string', `en.${section}.${key} exists`);
      assert.equal(typeof vi[section][key], 'string', `vi.${section}.${key} exists`);
      assert.ok(en[section][key].trim().length > 0, `en.${section}.${key} non-empty`);
      assert.ok(vi[section][key].trim().length > 0, `vi.${section}.${key} non-empty`);
    }
  }
  assert.match(en.RateLimits.l3Warning, /lowers any engagement limit/i);
  assert.match(en.RateLimits.l3Warning, /approval/i);
  assert.match(en.Engagements.l3OverridesHint, /0/);
});

test('L3 UI keeps static-export constraints and avoids raw HTML', () => {
  assert.ok(nextConfig.includes("output: 'export'"), 'static export preserved');
  for (const source of [rateLimits, scopePolicy, engagementDetail]) {
    assert.ok(!source.includes('dangerouslySetInnerHTML'), 'no raw HTML injection');
    assert.ok(!/<h4[\s>]/.test(source), 'no skipped h4 headings');
  }
});
