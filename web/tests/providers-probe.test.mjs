import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const readJSON = (relative) => JSON.parse(read(relative));

const client = read('../components/ProvidersClient.tsx');
const api = read('../lib/api.ts');
const types = read('../lib/types.ts');
const pathsDts = read('../lib/apiPaths.d.mts');
const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');
const spec = read('../e2e/providers-probe.spec.ts');

const PROBE_MESSAGE_KEYS = [
  'probe',
  'probing',
  'probeOk',
  'probeError',
  'probeReportTitle',
  'probeStreamingOk',
  'probeReasoningContent',
  'probeToolCalls',
  'probeToolArgumentsJson',
  'probeUsageReported',
  'probeFinishReason',
  'probeFinishReasonNone',
  'probeStrictJsonOk',
  'probeLatencyMs',
  'probeOutputTokens',
  'probeReasoningTokens',
  'probeWarnings',
  'probeWarningStreamingUnavailable',
  'probeWarningToolCallsMissing',
  'probeWarningToolArgumentsInvalidJson',
  'probeWarningUsageNotReported',
  'probeWarningStrictJsonFailed',
  'probeWarningReasoningUsesAllOutputBudget',
  'probeYes',
  'probeNo',
];

const PROBE_FIELDS = [
  'streaming_ok',
  'reasoning_content',
  'tool_calls',
  'tool_arguments_json',
  'usage_reported',
  'finish_reason',
  'strict_json_ok',
  'latency_ms',
  'output_tokens',
  'reasoning_tokens',
  'warnings',
];

test('provider probe API path encodes id and uses POST', () => {
  assert.equal(apiPaths.providerProbe('p/1'), '/api/v1/providers/p%2F1/probe');
  assert.ok(pathsDts.includes('providerProbe: (id: string) => string;'));
  assert.ok(api.includes('export function probeProvider(id: string): Promise<ProviderProbeResponse>'));
  assert.ok(api.includes('apiPaths.providerProbe(id)'));
  assert.ok(api.includes("{method: 'POST'}"));
});

test('ProviderProbeResponse type includes every capability report field', () => {
  assert.ok(types.includes('export type ProviderProbeResponse = {'));
  for (const field of PROBE_FIELDS) {
    assert.ok(
      new RegExp(`\\b${field}:`).test(types),
      `ProviderProbeResponse declares ${field}`,
    );
  }
  assert.ok(types.includes('warnings: string[];'));
});

test('ProvidersClient renders the capability report and warnings safely with loading/disabled states', () => {
  assert.ok(client.includes('probeProvider(provider.id)'));
  assert.ok(client.includes('data-testid="provider-probe-result"'));
  assert.ok(client.includes('data-testid="provider-probe-warnings"'));
  assert.ok(client.includes("t('probe')"));
  assert.ok(client.includes("t('probing')"));
  assert.ok(client.includes("t('probeReportTitle')"));
  assert.ok(client.includes("t('probeWarnings')"));
  assert.ok(client.includes("t('probeWarningToolCallsMissing')"));
  assert.ok(client.includes("t('probeWarningReasoningUsesAllOutputBudget')"));
  assert.ok(client.includes('loading={probing}'));
  assert.ok(client.includes('disabled={'), 'probe action is disabled while busy');
  assert.ok(client.includes('probeWarningText(warning)'));
  assert.ok(!client.includes('dangerouslySetInnerHTML'), 'no raw HTML rendering');
  assert.ok(!client.includes('console.log'), 'no logging of provider data');
  assert.ok(!client.includes('localStorage'), 'probe report is not persisted to browser storage');
});

test('provider probe EN and VI messages have independent keys and values', () => {
  for (const key of PROBE_MESSAGE_KEYS) {
    assert.ok(
      typeof en.Providers?.[key] === 'string' && en.Providers[key].trim() !== '',
      `en Providers.${key} present`,
    );
    assert.ok(
      typeof vi.Providers?.[key] === 'string' && vi.Providers[key].trim() !== '',
      `vi Providers.${key} present`,
    );
  }
  for (const key of [
    'probe',
    'probing',
    'probeReportTitle',
    'probeWarningToolCallsMissing',
    'probeWarningReasoningUsesAllOutputBudget',
    'probeYes',
    'probeNo',
  ]) {
    assert.notEqual(en.Providers[key], vi.Providers[key], `${key} translated in both locales`);
  }
});

test('Playwright providers probe spec covers EN/VI probe report and warnings', () => {
  assert.ok(spec.includes("from '@playwright/test'"));
  assert.ok(spec.includes('/api/v1/providers'));
  assert.ok(spec.includes('/api/v1/providers/prov-1/probe'));
  assert.ok(spec.includes('/en/providers'));
  assert.ok(spec.includes('/vi/providers'));
  assert.ok(spec.includes('provider-probe-result'));
  assert.ok(spec.includes('Provider returned no tool call.'));
  assert.ok(spec.includes('Nhà cung cấp không trả về lời gọi tool.'));
  assert.ok(spec.includes('PWNIX_WEB_BROWSER_SMOKE'));
});
