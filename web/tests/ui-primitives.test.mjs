import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync, readdirSync, statSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {errorPresentation, classificationForStatus} from '../lib/errors.mjs';

const WEB = fileURLToPath(new URL('..', import.meta.url));
const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const exists = (rel) => existsSync(new URL(rel, import.meta.url));
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (entry.endsWith('.tsx')) out.push(full);
  }
  return out;
}

test('errorPresentation maps 400/401/403/404/409/429/5xx/network to keys and actions', () => {
  const cases = [
    [400, 'bad_request', 'none', false],
    [401, 'unauthorized', 'token', false],
    [403, 'forbidden', 'none', false],
    [404, 'not_found', 'none', false],
    [409, 'conflict', 'conflict', false],
    [429, 'rate_limited', 'retry', true],
    [500, 'server', 'retry', true],
    [503, 'server', 'retry', true],
    [0, 'network', 'retry', true],
  ];
  for (const [status, kind, action, retryable] of cases) {
    assert.equal(classificationForStatus(status).kind, kind);
    const result = errorPresentation({status, message: `status ${status}`});
    assert.equal(result.action, action, `action for ${status}`);
    assert.equal(result.retryable, retryable, `retryable for ${status}`);
    assert.ok(result.titleKey.startsWith('errors.'), `title key for ${status}`);
    assert.ok(result.bodyKey.startsWith('errors.'), `body key for ${status}`);
    assert.equal(typeof en.Common.errors[result.titleKey.replace('errors.', '')], 'string');
    assert.equal(typeof vi.Common.errors[result.titleKey.replace('errors.', '')], 'string');
    assert.equal(typeof en.Common.errors[result.bodyKey.replace('errors.', '')], 'string');
    assert.equal(typeof vi.Common.errors[result.bodyKey.replace('errors.', '')], 'string');
  }
  const blank = errorPresentation({status: 500});
  assert.equal('detail' in blank, false);
});

test('primitives are implemented and exported from the UI barrel', () => {
  const files = [
    'PageHeader.tsx', 'SectionHeader.tsx', 'DataTable.tsx', 'FilterBar.tsx',
    'Pagination.tsx', 'FormField.tsx', 'InlineHelp.tsx', 'StatusBadge.tsx', 'JsonViewer.tsx',
  ];
  for (const file of files) assert.ok(exists(`../components/ui/${file}`), `${file} exists`);
  const index = read('../components/ui/index.ts');
  for (const name of ['PageHeader', 'SectionHeader', 'DataTable', 'FilterBar', 'Pagination', 'FormField', 'InlineHelp', 'StatusBadge', 'JsonViewer', 'SecretField']) {
    assert.ok(index.includes(name), `ui barrel exports ${name}`);
  }
  const pageHeader = read('../components/ui/PageHeader.tsx');
  for (const prop of ['title', 'purpose', 'status', 'primaryAction', 'secondaryActions', 'meta', 'breadcrumb']) {
    assert.ok(pageHeader.includes(prop), `PageHeader prop ${prop}`);
  }
  assert.ok(pageHeader.includes('<h1'));
  const filter = read('../components/ui/FilterBar.tsx');
  assert.ok(filter.includes('clientOnly') && filter.includes('resultCount') && filter.includes('onClear'));
  const form = read('../components/ui/FormField.tsx');
  assert.ok(form.includes('helpId') && form.includes('errorId') && form.includes('aria-'));
  const status = read('../components/ui/StatusBadge.tsx');
  assert.ok(status.includes("from '@/lib/status.mjs'") && status.includes('statusLabel('));
  const json = read('../components/ui/JsonViewer.tsx');
  assert.ok(json.includes('<pre') && json.includes('<code>{text}</code>'));
  assert.ok(!json.includes('dangerouslySetInnerHTML'));
});

test('DataTable renders caption, aria-busy, loading/error/empty and mobile contract', () => {
  const table = read('../components/ui/DataTable.tsx');
  for (const marker of [
    'aria-busy={loading',
    '<TableCaption>{caption}</TableCaption>',
    'ErrorState',
    'EmptyState',
    'Skeleton',
    'rowActions',
    'getRowId',
    'mobile',
    'data-sort-key',
    'sticky top-0',
    'data-testid="data-table"',
  ]) {
    assert.ok(table.includes(marker), `DataTable includes ${marker}`);
  }
  assert.ok(!/onClick=\{.*sort/i.test(table), 'no fake sorting');
});

test('Card has no shadow/rounding/gradient and SecretField has no plaintext value prop', () => {
  const card = read('../components/ui/Card.tsx');
  assert.ok(!/shadow-|rounded-|gradient/.test(card), 'Card is border-only');
  const secret = read('../components/ui/SecretField.tsx');
  assert.ok(!/value\??\s*:/.test(secret), 'SecretField has no value prop');
  assert.ok(secret.includes('masked') && secret.includes("state === 'unset'"));
  for (const file of ['EmptyState.tsx', 'ErrorState.tsx', 'Input.tsx', 'Tabs.tsx', 'Modal.tsx', 'ConfirmDialog.tsx']) {
    const src = read(`../components/ui/${file}`);
    assert.ok(!/shadow-(?:sm|md|lg|xl)|rounded-(?:card|md|lg|xl|full)/.test(src), `${file} uses sharp border-only styling`);
  }
});

test('ConfirmDialog supports consequences, reason and typed-word confirmation', () => {
  const src = read('../components/ui/ConfirmDialog.tsx');
  for (const marker of ['consequences', 'requireReason', 'requireTypedWord', 'hash', 'risk', 'reasonRequired', 'typedWordRequired', 'canConfirm', 'disabled={!canConfirm}']) {
    assert.ok(src.includes(marker), `ConfirmDialog includes ${marker}`);
  }
  assert.ok(src.includes("useTranslations('Common')"));
});

test('source guard: no production page keeps old rounded/shadow/gradient/harness override tokens', () => {
  const files = [...walk(join(WEB, 'components')), ...walk(join(WEB, 'app'))];
  assert.ok(files.length > 60);
  for (const file of files) {
    const src = readFileSync(file, 'utf8');
    const rel = file.slice(WEB.length);
    assert.ok(!/rounded-(?:card|md|lg|xl|2xl|full)\b/.test(src), `${rel} uses old rounded class`);
    assert.ok(!/shadow-(?:sm|md|lg|xl|2xl)\b/.test(src), `${rel} uses old shadow class`);
    assert.ok(!/from ['"]\.\/cveHarness\.module\.css['"]/.test(src), `${rel} keeps per-screen harness import`);
    assert.ok(!/dangerouslySetInnerHTML/.test(src), `${rel} uses raw HTML`);
  }
  assert.ok(!existsSync(new URL('../components/cveHarness.module.css', import.meta.url)), 'per-screen harness css removed');
});

test('new primitive message keys exist in EN and VI with placeholder parity', () => {
  const keys = ['filtersLabel', 'clientOnlyFilter', 'resultCount', 'clearFilters', 'paginationLabel', 'paginationRange', 'paginationPrev', 'paginationNext', 'consequences', 'reasonLabel', 'reasonRequired', 'typedWordLabel', 'typedWordRequired', 'hashLabel', 'riskLabel', 'copy', 'copied', 'showJson'];
  for (const key of keys) {
    assert.equal(typeof en.Common[key], 'string', `en Common.${key}`);
    assert.equal(typeof vi.Common[key], 'string', `vi Common.${key}`);
    const placeholders = (value) => [...value.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
    assert.deepEqual(placeholders(vi.Common[key]), placeholders(en.Common[key]), `Common.${key} placeholders`);
  }
});
