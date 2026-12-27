import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {
  ADVANCED_DISCLOSURE,
  PAGE_BATCHES,
  advancedInitialOpen,
  advancedDisclosureAudit,
  advancedVisibility,
  isAdvancedTestHookPresent,
} from '../lib/uxAdvanced.mjs';

const webRoot = fileURLToPath(new URL('..', import.meta.url));

test('progressive disclosure defaults closed and has stable contract keys', () => {
  assert.equal(ADVANCED_DISCLOSURE.defaultOpen, false);
  assert.equal(ADVANCED_DISCLOSURE.summaryKey, 'advancedSummary');
  assert.equal(ADVANCED_DISCLOSURE.hintKey, 'advancedHint');
  assert.equal(advancedInitialOpen(), false);
  assert.equal(advancedInitialOpen(undefined), false);
  assert.equal(advancedInitialOpen(''), false);
  assert.equal(advancedInitialOpen(false), false);
  assert.equal(advancedInitialOpen(true), true);
  assert.equal(advancedInitialOpen('1'), true);
});

test('advancedDisclosureAudit distinguishes closed default from leaked raw JSON', () => {
  const good = '<details><summary>Advanced</summary><code>{JSON.stringify(x)}</code></details>';
  const audit = advancedDisclosureAudit(good);
  assert.equal(audit.hasDisclosure, true);
  assert.equal(audit.hasLiteralOpen, false);
  assert.equal(audit.exposesRawJsonAtTopLevel, false);
  assert.deepEqual(advancedVisibility(good), {simpleByDefault: true, advancedReachable: true, allParametersReachable: true});

  const openByDefault = '<details open><summary>Advanced</summary></details>';
  assert.equal(advancedDisclosureAudit(openByDefault).hasLiteralOpen, true);
  assert.equal(advancedVisibility(openByDefault).simpleByDefault, false);

  const rawLeak = '<div>{JSON.stringify(secretConfig)}</div>';
  assert.equal(advancedDisclosureAudit(rawLeak).hasDisclosure, false);
  assert.equal(advancedDisclosureAudit(rawLeak).exposesRawJsonAtTopLevel, true);
});

test('every page batch file exists and carries an Advanced disclosure hook', () => {
  const batches = Object.entries(PAGE_BATCHES);
  assert.ok(batches.length >= 5);
  for (const [name, files] of batches) {
    assert.ok(files.length > 0, `${name} has files`);
    let hooked = 0;
    for (const rel of files) {
      const full = resolve(webRoot, '..', rel);
      assert.ok(existsSync(full), `${name}: ${rel} exists`);
      const src = readFileSync(full, 'utf8');
      if (isAdvancedTestHookPresent(src)) hooked++;
    }
    assert.ok(hooked > 0, `${name} has at least one default-simple/Advanced disclosure hook`);
  }
});

test('closed-default disclosure convention keeps raw technical parameters behind Advanced', () => {
  const sample = readFileSync(resolve(webRoot, 'components/CloudLabClient.tsx'), 'utf8');
  assert.equal(isAdvancedTestHookPresent(sample), true);
  const audit = advancedDisclosureAudit(sample);
  assert.equal(audit.hasDisclosure, true);
  assert.equal(audit.hasSummary, true);
});
