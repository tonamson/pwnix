import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('RunView summarizes the target-unverified block and offers a one-click lab verify', () => {
  const src = read('../components/RunView.tsx');
  // Primary view must use the summarized key, not the raw Go gate string.
  assert.ok(src.includes("t('runBlockedTargetUnverified')"), 'summary key in RunView');
  assert.ok(src.includes("t('runBlockedVerifyAction')"), 'verify action key in RunView');
  assert.ok(src.includes('verifyLabTargets'), 'RunView calls the verifyLabTargets API helper');
  const apiPaths = read('../lib/apiPaths.mjs');
  assert.ok(apiPaths.includes('/verify-lab-targets'), 'apiPaths names the verify-lab-targets route');
  // Raw gate string must stay behind a <details> collapse, not in the primary view.
  assert.ok(src.includes('<details'), 'raw error sits behind a details/summary collapse');
  assert.ok(src.includes("t('runBlockedRawDetails')"), 'raw-details label');
  // Detection hinges on a stable phrase from the engine gate; keep both legal
  // forms (raw Go error + mapped human text) detectable.
  assert.ok(
    src.includes('not verified in engagement topology') ||
      src.includes("verified Network map"),
    'RunView detects the target-unverified failure'
  );
});

test('blocked-run summary and verify-action messages are present in both locales', () => {
  for (const key of [
    'runBlockedTargetUnverified',
    'runBlockedVerifyAction',
    'runBlockedVerifyInFlight',
    'runBlockedVerifyDone',
    'runBlockedRawDetails',
  ]) {
    assert.ok(en.runsUi?.[key] || en.runs?.[key] || flat(en)[key], `en ${key}`);
    assert.ok(vi.runsUi?.[key] || vi.runs?.[key] || flat(vi)[key], `vi ${key}`);
  }
});

function flat(obj, out = {}) {
  for (const [k, v] of Object.entries(obj)) {
    if (v && typeof v === 'object') flat(v, out);
    else out[k] = v;
  }
  return out;
}
