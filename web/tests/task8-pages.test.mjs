import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const reports = readFileSync(new URL('../components/ReportsClient.tsx', import.meta.url), 'utf8');
const approvals = readFileSync(new URL('../components/ApprovalsClient.tsx', import.meta.url), 'utf8');

test('Reports deep-link init ignores aborted getRun and guards state mutations', () => {
  assert.ok(reports.includes('function isAbortError('), 'abort errors are detected by name');
  assert.ok(
    reports.includes('if (signal.aborted || isAbortError(err)) return;'),
    'deep-link run lookup swallows only non-abort errors',
  );
  assert.ok(
    reports.includes("if (signal.aborted) return;\n        desiredRunIdRef.current"),
    'state refs are not mutated after abort',
  );
});

test('Reports loads report and snapshots with independent errors', () => {
  assert.ok(reports.includes('const reportTask'), 'report fetch is a separate task');
  assert.ok(reports.includes('const snapshotsTask'), 'snapshots fetch is a separate task');
  assert.ok(reports.includes('setSnapshotsError(errorMessage(err))'), 'snapshot errors are tracked');
  assert.ok(reports.includes("snapshotsError ? ("), 'snapshot error renders independently');
});

test('Approvals tabs expose matching tabpanel and translated clipboard fallback', () => {
  assert.ok(approvals.includes('<TabsContent value={activeTab}'), 'tab content renders a tabpanel');
  assert.ok(approvals.includes("t('clipboardUnavailable')"), 'clipboard fallback is translated');
  assert.ok(
    !approvals.includes("new Error('clipboard unavailable')"),
    'no hardcoded clipboard error literal',
  );
});

test('Approvals avoids initial empty-state flash before first load', () => {
  assert.ok(approvals.includes('if (!loaded) {'), 'Approvals shows skeleton until first load');
});
