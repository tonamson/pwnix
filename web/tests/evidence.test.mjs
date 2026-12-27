import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SECRET_CLASSES,
  displayPolicy,
  maskEvidence,
  accessEventPayload,
  contentPath,
  accessPath,
  accessSurfaceForEvidence,
  hashPrefix,
} from '../lib/evidence.mjs';

test('target evidence is readable in detail/report; operator is never renderable', () => {
  assert.deepEqual(displayPolicy('target_evidence', 'list'), {
    renderable: true,
    maskedByDefault: true,
    reveal: true,
    copy: true,
    download: true,
    badgeKey: 'evidenceTarget',
  });
  assert.equal(displayPolicy('target_evidence', 'detail').maskedByDefault, false);
  assert.equal(displayPolicy('target_evidence', 'detail').renderable, true);
  assert.equal(displayPolicy('target_evidence', 'report').download, true);
  assert.equal(displayPolicy('target_evidence', 'report').copy, true);
  assert.equal(displayPolicy('target_evidence', 'report').maskedByDefault, false);

  for (const surface of ['list', 'detail', 'report']) {
    const op = displayPolicy('operator', surface);
    assert.equal(op.renderable, false);
    assert.equal(op.reveal, false);
    assert.equal(op.copy, false);
    assert.equal(op.download, false);
    assert.equal(op.maskedByDefault, true);
    const lab = displayPolicy('lab_seed', surface);
    assert.equal(lab.maskedByDefault, true);
    assert.equal(lab.reveal, false);
    assert.equal(lab.copy, false);
    assert.equal(lab.download, false);
  }
  assert.equal(displayPolicy('bogus-class', 'detail').renderable, false, 'unknown class fails closed');
});

test('maskEvidence returns fixed bullets plus length and no value prefix', () => {
  const secret = 'RT-TARGET-PRIVATE-KEY-FIXTURE';
  const masked = maskEvidence(secret);
  assert.match(masked, /^•{12} \(\d+\)$/);
  assert.ok(masked.includes(String(secret.length)));
  assert.ok(!masked.includes('RT-'));
  assert.ok(!masked.includes('FIXTURE'));
  assert.equal(maskEvidence(''), `${'•'.repeat(12)} (0)`);
  assert.notEqual(maskEvidence('abc'), maskEvidence('abcdef'));
});

test('access payload, paths and surfaces match the API contract', () => {
  assert.deepEqual(accessEventPayload('art-1', 'copy', 'evidence'), {action: 'copy', surface: 'evidence'});
  assert.equal(contentPath('art/1', 'reveal'), '/api/v1/artifacts/art%2F1/content?purpose=reveal');
  assert.equal(contentPath('art-1', 'download'), '/api/v1/artifacts/art-1/content?purpose=download');
  assert.equal(accessPath('art/1'), '/api/v1/artifacts/art%2F1/access');
  assert.equal(accessSurfaceForEvidence('list'), 'evidence');
  assert.equal(accessSurfaceForEvidence('detail'), 'evidence');
  assert.equal(accessSurfaceForEvidence('report'), 'report');
  assert.equal(hashPrefix('abcdef0123456789'), 'abcdef012345');
  assert.deepEqual(SECRET_CLASSES, ['operator', 'target_evidence', 'lab_seed']);
});
