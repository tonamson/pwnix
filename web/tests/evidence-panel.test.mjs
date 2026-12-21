import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  CRYPTO_KEY_FORMAT_LABEL_KEYS,
  CRYPTO_SECRET_CLASSES,
  decodeRawEvidenceBytes,
  evidenceCanReveal,
  evidenceClassOf,
  evidenceDisplayPreview,
  evidenceRawNoticeKey,
  isOperatorClass,
  isPromotedLabSeed,
} from '../lib/cryptoUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

const RAW_SENTINEL = 'CRYPTO_RAW_TARGET_EVIDENCE_SENTINEL_e41c9b7a6d5f';
const OPERATOR_SENTINEL = 'OPERATOR_SECRET_SENTINEL_never_rendered';

test('TestEvidenceRawRevealRequiresClickAndNoStore', () => {
  assert.equal(
    apiPaths.evidenceRawPurpose('ev/1'),
    '/api/v1/evidence/ev%2F1/raw?purpose=ui_reveal',
  );
  assert.equal(
    apiPaths.evidenceRawPurpose('ev-1', 'verifier'),
    '/api/v1/evidence/ev-1/raw?purpose=verifier',
  );

  const api = read('../lib/api.ts');
  const rawStart = api.indexOf('export async function getEvidenceRawForPurpose(');
  assert.ok(rawStart >= 0);
  const rawSource = api.slice(rawStart, rawStart + 800);
  assert.ok(rawSource.includes("purpose = 'ui_reveal'"), 'default purpose is ui_reveal');
  assert.ok(rawSource.includes('apiPaths.evidenceRawPurpose(id, purpose)'));
  assert.ok(rawSource.includes("cache: 'no-store'"), 'fetch disables browser cache');
  const fetchDownloadStart = api.indexOf('async function fetchDownload(');
  const fetchDownloadSource = api.slice(fetchDownloadStart, fetchDownloadStart + 700);
  assert.ok(fetchDownloadSource.includes('cache: options.cache'), 'fetchDownload forwards cache option');

  const panel = read('../components/EvidencePanel.tsx');
  for (const marker of [
    'export function EvidenceRevealControl({',
    'testIdPrefix = \'evidence\'',
    'const [raw, setRaw] = useState<DecodedRawEvidence | null>(null);',
    'const canReveal = evidenceCanReveal(row);',
    'disabled={!canReveal || busy}',
    'onClick={() => void reveal()}',
    "getEvidenceRawForPurpose(row.id, 'ui_reveal')",
    'const buffer = await blob.arrayBuffer();',
    'decodeRawEvidenceBytes(new Uint8Array(buffer))',
    'setRaw(decoded);',
    'raw === null ?',
    'raw !== null ?',
    'setRaw(null);',
    "t('rawTargetEvidence')",
    "t('rawPurposeNote')",
    "t('rawNoStoreNote')",
    "t('rawBinaryNotice')",
    "t('evidenceAuditNotice')",
    "t('evidenceMaskedNotice')",
    "t('promotedLabSeed')",
    'evidenceRawNoticeKey(row)',
    'CRYPTO_KEY_FORMAT_LABEL_KEYS',
    'function formatText(value: string): string {',
    'formatText(row.format)',
  ]) {
    assert.ok(panel.includes(marker), `EvidencePanel includes ${marker}`);
  }
  assert.ok(!panel.includes('await blob.text()'), 'raw bytes are not decoded as lossy text');
  assert.ok(!panel.includes('{row.format || \'N/A\'}'), 'evidence format is localized');
  assert.ok(!panel.includes('useEffect(() => {\n    void reveal'), 'reveal is never automatic');
  assert.ok(!panel.includes('autoReveal'));
  assert.ok(!panel.includes('localStorage'));
  assert.ok(!panel.includes('sessionStorage'));
  assert.ok(!panel.includes('console.'));
  assert.ok(!panel.includes('dangerouslySetInnerHTML'));
  assert.ok(!panel.includes('URLSearchParams'));
  assert.ok(!panel.includes('window.location'));
  assert.ok(!panel.includes('history.'));

  // Masked by default in list rows and explicit reveal control.
  assert.ok(panel.includes('const preview = evidenceDisplayPreview(row);'));
  assert.ok(panel.includes('data-testid={`evidence-masked-preview-${row.id}`}'));
  assert.ok(panel.includes('data-testid={`${testIdPrefix}-reveal-${row.id}`}'));
  assert.ok(panel.includes('data-testid={`${testIdPrefix}-raw-region-${row.id}`}'));
  assert.ok(panel.includes('data-testid={`${testIdPrefix}-raw-binary-${row.id}`}'));

  // Duplicate reveal controls use distinct testids between findings and panel,
  // and the notice is rendered once inside the control only.
  const client = read('../components/CryptoProofClient.tsx');
  assert.ok(client.includes('testIdPrefix="finding-evidence"'));
  assert.ok(client.includes('<EvidencePanel\n                  engagementId={engagementId}'));
  assert.ok(panel.includes('testIdPrefix="evidence"'));
  assert.ok(!panel.includes('noticeKey ? (\n                        <p'), 'EvidencePanel does not repeat the notice');

  // Every evidence format label resolves in EN and VI.
  for (const [format, key] of Object.entries(CRYPTO_KEY_FORMAT_LABEL_KEYS)) {
    assert.ok(en.Crypto[key], `en.Crypto.${key} exists for ${format}`);
    assert.ok(vi.Crypto[key], `vi.Crypto.${key} exists for ${format}`);
    assert.ok(en.Crypto[key].trim() && vi.Crypto[key].trim(), `${key} non-empty`);
    assert.ok(!en.Crypto[key].includes('_'), `${key} is localized, not raw`);
  }
  assert.equal(en.Crypto.keyFormatEvmPrivateKey, 'EVM private key');
  assert.equal(en.Crypto.formatBinary, 'Binary');
  assert.ok(vi.Crypto.formatBinary !== en.Crypto.formatBinary);

  // Binary bytes decode to lowercase hex; text bytes decode as UTF-8.
  assert.deepEqual(decodeRawEvidenceBytes(new Uint8Array([0x00, 0x01, 0xff])), {
    kind: 'binary',
    encoding: 'hex',
    text: '0001ff',
  });
  assert.deepEqual(decodeRawEvidenceBytes(new TextEncoder().encode('RAW TARGET EVIDENCE')), {
    kind: 'text',
    encoding: 'utf-8',
    text: 'RAW TARGET EVIDENCE',
  });
  assert.equal(en.Crypto.rawBinaryNotice.length > 0, true);
  assert.notEqual(en.Crypto.rawBinaryNotice, vi.Crypto.rawBinaryNotice);

  // Messages carry the audit/no-store copy and raw label.
  assert.equal(en.Crypto.revealRaw, 'Reveal raw evidence');
  assert.equal(en.Crypto.rawTargetEvidence, 'RAW TARGET EVIDENCE');
  assert.match(en.Crypto.rawPurposeNote, /ui_reveal/);
  assert.match(en.Crypto.rawNoStoreNote, /no-store/i);
  assert.match(vi.Crypto.rawPurposeNote, /ui_reveal/);
  assert.match(vi.Crypto.rawNoStoreNote, /no-store/i);
  for (const key of ['evidenceMaskedNotice', 'evidenceAuditNotice', 'operatorNotRendered', 'labSeedMasked', 'promotedLabSeed']) {
    assert.ok(en.Crypto[key] && vi.Crypto[key], `Crypto.${key} exists`);
    assert.notEqual(en.Crypto[key], vi.Crypto[key], `Crypto.${key} translated`);
  }

  // ATEC classes: target evidence revealable under auth, operator secrets
  // never rendered, lab seeds masked unless promoted.
  assert.deepEqual(CRYPTO_SECRET_CLASSES, ['operator', 'target_evidence', 'lab_seed']);
  assert.deepEqual(CRYPTO_SECRET_CLASSES, ['operator', 'target_evidence', 'lab_seed']);
  const target = {id: 'ev-1', class: 'target_evidence', raw_available: true, masked_preview: '0x4c08…2318'};
  const operator = {id: 'ev-2', class: 'operator', raw_available: true, masked_preview: OPERATOR_SENTINEL};
  const labSeed = {id: 'ev-3', class: 'lab_seed', raw_available: true, masked_preview: RAW_SENTINEL};
  const promoted = {
    id: 'ev-4',
    class: 'target_evidence',
    origin_class: 'lab_seed',
    raw_available: true,
    masked_preview: '0x4c08…2318',
  };
  assert.equal(evidenceClassOf(target), 'target_evidence');
  assert.equal(evidenceCanReveal(target), true);
  assert.equal(evidenceCanReveal(operator), false);
  assert.equal(evidenceCanReveal(labSeed), false);
  assert.equal(isOperatorClass(operator), true);
  assert.equal(isPromotedLabSeed(labSeed), false);
  assert.equal(isPromotedLabSeed(promoted), true);
  assert.equal(evidenceCanReveal(promoted), true);
  assert.equal(evidenceDisplayPreview(operator), '[MASKED:operator]');
  assert.ok(!evidenceDisplayPreview(operator).includes(OPERATOR_SENTINEL));
  assert.equal(evidenceDisplayPreview(labSeed), '[MASKED:lab_seed]');
  assert.ok(!evidenceDisplayPreview(labSeed).includes(RAW_SENTINEL));
  assert.equal(evidenceDisplayPreview(promoted), '0x4c08…2318');
  assert.equal(evidenceDisplayPreview({id: 'ev-5', kind: 'private_key', masked_preview: ''}), '[MASKED:private_key]');
  assert.equal(evidenceRawNoticeKey(operator), 'operatorNotRendered');
  assert.equal(evidenceRawNoticeKey(labSeed), 'labSeedMasked');
  assert.equal(evidenceRawNoticeKey({class: 'target_evidence', raw_available: false}), 'rawUnavailable');
  assert.equal(evidenceRawNoticeKey(target), '');

  // Raw unavailable rows have a disabled reveal button with a real reason.
  const browserSpec = read('../tests/browser/crypto-impact.spec.mjs');
  assert.ok(browserSpec.includes('/api/v1/evidence/ev-1/raw'));
  assert.ok(browserSpec.includes('purpose=ui_reveal'));
  assert.ok(browserSpec.includes('Cache-Control') || browserSpec.includes('cache-control'));
  assert.ok(browserSpec.includes('no-store'));
  assert.ok(browserSpec.includes('Reveal raw evidence'));
  assert.ok(browserSpec.includes('RAW TARGET EVIDENCE'));
});
