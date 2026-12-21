import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  CRYPTO_ASSET_KINDS,
  CRYPTO_CAPABILITY_NAMES,
  CRYPTO_CHAINS,
  CRYPTO_EVIDENCE_KIND_LABEL_KEYS,
  CRYPTO_KEY_FORMATS,
  CRYPTO_MILESTONE_LABEL_KEYS,
  CRYPTO_NETWORKS,
  CRYPTO_PROOF_KINDS,
  CRYPTO_SOURCE_KINDS,
  CRYPTO_VERIFICATION_MODES,
  capabilityLabelKey,
  capabilitySkipRows,
  cryptoTriggersForProof,
  decodeRawEvidenceBytes,
  evidenceCanReveal,
  evidenceClassOf,
  evidenceDisplayPreview,
  evidenceRawNoticeKey,
  findingEvidenceRow,
  isPromotedLabSeed,
  mainnetSignPreviewComplete,
  previewFromPlan,
  previewSkipRows,
  proofActionAvailability,
  proofResultField,
  signPreviewSummary,
  telegramDeliveryState,
  triggerMilestone,
} from '../lib/cryptoUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

const RAW_SENTINEL = '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';

function typeBlock(source, name) {
  const match = source.match(new RegExp(`export type ${name} = \\{([\\s\\S]*?)\\n\\};`));
  return match ? match[1] : '';
}

test('TestPreviewMaskedEvidenceAndExplicitReveal', () => {
  const targetRow = {
    id: 'ev-1',
    class: 'target_evidence',
    raw_available: true,
    masked_preview: '0x4c08…2318',
    kind: 'private_key',
  };
  assert.equal(evidenceClassOf(targetRow), 'target_evidence');
  assert.equal(evidenceDisplayPreview(targetRow), '0x4c08…2318');
  assert.doesNotMatch(evidenceDisplayPreview(targetRow), /4c0883a69102937d/);
  assert.equal(evidenceCanReveal(targetRow), true);
  assert.equal(evidenceCanReveal({...targetRow, raw_available: false}), false);

  // Findings mask by default and expose raw only through the explicit click
  // control defined in EvidencePanel.
  const client = read('../components/CryptoProofClient.tsx');
  for (const marker of [
    "useTranslations('Crypto')",
    'data-testid="crypto-proof"',
    "t('findingsTitle')",
    'data-testid={`finding-masked-${finding.id}`}',
    'evidenceDisplayPreview(',
    'EvidenceRevealControl',
    "from '@/components/EvidencePanel'",
    'findingEvidenceRow(',
    'data-testid={`tx-evidence-${tx.id}`}',
    "t('verificationMode')",
    "t('previewTitle')",
    'previewCryptoProof(',
    'previewFromPlan(latestPlan)',
    'planPreview?.fees',
    'testIdPrefix="finding-evidence"',
  ]) {
    assert.ok(client.includes(marker), `CryptoProofClient includes ${marker}`);
  }
  assert.ok(client.includes('<EvidencePanel'), 'dedicated EvidencePanel is mounted');
  assert.ok(!client.includes('getEvidenceRawForPurpose'), 'raw fetch stays inside EvidencePanel');
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!client.includes(RAW_SENTINEL), 'no raw key sentinel in component source');

  const panel = read('../components/EvidencePanel.tsx');
  for (const marker of [
    'export function EvidenceRevealControl',
    "useTranslations('Crypto')",
    'const [raw, setRaw] = useState<DecodedRawEvidence | null>(null);',
    'evidenceCanReveal(row)',
    'disabled={!canReveal || busy}',
    'onClick={() => void reveal()}',
    'getEvidenceRawForPurpose(row.id, \'ui_reveal\')',
    'raw === null ?',
    'raw !== null ?',
    "t('rawTargetEvidence')",
    "t('revealRaw')",
    "t('hideRaw')",
    'setRaw(null)',
    'evidenceDisplayPreview(row)',
    'testIdPrefix = \'evidence\'',
    'data-testid={`${testIdPrefix}-reveal-${row.id}`}',
  ]) {
    assert.ok(panel.includes(marker), `EvidencePanel includes ${marker}`);
  }
  assert.ok(!panel.includes('dangerouslySetInnerHTML'));
  assert.ok(!panel.includes('getEvidenceRaw(row.id)'), 'V5 reveal uses purpose=ui_reveal helper');

  assert.equal(en.Crypto.revealRaw, 'Reveal raw evidence');
  assert.equal(en.Crypto.rawTargetEvidence, 'RAW TARGET EVIDENCE');
  assert.ok(vi.Crypto.revealRaw && vi.Crypto.revealRaw !== en.Crypto.revealRaw);
  assert.ok(vi.Crypto.rawTargetEvidence.includes('RAW TARGET EVIDENCE'));

  // Preview helper renders assets/skips from a plan while preserving masks.
  const plan = {
    id: 'plan-1',
    chain: 'evm',
    network: 'lab_local',
    from_address: '0xfrom',
    destination_address: '0xto',
    intent_hash: 'sha256:' + 'a'.repeat(64),
    plan_hash: 'sha256:' + 'b'.repeat(64),
    status: 'previewed',
    fee_policy: {max_fee_atomic: '100'},
    items: [
      {asset_kind: 'native', asset_id: '', symbol: 'ETH', decimals: 18, amount_atomic: '1', balance_before_atomic: '2', transferable: true},
      {asset_kind: 'erc20', asset_id: '0xbb', symbol: 'TST', decimals: 6, amount_atomic: '0', balance_before_atomic: '0', transferable: false, skip_reason: 'zero_balance'},
    ],
  };
  const derived = previewFromPlan(plan);
  assert.equal(derived.plan_id, 'plan-1');
  assert.equal(derived.assets.length, 2);
  assert.equal(derived.skips[0].reason, 'zero_balance');
  assert.equal(derived.intent_hash, plan.intent_hash);
  assert.equal(derived.fees.max_fee_atomic, '100');

  // Persisted API plans carry fee caps in fee_policy_json (object or JSON
  // string) and must still render the Fees card after a page reload.
  assert.equal(
    previewFromPlan({
      id: 'plan-json',
      fee_policy_json: JSON.stringify({max_fee_atomic: '123', max_fee_percent: 7}),
      items: [],
    }).fees.max_fee_atomic,
    '123',
  );
  assert.equal(
    previewFromPlan({
      id: 'plan-obj',
      fee_policy_json: {max_fee_atomic: '456', max_sat_per_vbyte: 9},
      items: [],
    }).fees.max_sat_per_vbyte,
    9,
  );
  assert.equal(
    previewFromPlan({id: 'plan-none', fee_policy_json: 'not-json', items: []}).fees.max_fee_atomic,
    undefined,
  );
  assert.deepEqual(
    previewSkipRows({
      assets: [{asset_kind: 'erc20', asset_id: '0xbb', transferable: false, skip_reason: 'zero_balance'}],
      skips: [],
    }).map((row) => row.reason),
    ['zero_balance'],
  );
  const finding = {id: 'f1', evidence_id: 'ev-1', masked_preview: '0x4c08…2318', format: 'evm_private_key'};
  const linked = findingEvidenceRow(finding, [targetRow]);
  assert.equal(linked.id, 'ev-1');
  assert.equal(evidenceCanReveal(linked), true);
  assert.equal(findingEvidenceRow({id: 'f2'}, []), null);
});

test('TestNoRawInLocalStorageOrConsole', () => {
  const files = [
    '../components/CryptoProofClient.tsx',
    '../components/EvidencePanel.tsx',
    '../components/CryptoSettingsClient.tsx',
    '../app/[locale]/crypto/page.tsx',
    '../app/[locale]/settings/crypto/page.tsx',
  ];
  for (const file of files) {
    const source = read(file);
    for (const forbidden of [
      'dangerouslySetInnerHTML',
      'localStorage',
      'sessionStorage',
      'console.log',
      'console.debug',
      'console.info',
      'console.warn',
      'console.error',
    ]) {
      assert.ok(!source.includes(forbidden), `${file} must not contain ${forbidden}`);
    }
  }
  const panel = read('../components/EvidencePanel.tsx');
  assert.ok(
    panel.includes('const [raw, setRaw] = useState<DecodedRawEvidence | null>(null);'),
    'raw starts empty',
  );
  assert.ok(!panel.includes('history.replaceState'), 'raw is never written to the URL');
  assert.ok(!panel.includes('URLSearchParams'), 'evidence panel never reads/writes raw through URL params');
  assert.ok(!panel.includes('window.location'), 'evidence panel never writes location');
  assert.ok(!/navigator\.clipboard/.test(panel), 'raw reveal never copies to clipboard implicitly');

  const api = read('../lib/api.ts');
  const rawStart = api.indexOf('export async function getEvidenceRawForPurpose(');
  assert.ok(rawStart >= 0, 'getEvidenceRawForPurpose exists');
  const rawSource = api.slice(rawStart, rawStart + 700);
  assert.ok(rawSource.includes("cache: 'no-store'"), 'raw request sets cache no-store');
  assert.ok(rawSource.includes('apiPaths.evidenceRawPurpose(id, purpose)'));
  assert.ok(!rawSource.includes('localStorage'));

  const browserSpec = read('../tests/browser/crypto-impact.spec.mjs');
  assert.ok(browserSpec.includes('localStorage'), 'browser spec inspects localStorage');
  assert.ok(browserSpec.includes('sessionStorage'), 'browser spec inspects sessionStorage');
  assert.ok(browserSpec.includes('console'), 'browser spec tracks console output');
  assert.ok(browserSpec.includes('RAW_SENTINEL') || browserSpec.includes('RAW TARGET EVIDENCE'));
  assert.ok(browserSpec.includes('not.toContainText') || browserSpec.includes('not.toBeVisible'));
});

test('TestTelegramStatusDisplay', () => {
  const triggers = [
    {
      id: 'trig-1',
      phase: 'lab',
      dedupe_key: 'crypto:proof-1:wallet_key_found',
      payload: {milestone: 'wallet_key_found', proof_run_id: 'proof-1'},
      created_at: '2026-12-21T12:00:00Z',
      notified: true,
      notified_at: '2026-12-21T12:01:00Z',
      notify_error: '',
    },
    {
      id: 'trig-2',
      phase: 'live',
      dedupe_key: 'crypto:proof-1:sweep_broadcast',
      payload: {milestone: 'sweep_broadcast', proof_run_id: 'proof-1'},
      created_at: '2026-12-21T12:02:00Z',
      notified: false,
      notify_error: 'chat_not_configured',
    },
    {
      id: 'trig-other',
      phase: 'lab',
      dedupe_key: 'lab:other',
      payload: {milestone: 'manual'},
      notified: false,
    },
  ];
  const filtered = cryptoTriggersForProof(triggers, 'proof-1');
  assert.deepEqual(filtered.map((row) => row.id), ['trig-1', 'trig-2']);
  assert.equal(filtered.length, 2);
  const otherProof = cryptoTriggersForProof(triggers, 'proof-2');
  assert.deepEqual(otherProof, []);
  assert.equal(triggerMilestone(triggers[0]), 'wallet_key_found');
  assert.equal(triggerMilestone(triggers[1]), 'sweep_broadcast');
  assert.deepEqual(telegramDeliveryState(triggers[0]), {
    notified: true,
    labelKey: 'telegramNotified',
    tone: 'success',
  });
  assert.deepEqual(telegramDeliveryState(triggers[1]), {
    notified: false,
    labelKey: 'telegramNotDispatched',
    tone: 'neutral',
  });
  for (const key of ['telegramNotified', 'telegramNotDispatched', 'telegramDelivery', 'triggersTitle', 'triggerNotifyError']) {
    assert.ok(en.Crypto[key] && vi.Crypto[key], `Crypto.${key} exists`);
    assert.notEqual(en.Crypto[key], vi.Crypto[key], `Crypto.${key} translated`);
  }
  for (const [milestone, key] of Object.entries(CRYPTO_MILESTONE_LABEL_KEYS)) {
    assert.ok(en.Crypto[key] && vi.Crypto[key], `${milestone} label translated`);
  }

  const client = read('../components/CryptoProofClient.tsx');
  for (const marker of [
    'listCampaignTriggers(engagementId',
    'cryptoTriggersForProof(triggers, proof?.id',
    'telegramDeliveryState(trigger)',
    'triggerMilestone(trigger)',
    "t('telegramDelivery')",
    'trigger.notified_at',
    'trigger.notify_error',
    'trigger.dedupe_key',
  ]) {
    assert.ok(client.includes(marker), `CryptoProofClient includes ${marker}`);
  }
  const browserSpec = read('../tests/browser/crypto-impact.spec.mjs');
  assert.ok(browserSpec.includes('Telegram delivery'));
  assert.ok(browserSpec.includes('/api/v1/campaigns/eng-1/triggers'));
});

test('TestCapabilitySkipDisplay', () => {
  const rows = [
    {id: 'c1', capability: 'rpc', status: 'available', reason: ''},
    {id: 'c2', capability: 'signer', status: 'unavailable', reason: 'capability_unavailable:signer_unavailable'},
    {id: 'c3', capability: 'token2022', status: 'skipped', reason: 'skipped:token2022_unsupported'},
  ];
  assert.deepEqual(capabilitySkipRows(rows).map((row) => row.id), ['c2', 'c3']);
  assert.deepEqual(capabilitySkipRows(null), []);
  assert.equal(capabilityLabelKey('token2022'), 'capToken2022');
  assert.equal(capabilityLabelKey('wallet_dat_parser'), 'capWalletDatParser');
  assert.equal(capabilityLabelKey('mystery'), '');
  for (const name of CRYPTO_CAPABILITY_NAMES) {
    const key = capabilityLabelKey(name);
    assert.ok(key, `${name} maps to a capability label key`);
    assert.ok(en.Crypto[key] && vi.Crypto[key], `Crypto.${key} exists`);
    assert.ok(en.Crypto[key].trim() && vi.Crypto[key].trim(), `Crypto.${key} non-empty`);
    assert.ok(!/_/.test(en.Crypto[key]), `Crypto.${key} is not a raw enum value`);
  }
  for (const key of ['capSigner', 'capTokenEnum', 'capKeystoreDecrypt', 'capSolanaValidator']) {
    assert.notEqual(en.Crypto[key], vi.Crypto[key], `Crypto.${key} translated`);
  }

  const client = read('../components/CryptoProofClient.tsx');
  for (const marker of [
    'listCryptoCapabilities(',
    'capabilitySkipRows(capabilityRows)',
    'capabilityStatusKey(status)',
    'capabilityStatusTone(row.status)',
    'capabilityStatusTone(row.status)',
    "t('capabilityEmpty')",
    "t('skippedCapabilitiesTitle')",
    'row.reason',
    "t('capabilityRegistryTitle')",
    'capabilities?.registry',
  ]) {
    assert.ok(client.includes(marker), `CryptoProofClient includes ${marker}`);
  }
  assert.ok(!client.includes("status: 'available'"), 'never fabricates capability availability');
  assert.ok(!client.includes("'skipped' : 'available'"), 'never infers availability');
  const browserSpec = read('../tests/browser/crypto-impact.spec.mjs');
  assert.ok(browserSpec.includes('/api/v1/crypto/capabilities'));
  assert.ok(browserSpec.includes('signer_unavailable') || browserSpec.includes('capability_unavailable'));
});

test('crypto proof api paths, clients, types and static pages are wired', () => {
  assert.equal(apiPaths.settingsCrypto(), '/api/v1/settings/crypto');
  assert.equal(apiPaths.engagementCryptoProofs('eng/1'), '/api/v1/engagements/eng%2F1/crypto-proofs');
  assert.equal(apiPaths.cryptoProof('proof/1'), '/api/v1/crypto-proofs/proof%2F1');
  assert.equal(apiPaths.cryptoProofFindings('proof/1'), '/api/v1/crypto-proofs/proof%2F1/findings');
  assert.equal(apiPaths.cryptoProofPlans('proof/1'), '/api/v1/crypto-proofs/proof%2F1/plans');
  assert.equal(apiPaths.cryptoProofTransfers('proof/1'), '/api/v1/crypto-proofs/proof%2F1/transfers');
  assert.equal(apiPaths.cryptoProofStatus('proof/1'), '/api/v1/crypto-proofs/proof%2F1/status');
  assert.equal(apiPaths.cryptoProofPreview('proof/1'), '/api/v1/crypto-proofs/proof%2F1/preview');
  assert.equal(apiPaths.cryptoProofSignPreview('proof/1'), '/api/v1/crypto-proofs/proof%2F1/preview/sign');
  assert.equal(apiPaths.cryptoProofApprovals('proof/1'), '/api/v1/crypto-proofs/proof%2F1/approvals');
  assert.equal(apiPaths.cryptoProofApprove('proof/1'), '/api/v1/crypto-proofs/proof%2F1/approve');
  assert.equal(apiPaths.cryptoProofExecute('proof/1'), '/api/v1/crypto-proofs/proof%2F1/execute');
  assert.equal(apiPaths.cryptoProofVerify('proof/1'), '/api/v1/crypto-proofs/proof%2F1/verify');
  assert.equal(apiPaths.cryptoProofWaiver('proof/1'), '/api/v1/crypto-proofs/proof%2F1/waiver');
  assert.equal(
    apiPaths.cryptoCapabilities({engagement_id: 'eng/1', chain: 'evm', network: 'lab_local'}),
    '/api/v1/crypto/capabilities?engagement_id=eng%2F1&chain=evm&network=lab_local',
  );
  assert.equal(apiPaths.engagementCryptoConfig('eng/1'), '/api/v1/engagements/eng%2F1/crypto-config');
  assert.equal(apiPaths.engagementCryptoDestinations('eng/1'), '/api/v1/engagements/eng%2F1/crypto-destinations');
  assert.equal(
    apiPaths.engagementCryptoDestination('eng/1', 'dst/2'),
    '/api/v1/engagements/eng%2F1/crypto-destinations/dst%2F2',
  );
  assert.equal(apiPaths.engagementCryptoEvidence('eng/1'), '/api/v1/engagements/eng%2F1/evidence');
  assert.equal(apiPaths.evidenceRawPurpose('ev/1'), '/api/v1/evidence/ev%2F1/raw?purpose=ui_reveal');

  const api = read('../lib/api.ts');
  for (const fn of [
    'getCryptoSettings',
    'updateCryptoSettings',
    'getCryptoConfig',
    'updateCryptoConfig',
    'listCryptoDestinations',
    'createCryptoDestination',
    'deleteCryptoDestination',
    'listCryptoProofsForEngagement',
    'createCryptoProof',
    'getCryptoProof',
    'listCryptoProofFindings',
    'listCryptoProofPlans',
    'listCryptoProofTransfers',
    'getCryptoProofStatus',
    'previewCryptoProof',
    'signPreviewCryptoProof',
    'requestCryptoProofApprovals',
    'approveCryptoProof',
    'executeCryptoProof',
    'verifyCryptoProof',
    'waiveCryptoProof',
    'listCryptoCapabilities',
    'listCryptoEvidenceForEngagement',
    'getEvidenceRawForPurpose',
  ]) {
    assert.ok(new RegExp(`export (async )?function ${fn}\\(`).test(api), `api exports ${fn}`);
  }
  for (const path of [
    'settingsCrypto',
    'engagementCryptoProofs',
    'cryptoProof',
    'cryptoProofFindings',
    'cryptoProofPlans',
    'cryptoProofTransfers',
    'cryptoProofStatus',
    'cryptoProofPreview',
    'cryptoProofSignPreview',
    'cryptoProofApprovals',
    'cryptoProofApprove',
    'cryptoProofExecute',
    'cryptoProofVerify',
    'cryptoProofWaiver',
    'cryptoCapabilities',
    'engagementCryptoConfig',
    'engagementCryptoDestinations',
    'engagementCryptoDestination',
    'engagementCryptoEvidence',
    'evidenceRawPurpose',
  ]) {
    assert.ok(api.includes(`apiPaths.${path}(`), `api.ts consumes apiPaths.${path}`);
    assert.ok(read('../lib/apiPaths.d.mts').includes(`${path}:`), `apiPaths.d.mts declares ${path}`);
  }

  const types = read('../lib/types.ts');
  for (const name of [
    'CryptoSettings',
    'CryptoSettingsUpdateInput',
    'CryptoEngagementConfig',
    'CryptoRPCConfigInput',
    'CryptoDestination',
    'CryptoProofRun',
    'CryptoCreateProofInput',
    'CryptoWalletFinding',
    'CryptoSweepPlan',
    'CryptoProofPreviewResponse',
    'CryptoProofApprovalsResponse',
    'CryptoProofExecuteInput',
    'CryptoProofExecuteResponse',
    'CryptoProofVerifyResponse',
    'CryptoAssetTransfer',
    'CryptoTxEvidence',
    'CryptoEvidenceRow',
    'CryptoCapabilitiesResponse',
  ]) {
    assert.ok(types.includes(`export type ${name} = {`), `types declares ${name}`);
  }
  const proofType = typeBlock(types, 'CryptoProofRun');
  for (const field of ['id: string', 'status: string', 'chain: CryptoChain', 'network: CryptoNetwork', 'intent_hash?: string', 'plan_hash?: string', 'result_json?: unknown']) {
    assert.ok(proofType.includes(field), `CryptoProofRun includes ${field}`);
  }
  const evidenceType = typeBlock(types, 'CryptoEvidenceRow');
  for (const field of ['masked_preview: string', 'raw_available: boolean', 'class?: string', 'origin_class?: string', 'custody?: string']) {
    assert.ok(evidenceType.includes(field), `CryptoEvidenceRow includes ${field}`);
  }

  // Pure action gating keeps execute/verify/waive disabled until the API state allows them.
  assert.equal(proofActionAvailability({status: 'requested', intent_hash: '', plan_hash: ''}).canPreview, true);
  assert.equal(proofActionAvailability({status: 'requested'}).canExecute, false);
  assert.equal(proofActionAvailability({status: 'requested'}).canSignPreview, false);
  assert.equal(
    proofActionAvailability({status: 'previewed', intent_hash: 'sha256:a', plan_hash: 'sha256:b'})
      .canSignPreview,
    true,
  );
  assert.equal(proofActionAvailability({status: 'previewed', intent_hash: '', plan_hash: ''}).canSignPreview, false);
  assert.equal(proofActionAvailability({status: 'previewed', intent_hash: 'sha256:a', plan_hash: 'sha256:b'}).canRequestApprovals, true);
  assert.equal(proofActionAvailability({status: 'approved', intent_hash: 'sha256:a', plan_hash: 'sha256:b'}).canExecute, true);
  assert.equal(proofActionAvailability({status: 'broadcast'}).canVerify, true);
  assert.equal(proofActionAvailability({status: 'verified'}).canWaive, false);
  assert.equal(proofActionAvailability({status: 'previewed'}).canWaive, true);
  assert.equal(
    proofResultField({result_json: {approval_tool_id: 'appr-1'}}, 'approval_tool_id'),
    'appr-1',
  );
  assert.equal(proofResultField({result_json: '{"plan_id":"plan-1"}'}, 'plan_id'), 'plan-1');

  // Binary raw evidence is decoded as hex rather than lossy text.
  assert.deepEqual(decodeRawEvidenceBytes(new TextEncoder().encode('hello')), {
    kind: 'text',
    encoding: 'utf-8',
    text: 'hello',
  });
  assert.deepEqual(decodeRawEvidenceBytes(new Uint8Array([0x00, 0xff, 0x01])), {
    kind: 'binary',
    encoding: 'hex',
    text: '00ff01',
  });
  assert.deepEqual(decodeRawEvidenceBytes(new Uint8Array([0xff, 0xfe])), {
    kind: 'binary',
    encoding: 'hex',
    text: 'fffe',
  });
  assert.deepEqual(decodeRawEvidenceBytes(new Uint8Array([])), {
    kind: 'text',
    encoding: 'utf-8',
    text: '',
  });

  // Static routes and component boundaries.
  assert.ok(exists('../app/[locale]/crypto/page.tsx'));
  assert.ok(exists('../app/[locale]/settings/crypto/page.tsx'));
  assert.ok(exists('../components/CryptoProofClient.tsx'));
  assert.ok(exists('../components/EvidencePanel.tsx'));
  assert.ok(exists('../components/CryptoSettingsClient.tsx'));
  const page = read('../app/[locale]/crypto/page.tsx');
  assert.ok(page.includes("from '@/components/CryptoProofClient'"));
  assert.ok(page.includes('setRequestLocale(locale)'));
  assert.ok(!page.includes('useSearchParams'));
  assert.ok(!/\[[a-zA-Z]+\]/.test(page.replace('[locale]', '')));
  assert.ok(!page.includes('fetch('));
  assert.ok(read('../components/CryptoProofClient.tsx').startsWith("'use client';"));
  assert.ok(read('../components/EvidencePanel.tsx').startsWith("'use client';"));
  assert.ok(read('../components/CryptoSettingsClient.tsx').startsWith("'use client';"));

  // Enum vocabulary constants cover the closed domain sets.
  assert.deepEqual(CRYPTO_CHAINS, ['evm', 'solana', 'bitcoin']);
  assert.deepEqual(CRYPTO_NETWORKS, ['lab_local', 'testnet', 'mainnet']);
  assert.deepEqual(CRYPTO_PROOF_KINDS, ['key_discovery', 'wallet_inspection', 'lab_sweep', 'live_sweep']);
  assert.ok(CRYPTO_SOURCE_KINDS.includes('partner_flag'));
  assert.ok(CRYPTO_KEY_FORMATS.includes('solana_keypair'));
  assert.deepEqual(CRYPTO_ASSET_KINDS, ['native', 'erc20', 'spl', 'btc_utxo']);
  assert.deepEqual(CRYPTO_VERIFICATION_MODES, ['independent_rpc', 'shared_node', 'decode_only']);
  assert.ok(Object.keys(CRYPTO_EVIDENCE_KIND_LABEL_KEYS).includes('tx_proof'));

  // ATEC helper semantics.
  assert.equal(evidenceCanReveal({id: 'o1', class: 'operator', raw_available: true}), false);
  assert.equal(evidenceCanReveal({id: 'l1', class: 'lab_seed', raw_available: true}), false);
  assert.equal(isPromotedLabSeed({class: 'target_evidence', origin_class: 'lab_seed'}), true);
  assert.equal(evidenceCanReveal({id: 'p1', class: 'target_evidence', origin_class: 'lab_seed', raw_available: true}), true);
  assert.equal(evidenceDisplayPreview({class: 'operator', masked_preview: RAW_SENTINEL}), '[MASKED:operator]');
  assert.equal(evidenceDisplayPreview({class: 'lab_seed', masked_preview: RAW_SENTINEL}), '[MASKED:lab_seed]');
  assert.equal(evidenceRawNoticeKey({class: 'operator'}), 'operatorNotRendered');
  assert.equal(evidenceRawNoticeKey({class: 'lab_seed'}), 'labSeedMasked');
  assert.equal(evidenceRawNoticeKey({class: 'target_evidence', raw_available: false}), 'rawUnavailable');
});

test('TestSignPreviewAndMainnetFinalizeGating', () => {
  const signResult = {
    proof_id: 'proof-mainnet',
    status: 'previewed',
    sign_only: true,
    dry_run: true,
    transfer_id: 'tr-dry-1',
    tx_hash: '0x' + 'a'.repeat(64),
    transfer_state: {
      transfer_id: 'tr-dry-1',
      status: 'signed',
      tx_hash: '0x' + 'a'.repeat(64),
      raw_signed_artifact_id: 'art-1',
      signed_tx_sha256: 'sha256:' + 'b'.repeat(64),
      dry_run: true,
      skip_reason: 'dry_run',
    },
  };
  assert.deepEqual(signPreviewSummary(signResult), {
    transferId: 'tr-dry-1',
    status: 'signed',
    txHash: '0x' + 'a'.repeat(64),
    rawSignedArtifactId: 'art-1',
    signedTxSha256: 'sha256:' + 'b'.repeat(64),
    dryRun: true,
    signOnly: true,
  });
  assert.equal(mainnetSignPreviewComplete({network: 'lab_local'}, null), true);
  assert.equal(mainnetSignPreviewComplete({network: 'mainnet'}, null), false);
  assert.equal(mainnetSignPreviewComplete({network: 'mainnet'}, signResult), true);
  assert.equal(
    mainnetSignPreviewComplete(
      {network: 'mainnet'},
      {...signResult, dry_run: false, transfer_state: {...signResult.transfer_state, dry_run: false}},
    ),
    false,
  );
  assert.equal(
    mainnetSignPreviewComplete(
      {network: 'mainnet'},
      {...signResult, transfer_state: {...signResult.transfer_state, status: 'planned'}},
    ),
    false,
  );
  assert.equal(
    mainnetSignPreviewComplete(
      {network: 'mainnet'},
      {...signResult, sign_only: false, transfer_state: {...signResult.transfer_state, sign_only: false}},
    ),
    false,
  );

  const client = read('../components/CryptoProofClient.tsx');
  for (const marker of [
    'signPreviewCryptoProof',
    'async function runSignPreview()',
    'signPreviewSummary(signPreviewResult)',
    'mainnetSignPreviewComplete(proof, signPreviewResult)',
    'data-testid="sign-preview-button"',
    'data-testid="sign-preview-result"',
    "t('signPreviewTitle')",
    "t('signPreviewError')",
    "t('signPreviewNoBroadcast')",
    "t('mainnetSignPreviewRequired')",
    'isMainnetProof && !signPreviewOk',
    'disabled={signPreviewBusy || !availability.canSignPreview}',
  ]) {
    assert.ok(client.includes(marker), `CryptoProofClient includes ${marker}`);
  }
  const api = read('../lib/api.ts');
  assert.ok(api.includes('export function signPreviewCryptoProof('));
  assert.ok(api.includes('apiPaths.cryptoProofSignPreview(proofId)'));
  assert.ok(api.includes("jsonInit('POST', {})"));

  // Evidence list refreshes after preview, sign preview, execute and verify.
  const count = (client.match(/setEvidenceTick\(\(value\) => value \+ 1\)/g) ?? []).length;
  assert.ok(count >= 5, `evidence refresh after preview/execute/verify (count=${count})`);
  const runPreview = client.slice(client.indexOf('async function runPreview()'), client.indexOf('async function runSignPreview()'));
  assert.ok(runPreview.includes('setEvidenceTick((value) => value + 1)'), 'preview refreshes evidence');
  const runSign = client.slice(client.indexOf('async function runSignPreview()'), client.indexOf('async function requestApprovals()'));
  assert.ok(runSign.includes('signPreviewCryptoProof(proof.id)'), 'sign preview calls API');
  assert.ok(runSign.includes('setEvidenceTick((value) => value + 1)'), 'sign preview refreshes evidence');
  const runExecute = client.slice(client.indexOf('async function runExecute('), client.indexOf('async function runVerify()'));
  assert.ok(runExecute.includes('setEvidenceTick((value) => value + 1)'), 'execute refreshes evidence');
  const runVerify = client.slice(client.indexOf('async function runVerify()'), client.indexOf('async function runWaiver()'));
  assert.ok(runVerify.includes('setEvidenceTick((value) => value + 1)'), 'verify refreshes evidence');

  // Engagement switches clear config/form state and adopt default_network into
  // the create draft only when the draft is not initialized yet.
  assert.ok(client.includes('function initialCreateDraft(): CreateDraft'));
  const draftBlock = client.slice(client.indexOf('function initialCreateDraft()'), client.indexOf('export default function CryptoProofClient'));
  assert.ok(draftBlock.includes("network: ''"), 'initial draft network starts empty');
  assert.ok(client.includes('setCreateDraft(initialCreateDraft())'), 'engagement switch resets draft');
  assert.ok(client.includes('cfg.default_network || \'lab_local\''), 'config adopts default_network');
  assert.ok(client.includes('setCreateDraft((current) => ({...current, network: \'\'}));') || client.includes('setCreateDraft((current) => ({...current, network: \'\'}))'), 'load start clears draft network');
  const settingsClient = read('../components/CryptoSettingsClient.tsx');
  assert.ok(settingsClient.includes('}, [engagementId]);'), 'settings resets on engagement change');
  assert.ok(settingsClient.includes('setRpcRows([])'), 'settings clears rpc rows on engagement switch');
  assert.ok(settingsClient.includes('setDestinationAddress(\'\')'), 'settings clears destination form');
  assert.ok(settingsClient.includes('setConfig(null);\n      setDestinations([]);\n      setConfigError(\'\');\n      setConfigLoaded(false);'), 'settings clears config at load start/failure');

  const browserSpec = read('../tests/browser/crypto-impact.spec.mjs');
  assert.ok(browserSpec.includes('/api/v1/crypto-proofs/proof-mainnet/preview/sign'));
  assert.ok(browserSpec.includes('Sign-only dry-run preview'));
  assert.ok(browserSpec.includes('TestMainnetSignPreviewBeforeFinalize'));
});
