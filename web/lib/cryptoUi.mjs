// Pure framework-free helpers for the V5 crypto proof, raw evidence and
// settings UI. Kept in plain ESM so Node tests execute the real masking,
// confirmation, reveal, trigger and capability decisions instead of only
// grepping component source.

export const CRYPTO_MAINNET_CONFIRMATION_PHRASE =
  'I understand irreversible mainnet transfer';

export const CRYPTO_CHAINS = ['evm', 'solana', 'bitcoin'];
export const CRYPTO_NETWORKS = ['lab_local', 'testnet', 'mainnet'];
export const CRYPTO_PROOF_KINDS = [
  'key_discovery',
  'wallet_inspection',
  'lab_sweep',
  'live_sweep',
];
export const CRYPTO_SOURCE_KINDS = [
  'app_artifact',
  'source_archive',
  'log',
  'config',
  'db_dump',
  'env',
  'memory',
  'partner_flag',
  'lab',
];
export const CRYPTO_KEY_FORMATS = [
  'evm_private_key',
  'evm_keystore',
  'bip39_mnemonic',
  'bip32_xprv',
  'bitcoin_wif',
  'solana_keypair',
  'bitcoin_wallet_dat',
  'ctf_flag',
  'product_flag',
  'generic_secret',
];
export const CRYPTO_ASSET_KINDS = ['native', 'erc20', 'spl', 'btc_utxo'];
export const CRYPTO_VERIFICATION_MODES = [
  'independent_rpc',
  'shared_node',
  'decode_only',
];
export const CRYPTO_RPC_KINDS = ['execution', 'verifier'];
export const CRYPTO_CAPABILITY_NAMES = [
  'rpc',
  'signer',
  'token_enum',
  'keystore_decrypt',
  'frida',
  'anvil',
  'hardhat',
  'solana_validator',
  'bitcoind',
  'verifier',
  'independent_rpc',
  'token2022',
  'wallet_dat_parser',
];
export const CRYPTO_SECRET_CLASSES = ['operator', 'target_evidence', 'lab_seed'];

export const CRYPTO_CHAIN_LABEL_KEYS = {
  evm: 'chainEvm',
  solana: 'chainSolana',
  bitcoin: 'chainBitcoin',
};

export const CRYPTO_NETWORK_LABEL_KEYS = {
  lab_local: 'networkLabLocal',
  testnet: 'networkTestnet',
  mainnet: 'networkMainnet',
};

export const CRYPTO_PROOF_KIND_LABEL_KEYS = {
  key_discovery: 'proofKindKeyDiscovery',
  wallet_inspection: 'proofKindWalletInspection',
  lab_sweep: 'proofKindLabSweep',
  live_sweep: 'proofKindLiveSweep',
};

export const CRYPTO_SOURCE_KIND_LABEL_KEYS = {
  app_artifact: 'sourceKindAppArtifact',
  source_archive: 'sourceKindSourceArchive',
  log: 'sourceKindLog',
  config: 'sourceKindConfig',
  db_dump: 'sourceKindDbDump',
  env: 'sourceKindEnv',
  memory: 'sourceKindMemory',
  partner_flag: 'sourceKindPartnerFlag',
  lab: 'sourceKindLab',
};

export const CRYPTO_KEY_FORMAT_LABEL_KEYS = {
  evm_private_key: 'keyFormatEvmPrivateKey',
  evm_keystore: 'keyFormatEvmKeystore',
  bip39_mnemonic: 'keyFormatBip39Mnemonic',
  bip32_xprv: 'keyFormatBip32Xprv',
  bitcoin_wif: 'keyFormatBitcoinWif',
  solana_keypair: 'keyFormatSolanaKeypair',
  bitcoin_wallet_dat: 'keyFormatBitcoinWalletDat',
  ctf_flag: 'keyFormatCtfFlag',
  product_flag: 'keyFormatProductFlag',
  generic_secret: 'keyFormatGenericSecret',
  // Generic evidence formats accepted by the closed evidence kind/format map.
  credential: 'formatCredential',
  session_token: 'formatSessionToken',
  db_dump: 'formatDbDump',
  sql_dump: 'formatSqlDump',
  sqlite: 'formatSqlite',
  source_dump: 'formatSourceDump',
  source_archive: 'formatSourceArchive',
  archive: 'formatArchive',
  env_dump: 'formatEnvDump',
  dotenv: 'formatDotenv',
  message: 'formatMessage',
  text: 'formatText',
  json: 'formatJson',
  wallet_balance: 'formatWalletBalance',
  decimal: 'formatDecimal',
  tx_proof: 'formatTxProof',
  tx_hash: 'formatTxHash',
  receipt: 'formatReceipt',
  raw_tx: 'formatRawTx',
  other: 'formatOther',
  binary: 'formatBinary',
};

export const CRYPTO_ASSET_KIND_LABEL_KEYS = {
  native: 'assetKindNative',
  erc20: 'assetKindErc20',
  spl: 'assetKindSpl',
  btc_utxo: 'assetKindBtcUtxo',
};

export const CRYPTO_VERIFICATION_MODE_LABEL_KEYS = {
  independent_rpc: 'verifierModeIndependentRpc',
  shared_node: 'verifierModeSharedNode',
  decode_only: 'verifierModeDecodeOnly',
};

export const CRYPTO_RPC_KIND_LABEL_KEYS = {
  execution: 'rpcKindExecution',
  verifier: 'rpcKindVerifier',
};

export const CRYPTO_SECRET_CLASS_LABEL_KEYS = {
  operator: 'secretClassOperator',
  target_evidence: 'secretClassTargetEvidence',
  lab_seed: 'secretClassLabSeed',
};

export const CRYPTO_EVIDENCE_KIND_LABEL_KEYS = {
  private_key: 'evidenceKindPrivateKey',
  mnemonic: 'evidenceKindMnemonic',
  seed_phrase: 'evidenceKindSeedPhrase',
  keystore: 'evidenceKindKeystore',
  wif: 'evidenceKindWif',
  solana_keypair: 'evidenceKindSolanaKeypair',
  flag: 'evidenceKindFlag',
  credential: 'evidenceKindCredential',
  auth_token: 'evidenceKindAuthToken',
  session_token: 'evidenceKindSessionToken',
  db_dump: 'evidenceKindDbDump',
  source_dump: 'evidenceKindSourceDump',
  env_dump: 'evidenceKindEnvDump',
  message: 'evidenceKindMessage',
  private_message: 'evidenceKindPrivateMessage',
  wallet_balance: 'evidenceKindWalletBalance',
  crypto_balance: 'evidenceKindCryptoBalance',
  tx_proof: 'evidenceKindTxProof',
  user_data: 'evidenceKindUserData',
  receipt: 'evidenceKindReceipt',
  ledger_state: 'evidenceKindLedgerState',
  artifact: 'evidenceKindArtifact',
  other: 'evidenceKindOther',
};

export const CRYPTO_CAPABILITY_LABEL_KEYS = {
  rpc: 'capRpc',
  signer: 'capSigner',
  token_enum: 'capTokenEnum',
  keystore_decrypt: 'capKeystoreDecrypt',
  frida: 'capFrida',
  anvil: 'capAnvil',
  hardhat: 'capHardhat',
  solana_validator: 'capSolanaValidator',
  bitcoind: 'capBitcoind',
  verifier: 'capVerifier',
  independent_rpc: 'capIndependentRpc',
  token2022: 'capToken2022',
  wallet_dat_parser: 'capWalletDatParser',
};

export const CRYPTO_MILESTONE_LABEL_KEYS = {
  wallet_key_found: 'milestoneWalletKeyFound',
  wallet_balance_checked: 'milestoneWalletBalanceChecked',
  sweep_planned: 'milestoneSweepPlanned',
  sweep_approved: 'milestoneSweepApproved',
  sweep_broadcast: 'milestoneSweepBroadcast',
  sweep_confirmed: 'milestoneSweepConfirmed',
  sweep_skipped: 'milestoneSweepSkipped',
  verification_failed: 'milestoneVerificationFailed',
};

export const CRYPTO_PHASE_LABEL_KEYS = {
  lab: 'phaseLab',
  live: 'phaseLive',
};

export const CRYPTO_APPROVAL_KIND_LABEL_KEYS = {
  tool_invocation: 'approvalKindToolInvocation',
  impact_confirmation: 'approvalKindImpactConfirmation',
};

export const CRYPTO_CAP_FIELDS = [
  {key: 'max_proof_runs_per_day', labelKey: 'capProofRunsPerDay'},
  {key: 'max_findings_per_proof', labelKey: 'capFindingsPerProof'},
  {key: 'max_plans_per_day', labelKey: 'capPlansPerDay'},
  {key: 'max_transfers_per_plan', labelKey: 'capTransfersPerPlan'},
  {key: 'max_rpc_calls_per_run', labelKey: 'capRpcCallsPerRun'},
  {key: 'max_run_minutes', labelKey: 'capRunMinutes'},
  {key: 'max_capture_bytes', labelKey: 'capCaptureBytes'},
  {key: 'max_run_evidence_bytes', labelKey: 'capRunEvidenceBytes'},
  {key: 'max_destinations_per_engagement', labelKey: 'capDestinations'},
  {key: 'max_chains', labelKey: 'capChains'},
];

export const CRYPTO_PROOF_STATUSES = [
  'requested',
  'discovering',
  'planned',
  'previewed',
  'approval_pending',
  'approved',
  'executing',
  'broadcast',
  'verified',
  'failed',
  'blocked',
  'skipped',
  'waived',
];

export function labelKeyFor(map, value) {
  const key = String(value ?? '').trim().toLowerCase();
  return map && typeof map === 'object' ? map[key] || '' : '';
}

export function evidenceClassOf(row) {
  if (!row || typeof row !== 'object') return '';
  const value = row.class ?? row.secret_class ?? '';
  return String(value).trim().toLowerCase();
}

function provenanceObject(row) {
  const raw = row?.provenance_json;
  if (!raw) return {};
  if (typeof raw === 'object' && !Array.isArray(raw)) return raw;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  }
  return {};
}

export function isPromotedLabSeed(row) {
  if (!row || typeof row !== 'object') return false;
  if (evidenceClassOf(row) !== 'target_evidence') return false;
  if (String(row.origin_class ?? '').trim().toLowerCase() === 'lab_seed') return true;
  const provenance = provenanceObject(row);
  return (
    provenance.promoted_from === 'lab_seed' ||
    provenance.promoted_from_lab_seed === true ||
    provenance.promoted_from_lab_seed === 'true'
  );
}

export function isOperatorClass(row) {
  return evidenceClassOf(row) === 'operator';
}

// ATEC classes: target evidence is revealable only when the API reports raw
// availability; operator secrets are never rendered as raw; lab seeds stay
// masked unless promoted to target evidence.
export function evidenceCanReveal(row) {
  if (!row || typeof row !== 'object') return false;
  const id = typeof row.id === 'string' ? row.id.trim() : '';
  if (!id) return false;
  if (evidenceClassOf(row) !== 'target_evidence') return false;
  if (row.raw_available !== true) return false;
  if (typeof row.purged_at === 'string' && row.purged_at.trim() !== '') return false;
  if (row.purged_at && !String(row.purged_at).startsWith('0001-01-01')) return false;
  return true;
}

export function evidenceDisplayPreview(row) {
  if (!row || typeof row !== 'object') return '[MASKED]';
  const cls = evidenceClassOf(row);
  if (cls === 'operator') return '[MASKED:operator]';
  if (cls === 'lab_seed' && !isPromotedLabSeed(row)) return '[MASKED:lab_seed]';
  if (String(row.custody ?? '').trim().toLowerCase() === 'purged') return '[PURGED]';
  const preview = typeof row.masked_preview === 'string' ? row.masked_preview.trim() : '';
  if (preview) return preview;
  const kind = typeof row.kind === 'string' && row.kind.trim() ? row.kind.trim() : 'evidence';
  return `[MASKED:${kind}]`;
}

export function evidenceRawNoticeKey(row) {
  const cls = evidenceClassOf(row);
  if (cls === 'operator') return 'operatorNotRendered';
  if (cls === 'lab_seed' && !isPromotedLabSeed(row)) return 'labSeedMasked';
  if (!evidenceCanReveal(row)) return 'rawUnavailable';
  return '';
}

export function validateMainnetConfirmation(enabled, phrase) {
  if (!enabled) return true;
  return String(phrase ?? '').trim() === CRYPTO_MAINNET_CONFIRMATION_PHRASE;
}

export function buildCryptoSettingsPayload(state) {
  const enabled = Boolean(state?.mainnet_enabled);
  const phrase = typeof state?.confirm_mainnet === 'string' ? state.confirm_mainnet : '';
  if (enabled && !validateMainnetConfirmation(true, phrase)) {
    return {ok: false, errorKey: 'mainnetConfirmationRequired', payload: null};
  }
  const payload = {mainnet_enabled: enabled};
  const network = typeof state?.default_network === 'string' ? state.default_network.trim() : '';
  if (network) payload.default_network = network;
  if (enabled) payload.confirm_mainnet = CRYPTO_MAINNET_CONFIRMATION_PHRASE;
  if (state?.caps && typeof state.caps === 'object') payload.caps = state.caps;
  return {ok: true, errorKey: '', payload};
}

export function parsePositiveInt(value) {
  const text = String(value ?? '').trim();
  if (!/^[0-9]+$/.test(text)) return null;
  const parsed = Number(text);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) return null;
  return parsed;
}

export function mergeCapsDraft(baseCaps, draft) {
  const result = {
    ...(baseCaps && typeof baseCaps === 'object' ? baseCaps : {}),
  };
  for (const field of CRYPTO_CAP_FIELDS) {
    const raw = draft?.[field.key];
    if (raw === undefined || raw === null || String(raw).trim() === '') continue;
    const parsed = parsePositiveInt(raw);
    if (parsed === null) {
      return {ok: false, errorKey: 'capsInvalid', caps: null};
    }
    result[field.key] = parsed;
  }
  return {ok: true, errorKey: '', caps: result};
}

export function parseTokenAllowlistInput(value) {
  const parts = Array.isArray(value) ? value : String(value ?? '').split(/[\n,]/);
  const out = [];
  const seen = new Set();
  for (const part of parts) {
    const item = String(part ?? '').trim();
    if (!item || seen.has(item)) continue;
    seen.add(item);
    out.push(item);
  }
  return out;
}

export function validateDestinationDraft(draft) {
  const errors = {};
  const chain = typeof draft?.chain === 'string' ? draft.chain.trim().toLowerCase() : '';
  if (!CRYPTO_CHAINS.includes(chain)) errors.chain = 'destinationChainInvalid';
  const address = typeof draft?.address === 'string' ? draft.address.trim() : '';
  if (!address) errors.address = 'destinationAddressRequired';
  const label = typeof draft?.label === 'string' ? draft.label.trim() : '';
  if (label.length > 128) errors.label = 'destinationLabelTooLong';
  return errors;
}

export function buildDestinationPayload(draft) {
  const payload = {
    chain: String(draft?.chain ?? '').trim().toLowerCase(),
    address: String(draft?.address ?? '').trim(),
  };
  const label = String(draft?.label ?? '').trim();
  if (label) payload.label = label;
  return payload;
}

export function validateCreateProofDraft(draft, config) {
  const errors = {};
  const kind = String(draft?.kind ?? '').trim();
  if (!CRYPTO_PROOF_KINDS.includes(kind)) errors.kind = 'proofKindRequired';
  const chain = String(draft?.chain ?? '').trim();
  if (!CRYPTO_CHAINS.includes(chain)) errors.chain = 'proofChainRequired';
  const network = String(draft?.network ?? '').trim();
  if (!CRYPTO_NETWORKS.includes(network)) errors.network = 'proofNetworkRequired';
  if (
    network === 'mainnet' &&
    !(config && config.mainnet_enabled === true)
  ) {
    errors.network = 'mainnetDisabled';
  }
  const sourceKind = String(draft?.source_kind ?? '').trim();
  if (!CRYPTO_SOURCE_KINDS.includes(sourceKind)) {
    errors.source_kind = 'proofSourceKindRequired';
  }
  return errors;
}

export function buildCreateProofPayload(draft) {
  const payload = {
    kind: String(draft?.kind ?? '').trim(),
    chain: String(draft?.chain ?? '').trim(),
    network: String(draft?.network ?? '').trim() || 'lab_local',
    source_kind: String(draft?.source_kind ?? '').trim(),
  };
  for (const field of ['source_ref', 'key_finding_id', 'destination_id']) {
    const value = String(draft?.[field] ?? '').trim();
    if (value) payload[field] = value;
  }
  if (draft?.dry_run === true) payload.dry_run = true;
  return payload;
}

export function parseMaybeObject(value) {
  if (value && typeof value === 'object' && !Array.isArray(value)) return value;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
      } catch {
        return {};
      }
    }
  }
  return {};
}

export function proofResultField(proof, key) {
  const result = parseMaybeObject(proof?.result_json);
  const value = result[key];
  return typeof value === 'string' ? value.trim() : '';
}

export function proofResultFieldOr(proof, key, fallback = '') {
  const value = proofResultField(proof, key);
  return value || (typeof fallback === 'string' ? fallback.trim() : '');
}

export function proofActionAvailability(proof) {
  const status = String(proof?.status ?? '').trim().toLowerCase();
  const hasHashes = Boolean(
    String(proof?.intent_hash ?? '').trim() && String(proof?.plan_hash ?? '').trim(),
  );
  const canSignPreviewStatus = ['planned', 'previewed', 'approval_pending'].includes(status);
  return {
    canPreview: ['requested', 'discovering', 'planned', 'previewed'].includes(status),
    canSignPreview: canSignPreviewStatus && hasHashes,
    canRequestApprovals:
      ['planned', 'previewed', 'approval_pending'].includes(status) && hasHashes,
    canFinalizeApproval: ['planned', 'previewed', 'approval_pending'].includes(status),
    canExecute: ['approved', 'executing', 'broadcast', 'verified'].includes(status),
    canVerify: ['broadcast', 'verified'].includes(status),
    canWaive: [
      'requested',
      'discovering',
      'planned',
      'previewed',
      'approval_pending',
      'blocked',
      'skipped',
      'failed',
    ].includes(status),
  };
}

export function signPreviewSummary(result) {
  if (!result || typeof result !== 'object') return null;
  const state = parseMaybeObject(result.transfer_state);
  const transferId = String(result.transfer_id ?? state.transfer_id ?? '').trim();
  const status = String(state.status ?? '').trim().toLowerCase();
  const txHash = String(result.tx_hash ?? state.tx_hash ?? '').trim();
  const rawSignedArtifactId = String(state.raw_signed_artifact_id ?? '').trim();
  const signedTxSha256 = String(state.signed_tx_sha256 ?? '').trim();
  const dryRun = result.dry_run === true || state.dry_run === true;
  const signOnly = result.sign_only === true || state.sign_only === true;
  return {
    transferId,
    status,
    txHash,
    rawSignedArtifactId,
    signedTxSha256,
    dryRun,
    signOnly,
  };
}

// Mainnet approval finalization requires a completed sign-only dry-run preview
// transfer on the backend (CheckLiveGate -> crypto_dry_run_required). The UI
// uses this helper to keep finalization disabled until that preview succeeds.
export function mainnetSignPreviewComplete(proof, signPreview) {
  if (String(proof?.network ?? '').trim().toLowerCase() !== 'mainnet') return true;
  const summary = signPreviewSummary(signPreview);
  if (!summary) return false;
  return Boolean(
    summary.dryRun &&
      summary.signOnly &&
      summary.transferId &&
      summary.status === 'signed',
  );
}

export function buildApprovePayload(proof, approvalRequest) {
  const toolApprovalId =
    String(approvalRequest?.tool_approval_id ?? '').trim() ||
    proofResultField(proof, 'approval_tool_id');
  const toolHash =
    String(approvalRequest?.tool_hash ?? '').trim() ||
    proofResultField(proof, 'tool_approval_hash');
  const intentHash =
    String(approvalRequest?.intent_hash ?? '').trim() ||
    String(proof?.intent_hash ?? '').trim();
  const impactApprovalId =
    String(approvalRequest?.impact_approval_id ?? '').trim() ||
    proofResultField(proof, 'approval_confirmation_id');
  const impactHash =
    String(approvalRequest?.impact_hash ?? '').trim() ||
    proofResultField(proof, 'impact_approval_hash');
  const payload = {
    tool_approval_id: toolApprovalId,
    tool_hash: toolHash,
    intent_hash: intentHash,
  };
  if (impactApprovalId) payload.impact_approval_id = impactApprovalId;
  if (impactHash) payload.impact_hash = impactHash;
  return payload;
}

export function buildExecutePayload(proof, approvalRequest, dryRun) {
  const payload = {dry_run: Boolean(dryRun)};
  const planId =
    String(approvalRequest?.plan_id ?? '').trim() ||
    proofResultField(proof, 'plan_id');
  if (planId) payload.plan_id = planId;
  const intentHash =
    String(proof?.intent_hash ?? '').trim() ||
    String(approvalRequest?.intent_hash ?? '').trim();
  if (intentHash) payload.intent_hash = intentHash;
  const planHash =
    String(proof?.plan_hash ?? '').trim() ||
    String(approvalRequest?.plan_hash ?? '').trim();
  if (planHash) payload.plan_hash = planHash;
  const toolApprovalId =
    proofResultField(proof, 'approval_tool_id') ||
    String(approvalRequest?.tool_approval_id ?? '').trim();
  if (toolApprovalId) payload.tool_approval_id = toolApprovalId;
  const toolHash =
    proofResultField(proof, 'tool_approval_hash') ||
    String(approvalRequest?.tool_hash ?? '').trim();
  if (toolHash) payload.tool_hash = toolHash;
  const impactApprovalId =
    proofResultField(proof, 'approval_confirmation_id') ||
    String(approvalRequest?.impact_approval_id ?? '').trim();
  if (impactApprovalId) payload.impact_approval_id = impactApprovalId;
  const impactHash =
    proofResultField(proof, 'impact_approval_hash') ||
    String(approvalRequest?.impact_hash ?? '').trim();
  if (impactHash) payload.impact_hash = impactHash;
  return payload;
}

export function cryptoTriggersForProof(triggers, proofId) {
  const list = Array.isArray(triggers) ? triggers : [];
  const wanted = typeof proofId === 'string' ? proofId.trim() : '';
  return list.filter((trig) => {
    if (!trig || typeof trig !== 'object') return false;
    const dedupe = typeof trig.dedupe_key === 'string' ? trig.dedupe_key.trim() : '';
    const payload = parseMaybeObject(trig.payload);
    const payloadProof = typeof payload.proof_run_id === 'string' ? payload.proof_run_id.trim() : '';
    const isCrypto = dedupe.startsWith('crypto:') || payloadProof !== '';
    if (!isCrypto) return false;
    if (!wanted) return true;
    return dedupe.startsWith(`crypto:${wanted}:`) || payloadProof === wanted;
  });
}

export function triggerMilestone(trigger) {
  const payload = parseMaybeObject(trigger?.payload);
  if (typeof payload.milestone === 'string' && payload.milestone.trim()) {
    return payload.milestone.trim();
  }
  const dedupe = typeof trigger?.dedupe_key === 'string' ? trigger.dedupe_key.trim() : '';
  const parts = dedupe.split(':');
  return parts.length >= 3 ? parts.slice(2).join(':') : '';
}

export function telegramDeliveryState(trigger) {
  const notified = Boolean(trigger && trigger.notified === true);
  return {
    notified,
    labelKey: notified ? 'telegramNotified' : 'telegramNotDispatched',
    tone: notified ? 'success' : 'neutral',
  };
}

export function capabilitySkipRows(rows) {
  const list = Array.isArray(rows) ? rows : [];
  return list.filter((row) => row && typeof row === 'object' && row.status !== 'available');
}

export function capabilityLabelKey(name) {
  return labelKeyFor(CRYPTO_CAPABILITY_LABEL_KEYS, name);
}

export function previewFromPlan(plan) {
  if (!plan || typeof plan !== 'object') return null;
  const items = Array.isArray(plan.items) ? plan.items : [];
  const assets = items.map((item) => ({
    asset_kind: item.asset_kind,
    asset_id: item.asset_id,
    symbol: item.symbol,
    decimals: item.decimals,
    amount_atomic: item.amount_atomic,
    balance_before_atomic: item.balance_before_atomic,
    transferable: item.transferable !== false && item.amount_atomic !== '0',
    skip_reason: item.skip_reason,
  }));
  const skips = items
    .filter((item) => item.transferable === false || item.skip_reason)
    .map((item) => ({
      asset_kind: item.asset_kind,
      asset_id: item.asset_id,
      symbol: item.symbol,
      reason: item.skip_reason,
    }));
  const rawFees = plan.fee_policy ?? plan.fees ?? plan.fee_policy_json ?? {};
  const feeObject =
    rawFees && typeof rawFees === 'object' && !Array.isArray(rawFees)
      ? rawFees
      : parseMaybeObject(rawFees);
  return {
    plan_id: plan.id,
    chain: plan.chain,
    network: plan.network,
    from_address: plan.from_address,
    to_address: plan.destination_address,
    assets,
    items: assets,
    fees: feeObject,
    skips,
    findings: [],
    intent_hash: plan.intent_hash || '',
    plan_hash: plan.plan_hash || '',
    status: plan.status || '',
    dry_run: true,
  };
}

export function decodeRawEvidenceBytes(value) {
  let bytes;
  if (value instanceof Uint8Array) {
    bytes = value;
  } else if (value instanceof ArrayBuffer) {
    bytes = new Uint8Array(value);
  } else if (ArrayBuffer.isView(value)) {
    bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  } else if (Array.isArray(value)) {
    bytes = Uint8Array.from(value);
  } else {
    return {kind: 'text', encoding: 'utf-8', text: ''};
  }
  if (bytes.length === 0) return {kind: 'text', encoding: 'utf-8', text: ''};
  let binary = false;
  for (const byte of bytes) {
    if (byte === 0 || (byte < 0x20 && byte !== 0x09 && byte !== 0x0a && byte !== 0x0d)) {
      binary = true;
      break;
    }
  }
  let text = '';
  try {
    text = new TextDecoder('utf-8', {fatal: true}).decode(bytes);
  } catch {
    binary = true;
  }
  if (binary) {
    const hex = Array.from(bytes)
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join('');
    return {kind: 'binary', encoding: 'hex', text: hex};
  }
  return {kind: 'text', encoding: 'utf-8', text};
}

export function previewSkipRows(preview) {
  if (!preview || typeof preview !== 'object') return [];
  const out = Array.isArray(preview.skips) ? preview.skips.slice() : [];
  const assets = Array.isArray(preview.assets)
    ? preview.assets
    : Array.isArray(preview.items)
      ? preview.items
      : [];
  for (const asset of assets) {
    if (asset && asset.transferable === false) {
      const already = out.some(
        (skip) =>
          skip &&
          skip.asset_kind === asset.asset_kind &&
          (skip.asset_id || '') === (asset.asset_id || ''),
      );
      if (!already) {
        out.push({
          asset_kind: asset.asset_kind,
          asset_id: asset.asset_id,
          symbol: asset.symbol,
          reason: asset.skip_reason,
        });
      }
    }
  }
  return out;
}

export function findingEvidenceRow(finding, evidenceRows) {
  const evidenceId = typeof finding?.evidence_id === 'string' ? finding.evidence_id.trim() : '';
  if (!evidenceId) return null;
  const rows = Array.isArray(evidenceRows) ? evidenceRows : [];
  const match = rows.find((row) => row && row.id === evidenceId);
  if (match) return match;
  return {
    id: evidenceId,
    finding_id: finding.id,
    kind: 'private_key',
    format: finding.format,
    chain: finding.chain,
    address: finding.address,
    masked_preview: finding.masked_preview,
    raw_available: false,
    class: 'target_evidence',
  };
}
