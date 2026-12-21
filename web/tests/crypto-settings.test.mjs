import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  CRYPTO_CAP_FIELDS,
  CRYPTO_MAINNET_CONFIRMATION_PHRASE,
  buildCryptoSettingsPayload,
  buildDestinationPayload,
  buildCreateProofPayload,
  validateCreateProofDraft,
  mergeCapsDraft,
  parsePositiveInt,
  parseTokenAllowlistInput,
  validateDestinationDraft,
  validateMainnetConfirmation,
} from '../lib/cryptoUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('TestMainnetConfirmationCopy', () => {
  assert.equal(CRYPTO_MAINNET_CONFIRMATION_PHRASE, 'I understand irreversible mainnet transfer');
  assert.equal(validateMainnetConfirmation(false, ''), true);
  assert.equal(validateMainnetConfirmation(true, ''), false);
  assert.equal(validateMainnetConfirmation(true, 'wrong phrase'), false);
  assert.equal(
    validateMainnetConfirmation(true, 'I understand irreversible mainnet transfer'),
    true,
  );

  const missing = buildCryptoSettingsPayload({
    mainnet_enabled: true,
    confirm_mainnet: 'wrong',
    default_network: 'lab_local',
  });
  assert.equal(missing.ok, false);
  assert.equal(missing.errorKey, 'mainnetConfirmationRequired');
  assert.equal(missing.payload, null);

  const enabled = buildCryptoSettingsPayload({
    mainnet_enabled: true,
    confirm_mainnet: CRYPTO_MAINNET_CONFIRMATION_PHRASE,
    default_network: 'lab_local',
    caps: {max_transfers_per_plan: 3},
  });
  assert.equal(enabled.ok, true);
  assert.deepEqual(enabled.payload, {
    mainnet_enabled: true,
    default_network: 'lab_local',
    confirm_mainnet: 'I understand irreversible mainnet transfer',
    caps: {max_transfers_per_plan: 3},
  });

  const disabled = buildCryptoSettingsPayload({
    mainnet_enabled: false,
    confirm_mainnet: '',
    default_network: 'testnet',
  });
  assert.equal(disabled.ok, true);
  assert.deepEqual(disabled.payload, {mainnet_enabled: false, default_network: 'testnet'});
  assert.ok(!('confirm_mainnet' in disabled.payload), 'disabling mainnet never sends a phrase');

  assert.ok(
    en.Crypto.mainnetConfirmationHint.includes('I understand irreversible mainnet transfer'),
    'EN confirmation hint carries the exact API phrase',
  );
  assert.ok(
    vi.Crypto.mainnetConfirmationHint.includes('I understand irreversible mainnet transfer'),
    'VI confirmation hint carries the exact API phrase',
  );
  assert.equal(
    en.Crypto.mainnetConfirmationPlaceholder,
    'I understand irreversible mainnet transfer',
  );
  assert.equal(en.Crypto.mainnetDisabled, 'Mainnet disabled');
  assert.notEqual(en.Crypto.mainnetDisabled, vi.Crypto.mainnetDisabled);

  const settings = read('../components/CryptoSettingsClient.tsx');
  for (const marker of [
    "useTranslations('Crypto')",
    'CRYPTO_MAINNET_CONFIRMATION_PHRASE',
    'validateMainnetConfirmation(mainnetEnabled, confirmMainnet)',
    'buildCryptoSettingsPayload(',
    'updateCryptoSettings(',
    'getCryptoSettings(',
    'const [mainnetEnabled, setMainnetEnabled] = useState(false);',
    "t('mainnetConfirmationHint')",
    "t('mainnetDisabledDefaultHint')",
    "t('mainnetDisabled')",
    "t('mainnetEnabled')",
    'disabled={savingSettings || (mainnetEnabled && !mainnetPhraseValid)}',
    'data-testid="crypto-settings"',
  ]) {
    assert.ok(settings.includes(marker), `CryptoSettingsClient includes ${marker}`);
  }
  assert.ok(!settings.includes('mainnet_enabled: true'), 'mainnet is never hardcoded enabled');
  assert.ok(!settings.includes('dangerouslySetInnerHTML'));
  assert.ok(!settings.includes('localStorage'));
  assert.ok(!settings.includes('console.'));

  const browserSpec = read('../tests/browser/crypto-impact.spec.mjs');
  assert.ok(browserSpec.includes('I understand irreversible mainnet transfer'));
  assert.ok(browserSpec.includes('confirm_mainnet'));
  assert.ok(browserSpec.includes('mainnet_enabled'));
});

test('crypto settings tab, api wiring, masked RPC refs, caps and destinations CRUD', () => {
  assert.equal(apiPaths.settingsCrypto(), '/api/v1/settings/crypto');
  assert.equal(apiPaths.engagementCryptoConfig('eng/1'), '/api/v1/engagements/eng%2F1/crypto-config');
  assert.equal(apiPaths.engagementCryptoDestinations('eng/1'), '/api/v1/engagements/eng%2F1/crypto-destinations');
  assert.equal(
    apiPaths.engagementCryptoDestination('eng/1', 'dst/1'),
    '/api/v1/engagements/eng%2F1/crypto-destinations/dst%2F1',
  );

  assert.equal(parsePositiveInt('5'), 5);
  assert.equal(parsePositiveInt('0'), null);
  assert.equal(parsePositiveInt('-1'), null);
  assert.equal(parsePositiveInt('1.5'), null);
  assert.equal(parsePositiveInt('abc'), null);
  const baseCaps = {
    max_transfers_per_plan: 10,
    amount_caps: {lab_local: {evm: '100'}},
    fee_caps: {evm: {lab_local: {max_fee_atomic: '10'}}},
  };
  const merged = mergeCapsDraft(baseCaps, {max_transfers_per_plan: '4'});
  assert.equal(merged.ok, true);
  assert.equal(merged.caps.max_transfers_per_plan, 4);
  assert.deepEqual(merged.caps.amount_caps, {lab_local: {evm: '100'}});
  assert.deepEqual(merged.caps.fee_caps, {evm: {lab_local: {max_fee_atomic: '10'}}});
  assert.equal(mergeCapsDraft(baseCaps, {max_transfers_per_plan: '-2'}).errorKey, 'capsInvalid');
  for (const field of CRYPTO_CAP_FIELDS) {
    assert.ok(en.Crypto[field.labelKey] && vi.Crypto[field.labelKey], `${field.labelKey} translated`);
    assert.notEqual(en.Crypto[field.labelKey], vi.Crypto[field.labelKey]);
  }

  assert.deepEqual(parseTokenAllowlistInput('a, b\n a ,, c'), ['a', 'b', 'c']);
  assert.deepEqual(parseTokenAllowlistInput(['x', ' x ', 'y']), ['x', 'y']);

  assert.deepEqual(validateDestinationDraft({chain: 'cosmos', address: '', label: ''}), {
    chain: 'destinationChainInvalid',
    address: 'destinationAddressRequired',
  });
  assert.deepEqual(validateDestinationDraft({chain: 'evm', address: '0xabc', label: 'custody'}), {});
  assert.deepEqual(buildDestinationPayload({chain: 'EVM', address: ' 0xabc ', label: ' '}), {
    chain: 'evm',
    address: '0xabc',
  });

  assert.deepEqual(
    validateCreateProofDraft(
      {kind: 'lab_sweep', chain: 'evm', network: 'mainnet', source_kind: 'lab'},
      {mainnet_enabled: false},
    ),
    {network: 'mainnetDisabled'},
  );
  assert.deepEqual(
    validateCreateProofDraft(
      {kind: 'lab_sweep', chain: 'evm', network: 'mainnet', source_kind: 'lab'},
      {mainnet_enabled: true},
    ),
    {},
  );
  assert.deepEqual(
    buildCreateProofPayload({
      kind: 'lab_sweep',
      chain: 'evm',
      network: '',
      source_kind: 'lab',
      source_ref: ' lab-1 ',
      key_finding_id: '',
      destination_id: 'dst-1',
    }),
    {
      kind: 'lab_sweep',
      chain: 'evm',
      network: 'lab_local',
      source_kind: 'lab',
      source_ref: 'lab-1',
      destination_id: 'dst-1',
    },
  );

  const client = read('../components/CryptoSettingsClient.tsx');
  for (const fn of [
    'getCryptoSettings',
    'updateCryptoSettings',
    'getCryptoConfig',
    'updateCryptoConfig',
    'listCryptoDestinations',
    'createCryptoDestination',
    'deleteCryptoDestination',
    'listEngagements',
  ]) {
    assert.ok(client.includes(fn), `CryptoSettingsClient uses ${fn}`);
  }
  for (const marker of [
    "useTranslations('Crypto')",
    'displayRpcRef(endpoint)',
    "endpoint.url_ref_masked || '[MASKED]'",
    'validateDestinationDraft(',
    'buildDestinationPayload(',
    'buildCryptoSettingsPayload(',
    'mergeCapsDraft(',
    'parseTokenAllowlistInput(',
    "t('rpcMaskedNotice')",
    "t('rpcReplaceWarning')",
    "t('destinationsTitle')",
    "t('destinationAdd')",
    "t('destinationRevoke')",
    "t('capsTitle')",
    "t('feeCapsTitle')",
    "t('amountCapsTitle')",
  ]) {
    assert.ok(client.includes(marker), `CryptoSettingsClient includes ${marker}`);
  }
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!client.includes('localStorage'));
  assert.ok(!client.includes('sessionStorage'));
  assert.ok(!client.includes('console.'));

  // The masked RPC reference is never rendered raw even if a response carries
  // both fields; displayRpcRef prefers url_ref_masked and falls back to a mask.
  const displayBlock = client.slice(
    client.indexOf('function displayRpcRef('),
    client.indexOf('function displayRpcRef(') + 180,
  );
  assert.ok(displayBlock.includes('endpoint.url_ref_masked || \'[MASKED]\''));
  assert.ok(!displayBlock.includes('endpoint.url_ref '), 'never renders raw url_ref');

  const layout = read('../app/[locale]/settings/layout.tsx');
  assert.ok(layout.includes("href: '/settings/crypto'"), 'Settings layout links crypto tab');
  assert.ok(layout.includes("labelKey: 'tabCrypto'"), 'crypto tab label key');
  assert.ok(en.Settings.tabCrypto && vi.Settings.tabCrypto);
  assert.notEqual(en.Settings.tabCrypto, vi.Settings.tabCrypto);
  assert.ok(!layout.includes('useSearchParams'));

  const page = read('../app/[locale]/settings/crypto/page.tsx');
  assert.ok(page.includes("from '@/components/CryptoSettingsClient'"));
  assert.ok(page.includes('setRequestLocale(locale)'));
  assert.ok(!page.includes('useSearchParams'));
  assert.ok(!/\[[a-zA-Z]+\]/.test(page.replace('[locale]', '')));
  assert.ok(!page.includes('fetch('));

  // Sidebar nav is additive and translated.
  const sidebar = read('../components/Sidebar.tsx');
  assert.ok(sidebar.includes("{href: '/crypto', labelKey: 'crypto', icon: 'crypto', matchPrefix: '/crypto'}"));
  assert.ok(sidebar.includes("case 'crypto':"));
  assert.ok(en.Nav.crypto && vi.Nav.crypto);
  assert.notEqual(en.Nav.crypto, vi.Nav.crypto);
  assert.ok(exists('../tests/browser/crypto-impact.spec.mjs'));

  // Browser spec covers settings mainnet confirmation and destination CRUD.
  const browserSpec = read('../tests/browser/crypto-impact.spec.mjs');
  assert.ok(browserSpec.includes('/en/settings/crypto'));
  assert.ok(browserSpec.includes('/api/v1/settings/crypto'));
  assert.ok(browserSpec.includes('/crypto-destinations'));
  assert.ok(browserSpec.includes('Register destination'));
  assert.ok(browserSpec.includes('I understand irreversible mainnet transfer'));
});
