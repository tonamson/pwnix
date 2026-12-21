import {test, expect} from '@playwright/test';
import {createServer} from 'node:http';
import {existsSync, readFileSync, statSync} from 'node:fs';
import {extname, join, normalize, resolve} from 'node:path';

const SMOKE_RAW = process.env.PWNIX_WEB_BROWSER_SMOKE ?? process.env.RT_WEB_BROWSER_SMOKE;
const SMOKE_ENABLED = typeof SMOKE_RAW === 'string' && SMOKE_RAW.trim() !== '';

const OUT_DIR = resolve(process.cwd(), 'out');
const EXPORT_READY =
  existsSync(join(OUT_DIR, 'en', 'crypto.html')) &&
  existsSync(join(OUT_DIR, 'vi', 'crypto.html')) &&
  existsSync(join(OUT_DIR, 'en', 'settings', 'crypto.html')) &&
  existsSync(join(OUT_DIR, 'vi', 'settings', 'crypto.html'));
const RUN_ENABLED = SMOKE_ENABLED || EXPORT_READY;

if (!RUN_ENABLED) {
  console.log(
    'SKIP: static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; skipping V5 crypto browser checks.',
  );
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
};

let server;
let baseURL = '';

function isFile(candidate) {
  try {
    return statSync(candidate).isFile();
  } catch {
    return false;
  }
}

function resolveStaticFile(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes('\0')) return null;
  const segments = decoded.split('/').filter(Boolean);
  if (segments.some((segment) => segment === '..' || segment === '.')) return null;
  const rel = segments.join('/');
  const candidates = [];
  if (rel === '') {
    candidates.push(join(OUT_DIR, 'index.html'));
  } else {
    candidates.push(join(OUT_DIR, rel));
    if (!rel.endsWith('.html')) candidates.push(join(OUT_DIR, `${rel}.html`));
    candidates.push(join(OUT_DIR, rel, 'index.html'));
  }
  for (const candidate of candidates) {
    const normalized = normalize(candidate);
    if (!normalized.startsWith(OUT_DIR)) continue;
    if (isFile(normalized)) return normalized;
  }
  return null;
}

const RAW_SENTINEL = [
  'RAW TARGET EVIDENCE',
  'SENTINEL_RAW_TARGET_EVIDENCE_9f3a',
  '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318',
].join('\n');

const MASKED_PREVIEW = '0x4c08…2318';
const EVM_ADDRESS = '0x4c0883a69102937d6231471b5dbb6204fe512961';
const DEST_ADDRESS = '0x00000000000000000000000000000000000000aa';
const TOKEN_ADDRESS = '0x00000000000000000000000000000000000000bb';
const CONFIRM_PHRASE = 'I understand irreversible mainnet transfer';
const NOW = '2026-12-21T12:00:00Z';

test.describe('V5 crypto proof, raw evidence and settings UI', () => {
  test.skip(
    !RUN_ENABLED,
    'static export not found and PWNIX_WEB_BROWSER_SMOKE is unset; V5 crypto browser checks skipped',
  );

  test.beforeAll(async () => {
    if (!RUN_ENABLED) return;
    if (!EXPORT_READY) {
      throw new Error(
        `Static export not found at ${OUT_DIR}; build the web app before running the V5 crypto browser check.`,
      );
    }
    server = createServer((req, res) => {
      try {
        const url = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (url.pathname === '/favicon.ico' && !resolveStaticFile('/favicon.ico')) {
          res.statusCode = 204;
          res.end();
          return;
        }
        const file = resolveStaticFile(url.pathname);
        if (!file) {
          res.statusCode = 404;
          res.setHeader('Content-Type', 'text/plain');
          res.end('not found');
          return;
        }
        res.statusCode = 200;
        res.setHeader('Content-Type', MIME[extname(file)] ?? 'application/octet-stream');
        res.end(readFileSync(file));
      } catch {
        res.statusCode = 500;
        res.end('error');
      }
    });
    await new Promise((resolvePromise, reject) => {
      server?.once('error', reject);
      server?.listen(0, '127.0.0.1', resolvePromise);
    });
    const address = server.address();
    if (!address || typeof address === 'string') {
      throw new Error('static server did not bind a TCP address');
    }
    baseURL = `http://127.0.0.1:${address.port}`;
  });

  test.afterAll(async () => {
    if (!server) return;
    await new Promise((resolvePromise) => server?.close(() => resolvePromise()));
    server = undefined;
  });

  function trackErrors(page) {
    const errors = [];
    const consoleMessages = [];
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
    page.on('console', (msg) => {
      consoleMessages.push(msg.text());
      if (msg.type() === 'error' && !/Failed to load resource/i.test(msg.text())) {
        errors.push(`console: ${msg.text()}`);
      }
    });
    return {errors, consoleMessages};
  }

  async function mockApi(page, handler) {
    const requests = [];
    await page.route('**/api/v1/**', async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() === 'POST' && url.pathname === '/api/v1/auth/bootstrap') {
        await route.fulfill({status: 204});
        return;
      }
      const rawBody = request.postData();
      const contentType = request.headers()['content-type'] ?? '';
      let body = null;
      if (rawBody && contentType.includes('application/json')) {
        try {
          body = JSON.parse(rawBody);
        } catch {
          body = rawBody;
        }
      }
      const ctx = {
        method: request.method(),
        path: url.pathname,
        search: url.search,
        url: url.toString(),
        params: url.searchParams,
        body,
        rawBody,
      };
      requests.push(ctx);
      let result;
      try {
        result = await handler(ctx);
      } catch (err) {
        result = {status: 500, body: {error: {code: 'mock_failed', message: String(err)}}};
      }
      if (!result) {
        await route.fulfill({
          status: 404,
          contentType: 'application/json',
          body: JSON.stringify({
            error: {code: 'not_found', message: `unmocked ${ctx.method} ${ctx.path}`},
          }),
        });
        return;
      }
      if (result.raw !== undefined) {
        await route.fulfill({
          status: result.status ?? 200,
          contentType: result.contentType ?? 'application/octet-stream',
          headers: result.headers ?? {},
          body: result.raw,
        });
        return;
      }
      await route.fulfill({
        status: result.status ?? 200,
        contentType: 'application/json',
        headers: {'Cache-Control': 'no-store', ...(result.headers ?? {})},
        body: JSON.stringify(result.body ?? null),
      });
    });
    return requests;
  }

  async function gotoOperator(page, path) {
    await page.addInitScript(() => {
      try {
        window.localStorage.setItem('rt_token', 'browser-smoke-operator-token');
      } catch {
        // Ignore unavailable localStorage.
      }
    });
    await page.goto(`${baseURL}${path}`, {waitUntil: 'domcontentloaded'});
  }

  test('TestCryptoProofFlowENAndVI', async ({page}) => {
    const {errors, consoleMessages} = trackErrors(page);
    const rawResponses = [];
    page.on('response', (response) => {
      if (response.url().includes('/api/v1/evidence/ev-1/raw')) {
        rawResponses.push({url: response.url(), headers: response.headers()});
      }
    });

    const caps = {
      max_proof_runs_per_day: 20,
      max_findings_per_proof: 200,
      max_plans_per_day: 50,
      max_transfers_per_plan: 10,
      max_rpc_calls_per_run: 1000,
      max_run_minutes: 30,
      max_capture_bytes: 8388608,
      max_run_evidence_bytes: 268435456,
      max_destinations_per_engagement: 10,
      max_chains: 3,
      amount_caps: {lab_local: {evm: '100000000000000000000', solana: '1000000000000', bitcoin: '1000000000'}},
      fee_caps: {evm: {lab_local: {max_fee_atomic: '100000000000', max_priority_fee_atomic: '10000000000', max_total_fee_atomic: '100000000000000000', max_fee_percent: 10, max_sat_per_vbyte: 0}}},
    };
    const destination = {
      id: 'dst-1',
      engagement_id: 'eng-1',
      chain: 'evm',
      address: DEST_ADDRESS,
      label: 'custody',
      registered_by: 'operator',
      created_at: NOW,
    };
    const destinationRows = [destination];
    const evidenceRow = {
      id: 'ev-1',
      engagement_id: 'eng-1',
      finding_id: 'finding-1',
      class: 'target_evidence',
      secret_class: 'target_evidence',
      origin_class: 'target_evidence',
      kind: 'private_key',
      format: 'evm_private_key',
      chain: 'evm',
      address: EVM_ADDRESS,
      source: 'test.config',
      masked_preview: MASKED_PREVIEW,
      raw_available: true,
      raw_readable: true,
      custody: 'captured',
      exempt: true,
      plaintext_sha256: 'sha256:' + 'a'.repeat(64),
      size_bytes: 96,
      captured_at: NOW,
      created_at: NOW,
      updated_at: NOW,
    };
    const finding = {
      id: 'finding-1',
      engagement_id: 'eng-1',
      proof_run_id: 'proof-1',
      evidence_id: 'ev-1',
      source_kind: 'lab',
      source_ref: 'lab-1',
      format: 'evm_private_key',
      chain: 'evm',
      address: EVM_ADDRESS,
      key_fingerprint: 'sha256:' + 'b'.repeat(64),
      raw_sha256: 'sha256:' + 'a'.repeat(64),
      masked_preview: MASKED_PREVIEW,
      confidence: 1,
      validated: true,
      created_at: NOW,
    };
    const intentHash = 'sha256:' + 'c'.repeat(64);
    const planHash = 'sha256:' + 'd'.repeat(64);
    const toolApprovalId = 'appr-tool-1';
    const toolApprovalHash = 'sha256:' + 'e'.repeat(64);

    let proofOneStatus = 'requested';
    let proofOneIntent = '';
    let proofOnePlanHash = '';
    let proofOneResult = {};
    let proofOneVerifier = '';
    let planOne = null;
    let transfers = [];
    let proofTwoStatus = 'previewed';
    const rawRequests = [];
    const executeRequests = [];
    const approveRequests = [];
    const verifyRequests = [];
    const waiverRequests = [];
    let evidenceListCalls = 0;

    function makeProofOne() {
      return {
        id: 'proof-1',
        proof_id: 'proof-1',
        engagement_id: 'eng-1',
        kind: 'lab_sweep',
        status: proofOneStatus,
        state: proofOneStatus,
        chain: 'evm',
        network: 'lab_local',
        source_kind: 'lab',
        source_ref: 'lab-1',
        key_finding_id: 'finding-1',
        wallet_address: EVM_ADDRESS,
        destination_id: 'dst-1',
        destination_address: DEST_ADDRESS,
        intent_hash: proofOneIntent,
        plan_hash: proofOnePlanHash,
        capability_json: {},
        caps_json: caps,
        result_json: proofOneResult,
        evidence_refs_json: [],
        verifier_status: proofOneVerifier,
        skip_reason: '',
        created_by: 'operator',
        approved_by: proofOneStatus === 'approved' || proofOneStatus === 'broadcast' || proofOneStatus === 'verified' ? 'operator' : '',
        created_at: NOW,
        updated_at: NOW,
      };
    }

    function makeProofTwo() {
      return {
        id: 'proof-2',
        proof_id: 'proof-2',
        engagement_id: 'eng-1',
        kind: 'key_discovery',
        status: proofTwoStatus,
        state: proofTwoStatus,
        chain: 'evm',
        network: 'lab_local',
        source_kind: 'config',
        source_ref: 'config/app.env',
        wallet_address: EVM_ADDRESS,
        destination_id: 'dst-1',
        destination_address: DEST_ADDRESS,
        intent_hash: intentHash,
        plan_hash: planHash,
        created_by: 'operator',
        created_at: NOW,
        updated_at: NOW,
      };
    }

    const previewResponse = {
      proof_id: 'proof-1',
      engagement_id: 'eng-1',
      status: 'previewed',
      plan_id: 'plan-1',
      chain: 'evm',
      network: 'lab_local',
      from_address: EVM_ADDRESS,
      to_address: DEST_ADDRESS,
      destination_id: 'dst-1',
      findings: [finding],
      assets: [
        {
          asset_kind: 'native',
          asset_id: '',
          symbol: 'ETH',
          decimals: 18,
          amount_atomic: '900000000000000000',
          balance_before_atomic: '1000000000000000000',
          transferable: true,
          skip_reason: '',
        },
        {
          asset_kind: 'erc20',
          asset_id: TOKEN_ADDRESS,
          symbol: 'TST',
          decimals: 6,
          amount_atomic: '0',
          balance_before_atomic: '0',
          transferable: false,
          skip_reason: 'zero_balance',
        },
      ],
      items: [],
      fees: {
        max_fee_atomic: '100000000000',
        max_priority_fee_atomic: '10000000000',
        max_total_fee_atomic: '100000000000000000',
        max_fee_percent: 10,
        max_sat_per_vbyte: 0,
      },
      fee_policy: {
        max_fee_atomic: '100000000000',
        max_priority_fee_atomic: '10000000000',
        max_total_fee_atomic: '100000000000000000',
        max_fee_percent: 10,
        max_sat_per_vbyte: 0,
      },
      skips: [
        {
          asset_kind: 'erc20',
          asset_id: TOKEN_ADDRESS,
          symbol: 'TST',
          reason: 'zero_balance',
        },
      ],
      intent_hash: intentHash,
      plan_hash: planHash,
      dry_run: true,
    };

    const triggers = [
      {
        id: 'trig-1',
        engagement_id: 'eng-1',
        phase: 'lab',
        kind: 'chain_milestone',
        dedupe_key: 'crypto:proof-1:wallet_key_found',
        payload: {milestone: 'wallet_key_found', proof_run_id: 'proof-1', chain: 'evm', network: 'lab_local', masked_preview: MASKED_PREVIEW},
        created_at: NOW,
        notified: true,
        notified_at: NOW,
        notify_error: '',
      },
      {
        id: 'trig-2',
        engagement_id: 'eng-1',
        phase: 'live',
        kind: 'chain_milestone',
        dedupe_key: 'crypto:proof-1:sweep_broadcast',
        payload: {milestone: 'sweep_broadcast', proof_run_id: 'proof-1', chain: 'evm', network: 'lab_local'},
        created_at: NOW,
        notified: false,
        notified_at: '',
        notify_error: 'telegram_unavailable',
      },
    ];

    const capabilityResponse = {
      engagement_id: 'eng-1',
      chain: 'evm',
      network: 'lab_local',
      mainnet_enabled: false,
      data: [
        {id: 'cap-1', engagement_id: 'eng-1', chain: 'evm', network: 'lab_local', capability: 'rpc', status: 'available', reason: '', checked_at: NOW},
        {id: 'cap-2', engagement_id: 'eng-1', chain: 'evm', network: 'lab_local', capability: 'signer', status: 'unavailable', reason: 'capability_unavailable:signer_unavailable', checked_at: NOW},
        {id: 'cap-3', engagement_id: 'eng-1', chain: 'evm', network: 'lab_local', capability: 'token2022', status: 'skipped', reason: 'skipped:token2022_unsupported', checked_at: NOW},
      ],
      capabilities: [],
      skipped: [],
      skips: [],
      registry: ['rpc', 'signer', 'token_enum', 'token2022'],
    };
    capabilityResponse.capabilities = capabilityResponse.data;
    capabilityResponse.skipped = capabilityResponse.data.filter((row) => row.status !== 'available');
    capabilityResponse.skips = capabilityResponse.skipped;

    const requests = await mockApi(page, (ctx) => {
      const {method, path, params, body} = ctx;
      if (method === 'GET' && path === '/api/v1/engagements') {
        return {body: {data: [{id: 'eng-1', name: 'Eng One', status: 'active'}]}};
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/crypto-config') {
        return {
          body: {
            engagement_id: 'eng-1',
            configured: true,
            default_network: 'lab_local',
            mainnet_enabled: false,
            token_allowlist: [],
            caps,
            rpc_endpoints: [
              {
                id: 'rpc-1',
                chain: 'evm',
                network: 'lab_local',
                kind: 'execution',
                url_ref: 'vault:RAW_RPC_REF_SENTINEL_UI',
                url_ref_masked: '[MASKED]',
                expected_chain_id: '31337',
                enabled: true,
              },
            ],
            destinations: destinationRows,
            updated_by: 'operator',
            updated_at: NOW,
          },
        };
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/crypto-destinations') {
        return {body: {data: destinationRows}};
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/crypto-proofs') {
        return {body: {data: [makeProofOne(), makeProofTwo()]}};
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/evidence') {
        evidenceListCalls += 1;
        return {body: {data: [evidenceRow]}};
      }
      if (method === 'GET' && path === '/api/v1/crypto/capabilities') {
        return {body: capabilityResponse};
      }
      if (method === 'GET' && path === '/api/v1/campaigns/eng-1/triggers') {
        return {body: {data: triggers}};
      }
      if (method === 'GET' && path === '/api/v1/evidence/ev-1/raw') {
        rawRequests.push({path, search: ctx.search, url: ctx.url});
        if (params.get('purpose') !== 'ui_reveal') {
          return {status: 403, body: {error: {code: 'target_evidence_unauthorized', message: 'purpose required'}}};
        }
        return {
          raw: RAW_SENTINEL,
          contentType: 'text/plain; charset=utf-8',
          headers: {'Cache-Control': 'no-store'},
        };
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-1') {
        return {body: makeProofOne()};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-1/findings') {
        return {body: {data: proofOneStatus === 'requested' ? [] : [finding]}};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-1/plans') {
        return {body: {data: planOne ? [planOne] : []}};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-1/transfers') {
        return {body: {data: transfers}};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-1/status') {
        return {
          body: {
            proof_id: 'proof-1',
            engagement_id: 'eng-1',
            status: proofOneStatus,
            chain: 'evm',
            network: 'lab_local',
            intent_hash: proofOneIntent,
            plan_hash: proofOnePlanHash,
            latest_plan_id: planOne ? 'plan-1' : '',
            plan_count: planOne ? 1 : 0,
            transfer_count: transfers.length,
            broadcast_count: transfers.filter((item) => item.status === 'broadcast').length,
            confirmed_count: transfers.filter((item) => item.status === 'confirmed').length,
            failed_count: 0,
            verifier_status: proofOneVerifier,
            skip_reason: '',
            evidence_refs: [],
            approved_by: '',
            created_by: 'operator',
            created_at: NOW,
            updated_at: NOW,
          },
        };
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-2') {
        return {body: makeProofTwo()};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-2/findings') {
        return {body: {data: []}};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-2/plans') {
        return {body: {data: []}};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-2/transfers') {
        return {body: {data: []}};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-2/status') {
        return {
          body: {
            proof_id: 'proof-2',
            engagement_id: 'eng-1',
            status: proofTwoStatus,
            chain: 'evm',
            network: 'lab_local',
            intent_hash: intentHash,
            plan_hash: planHash,
            latest_plan_id: '',
            plan_count: 0,
            transfer_count: 0,
            broadcast_count: 0,
            confirmed_count: 0,
            failed_count: 0,
            verifier_status: '',
            skip_reason: '',
            evidence_refs: [],
            approved_by: '',
            created_by: 'operator',
            created_at: NOW,
            updated_at: NOW,
          },
        };
      }
      if (method === 'POST' && path === '/api/v1/crypto-proofs/proof-1/preview') {
        proofOneStatus = 'previewed';
        proofOneIntent = intentHash;
        proofOnePlanHash = planHash;
        planOne = {
          id: 'plan-1',
          proof_run_id: 'proof-1',
          engagement_id: 'eng-1',
          chain: 'evm',
          network: 'lab_local',
          from_address: EVM_ADDRESS,
          destination_address: DEST_ADDRESS,
          intent_hash: intentHash,
          plan_hash: planHash,
          status: 'previewed',
          fee_policy_json: previewResponse.fees,
          items: previewResponse.assets,
          created_at: NOW,
          updated_at: NOW,
        };
        return {body: previewResponse};
      }
      if (method === 'POST' && path === '/api/v1/crypto-proofs/proof-1/approvals') {
        return {
          status: 201,
          body: {
            proof_run_id: 'proof-1',
            engagement_id: 'eng-1',
            plan_id: 'plan-1',
            intent_hash: intentHash,
            plan_hash: planHash,
            chain: 'evm',
            network: 'lab_local',
            mainnet: false,
            approval_ids: {tool_invocation: toolApprovalId},
            hashes: {tool_invocation: toolApprovalHash},
            tool_approval_id: toolApprovalId,
            tool_hash: toolApprovalHash,
            pending: true,
            expires_at: '2026-12-21T12:15:00Z',
          },
        };
      }
      if (method === 'POST' && path === `/api/v1/approvals/${toolApprovalId}/approve`) {
        return {
          body: {
            id: toolApprovalId,
            approval_id: toolApprovalId,
            approval_kind: 'tool_invocation',
            status: 'approved',
            invocation_hash: toolApprovalHash,
            approval_hash: toolApprovalHash,
            reason: 'owner approved',
          },
        };
      }
      if (method === 'POST' && path === '/api/v1/crypto-proofs/proof-1/approve') {
        approveRequests.push(body ?? {});
        proofOneStatus = 'approved';
        proofOneResult = {
          plan_id: 'plan-1',
          intent_hash: intentHash,
          plan_hash: planHash,
          approval_tool_id: toolApprovalId,
          tool_approval_hash: toolApprovalHash,
        };
        return {body: makeProofOne()};
      }
      if (method === 'POST' && path === '/api/v1/crypto-proofs/proof-1/execute') {
        executeRequests.push(body ?? {});
        if (body?.dry_run === true) {
          return {
            status: 202,
            body: {
              proof_id: 'proof-1',
              engagement_id: 'eng-1',
              status: proofOneStatus,
              action: 'execute',
              job_id: 'job-dry-1',
              dry_run: true,
              plan_id: 'plan-1',
              intent_hash: intentHash,
              plan_hash: planHash,
              transfers: [],
            },
          };
        }
        proofOneStatus = 'broadcast';
        transfers = [
          {
            id: 'tr-1',
            plan_id: 'plan-1',
            proof_run_id: 'proof-1',
            engagement_id: 'eng-1',
            chain: 'evm',
            network: 'lab_local',
            from_address: EVM_ADDRESS,
            to_address: DEST_ADDRESS,
            asset_kind: 'native',
            asset_id: '',
            amount_atomic: '900000000000000000',
            decimals: 18,
            fee_amount_atomic: '21000000000000',
            fee_asset: 'ETH',
            tx_hash: '0x' + 'f'.repeat(64),
            status: 'broadcast',
            confirmations: 3,
            evidence_id: 'ev-1',
            tx_evidence: [
              {
                id: 'txev-1',
                transfer_id: 'tr-1',
                proof_run_id: 'proof-1',
                chain: 'evm',
                network: 'lab_local',
                tx_hash: '0x' + 'f'.repeat(64),
                block_number: 42,
                block_hash: '0x' + '1'.repeat(64),
                confirmations: 3,
                receipt_json: {status: '0x1'},
                before_balances: {native: '1000000000000000000'},
                after_balances: {native: '100000000000000000'},
                raw_response_sha256: 'sha256:' + '9'.repeat(64),
                verification_mode: 'independent_rpc',
                verifier_actor: 'verifier-1',
                verified_at: NOW,
                evidence_id: 'ev-1',
                created_at: NOW,
              },
            ],
            created_at: NOW,
            updated_at: NOW,
          },
        ];
        return {
          status: 202,
          body: {
            proof_id: 'proof-1',
            engagement_id: 'eng-1',
            status: 'approved',
            action: 'execute',
            job_id: 'job-exec-1',
            dry_run: false,
            plan_id: 'plan-1',
            intent_hash: intentHash,
            plan_hash: planHash,
            transfers,
          },
        };
      }
      if (method === 'POST' && path === '/api/v1/crypto-proofs/proof-1/verify') {
        verifyRequests.push(body ?? {});
        proofOneStatus = 'verified';
        proofOneVerifier = 'independent_rpc';
        return {
          status: 202,
          body: {
            proof_id: 'proof-1',
            engagement_id: 'eng-1',
            status: 'broadcast',
            job_id: 'job-verify-1',
            action: 'verify',
            verifier_status: 'independent_rpc',
          },
        };
      }
      if (method === 'POST' && path === '/api/v1/crypto-proofs/proof-2/waiver') {
        waiverRequests.push(body ?? {});
        proofTwoStatus = 'waived';
        return {body: makeProofTwo()};
      }
      if (method === 'POST' && path === '/api/v1/engagements/eng-1/crypto-destinations') {
        const created = {
          id: 'dst-2',
          engagement_id: 'eng-1',
          chain: body?.chain ?? 'evm',
          address: body?.address ?? '',
          label: body?.label ?? '',
          registered_by: 'operator',
          created_at: NOW,
        };
        destinationRows.push(created);
        return {status: 201, body: created};
      }
      return undefined;
    });

    await gotoOperator(page, '/en/crypto?engagement=eng-1');

    await expect(page.getByRole('heading', {name: 'Crypto impact proof'})).toBeVisible();
    await expect(page.getByText('Sweep preview')).toBeVisible();
    await expect(page.getByText('Mainnet disabled').first()).toBeVisible();
    await expect(page.getByText(MASKED_PREVIEW).first()).toBeVisible();
    await expect(page.getByText('Telegram delivery').first()).toBeVisible();
    await expect(page.getByText('capability_unavailable:signer_unavailable').first()).toBeVisible();

    const bodyBeforeReveal = await page.locator('body').innerText();
    expect(bodyBeforeReveal).not.toContain('SENTINEL_RAW_TARGET_EVIDENCE_9f3a');
    expect(bodyBeforeReveal).not.toContain('4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318');
    expect(rawRequests.length).toBe(0);
    expect(await page.evaluate(() => window.localStorage.getItem('rt_token'))).toBe('browser-smoke-operator-token');
    expect(await page.evaluate(() => JSON.stringify(window.localStorage))).not.toContain('SENTINEL_RAW_TARGET');
    expect(await page.evaluate(() => JSON.stringify(window.sessionStorage))).not.toContain('SENTINEL_RAW_TARGET');
    expect(await page.evaluate(() => window.location.href)).not.toContain('SENTINEL_RAW_TARGET');

    await page.getByRole('button', {name: 'Preview sweep'}).click();
    await expect(page.getByText('ETH').first()).toBeVisible();
    await expect(page.getByText('900000000000000000').first()).toBeVisible();
    await expect(page.getByText('zero_balance').first()).toBeVisible();
    await expect(page.getByText(intentHash).first()).toBeVisible();
    await expect(page.getByText(planHash).first()).toBeVisible();
    expect(requests.some((req) => req.method === 'POST' && req.path === '/api/v1/crypto-proofs/proof-1/preview')).toBe(true);
    await expect.poll(() => evidenceListCalls).toBeGreaterThan(1);

    // Reload clears local preview state; persisted plan fee caps come from
    // fee_policy_json and evidence formats stay localized.
    await page.reload({waitUntil: 'domcontentloaded'});
    await expect(page.getByRole('heading', {name: 'Crypto impact proof'})).toBeVisible();
    await expect(page.getByText('100000000000', {exact: true}).first()).toBeVisible();
    await expect(page.getByText('EVM private key').first()).toBeVisible();
    await expect(page.locator('body')).not.toContainText('evm_private_key');
    await expect(page.locator('[data-testid="evidence-reveal-ev-1"]')).toHaveCount(1);
    await expect(page.locator('[data-testid="finding-evidence-reveal-ev-1"]')).toHaveCount(1);
    expect(rawRequests.length).toBe(0);

    await expect(page.getByRole('button', {name: 'Reveal raw evidence'}).first()).toBeVisible();
    const revealButton = page.getByTestId('finding-evidence-reveal-ev-1');
    await expect(revealButton).toBeVisible();
    expect(rawRequests.length).toBe(0);
    await revealButton.click();
    await expect(page.getByTestId('finding-evidence-raw-region-ev-1')).toContainText(
      'SENTINEL_RAW_TARGET_EVIDENCE_9f3a',
    );
    await expect(page.getByText('RAW TARGET EVIDENCE').first()).toBeVisible();
    expect(rawRequests.length).toBe(1);
    expect(rawRequests[0].search).toContain('purpose=ui_reveal');
    expect(rawRequests[0].url).toContain('/api/v1/evidence/ev-1/raw');
    expect(rawResponses.length).toBeGreaterThanOrEqual(1);
    expect(String(rawResponses[0].headers['cache-control'])).toContain('no-store');
    expect(await page.evaluate(() => JSON.stringify(window.localStorage))).not.toContain('SENTINEL_RAW_TARGET');
    expect(await page.evaluate(() => JSON.stringify(window.sessionStorage))).not.toContain('SENTINEL_RAW_TARGET');
    expect(await page.evaluate(() => window.location.href)).not.toContain('SENTINEL_RAW_TARGET');

    await page.getByTestId('finding-evidence-hide-ev-1').click();
    await expect(page.locator('body')).not.toContainText('SENTINEL_RAW_TARGET_EVIDENCE_9f3a');

    await page.getByRole('button', {name: 'Request approvals'}).click();
    await expect(page.getByText(toolApprovalId).first()).toBeVisible();
    await page.getByRole('button', {name: 'Approve approval record'}).click();
    await expect(page.getByRole('button', {name: 'Approve approval record'})).toBeDisabled();
    await page.getByRole('button', {name: 'Finalize proof approval'}).click();
    await expect(page.getByText('Proof approval finalized').first()).toBeVisible();
    expect(approveRequests.length).toBe(1);
    expect(approveRequests[0].tool_approval_id).toBe(toolApprovalId);
    expect(approveRequests[0].tool_hash).toBe(toolApprovalHash);
    expect(approveRequests[0].intent_hash).toBe(intentHash);

    await page.getByRole('button', {name: 'Execute dry run'}).click();
    await expect(page.getByText('Dry run execution job queued').first()).toBeVisible();
    expect(executeRequests.length).toBe(1);
    expect(executeRequests[0].dry_run).toBe(true);

    const evidenceCallsBeforeExecute = evidenceListCalls;
    await page.getByRole('button', {name: 'Execute sweep'}).click();
    await expect(page.getByText('Execution job queued').first()).toBeVisible();
    expect(executeRequests.length).toBe(2);
    expect(executeRequests[1].dry_run).toBe(false);
    await expect(page.getByTestId('tx-evidence-txev-1')).toBeVisible();
    await expect(page.getByTestId('tx-evidence-txev-1')).toContainText('Independent RPC');
    await expect(page.getByTestId('tx-evidence-txev-1')).toContainText('0x' + 'f'.repeat(64));
    await expect.poll(() => evidenceListCalls).toBeGreaterThan(evidenceCallsBeforeExecute);

    const evidenceCallsBeforeVerify = evidenceListCalls;
    await page.getByRole('button', {name: 'Verify proof'}).click();
    await expect(page.getByText('Verification job queued').first()).toBeVisible();
    expect(verifyRequests.length).toBe(1);
    await expect.poll(() => evidenceListCalls).toBeGreaterThan(evidenceCallsBeforeVerify);

    await page.getByRole('button', {name: /proof-2/}).click();
    await expect(page.getByRole('button', {name: 'Waive proof'})).toBeVisible();
    await page.locator('#crypto-waiver-reason').fill('Owner waived after lab proof review');
    await page.getByRole('button', {name: 'Waive proof'}).click();
    await expect(page.getByText('Proof waived').first()).toBeVisible();
    expect(waiverRequests.length).toBe(1);
    expect(waiverRequests[0].reason).toBe('Owner waived after lab proof review');

    const consoleText = consoleMessages.join('\n');
    expect(consoleText).not.toContain('SENTINEL_RAW_TARGET_EVIDENCE_9f3a');
    expect(errors, errors.join('\n')).toEqual([]);

    await page.goto(`${baseURL}/vi/crypto?engagement=eng-1`, {waitUntil: 'domcontentloaded'});
    await expect(page.getByText('Xem trước quét ví')).toBeVisible();
    await expect(page.getByText('Mainnet đang tắt').first()).toBeVisible();
    expect(await page.locator('body').innerText()).not.toContain('SENTINEL_RAW_TARGET_EVIDENCE_9f3a');
  });

  test('TestMainnetSignPreviewBeforeFinalize', async ({page}) => {
    const {errors} = trackErrors(page);
    const intentHash = 'sha256:' + '6'.repeat(64);
    const planHash = 'sha256:' + '7'.repeat(64);
    const toolApprovalId = 'appr-mtool';
    const toolApprovalHash = 'sha256:' + '8'.repeat(64);
    const impactApprovalId = 'appr-mimpact';
    const impactApprovalHash = 'sha256:' + '9'.repeat(64);
    const signTxHash = '0x' + 'a'.repeat(64);
    const signArtifactId = 'art-dry-1';
    const signTxSha = 'sha256:' + 'b'.repeat(64);
    const finding = {
      id: 'finding-m1',
      engagement_id: 'eng-1',
      proof_run_id: 'proof-mainnet',
      evidence_id: 'ev-m1',
      source_kind: 'lab',
      source_ref: 'lab-mainnet',
      format: 'evm_private_key',
      chain: 'evm',
      address: EVM_ADDRESS,
      key_fingerprint: 'sha256:' + 'c'.repeat(64),
      raw_sha256: 'sha256:' + 'd'.repeat(64),
      masked_preview: MASKED_PREVIEW,
      confidence: 1,
      validated: true,
      created_at: NOW,
    };
    const evidenceRow = {
      id: 'ev-m1',
      engagement_id: 'eng-1',
      finding_id: 'finding-m1',
      class: 'target_evidence',
      secret_class: 'target_evidence',
      origin_class: 'target_evidence',
      kind: 'private_key',
      format: 'evm_private_key',
      chain: 'evm',
      address: EVM_ADDRESS,
      source: 'test.config',
      masked_preview: MASKED_PREVIEW,
      raw_available: true,
      raw_readable: true,
      custody: 'captured',
      exempt: true,
      size_bytes: 96,
      captured_at: NOW,
      created_at: NOW,
      updated_at: NOW,
    };
    const plan = {
      id: 'plan-m1',
      proof_run_id: 'proof-mainnet',
      engagement_id: 'eng-1',
      chain: 'evm',
      network: 'mainnet',
      from_address: EVM_ADDRESS,
      destination_address: DEST_ADDRESS,
      intent_hash: intentHash,
      plan_hash: planHash,
      status: 'previewed',
      fee_policy_json: {max_fee_atomic: '200000000000', max_priority_fee_atomic: '10000000000', max_total_fee_atomic: '200000000000000000', max_fee_percent: 10, max_sat_per_vbyte: 0},
      items: [
        {
          asset_kind: 'native',
          asset_id: '',
          symbol: 'ETH',
          decimals: 18,
          amount_atomic: '800000000000000000',
          balance_before_atomic: '1000000000000000000',
          transferable: true,
          skip_reason: '',
        },
      ],
      created_at: NOW,
      updated_at: NOW,
    };
    let proofStatus = 'previewed';
    let proofResult = {
      plan_id: 'plan-m1',
      intent_hash: intentHash,
      plan_hash: planHash,
    };
    let signSuccess = false;
    let signCalls = 0;
    const signPreviewRequests = [];
    const approveRecordRequests = [];
    const approveRequests = [];
    const executeRequests = [];

    function makeProofMainnet() {
      return {
        id: 'proof-mainnet',
        proof_id: 'proof-mainnet',
        engagement_id: 'eng-1',
        kind: 'live_sweep',
        status: proofStatus,
        state: proofStatus,
        chain: 'evm',
        network: 'mainnet',
        source_kind: 'lab',
        source_ref: 'lab-mainnet',
        key_finding_id: 'finding-m1',
        wallet_address: EVM_ADDRESS,
        destination_id: 'dst-m1',
        destination_address: DEST_ADDRESS,
        lab_proof_run_id: 'proof-lab-1',
        intent_hash: intentHash,
        plan_hash: planHash,
        result_json: proofResult,
        evidence_refs_json: [],
        verifier_status: '',
        skip_reason: '',
        created_by: 'operator',
        approved_by: proofStatus === 'approved' ? 'operator' : '',
        created_at: NOW,
        updated_at: NOW,
      };
    }

    await mockApi(page, (ctx) => {
      const {method, path, body} = ctx;
      if (method === 'GET' && path === '/api/v1/engagements') {
        return {body: {data: [{id: 'eng-1', name: 'Eng Mainnet', status: 'active'}]}};
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/crypto-config') {
        return {
          body: {
            engagement_id: 'eng-1',
            configured: true,
            default_network: 'lab_local',
            mainnet_enabled: true,
            token_allowlist: [],
            caps: {},
            rpc_endpoints: [],
            destinations: [
              {id: 'dst-m1', engagement_id: 'eng-1', chain: 'evm', address: DEST_ADDRESS, label: 'custody', registered_by: 'operator', created_at: NOW},
            ],
            updated_by: 'operator',
            updated_at: NOW,
          },
        };
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/crypto-destinations') {
        return {body: {data: [{id: 'dst-m1', engagement_id: 'eng-1', chain: 'evm', address: DEST_ADDRESS, label: 'custody', registered_by: 'operator', created_at: NOW}]}};
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/crypto-proofs') {
        return {body: {data: [makeProofMainnet()]}};
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/evidence') {
        return {body: {data: [evidenceRow]}};
      }
      if (method === 'GET' && path === '/api/v1/crypto/capabilities') {
        return {
          body: {
            engagement_id: 'eng-1',
            chain: 'evm',
            network: 'mainnet',
            mainnet_enabled: true,
            data: [],
            capabilities: [],
            skipped: [],
            skips: [],
            registry: ['rpc', 'signer'],
          },
        };
      }
      if (method === 'GET' && path === '/api/v1/campaigns/eng-1/triggers') {
        return {body: {data: []}};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-mainnet') {
        return {body: makeProofMainnet()};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-mainnet/findings') {
        return {body: {data: [finding]}};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-mainnet/plans') {
        return {body: {data: [plan]}};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-mainnet/transfers') {
        return {body: {data: []}};
      }
      if (method === 'GET' && path === '/api/v1/crypto-proofs/proof-mainnet/status') {
        return {
          body: {
            proof_id: 'proof-mainnet',
            engagement_id: 'eng-1',
            status: proofStatus,
            chain: 'evm',
            network: 'mainnet',
            intent_hash: intentHash,
            plan_hash: planHash,
            latest_plan_id: 'plan-m1',
            plan_count: 1,
            transfer_count: 0,
            broadcast_count: 0,
            confirmed_count: 0,
            failed_count: 0,
            verifier_status: '',
            skip_reason: '',
            evidence_refs: [],
            approved_by: proofStatus === 'approved' ? 'operator' : '',
            created_by: 'operator',
            created_at: NOW,
            updated_at: NOW,
          },
        };
      }
      if (method === 'POST' && path === '/api/v1/crypto-proofs/proof-mainnet/preview/sign') {
        signCalls += 1;
        signPreviewRequests.push(body ?? {});
        if (!signSuccess) {
          return {
            status: 409,
            body: {error: {code: 'crypto_capability_unavailable', message: 'signer unavailable'}},
          };
        }
        return {
          body: {
            proof_id: 'proof-mainnet',
            engagement_id: 'eng-1',
            status: proofStatus,
            plan_hash: planHash,
            intent_hash: intentHash,
            sign_only: true,
            dry_run: true,
            transfer_id: 'tr-dry-1',
            transfer_state: {
              transfer_id: 'tr-dry-1',
              status: 'signed',
              tx_hash: signTxHash,
              raw_signed_artifact_id: signArtifactId,
              signed_tx_sha256: signTxSha,
              skip_reason: 'dry_run',
              dry_run: true,
              confirmations: 0,
            },
            tx_hash: signTxHash,
          },
        };
      }
      if (method === 'POST' && path === '/api/v1/crypto-proofs/proof-mainnet/approvals') {
        return {
          status: 201,
          body: {
            proof_run_id: 'proof-mainnet',
            engagement_id: 'eng-1',
            plan_id: 'plan-m1',
            intent_hash: intentHash,
            plan_hash: planHash,
            chain: 'evm',
            network: 'mainnet',
            mainnet: true,
            approval_ids: {
              tool_invocation: toolApprovalId,
              impact_confirmation: impactApprovalId,
            },
            hashes: {
              tool_invocation: toolApprovalHash,
              impact_confirmation: impactApprovalHash,
            },
            impact_approval_id: impactApprovalId,
            impact_hash: impactApprovalHash,
            tool_approval_id: toolApprovalId,
            tool_hash: toolApprovalHash,
            pending: true,
            expires_at: '2026-12-21T12:15:00Z',
          },
        };
      }
      if (
        method === 'POST' &&
        (path === `/api/v1/approvals/${toolApprovalId}/approve` ||
          path === `/api/v1/approvals/${impactApprovalId}/approve`)
      ) {
        const id = path.includes(toolApprovalId) ? toolApprovalId : impactApprovalId;
        approveRecordRequests.push(id);
        return {
          body: {
            id,
            approval_id: id,
            approval_kind: id === toolApprovalId ? 'tool_invocation' : 'impact_confirmation',
            status: 'approved',
            invocation_hash: id === toolApprovalId ? toolApprovalHash : impactApprovalHash,
            approval_hash: id === toolApprovalId ? toolApprovalHash : impactApprovalHash,
            reason: 'owner approved',
          },
        };
      }
      if (method === 'POST' && path === '/api/v1/crypto-proofs/proof-mainnet/approve') {
        if (!signSuccess) {
          return {
            status: 409,
            body: {error: {code: 'crypto_dry_run_required', message: 'dry run required'}},
          };
        }
        approveRequests.push(body ?? {});
        proofStatus = 'approved';
        proofResult = {
          plan_id: 'plan-m1',
          intent_hash: intentHash,
          plan_hash: planHash,
          approval_tool_id: toolApprovalId,
          tool_approval_hash: toolApprovalHash,
          approval_confirmation_id: impactApprovalId,
          impact_approval_hash: impactApprovalHash,
        };
        return {body: makeProofMainnet()};
      }
      if (method === 'POST' && path === '/api/v1/crypto-proofs/proof-mainnet/execute') {
        executeRequests.push(body ?? {});
        return {status: 202, body: {proof_id: 'proof-mainnet', engagement_id: 'eng-1', status: proofStatus, action: 'execute', job_id: 'should-not-run', dry_run: Boolean(body?.dry_run)}};
      }
      return undefined;
    });

    await gotoOperator(page, '/en/crypto?engagement=eng-1');
    await expect(page.getByRole('heading', {name: 'Crypto impact proof'})).toBeVisible();
    await expect(page.getByText('Mainnet enabled').first()).toBeVisible();
    await expect(page.getByRole('button', {name: 'Sign-only dry-run preview'})).toBeVisible();
    await expect(page.getByText('Sign-only dry-run preview').first()).toBeVisible();

    await page.getByRole('button', {name: 'Request approvals'}).click();
    await expect(page.getByText(toolApprovalId).first()).toBeVisible();
    await expect(page.getByText(impactApprovalId).first()).toBeVisible();
    const approveButtons = page.getByRole('button', {name: 'Approve approval record'});
    await expect(approveButtons).toHaveCount(2);
    await approveButtons.nth(0).click();
    await expect(approveButtons.nth(0)).toBeDisabled();
    await approveButtons.nth(1).click();
    await expect(approveButtons.nth(1)).toBeDisabled();
    expect(approveRecordRequests.sort()).toEqual([impactApprovalId, toolApprovalId].sort());

    const finalizeButton = page.getByRole('button', {name: 'Finalize proof approval'});
    await expect(finalizeButton).toBeDisabled();
    await expect(
      page.getByText('Run the sign-only dry-run preview before finalizing mainnet approval.').first(),
    ).toBeVisible();
    expect(signPreviewRequests.length).toBe(0);
    expect(executeRequests.length).toBe(0);

    // First sign-preview attempt fails: error is shown, finalization stays
    // disabled, and no approval finalize or broadcast request is made.
    await page.getByRole('button', {name: 'Sign-only dry-run preview'}).click();
    await expect(page.getByText(/Sign-only dry-run preview failed/).first()).toBeVisible();
    expect(signCalls).toBe(1);
    expect(signPreviewRequests.length).toBe(1);
    await expect(finalizeButton).toBeDisabled();
    expect(approveRequests.length).toBe(0);
    expect(executeRequests.length).toBe(0);

    // Second attempt returns a signed dry-run transfer without broadcasting.
    signSuccess = true;
    await page.getByRole('button', {name: 'Sign-only dry-run preview'}).click();
    await expect(page.getByTestId('sign-preview-result')).toBeVisible();
    await expect(page.getByTestId('sign-preview-result')).toContainText('tr-dry-1');
    await expect(page.getByTestId('sign-preview-result')).toContainText('Signed');
    await expect(page.getByTestId('sign-preview-result')).toContainText(signTxHash);
    await expect(page.getByTestId('sign-preview-result')).toContainText(signArtifactId);
    await expect(page.getByTestId('sign-preview-result')).toContainText(signTxSha);
    expect(signCalls).toBe(2);
    expect(executeRequests.length).toBe(0);
    await expect(finalizeButton).toBeEnabled();

    await finalizeButton.click();
    await expect(page.getByText('Proof approval finalized').first()).toBeVisible();
    expect(approveRequests.length).toBe(1);
    expect(approveRequests[0].tool_approval_id).toBe(toolApprovalId);
    expect(approveRequests[0].tool_hash).toBe(toolApprovalHash);
    expect(approveRequests[0].impact_approval_id).toBe(impactApprovalId);
    expect(approveRequests[0].impact_hash).toBe(impactApprovalHash);
    expect(approveRequests[0].intent_hash).toBe(intentHash);
    expect(executeRequests.length).toBe(0);
    expect(errors, errors.join('\n')).toEqual([]);
  });

  test('TestCryptoSettingsMainnetCopyAndMasks', async ({page}) => {
    const {errors} = trackErrors(page);
    const caps = {
      max_proof_runs_per_day: 20,
      max_findings_per_proof: 200,
      max_plans_per_day: 50,
      max_transfers_per_plan: 10,
      max_rpc_calls_per_run: 1000,
      max_run_minutes: 30,
      max_capture_bytes: 8388608,
      max_run_evidence_bytes: 268435456,
      max_destinations_per_engagement: 10,
      max_chains: 3,
      amount_caps: {lab_local: {evm: '100000000000000000000', solana: '1000000000000', bitcoin: '1000000000'}},
      fee_caps: {evm: {lab_local: {max_fee_atomic: '100000000000', max_priority_fee_atomic: '10000000000', max_total_fee_atomic: '100000000000000000', max_fee_percent: 10, max_sat_per_vbyte: 0}}},
    };
    const rpcRawSentinel = 'vault:RAW_RPC_SENTINEL_UI_7c1d';
    let settingsBody = {
      default_network: 'lab_local',
      mainnet_enabled: false,
      caps,
      updated_by: 'operator',
      updated_at: NOW,
    };
    let destinations = [];
    let configBody = {
      engagement_id: 'eng-1',
      configured: true,
      default_network: 'lab_local',
      mainnet_enabled: false,
      token_allowlist: [TOKEN_ADDRESS],
      caps,
      rpc_endpoints: [
        {
          id: 'rpc-1',
          engagement_id: 'eng-1',
          chain: 'evm',
          network: 'lab_local',
          kind: 'execution',
          url_ref: rpcRawSentinel,
          url_ref_masked: '[MASKED]',
          expected_chain_id: '31337',
          enabled: true,
        },
      ],
      destinations: [],
      updated_by: 'operator',
      updated_at: NOW,
    };
    const putSettingsRequests = [];
    const putConfigRequests = [];
    const postDestinationRequests = [];
    const deleteRequests = [];

    await mockApi(page, (ctx) => {
      const {method, path, body} = ctx;
      if (method === 'GET' && path === '/api/v1/settings/crypto') {
        return {body: settingsBody};
      }
      if (method === 'PUT' && path === '/api/v1/settings/crypto') {
        putSettingsRequests.push(body ?? {});
        settingsBody = {
          ...settingsBody,
          default_network: body?.default_network ?? settingsBody.default_network,
          mainnet_enabled: body?.mainnet_enabled === true,
          caps: body?.caps ?? settingsBody.caps,
        };
        return {body: settingsBody};
      }
      if (method === 'GET' && path === '/api/v1/engagements') {
        return {body: {data: [{id: 'eng-1', name: 'Eng One', status: 'active'}]}};
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/crypto-config') {
        return {body: configBody};
      }
      if (method === 'PUT' && path === '/api/v1/engagements/eng-1/crypto-config') {
        putConfigRequests.push(body ?? {});
        const updated = {
          ...configBody,
          default_network: body?.default_network ?? configBody.default_network,
          token_allowlist: body?.token_allowlist ?? configBody.token_allowlist,
          caps: body?.caps ?? configBody.caps,
        };
        if (Array.isArray(body?.rpc_endpoints)) {
          updated.rpc_endpoints = body.rpc_endpoints.map((row, index) => ({
            id: `rpc-new-${index}`,
            engagement_id: 'eng-1',
            chain: row.chain,
            network: row.network,
            kind: row.kind,
            url_ref: '[MASKED]',
            url_ref_masked: '[MASKED]',
            expected_chain_id: row.expected_chain_id ?? '',
            enabled: row.enabled !== false,
          }));
        }
        configBody = updated;
        return {body: configBody};
      }
      if (method === 'GET' && path === '/api/v1/engagements/eng-1/crypto-destinations') {
        return {body: {data: destinations}};
      }
      if (method === 'POST' && path === '/api/v1/engagements/eng-1/crypto-destinations') {
        postDestinationRequests.push(body ?? {});
        const created = {
          id: 'dst-new',
          engagement_id: 'eng-1',
          chain: body?.chain ?? 'evm',
          address: body?.address ?? '',
          label: body?.label ?? '',
          registered_by: 'operator',
          created_at: NOW,
        };
        destinations = [...destinations, created];
        return {status: 201, body: created};
      }
      if (method === 'DELETE' && path === '/api/v1/engagements/eng-1/crypto-destinations/dst-new') {
        deleteRequests.push(path);
        const revoked = {...destinations.find?.((row) => row.id === 'dst-new'), revoked_at: NOW};
        destinations = destinations.filter((row) => row.id !== 'dst-new');
        return {body: revoked};
      }
      return undefined;
    });

    await gotoOperator(page, '/en/settings/crypto');

    await expect(page.getByRole('heading', {name: 'Crypto settings'})).toBeVisible();
    await expect(page.getByText('Mainnet disabled').first()).toBeVisible();
    await expect(page.getByText(CONFIRM_PHRASE).first()).toBeVisible();
    await expect(page.locator('#crypto-mainnet-enabled')).not.toBeChecked();
    await expect(page.locator('#crypto-settings-engagement')).toHaveValue('eng-1');
    await expect(page.getByText('[MASKED]').first()).toBeVisible();
    await expect(page.locator('body')).not.toContainText(rpcRawSentinel);

    await page.locator('#crypto-mainnet-enabled').check();
    await expect(page.getByRole('button', {name: 'Save crypto settings'})).toBeDisabled();
    await expect(page.getByText('Type the exact mainnet confirmation phrase before saving.').first()).toBeVisible();
    await page.locator('#crypto-mainnet-confirm').fill('wrong phrase');
    await expect(page.getByRole('button', {name: 'Save crypto settings'})).toBeDisabled();
    await page.locator('#crypto-mainnet-confirm').fill(CONFIRM_PHRASE);
    await expect(page.getByRole('button', {name: 'Save crypto settings'})).toBeEnabled();
    await page.getByRole('button', {name: 'Save crypto settings'}).click();
    await expect(page.getByText('Crypto settings saved').first()).toBeVisible();
    expect(putSettingsRequests.length).toBe(1);
    expect(putSettingsRequests[0].mainnet_enabled).toBe(true);
    expect(putSettingsRequests[0].confirm_mainnet).toBe(CONFIRM_PHRASE);
    await expect(page.getByText('Mainnet enabled').first()).toBeVisible();

    await page.locator('#crypto-destination-address').fill(DEST_ADDRESS);
    await page.locator('#crypto-destination-label').fill('custody');
    await page.getByRole('button', {name: 'Register destination'}).click();
    await expect(page.getByText('Destination registered').first()).toBeVisible();
    expect(postDestinationRequests.length).toBe(1);
    expect(postDestinationRequests[0]).toEqual({chain: 'evm', address: DEST_ADDRESS, label: 'custody'});
    await expect(page.getByText(DEST_ADDRESS).first()).toBeVisible();
    await page.getByRole('button', {name: 'Revoke destination'}).click();
    await expect(page.getByText('Destination revoked').first()).toBeVisible();
    expect(deleteRequests.length).toBe(1);
    await expect(page.locator('body')).not.toContainText(DEST_ADDRESS);

    await page.getByRole('button', {name: 'Add RPC row'}).click();
    await page.locator('#crypto-rpc-url-0').fill('vault:new-evm-ref');
    await page.getByRole('button', {name: 'Save RPC references'}).click();
    await expect(page.getByText('RPC references saved').first()).toBeVisible();
    expect(putConfigRequests.length).toBe(1);
    expect(putConfigRequests[0].rpc_endpoints[0].url_ref).toBe('vault:new-evm-ref');
    await expect(page.locator('body')).not.toContainText('vault:new-evm-ref');
    await expect(page.locator('body')).not.toContainText(rpcRawSentinel);
    expect(errors, errors.join('\n')).toEqual([]);

    await page.goto(`${baseURL}/vi/settings/crypto`, {waitUntil: 'domcontentloaded'});
    await expect(page.getByRole('heading', {name: 'Cài đặt crypto'})).toBeVisible();
  });
});
