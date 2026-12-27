'use client';

import {useCallback, useEffect, useMemo, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Input,
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Textarea,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import EvidencePanel, {EvidenceRevealControl} from '@/components/EvidencePanel';
import {
  approveApproval,
  approveCryptoProof,
  createCryptoDestination,
  createCryptoProof,
  deleteCryptoDestination,
  denyApproval,
  executeCryptoProof,
  getCryptoConfig,
  getCryptoProof,
  getCryptoProofStatus,
  listCampaignTriggers,
  listCryptoCapabilities,
  listCryptoDestinations,
  listCryptoEvidenceForEngagement,
  listCryptoProofFindings,
  listCryptoProofPlans,
  listCryptoProofTransfers,
  listCryptoProofsForEngagement,
  listEngagements,
  previewCryptoProof,
  requestCryptoProofApprovals,
  signPreviewCryptoProof,
  verifyCryptoProof,
  waiveCryptoProof,
} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {
  capabilityStatusKey,
  capabilityStatusTone,
  statusLabelKey,
} from '@/lib/v4Platform.mjs';
import {
  CRYPTO_ASSET_KIND_LABEL_KEYS,
  CRYPTO_CHAIN_LABEL_KEYS,
  CRYPTO_CHAINS,
  CRYPTO_KEY_FORMAT_LABEL_KEYS,
  CRYPTO_MILESTONE_LABEL_KEYS,
  CRYPTO_NETWORKS,
  CRYPTO_NETWORK_LABEL_KEYS,
  CRYPTO_PHASE_LABEL_KEYS,
  CRYPTO_PROOF_KINDS,
  CRYPTO_PROOF_KIND_LABEL_KEYS,
  CRYPTO_SOURCE_KINDS,
  CRYPTO_SOURCE_KIND_LABEL_KEYS,
  CRYPTO_VERIFICATION_MODE_LABEL_KEYS,
  buildApprovePayload,
  buildCreateProofPayload,
  buildDestinationPayload,
  buildExecutePayload,
  capabilityLabelKey,
  capabilitySkipRows,
  cryptoTriggersForProof,
  evidenceDisplayPreview,
  findingEvidenceRow,
  labelKeyFor,
  mainnetSignPreviewComplete,
  previewFromPlan,
  previewSkipRows,
  proofActionAvailability,
  proofResultField,
  signPreviewSummary,
  telegramDeliveryState,
  triggerMilestone,
  validateCreateProofDraft,
  validateDestinationDraft,
} from '@/lib/cryptoUi.mjs';
import type {
  CampaignTrigger,
  CryptoAssetTransfer,
  CryptoCapabilitiesResponse,
  CryptoDestination,
  CryptoEngagementConfig,
  CryptoEvidenceRow,
  CryptoPreviewAsset,
  CryptoPreviewSkip,
  CryptoProofApprovalsResponse,
  CryptoProofExecuteResponse,
  CryptoProofPreviewResponse,
  CryptoProofRun,
  CryptoProofStatusResponse,
  CryptoProofVerifyResponse,
  CryptoSweepFeePolicy,
  CryptoSweepPlan,
  CryptoSweepPlanItem,
  CryptoWalletFinding,
  Engagement,
} from '@/lib/types';

type CreateDraft = {
  kind: string;
  chain: string;
  network: string;
  source_kind: string;
  source_ref: string;
  key_finding_id: string;
  destination_id: string;
};

function initialCreateDraft(): CreateDraft {
  return {
    kind: 'lab_sweep',
    chain: 'evm',
    network: '',
    source_kind: 'lab',
    source_ref: '',
    key_finding_id: '',
    destination_id: '',
  };
}

export default function CryptoProofClient() {
  const t = useTranslations('Crypto');
  const tPlatforms = useTranslations('Platforms');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsError, setEngagementsError] = useState('');
  const [queryLoaded, setQueryLoaded] = useState(false);
  const [queryEngagement, setQueryEngagement] = useState('');
  const [queryProof, setQueryProof] = useState('');
  const [engagementId, setEngagementId] = useState('');

  const [config, setConfig] = useState<CryptoEngagementConfig | null>(null);
  const [configError, setConfigError] = useState('');
  const [configLoading, setConfigLoading] = useState(false);
  const [configTick, setConfigTick] = useState(0);
  const [destinations, setDestinations] = useState<CryptoDestination[]>([]);

  const [proofs, setProofs] = useState<CryptoProofRun[]>([]);
  const [proofsError, setProofsError] = useState('');
  const [proofsLoading, setProofsLoading] = useState(false);
  const [proofsTick, setProofsTick] = useState(0);
  const [selectedProofId, setSelectedProofId] = useState('');

  const [proof, setProof] = useState<CryptoProofRun | null>(null);
  const [findings, setFindings] = useState<CryptoWalletFinding[]>([]);
  const [plans, setPlans] = useState<CryptoSweepPlan[]>([]);
  const [transfers, setTransfers] = useState<CryptoAssetTransfer[]>([]);
  const [statusData, setStatusData] = useState<CryptoProofStatusResponse | null>(null);
  const [proofError, setProofError] = useState('');
  const [proofLoading, setProofLoading] = useState(false);
  const [proofTick, setProofTick] = useState(0);

  const [preview, setPreview] = useState<CryptoProofPreviewResponse | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewError, setPreviewError] = useState('');

  const [signPreviewResult, setSignPreviewResult] = useState<CryptoProofPreviewResponse | null>(
    null,
  );
  const [signPreviewBusy, setSignPreviewBusy] = useState(false);
  const [signPreviewError, setSignPreviewError] = useState('');

  const [approvalRequest, setApprovalRequest] = useState<CryptoProofApprovalsResponse | null>(null);
  const [approvalStates, setApprovalStates] = useState<Record<string, string>>({});
  const [approvalsBusy, setApprovalsBusy] = useState(false);
  const [approvalDecisionBusy, setApprovalDecisionBusy] = useState('');
  const [finalizeBusy, setFinalizeBusy] = useState(false);
  const [approvalError, setApprovalError] = useState('');

  const [executeBusy, setExecuteBusy] = useState('');
  const [executeResult, setExecuteResult] = useState<CryptoProofExecuteResponse | null>(null);
  const [executeError, setExecuteError] = useState('');

  const [verifyBusy, setVerifyBusy] = useState(false);
  const [verifyResult, setVerifyResult] = useState<CryptoProofVerifyResponse | null>(null);
  const [verifyError, setVerifyError] = useState('');

  const [waiverReason, setWaiverReason] = useState('');
  const [waiverBusy, setWaiverBusy] = useState(false);
  const [waiverError, setWaiverError] = useState('');

  const [createDraft, setCreateDraft] = useState<CreateDraft>(initialCreateDraft);
  const [createErrors, setCreateErrors] = useState<Record<string, string>>({});
  const [createBusy, setCreateBusy] = useState(false);
  const [createError, setCreateError] = useState('');

  const [destChain, setDestChain] = useState('evm');
  const [destAddress, setDestAddress] = useState('');
  const [destLabel, setDestLabel] = useState('');
  const [destErrors, setDestErrors] = useState<Record<string, string>>({});
  const [destBusy, setDestBusy] = useState('');
  const [destError, setDestError] = useState('');
  const [focusEvidenceId, setFocusEvidenceId] = useState('');

  const [evidenceRows, setEvidenceRows] = useState<CryptoEvidenceRow[]>([]);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState('');
  const [evidenceLoaded, setEvidenceLoaded] = useState(false);
  const [evidenceTick, setEvidenceTick] = useState(0);

  const [capabilities, setCapabilities] = useState<CryptoCapabilitiesResponse | null>(null);
  const [capabilitiesLoading, setCapabilitiesLoading] = useState(false);
  const [capabilitiesError, setCapabilitiesError] = useState('');
  const [capabilitiesTick, setCapabilitiesTick] = useState(0);

  const [triggers, setTriggers] = useState<CampaignTrigger[]>([]);
  const [triggersLoading, setTriggersLoading] = useState(false);
  const [triggersError, setTriggersError] = useState('');
  const [triggersTick, setTriggersTick] = useState(0);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    setQueryEngagement((params.get('engagement') ?? '').trim());
    setQueryProof((params.get('proof') ?? '').trim());
    setQueryLoaded(true);
  }, []);

  const loadEngagements = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setEngagements([]);
        return;
      }
      try {
        const list = await listEngagements({signal});
        if (signal?.aborted) return;
        setEngagements(Array.isArray(list) ? list : []);
        setEngagementsError('');
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setEngagementsError(errorMessage(err));
      }
    },
    [token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void loadEngagements(controller.signal);
    return () => controller.abort();
  }, [ready, loadEngagements]);

  useEffect(() => {
    if (!queryLoaded) return;
    if (queryEngagement && engagements.some((engagement) => engagement.id === queryEngagement)) {
      setEngagementId(queryEngagement);
      return;
    }
    if (!engagementId && engagements.length > 0) {
      setEngagementId(engagements[0].id);
    }
  }, [queryLoaded, queryEngagement, engagements, engagementId]);

  useEffect(() => {
    setConfig(null);
    setDestinations([]);
    setConfigLoading(false);
    setConfigError('');
    setCreateDraft(initialCreateDraft());
    setCreateErrors({});
    setCreateError('');
    setProofs([]);
    setProofsLoading(false);
    setProofsError('');
    setSelectedProofId('');
    setProof(null);
    setFindings([]);
    setPlans([]);
    setTransfers([]);
    setStatusData(null);
    setProofLoading(false);
    setProofError('');
    setPreview(null);
    setPreviewError('');
    setSignPreviewResult(null);
    setSignPreviewError('');
    setApprovalRequest(null);
    setApprovalStates({});
    setApprovalError('');
    setExecuteResult(null);
    setExecuteError('');
    setVerifyResult(null);
    setVerifyError('');
    setWaiverReason('');
    setWaiverError('');
    setEvidenceRows([]);
    setEvidenceLoaded(false);
    setEvidenceLoading(false);
    setEvidenceError('');
    setCapabilities(null);
    setCapabilitiesLoading(false);
    setCapabilitiesError('');
    setTriggers([]);
    setTriggersLoading(false);
    setTriggersError('');
  }, [engagementId]);

  useEffect(() => {
    if (!ready || !token || !engagementId) {
      setConfig(null);
      setDestinations([]);
      setConfigLoading(false);
      setConfigError('');
      return;
    }
    let active = true;
    const controller = new AbortController();
    setConfig(null);
    setDestinations([]);
    setConfigError('');
    setCreateDraft((current) => ({...current, network: ''}));
    setConfigLoading(true);
    Promise.all([
      getCryptoConfig(engagementId, {signal: controller.signal}),
      listCryptoDestinations(engagementId, {signal: controller.signal}),
    ])
      .then(([cfg, destRows]) => {
        if (!active) return;
        setConfig(cfg);
        setDestinations(Array.isArray(destRows) ? destRows : []);
        setConfigError('');
        setCreateDraft((current) => {
          if (current.network && current.network !== '') return current;
          return {...current, network: cfg.default_network || 'lab_local'};
        });
      })
      .catch((err) => {
        if (!active) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setConfig(null);
        setDestinations([]);
        setConfigError(errorMessage(err));
      })
      .finally(() => {
        if (active) setConfigLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [ready, token, engagementId, configTick]);

  useEffect(() => {
    if (!ready || !token || !engagementId) {
      setProofs([]);
      setProofsLoading(false);
      setProofsError('');
      return;
    }
    let active = true;
    const controller = new AbortController();
    setProofsLoading(true);
    listCryptoProofsForEngagement(engagementId, {signal: controller.signal})
      .then((list) => {
        if (!active) return;
        const rows = Array.isArray(list) ? list : [];
        setProofs(rows);
        setProofsError('');
        setSelectedProofId((current) => {
          if (current && rows.some((row) => row.id === current)) return current;
          if (queryProof && rows.some((row) => row.id === queryProof)) return queryProof;
          return rows.length > 0 ? rows[0].id : '';
        });
      })
      .catch((err) => {
        if (!active) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setProofsError(errorMessage(err));
      })
      .finally(() => {
        if (active) setProofsLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [ready, token, engagementId, proofsTick, queryProof]);

  const loadProof = useCallback(
    async (signal?: AbortSignal) => {
      if (!token || !selectedProofId) {
        setProof(null);
        setFindings([]);
        setPlans([]);
        setTransfers([]);
        setStatusData(null);
        setProofLoading(false);
        setProofError('');
        return;
      }
      setProofLoading(true);
      try {
        const [proofRow, findingRows, planRows, transferRows, statusRow] = await Promise.all([
          getCryptoProof(selectedProofId, {signal}),
          listCryptoProofFindings(selectedProofId, {signal}),
          listCryptoProofPlans(selectedProofId, {signal}),
          listCryptoProofTransfers(selectedProofId, {signal}),
          getCryptoProofStatus(selectedProofId, {signal}),
        ]);
        if (signal?.aborted) return;
        setProof(proofRow);
        setFindings(Array.isArray(findingRows) ? findingRows : []);
        setPlans(Array.isArray(planRows) ? planRows : []);
        setTransfers(Array.isArray(transferRows) ? transferRows : []);
        setStatusData(statusRow);
        setProofError('');
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setProofError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setProofLoading(false);
      }
    },
    [selectedProofId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void loadProof(controller.signal);
    return () => controller.abort();
  }, [ready, loadProof, proofTick]);

  useEffect(() => {
    setProof(null);
    setFindings([]);
    setPlans([]);
    setTransfers([]);
    setStatusData(null);
    setProofError('');
    setPreview(null);
    setPreviewError('');
    setSignPreviewResult(null);
    setSignPreviewError('');
    setApprovalRequest(null);
    setApprovalStates({});
    setApprovalError('');
    setExecuteResult(null);
    setExecuteError('');
    setVerifyResult(null);
    setVerifyError('');
    setWaiverReason('');
    setWaiverError('');
    setFocusEvidenceId('');
  }, [selectedProofId, engagementId]);

  useEffect(() => {
    if (!ready || !token || !engagementId) {
      setEvidenceRows([]);
      setEvidenceLoaded(false);
      setEvidenceLoading(false);
      setEvidenceError('');
      return;
    }
    let active = true;
    const controller = new AbortController();
    setEvidenceLoading(true);
    listCryptoEvidenceForEngagement(engagementId, {signal: controller.signal})
      .then((rows) => {
        if (!active) return;
        setEvidenceRows(Array.isArray(rows) ? rows : []);
        setEvidenceError('');
        setEvidenceLoaded(true);
      })
      .catch((err) => {
        if (!active) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setEvidenceError(errorMessage(err));
        setEvidenceLoaded(true);
      })
      .finally(() => {
        if (active) setEvidenceLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [ready, token, engagementId, evidenceTick]);

  useEffect(() => {
    if (!ready || !token || !engagementId) {
      setCapabilities(null);
      setCapabilitiesLoading(false);
      setCapabilitiesError('');
      return;
    }
    let active = true;
    const controller = new AbortController();
    setCapabilitiesLoading(true);
    listCryptoCapabilities(
      {
        engagement_id: engagementId,
        chain: proof?.chain || undefined,
        network: proof?.network || undefined,
      },
      {signal: controller.signal},
    )
      .then((response) => {
        if (!active) return;
        setCapabilities(response);
        setCapabilitiesError('');
      })
      .catch((err) => {
        if (!active) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setCapabilitiesError(errorMessage(err));
      })
      .finally(() => {
        if (active) setCapabilitiesLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [ready, token, engagementId, proof?.chain, proof?.network, capabilitiesTick]);

  useEffect(() => {
    if (!ready || !token || !engagementId) {
      setTriggers([]);
      setTriggersLoading(false);
      setTriggersError('');
      return;
    }
    let active = true;
    const controller = new AbortController();
    setTriggersLoading(true);
    listCampaignTriggers(engagementId, {signal: controller.signal})
      .then((rows) => {
        if (!active) return;
        setTriggers(Array.isArray(rows) ? rows : []);
        setTriggersError('');
      })
      .catch((err) => {
        if (!active) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setTriggersError(errorMessage(err));
      })
      .finally(() => {
        if (active) setTriggersLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [ready, token, engagementId, triggersTick]);

  const latestPlan = plans.length > 0 ? plans[plans.length - 1] : null;
  const planPreview = useMemo(() => previewFromPlan(latestPlan), [latestPlan]);

  const displayFindings = useMemo(() => {
    if (preview?.findings && preview.findings.length > 0) return preview.findings;
    return findings;
  }, [preview, findings]);

  const displayAssets = useMemo(() => {
    if (preview?.assets) return preview.assets;
    if (preview?.items) return preview.items;
    const persistedAssets = (planPreview?.assets as CryptoPreviewAsset[] | undefined) ?? [];
    return persistedAssets.length > 0 ? persistedAssets : latestPlan?.items ?? [];
  }, [preview, planPreview, latestPlan]);

  const displayFees = useMemo(() => {
    const persistedFees = (planPreview?.fees as CryptoSweepFeePolicy | undefined) ?? {};
    const candidate = preview?.fees ?? preview?.fee_policy ?? persistedFees;
    return (candidate && typeof candidate === 'object' ? candidate : {}) as CryptoSweepFeePolicy;
  }, [preview, planPreview]);

  const displaySkips = useMemo(() => {
    if (preview) return previewSkipRows(preview) as CryptoPreviewSkip[];
    if (planPreview) return previewSkipRows(planPreview) as CryptoPreviewSkip[];
    const items = latestPlan?.items ?? [];
    return items
      .filter((item) => item.transferable === false || item.skip_reason)
      .map((item) => ({
        asset_kind: item.asset_kind,
        asset_id: item.asset_id,
        symbol: item.symbol,
        reason: item.skip_reason,
      })) as CryptoPreviewSkip[];
  }, [preview, planPreview, latestPlan]);

  const activeIntentHash =
    preview?.intent_hash || proof?.intent_hash || latestPlan?.intent_hash || '';
  const activePlanHash =
    preview?.plan_hash || proof?.plan_hash || latestPlan?.plan_hash || '';
  const activePlanId =
    preview?.plan_id || latestPlan?.id || proofResultField(proof, 'plan_id');
  const availability = proofActionAvailability(proof);
  const signSummary = useMemo(() => signPreviewSummary(signPreviewResult), [signPreviewResult]);
  const isMainnetProof = String(proof?.network ?? '').trim().toLowerCase() === 'mainnet';
  const signPreviewOk = mainnetSignPreviewComplete(proof, signPreviewResult);
  const filteredTriggers = useMemo<CampaignTrigger[]>(
    () => cryptoTriggersForProof(triggers, proof?.id || '') as CampaignTrigger[],
    [triggers, proof?.id],
  );
  const capabilityRows = useMemo(() => {
    const list = capabilities?.data ?? capabilities?.capabilities ?? [];
    return Array.isArray(list) ? list : [];
  }, [capabilities]);
  const skippedCapabilityRows = useMemo(
    () => capabilitySkipRows(capabilityRows),
    [capabilityRows],
  );
  const mainnetDisabled = config ? config.mainnet_enabled !== true : null;

  function statusText(value: string): string {
    const key = statusLabelKey(value);
    return key ? tPlatforms(key) : humanizeEnum(value);
  }

  function statusBadgeTone(value: string): ReturnType<typeof statusTone> {
    return statusTone(value);
  }

  function capabilityText(status: string): string {
    const key = capabilityStatusKey(status) || statusLabelKey(status);
    return key ? tPlatforms(key) : humanizeEnum(status);
  }

  function chainText(value: string): string {
    const key = labelKeyFor(CRYPTO_CHAIN_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function networkText(value: string): string {
    const key = labelKeyFor(CRYPTO_NETWORK_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function proofKindText(value: string): string {
    const key = labelKeyFor(CRYPTO_PROOF_KIND_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function sourceKindText(value: string): string {
    const key = labelKeyFor(CRYPTO_SOURCE_KIND_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function formatText(value: string): string {
    const key = labelKeyFor(CRYPTO_KEY_FORMAT_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function assetKindText(value: string): string {
    const key = labelKeyFor(CRYPTO_ASSET_KIND_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function verifierModeText(value: string): string {
    const key = labelKeyFor(CRYPTO_VERIFICATION_MODE_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function milestoneText(value: string): string {
    const key = labelKeyFor(CRYPTO_MILESTONE_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function phaseText(value: string): string {
    const key = labelKeyFor(CRYPTO_PHASE_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function capabilityNameText(value: string): string {
    const key = capabilityLabelKey(value);
    return key ? t(key) : humanizeEnum(value);
  }

  function formatDate(value?: string): string {
    return value ? formatDateTimeLocal(value, locale) : t('na');
  }

  function selectEngagement(id: string) {
    setEngagementId(id);
    setSelectedProofId('');
    setPreview(null);
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      if (id) params.set('engagement', id);
      else params.delete('engagement');
      params.delete('proof');
      const query = params.toString();
      const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
      window.history.replaceState({}, '', next);
    }
  }

  async function submitCreateProof() {
    if (!engagementId) return;
    const errors = validateCreateProofDraft(createDraft, config);
    setCreateErrors(errors);
    if (Object.keys(errors).length > 0) return;
    setCreateBusy(true);
    setCreateError('');
    try {
      const created = await createCryptoProof(engagementId, buildCreateProofPayload(createDraft));
      toast({title: t('proofCreated'), tone: 'success'});
      setProofsTick((value) => value + 1);
      if (created?.id) setSelectedProofId(created.id);
      setCreateDraft((current) => ({
        ...current,
        source_ref: '',
        key_finding_id: '',
      }));
    } catch (err) {
      setCreateError(`${t('createError')}: ${errorMessage(err)}`);
    } finally {
      setCreateBusy(false);
    }
  }

  async function runPreview() {
    if (!proof || !availability.canPreview) return;
    setPreviewBusy(true);
    setPreviewError('');
    try {
      const response = await previewCryptoProof(proof.id, {});
      setPreview(response);
      setProofTick((value) => value + 1);
      setCapabilitiesTick((value) => value + 1);
      setEvidenceTick((value) => value + 1);
    } catch (err) {
      setPreviewError(`${t('previewError')}: ${errorMessage(err)}`);
    } finally {
      setPreviewBusy(false);
    }
  }

  async function runSignPreview() {
    if (!proof || !availability.canSignPreview) return;
    setSignPreviewBusy(true);
    setSignPreviewError('');
    try {
      const response = await signPreviewCryptoProof(proof.id);
      setSignPreviewResult(response);
      setProofTick((value) => value + 1);
      setEvidenceTick((value) => value + 1);
      toast({title: t('signPreviewComplete'), tone: 'success'});
    } catch (err) {
      setSignPreviewError(`${t('signPreviewError')}: ${errorMessage(err)}`);
    } finally {
      setSignPreviewBusy(false);
    }
  }

  async function requestApprovals() {
    if (!proof || !availability.canRequestApprovals) return;
    setApprovalsBusy(true);
    setApprovalError('');
    try {
      const response = await requestCryptoProofApprovals(proof.id, {
        plan_id: activePlanId || undefined,
        intent_hash: activeIntentHash || undefined,
        plan_hash: activePlanHash || undefined,
      });
      setApprovalRequest(response);
      const nextStates: Record<string, string> = {};
      if (response.tool_approval_id) nextStates[response.tool_approval_id] = 'pending';
      if (response.impact_approval_id) nextStates[response.impact_approval_id] = 'pending';
      setApprovalStates(nextStates);
      toast({title: t('approvalsRequested'), tone: 'success'});
      setProofTick((value) => value + 1);
    } catch (err) {
      setApprovalError(`${t('approvalsError')}: ${errorMessage(err)}`);
    } finally {
      setApprovalsBusy(false);
    }
  }

  async function decideApprovalRecord(id: string, decision: 'approve' | 'deny') {
    if (!id) return;
    setApprovalDecisionBusy(`${decision}:${id}`);
    setApprovalError('');
    try {
      const updated =
        decision === 'approve'
          ? await approveApproval(id, 'operator approved in crypto proof UI')
          : await denyApproval(id, 'operator denied in crypto proof UI');
      setApprovalStates((current) => ({
        ...current,
        [id]: updated?.status || (decision === 'approve' ? 'approved' : 'denied'),
      }));
      toast({
        title: decision === 'approve' ? t('approvalApprovedToast') : t('approvalDeniedToast'),
        tone: decision === 'approve' ? 'success' : 'warning',
      });
    } catch (err) {
      setApprovalError(`${t('approvalDecisionError')}: ${errorMessage(err)}`);
    } finally {
      setApprovalDecisionBusy('');
    }
  }

  async function finalizeApproval() {
    if (!proof || !availability.canFinalizeApproval) return;
    if (!signPreviewOk) {
      setApprovalError(t('mainnetSignPreviewRequired'));
      return;
    }
    const payload = buildApprovePayload(proof, approvalRequest);
    if (!payload.tool_approval_id || !payload.tool_hash || !payload.intent_hash) {
      setApprovalError(t('approvalsError'));
      return;
    }
    setFinalizeBusy(true);
    setApprovalError('');
    try {
      const updated = await approveCryptoProof(proof.id, payload);
      setProof(updated);
      toast({title: t('approvalFinalized'), tone: 'success'});
      setProofTick((value) => value + 1);
    } catch (err) {
      setApprovalError(`${t('approvalFinalizeError')}: ${errorMessage(err)}`);
    } finally {
      setFinalizeBusy(false);
    }
  }

  async function runExecute(dryRun: boolean) {
    if (!proof || !availability.canExecute) return;
    setExecuteBusy(dryRun ? 'dry' : 'execute');
    setExecuteError('');
    try {
      const payload = buildExecutePayload(proof, approvalRequest, dryRun);
      const response = await executeCryptoProof(proof.id, payload);
      setExecuteResult(response);
      toast({title: dryRun ? t('dryRunQueued') : t('executeQueued'), tone: 'success'});
      setProofTick((value) => value + 1);
      setTriggersTick((value) => value + 1);
      setEvidenceTick((value) => value + 1);
    } catch (err) {
      setExecuteError(`${t('executeError')}: ${errorMessage(err)}`);
    } finally {
      setExecuteBusy('');
    }
  }

  async function runVerify() {
    if (!proof || !availability.canVerify) return;
    setVerifyBusy(true);
    setVerifyError('');
    try {
      const response = await verifyCryptoProof(proof.id);
      setVerifyResult(response);
      toast({title: t('verifyQueued'), tone: 'success'});
      setProofTick((value) => value + 1);
      setTriggersTick((value) => value + 1);
      setEvidenceTick((value) => value + 1);
    } catch (err) {
      setVerifyError(`${t('verifyError')}: ${errorMessage(err)}`);
    } finally {
      setVerifyBusy(false);
    }
  }

  async function runWaiver() {
    if (!proof || !availability.canWaive) return;
    const reason = waiverReason.trim();
    if (reason.length < 10) {
      setWaiverError(t('waiverRequiresReason'));
      return;
    }
    setWaiverBusy(true);
    setWaiverError('');
    try {
      const updated = await waiveCryptoProof(proof.id, reason);
      setProof(updated);
      setWaiverReason('');
      toast({title: t('waiverDone'), tone: 'success'});
      setProofTick((value) => value + 1);
      setTriggersTick((value) => value + 1);
    } catch (err) {
      setWaiverError(`${t('waiverError')}: ${errorMessage(err)}`);
    } finally {
      setWaiverBusy(false);
    }
  }

  async function addDestination() {
    if (!engagementId) return;
    const draft = {chain: destChain, address: destAddress, label: destLabel};
    const errors = validateDestinationDraft(draft);
    setDestErrors(errors);
    if (Object.keys(errors).length > 0) return;
    setDestBusy('add');
    setDestError('');
    try {
      const created = await createCryptoDestination(engagementId, buildDestinationPayload(draft));
      setDestinations((current) => [...current, created]);
      setDestAddress('');
      setDestLabel('');
      toast({title: t('destinationAdded'), tone: 'success'});
    } catch (err) {
      setDestError(`${t('destinationError')}: ${errorMessage(err)}`);
    } finally {
      setDestBusy('');
    }
  }

  async function revokeDestination(destination: CryptoDestination) {
    if (!engagementId) return;
    setDestBusy(destination.id);
    setDestError('');
    try {
      await deleteCryptoDestination(engagementId, destination.id);
      setDestinations((current) => current.filter((row) => row.id !== destination.id));
      toast({title: t('destinationRevoked'), tone: 'success'});
    } catch (err) {
      setDestError(`${t('destinationError')}: ${errorMessage(err)}`);
    } finally {
      setDestBusy('');
    }
  }

  if (!ready) {
    return (
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-32" />
        <Skeleton className="h-48" />
      </div>
    );
  }

  if (!token) {
    return <ApiUnavailable />;
  }

  return (
    <section className="space-y-6" aria-labelledby="crypto-proof-heading" data-testid="crypto-proof">
      <header className="space-y-2">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <h1 id="crypto-proof-heading" className="text-2xl font-semibold tracking-tight text-text">
              {t('title')}
            </h1>
            <p className="max-w-3xl text-sm text-muted">{t('subtitle')}</p>
          </div>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => {
              setConfigTick((value) => value + 1);
              setProofsTick((value) => value + 1);
              setProofTick((value) => value + 1);
              setEvidenceTick((value) => value + 1);
              setCapabilitiesTick((value) => value + 1);
              setTriggersTick((value) => value + 1);
            }}
          >
            {t('refresh')}
          </Button>
        </div>

        {engagementsError ? (
          <p role="alert" className="text-xs text-danger">
            {t('engagementsLoadError')} {engagementsError}
          </p>
        ) : null}

        <div className="flex flex-wrap items-end gap-3">
          <label className="w-full max-w-sm space-y-1 text-xs text-muted" htmlFor="crypto-engagement">
            <span className="block">{t('engagementLabel')}</span>
            <Select
              id="crypto-engagement"
              value={engagementId}
              onChange={(event) => selectEngagement(event.target.value)}
            >
              <option value="">{t('selectEngagement')}</option>
              {engagements.map((engagement) => (
                <option key={engagement.id} value={engagement.id}>
                  {engagement.name || engagement.id}
                </option>
              ))}
            </Select>
          </label>
          {config ? (
            <div className="flex flex-wrap items-center gap-2 pb-2">
              <Badge tone={config.mainnet_enabled ? 'warning' : 'neutral'}>
                {config.mainnet_enabled ? t('mainnetEnabled') : t('mainnetDisabled')}
              </Badge>
              <span className="text-xs text-muted">
                {config.mainnet_enabled ? t('mainnetEnabledConfirmHint') : t('mainnetDisabledHint')}
              </span>
            </div>
          ) : null}
        </div>
      </header>

      {!engagementId ? (
        <EmptyState
          title={t('noEngagement')}
          description={engagements.length === 0 ? t('noEngagements') : t('noEngagementHint')}
        />
      ) : (
        <>
          {configError ? (
            <ErrorState
              title={t('loadErrorTitle')}
              message={configError}
              onRetry={() => setConfigTick((value) => value + 1)}
            />
          ) : configLoading && !config ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-32" />
            </div>
          ) : null}

          <Card>
            <CardHeader>
              <CardTitle as="h2">{t('createTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('createHint')}</p>
              {mainnetDisabled ? (
                <p className="text-xs text-warning">{t('createHintMainnetDisabled')}</p>
              ) : null}
            </CardHeader>
            <CardContent className="space-y-4">
              {createError ? (
                <p role="alert" className="break-words text-sm text-danger">
                  {createError}
                </p>
              ) : null}
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-create-kind">
                  <span className="block">{t('kindLabel')}</span>
                  <Select
                    id="crypto-create-kind"
                    value={createDraft.kind}
                    onChange={(event) =>
                      setCreateDraft((current) => ({...current, kind: event.target.value}))
                    }
                    aria-invalid={createErrors.kind ? 'true' : undefined}
                  >
                    {CRYPTO_PROOF_KINDS.map((kind) => (
                      <option key={kind} value={kind}>
                        {proofKindText(kind)}
                      </option>
                    ))}
                  </Select>
                </label>
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-create-chain">
                  <span className="block">{t('chainLabel')}</span>
                  <Select
                    id="crypto-create-chain"
                    value={createDraft.chain}
                    onChange={(event) =>
                      setCreateDraft((current) => ({...current, chain: event.target.value}))
                    }
                    aria-invalid={createErrors.chain ? 'true' : undefined}
                  >
                    {CRYPTO_CHAINS.map((chain) => (
                      <option key={chain} value={chain}>
                        {chainText(chain)}
                      </option>
                    ))}
                  </Select>
                </label>
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-create-network">
                  <span className="block">{t('networkLabel')}</span>
                  <Select
                    id="crypto-create-network"
                    value={createDraft.network}
                    onChange={(event) =>
                      setCreateDraft((current) => ({...current, network: event.target.value}))
                    }
                    aria-invalid={createErrors.network ? 'true' : undefined}
                  >
                    <option value="" disabled>
                      {t('selectNetwork')}
                    </option>
                    {CRYPTO_NETWORKS.map((network) => (
                      <option
                        key={network}
                        value={network}
                        disabled={network === 'mainnet' && config?.mainnet_enabled !== true}
                      >
                        {networkText(network)}
                      </option>
                    ))}
                  </Select>
                  {createDraft.network === 'mainnet' && config?.mainnet_enabled !== true ? (
                    <span role="alert" className="block text-[11px] text-danger">
                      {t('mainnetDisabled')}
                    </span>
                  ) : null}
                </label>
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-create-source-kind">
                  <span className="block">{t('sourceKindLabel')}</span>
                  <Select
                    id="crypto-create-source-kind"
                    value={createDraft.source_kind}
                    onChange={(event) =>
                      setCreateDraft((current) => ({...current, source_kind: event.target.value}))
                    }
                    aria-invalid={createErrors.source_kind ? 'true' : undefined}
                  >
                    {CRYPTO_SOURCE_KINDS.map((kind) => (
                      <option key={kind} value={kind}>
                        {sourceKindText(kind)}
                      </option>
                    ))}
                  </Select>
                </label>
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-create-source-ref">
                  <span className="block">{t('sourceRefLabel')}</span>
                  <Input
                    id="crypto-create-source-ref"
                    value={createDraft.source_ref}
                    placeholder={t('sourceRefPlaceholder')}
                    onChange={(event) =>
                      setCreateDraft((current) => ({...current, source_ref: event.target.value}))
                    }
                  />
                </label>
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-create-finding">
                  <span className="block">{t('keyFindingIdLabel')}</span>
                  <Input
                    id="crypto-create-finding"
                    value={createDraft.key_finding_id}
                    placeholder={t('keyFindingIdPlaceholder')}
                    onChange={(event) =>
                      setCreateDraft((current) => ({...current, key_finding_id: event.target.value}))
                    }
                  />
                </label>
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-create-destination">
                  <span className="block">{t('destinationLabel')}</span>
                  <Select
                    id="crypto-create-destination"
                    value={createDraft.destination_id}
                    onChange={(event) =>
                      setCreateDraft((current) => ({
                        ...current,
                        destination_id: event.target.value,
                      }))
                    }
                  >
                    <option value="">{t('destinationOptional')}</option>
                    {destinations.map((destination) => (
                      <option key={destination.id} value={destination.id}>
                        {chainText(destination.chain)} · {destination.address}
                        {destination.label ? ` (${destination.label})` : ''}
                      </option>
                    ))}
                  </Select>
                </label>
              </div>
              {Object.keys(createErrors).length > 0 ? (
                <ul role="alert" className="space-y-1 text-xs text-danger">
                  {Object.values(createErrors).map((key) => (
                    <li key={key}>{t(key)}</li>
                  ))}
                </ul>
              ) : null}
              <div>
                <Button
                  type="button"
                  loading={createBusy}
                  disabled={createBusy || !engagementId || !config}
                  onClick={() => void submitCreateProof()}
                >
                  {createBusy ? t('creating') : t('createProof')}
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle as="h2">{t('destinationsTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('destinationsHint')}</p>
            </CardHeader>
            <CardContent className="space-y-3">
              {destError ? (
                <p role="alert" className="break-words text-xs text-danger">
                  {destError}
                </p>
              ) : null}
              {destinations.length === 0 ? (
                <EmptyState title={t('destinationsEmpty')} />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('destinationChain')}</TableHead>
                      <TableHead>{t('destinationAddress')}</TableHead>
                      <TableHead>{t('destinationLabelField')}</TableHead>
                      <TableHead>{t('destinationRegisteredBy')}</TableHead>
                      <TableHead>{tPlatforms('columnActions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {destinations.map((destination) => (
                      <TableRow key={destination.id}>
                        <TableCell>{chainText(destination.chain)}</TableCell>
                        <TableCell className="break-all font-mono">{destination.address}</TableCell>
                        <TableCell>{destination.label || t('na')}</TableCell>
                        <TableCell>{destination.registered_by || t('na')}</TableCell>
                        <TableCell>
                          <Button
                            type="button"
                            variant="secondary"
                            size="sm"
                            loading={destBusy === destination.id}
                            disabled={destBusy !== ''}
                            onClick={() => void revokeDestination(destination)}
                          >
                            {destBusy === destination.id
                              ? t('destinationRevoking')
                              : t('destinationRevoke')}
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
              <div className="grid gap-3 sm:grid-cols-3">
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-proof-dest-chain">
                  <span className="block">{t('destinationChain')}</span>
                  <Select
                    id="crypto-proof-dest-chain"
                    value={destChain}
                    onChange={(event) => setDestChain(event.target.value)}
                    aria-invalid={destErrors.chain ? 'true' : undefined}
                  >
                    {CRYPTO_CHAINS.map((chain) => (
                      <option key={chain} value={chain}>
                        {chainText(chain)}
                      </option>
                    ))}
                  </Select>
                  {destErrors.chain ? (
                    <span className="block text-[11px] text-danger">{t(destErrors.chain)}</span>
                  ) : null}
                </label>
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-proof-dest-address">
                  <span className="block">{t('destinationAddress')}</span>
                  <Input
                    id="crypto-proof-dest-address"
                    value={destAddress}
                    placeholder={t('destinationAddressPlaceholder')}
                    onChange={(event) => setDestAddress(event.target.value)}
                    aria-invalid={destErrors.address ? 'true' : undefined}
                  />
                  {destErrors.address ? (
                    <span className="block text-[11px] text-danger">{t(destErrors.address)}</span>
                  ) : null}
                </label>
                <label className="space-y-1 text-xs text-muted" htmlFor="crypto-proof-dest-label">
                  <span className="block">{t('destinationLabelOptional')}</span>
                  <Input
                    id="crypto-proof-dest-label"
                    value={destLabel}
                    onChange={(event) => setDestLabel(event.target.value)}
                    aria-invalid={destErrors.label ? 'true' : undefined}
                  />
                  {destErrors.label ? (
                    <span className="block text-[11px] text-danger">{t(destErrors.label)}</span>
                  ) : null}
                </label>
              </div>
              <div>
                <Button
                  type="button"
                  variant="secondary"
                  loading={destBusy === 'add'}
                  disabled={destBusy !== ''}
                  onClick={() => void addDestination()}
                >
                  {destBusy === 'add' ? t('destinationAdding') : t('destinationAdd')}
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle as="h2">{t('proofListTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('proofListHint')}</p>
            </CardHeader>
            <CardContent className="space-y-3">
              {proofsError ? (
                <ErrorState
                  title={t('loadErrorTitle')}
                  message={proofsError}
                  onRetry={() => setProofsTick((value) => value + 1)}
                />
              ) : proofsLoading && proofs.length === 0 ? (
                <div className="space-y-2" aria-busy="true">
                  <p role="status" className="sr-only">
                    {t('loading')}
                  </p>
                  <Skeleton className="h-24" />
                </div>
              ) : proofs.length === 0 ? (
                <EmptyState title={t('proofListEmpty')} description={t('proofListEmptyHint')} />
              ) : (
                <ul className="space-y-2">
                  {proofs.map((row) => {
                    const selected = row.id === selectedProofId;
                    return (
                      <li key={row.id}>
                        <button
                          type="button"
                          onClick={() => setSelectedProofId(row.id)}
                          aria-pressed={selected}
                          className={`w-full rounded-none border p-3 text-left text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                            selected
                              ? 'border-primary bg-primary/10'
                              : 'border-border bg-surface-2/30 hover:border-muted'
                          }`}
                        >
                          <span className="flex flex-wrap items-center gap-2">
                            <Badge tone={statusBadgeTone(row.status)}>{statusText(row.status)}</Badge>
                            <span className="font-mono text-text">{row.id}</span>
                            <span className="text-muted">
                              {proofKindText(row.kind)} · {chainText(row.chain)} · {networkText(row.network)}
                            </span>
                          </span>
                          {row.source_ref ? (
                            <span className="mt-1 block break-all text-muted">{row.source_ref}</span>
                          ) : null}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </CardContent>
          </Card>

          {!selectedProofId ? (
            <EmptyState title={t('noProofSelected')} description={t('proofListEmptyHint')} />
          ) : proofLoading && !proof ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-48" />
            </div>
          ) : proofError && !proof ? (
            <ErrorState
              title={t('loadErrorTitle')}
              message={proofError}
              onRetry={() => setProofTick((value) => value + 1)}
            />
          ) : proof ? (
            <>
              <Card>
                <CardHeader>
                  <CardTitle as="h2">{t('proofDetailTitle')}</CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  {proofError ? (
                    <p role="alert" className="break-words text-xs text-danger">
                      {proofError}
                    </p>
                  ) : null}
                  <dl className="grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
                    <div>
                      <dt className="text-muted">{t('proofId')}</dt>
                      <dd className="break-all font-mono text-text">{proof.id}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('proofStatus')}</dt>
                      <dd>
                        <Badge tone={statusBadgeTone(proof.status)}>{statusText(proof.status)}</Badge>
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('proofKindLabel')}</dt>
                      <dd className="text-text">{proofKindText(proof.kind)}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('networkLabel')}</dt>
                      <dd className="text-text">
                        {chainText(proof.chain)} · {networkText(proof.network)}
                      </dd>
                    </div>
                    <div className="sm:col-span-2">
                      <dt className="text-muted">{t('sourceLabel')}</dt>
                      <dd className="break-all text-text">
                        {sourceKindText(proof.source_kind)}
                        {proof.source_ref ? ` · ${proof.source_ref}` : ''}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('walletAddress')}</dt>
                      <dd className="break-all font-mono text-text">{proof.wallet_address || t('na')}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('destinationAddress')}</dt>
                      <dd className="break-all font-mono text-text">
                        {proof.destination_address || t('na')}
                      </dd>
                    </div>
                    <div className="sm:col-span-2">
                      <dt className="text-muted">{t('intentHash')}</dt>
                      <dd className="break-all font-mono text-text">{activeIntentHash || t('na')}</dd>
                    </div>
                    <div className="sm:col-span-2">
                      <dt className="text-muted">{t('planHash')}</dt>
                      <dd className="break-all font-mono text-text">{activePlanHash || t('na')}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('createdBy')}</dt>
                      <dd className="text-text">{proof.created_by || t('na')}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('approvedBy')}</dt>
                      <dd className="text-text">{proof.approved_by || t('na')}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('verifierStatus')}</dt>
                      <dd className="text-text">
                        {proof.verifier_status
                          ? verifierModeText(proof.verifier_status)
                          : t('na')}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('skipReason')}</dt>
                      <dd className="break-all text-text">{proof.skip_reason || t('na')}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('created')}</dt>
                      <dd className="text-text">{formatDate(proof.created_at)}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('updated')}</dt>
                      <dd className="text-text">{formatDate(proof.updated_at)}</dd>
                    </div>
                    {statusData ? (
                      <div className="sm:col-span-2">
                        <dt className="text-muted">{t('transfersTitle')}</dt>
                        <dd className="text-text">
                          {t('transfersTitle')}: {statusData.transfer_count} · {t('transferConfirmations')}:{' '}
                          {statusData.confirmed_count}
                        </dd>
                      </div>
                    ) : null}
                  </dl>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle as="h2">{t('previewTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('previewHint')}</p>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      type="button"
                      loading={previewBusy}
                      disabled={previewBusy || !availability.canPreview}
                      onClick={() => void runPreview()}
                    >
                      {previewBusy ? t('previewing') : t('previewButton')}
                    </Button>
                    {!availability.canPreview ? (
                      <span className="text-xs text-muted">{t('previewNotReady')}</span>
                    ) : null}
                    {activePlanId ? (
                      <span className="break-all font-mono text-xs text-muted">
                        {t('previewPlanId')}: {activePlanId}
                      </span>
                    ) : null}
                  </div>
                  {previewError ? (
                    <p role="alert" className="break-words text-xs text-danger">
                      {previewError}
                    </p>
                  ) : null}

                  <div className="space-y-2 rounded-none border border-border bg-surface-2/30 p-3">
                    <h3 className="text-sm font-semibold text-text">{t('signPreviewTitle')}</h3>
                    <p className="text-xs text-muted">{t('signPreviewHint')}</p>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        type="button"
                        variant="secondary"
                        loading={signPreviewBusy}
                        disabled={signPreviewBusy || !availability.canSignPreview}
                        onClick={() => void runSignPreview()}
                        data-testid="sign-preview-button"
                      >
                        {signPreviewBusy ? t('signPreviewing') : t('signPreviewButton')}
                      </Button>
                      {!availability.canSignPreview ? (
                        <span className="text-xs text-muted">{t('signPreviewNotReady')}</span>
                      ) : null}
                    </div>
                    {signPreviewError ? (
                      <p role="alert" className="break-words text-xs text-danger">
                        {signPreviewError}
                      </p>
                    ) : null}
                    {signSummary ? (
                      <dl
                        className="grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-4"
                        data-testid="sign-preview-result"
                      >
                        <div className="sm:col-span-2">
                          <dt className="text-muted">{t('signPreviewResultTitle')}</dt>
                          <dd className="flex flex-wrap items-center gap-2">
                            <Badge tone={statusBadgeTone(signSummary.status)}>
                              {statusText(signSummary.status)}
                            </Badge>
                            {signSummary.dryRun ? (
                              <Badge tone="info">{t('signPreviewDryRun')}</Badge>
                            ) : null}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('transferId')}</dt>
                          <dd className="break-all font-mono text-text">
                            {signSummary.transferId || t('na')}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('txHash')}</dt>
                          <dd className="break-all font-mono text-text">
                            {signSummary.txHash || t('na')}
                          </dd>
                        </div>
                        <div className="sm:col-span-2">
                          <dt className="text-muted">{t('signPreviewRawSignedArtifact')}</dt>
                          <dd className="break-all font-mono text-text">
                            {signSummary.rawSignedArtifactId || t('na')}
                          </dd>
                        </div>
                        <div className="sm:col-span-2">
                          <dt className="text-muted">{t('signPreviewSignedTxSha')}</dt>
                          <dd className="break-all font-mono text-text">
                            {signSummary.signedTxSha256 || t('na')}
                          </dd>
                        </div>
                        <div className="sm:col-span-4 text-[11px] text-muted">
                          {t('signPreviewNoBroadcast')}
                        </div>
                      </dl>
                    ) : null}
                  </div>

                  <div className="space-y-2">
                    <h3 className="text-sm font-semibold text-text">{t('findingsTitle')}</h3>
                    <p className="text-xs text-muted">{t('findingsHint')}</p>
                    {displayFindings.length === 0 ? (
                      <EmptyState title={t('findingsEmpty')} />
                    ) : (
                      <div className="space-y-3">
                        {displayFindings.map((finding) => {
                          const evidenceRow = findingEvidenceRow(
                            finding,
                            evidenceRows,
                          ) as CryptoEvidenceRow | null;
                          const previewText = evidenceDisplayPreview({
                            id: finding.evidence_id,
                            masked_preview: finding.masked_preview,
                            kind: 'private_key',
                            class: 'target_evidence',
                          });
                          return (
                            <div
                              key={finding.id}
                              className="rounded-none border border-border bg-surface-2/30 p-3 text-xs"
                              data-testid={`finding-row-${finding.id}`}
                            >
                              <dl className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                                <div>
                                  <dt className="text-muted">{t('findingMaskedPreview')}</dt>
                                  <dd
                                    className="break-all font-mono text-text"
                                    data-testid={`finding-masked-${finding.id}`}
                                  >
                                    {previewText}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-muted">{t('findingFormat')}</dt>
                                  <dd className="text-text">{formatText(finding.format)}</dd>
                                </div>
                                <div>
                                  <dt className="text-muted">{t('findingChain')}</dt>
                                  <dd className="text-text">
                                    {finding.chain ? chainText(finding.chain) : t('na')}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-muted">{t('findingAddress')}</dt>
                                  <dd className="break-all font-mono text-text">
                                    {finding.address || t('na')}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-muted">{t('findingValidated')}</dt>
                                  <dd>
                                    <Badge tone={finding.validated ? 'success' : 'warning'}>
                                      {statusText(finding.validated ? 'validated' : 'unverified')}
                                    </Badge>
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-muted">{t('findingEvidence')}</dt>
                                  <dd className="break-all font-mono text-text">
                                    {finding.evidence_id || t('na')}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="text-muted">{t('findingSource')}</dt>
                                  <dd className="break-all text-text">
                                    {finding.source_kind ? sourceKindText(finding.source_kind) : t('na')}
                                    {finding.source_ref ? ` · ${finding.source_ref}` : ''}
                                  </dd>
                                </div>
                                {finding.key_fingerprint ? (
                                  <div>
                                    <dt className="text-muted">{t('findingFingerprint')}</dt>
                                    <dd className="break-all font-mono text-text">
                                      {finding.key_fingerprint}
                                    </dd>
                                  </div>
                                ) : null}
                                {finding.validation_error ? (
                                  <div className="sm:col-span-2">
                                    <dt className="text-muted">{t('findingValidationError')}</dt>
                                    <dd className="break-all text-danger">{finding.validation_error}</dd>
                                  </div>
                                ) : null}
                              </dl>
                              {evidenceRow ? (
                                <div className="mt-3 space-y-2">
                                  <Button
                                    type="button"
                                    variant="secondary"
                                    size="sm"
                                    onClick={() => setFocusEvidenceId(evidenceRow.id)}
                                  >
                                    {t('openEvidence')}
                                  </Button>
                                  <EvidenceRevealControl
                                    row={evidenceRow}
                                    testIdPrefix="finding-evidence"
                                  />
                                </div>
                              ) : (
                                <p className="mt-2 text-[11px] text-muted">{t('rawUnavailable')}</p>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  <div className="space-y-2">
                    <h3 className="text-sm font-semibold text-text">{t('assetsTitle')}</h3>
                    <p className="text-xs text-muted">{t('assetsHint')}</p>
                    {displayAssets.length === 0 ? (
                      <EmptyState title={t('assetsEmpty')} />
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t('assetKind')}</TableHead>
                            <TableHead>{t('assetSymbol')}</TableHead>
                            <TableHead>{t('assetId')}</TableHead>
                            <TableHead>{t('assetDecimals')}</TableHead>
                            <TableHead>{t('assetAmountAtomic')}</TableHead>
                            <TableHead>{t('assetBalanceBefore')}</TableHead>
                            <TableHead>{t('assetTransferable')}</TableHead>
                            <TableHead>{t('assetSkipReason')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {(displayAssets as Array<CryptoPreviewAsset | CryptoSweepPlanItem>).map(
                            (asset, index) => (
                              <TableRow key={`${asset.asset_kind}:${asset.asset_id || index}`}>
                                <TableCell>{assetKindText(asset.asset_kind)}</TableCell>
                                <TableCell>{asset.symbol || t('na')}</TableCell>
                                <TableCell className="break-all font-mono">
                                  {asset.asset_id || t('na')}
                                </TableCell>
                                <TableCell className="font-mono">{asset.decimals}</TableCell>
                                <TableCell className="break-all font-mono">
                                  {asset.amount_atomic}
                                </TableCell>
                                <TableCell className="break-all font-mono">
                                  {asset.balance_before_atomic || t('na')}
                                </TableCell>
                                <TableCell>
                                  {asset.transferable === false ? t('noLabel') : t('yesLabel')}
                                </TableCell>
                                <TableCell className="break-all">
                                  {asset.skip_reason || t('na')}
                                </TableCell>
                              </TableRow>
                            ),
                          )}
                        </TableBody>
                      </Table>
                    )}
                  </div>

                  <div className="grid gap-4 lg:grid-cols-2">
                    <div className="space-y-2">
                      <h3 className="text-sm font-semibold text-text">{t('feesTitle')}</h3>
                      <dl className="grid gap-2 text-xs sm:grid-cols-2">
                        <div>
                          <dt className="text-muted">{t('feeMaxFeeAtomic')}</dt>
                          <dd className="break-all font-mono text-text">
                            {displayFees.max_fee_atomic || t('na')}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('feeMaxPriorityFeeAtomic')}</dt>
                          <dd className="break-all font-mono text-text">
                            {displayFees.max_priority_fee_atomic || t('na')}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('feeMaxTotalFeeAtomic')}</dt>
                          <dd className="break-all font-mono text-text">
                            {displayFees.max_total_fee_atomic || t('na')}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('feeMaxFeePercent')}</dt>
                          <dd className="font-mono text-text">
                            {displayFees.max_fee_percent === undefined
                              ? t('na')
                              : String(displayFees.max_fee_percent)}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('feeMaxSatPerVbyte')}</dt>
                          <dd className="font-mono text-text">
                            {displayFees.max_sat_per_vbyte === undefined
                              ? t('na')
                              : String(displayFees.max_sat_per_vbyte)}
                          </dd>
                        </div>
                      </dl>
                    </div>
                    <div className="space-y-2">
                      <h3 className="text-sm font-semibold text-text">{t('skipsTitle')}</h3>
                      {displaySkips.length === 0 ? (
                        <p className="text-xs text-muted">{t('skipsEmpty')}</p>
                      ) : (
                        <ul className="space-y-2 text-xs">
                          {displaySkips.map((skip, index) => (
                            <li
                              key={`${skip.asset_kind || skip.capability || index}`}
                              className="rounded-none border border-border bg-surface-2/30 p-2"
                            >
                              <div className="font-medium text-text">
                                {skip.capability
                                  ? `${t('skipCapability')}: ${capabilityNameText(skip.capability)}`
                                  : `${t('skipAsset')}: ${
                                      skip.asset_kind ? assetKindText(skip.asset_kind) : t('na')
                                    }${skip.symbol ? ` (${skip.symbol})` : ''}`}
                              </div>
                              <div className="break-words text-muted">
                                {t('skipReasonLabel')}: {skip.reason || t('na')}
                              </div>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle as="h2">{t('approvalsTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('approvalsHint')}</p>
                </CardHeader>
                <CardContent className="space-y-3">
                  {approvalError ? (
                    <p role="alert" className="break-words text-xs text-danger">
                      {approvalError}
                    </p>
                  ) : null}
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      type="button"
                      variant="secondary"
                      loading={approvalsBusy}
                      disabled={
                        approvalsBusy ||
                        !availability.canRequestApprovals ||
                        !activeIntentHash ||
                        !activePlanHash
                      }
                      onClick={() => void requestApprovals()}
                    >
                      {approvalsBusy ? t('requestingApprovals') : t('requestApprovals')}
                    </Button>
                    <span className="text-xs text-muted">{t('approvalPendingNote')}</span>
                  </div>

                  {approvalRequest ? (
                    <div className="space-y-2">
                      <div className="text-xs text-muted">
                        {t('intentHash')}:{' '}
                        <span className="break-all font-mono text-text">
                          {approvalRequest.intent_hash}
                        </span>
                      </div>
                      {approvalRequest.expires_at ? (
                        <div className="text-xs text-muted">
                          {t('approvalExpiresAt')}: {formatDate(approvalRequest.expires_at)}
                        </div>
                      ) : null}
                      <ul className="space-y-2">
                        {[
                          {
                            kindKey: 'approvalKindToolInvocation',
                            label: t('approvalTool'),
                            id: approvalRequest.tool_approval_id,
                            hash: approvalRequest.tool_hash,
                          },
                          ...(approvalRequest.impact_approval_id
                            ? [
                                {
                                  kindKey: 'approvalKindImpactConfirmation',
                                  label: t('approvalImpact'),
                                  id: approvalRequest.impact_approval_id,
                                  hash: approvalRequest.impact_hash || '',
                                },
                              ]
                            : []),
                        ].map((item) => {
                          const state = approvalStates[item.id] || 'pending';
                          return (
                            <li
                              key={item.id}
                              className="rounded-none border border-border bg-surface-2/30 p-3 text-xs"
                            >
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-medium text-text">{item.label}</span>
                                <Badge tone={statusBadgeTone(state)}>{statusText(state)}</Badge>
                                <span className="break-all font-mono text-muted">{item.id}</span>
                              </div>
                              <div className="mt-1 break-all font-mono text-muted">
                                {t('approvalHash')}: {item.hash || t('na')}
                              </div>
                              <div className="mt-2 flex flex-wrap gap-2">
                                <Button
                                  type="button"
                                  variant="secondary"
                                  size="sm"
                                  loading={approvalDecisionBusy === `approve:${item.id}`}
                                  disabled={approvalDecisionBusy !== '' || state === 'approved'}
                                  onClick={() => void decideApprovalRecord(item.id, 'approve')}
                                >
                                  {approvalDecisionBusy === `approve:${item.id}`
                                    ? t('approvingApproval')
                                    : t('approveApproval')}
                                </Button>
                                <Button
                                  type="button"
                                  variant="secondary"
                                  size="sm"
                                  loading={approvalDecisionBusy === `deny:${item.id}`}
                                  disabled={approvalDecisionBusy !== '' || state === 'denied'}
                                  onClick={() => void decideApprovalRecord(item.id, 'deny')}
                                >
                                  {approvalDecisionBusy === `deny:${item.id}`
                                    ? t('denyingApproval')
                                    : t('denyApproval')}
                                </Button>
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                      <div className="space-y-1">
                        <Button
                          type="button"
                          loading={finalizeBusy}
                          disabled={
                            finalizeBusy ||
                            !availability.canFinalizeApproval ||
                            !approvalRequest.tool_approval_id ||
                            !approvalRequest.tool_hash ||
                            !approvalRequest.intent_hash ||
                            (isMainnetProof && !signPreviewOk)
                          }
                          onClick={() => void finalizeApproval()}
                        >
                          {finalizeBusy ? t('finalizingApproval') : t('finalizeApproval')}
                        </Button>
                        {isMainnetProof && !signPreviewOk ? (
                          <p className="text-xs text-warning">
                            {t('mainnetSignPreviewRequired')}
                          </p>
                        ) : null}
                      </div>
                    </div>
                  ) : proof.status === 'approved' || proofResultField(proof, 'approval_tool_id') ? (
                    <div className="space-y-1 text-xs text-muted">
                      <div>
                        {t('proofStatus')}:{' '}
                        <span className="text-text">{statusText(proof.status)}</span>
                      </div>
                      {proofResultField(proof, 'approval_tool_id') ? (
                        <div className="break-all font-mono">
                          {t('approvalTool')}: {proofResultField(proof, 'approval_tool_id')}
                        </div>
                      ) : null}
                      {proofResultField(proof, 'approval_confirmation_id') ? (
                        <div className="break-all font-mono">
                          {t('approvalImpact')}: {proofResultField(proof, 'approval_confirmation_id')}
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </CardContent>
              </Card>

              <div className="grid gap-4 lg:grid-cols-2">
                <Card>
                  <CardHeader>
                    <CardTitle as="h2">{t('executeTitle')}</CardTitle>
                    <p className="text-xs text-muted">{t('executeHint')}</p>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    {executeError ? (
                      <p role="alert" className="break-words text-xs text-danger">
                        {executeError}
                      </p>
                    ) : null}
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        type="button"
                        loading={executeBusy === 'execute'}
                        disabled={executeBusy !== '' || !availability.canExecute}
                        onClick={() => void runExecute(false)}
                      >
                        {executeBusy === 'execute' ? t('executing') : t('executeButton')}
                      </Button>
                      <Button
                        type="button"
                        variant="secondary"
                        loading={executeBusy === 'dry'}
                        disabled={executeBusy !== '' || !availability.canExecute}
                        onClick={() => void runExecute(true)}
                      >
                        {executeBusy === 'dry' ? t('executing') : t('executeDryRun')}
                      </Button>
                    </div>
                    {!availability.canExecute ? (
                      <p className="text-xs text-muted">{t('executeRequiresApproval')}</p>
                    ) : (
                      <p className="text-xs text-muted">{t('executeIdempotentHint')}</p>
                    )}
                    {executeResult ? (
                      <div className="space-y-1 break-all rounded-none border border-border bg-surface-2/30 p-3 text-xs">
                        <div>
                          {t('jobId')}:{' '}
                          <span className="font-mono text-text">{executeResult.job_id}</span>
                        </div>
                        <div>
                          {t('proofStatus')}:{' '}
                          <Badge tone={statusBadgeTone(executeResult.status)}>
                            {statusText(executeResult.status)}
                          </Badge>{' '}
                          {executeResult.dry_run ? t('previewDryRun') : ''}
                        </div>
                      </div>
                    ) : null}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle as="h2">{t('verifyTitle')}</CardTitle>
                    <p className="text-xs text-muted">{t('verifyHint')}</p>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    {verifyError ? (
                      <p role="alert" className="break-words text-xs text-danger">
                        {verifyError}
                      </p>
                    ) : null}
                    <Button
                      type="button"
                      loading={verifyBusy}
                      disabled={verifyBusy || !availability.canVerify}
                      onClick={() => void runVerify()}
                    >
                      {verifyBusy ? t('verifying') : t('verifyButton')}
                    </Button>
                    {!availability.canVerify ? (
                      <p className="text-xs text-muted">{t('verifyRequiresBroadcast')}</p>
                    ) : null}
                    {verifyResult ? (
                      <div className="space-y-1 break-all rounded-none border border-border bg-surface-2/30 p-3 text-xs">
                        <div>
                          {t('jobId')}:{' '}
                          <span className="font-mono text-text">{verifyResult.job_id}</span>
                        </div>
                        <div>
                          {t('verifierStatus')}:{' '}
                          {verifyResult.verifier_status
                            ? verifierModeText(verifyResult.verifier_status)
                            : t('na')}
                        </div>
                      </div>
                    ) : null}
                  </CardContent>
                </Card>
              </div>

              <Card>
                <CardHeader>
                  <CardTitle as="h2">{t('waiverTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('waiverHint')}</p>
                </CardHeader>
                <CardContent className="space-y-3">
                  {waiverError ? (
                    <p role="alert" className="break-words text-xs text-danger">
                      {waiverError}
                    </p>
                  ) : null}
                  <label className="block space-y-1 text-xs text-muted" htmlFor="crypto-waiver-reason">
                    <span className="block">{t('waiverReasonLabel')}</span>
                    <Textarea
                      id="crypto-waiver-reason"
                      value={waiverReason}
                      placeholder={t('waiverReasonPlaceholder')}
                      disabled={waiverBusy || !availability.canWaive}
                      onChange={(event) => setWaiverReason(event.target.value)}
                    />
                  </label>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      type="button"
                      variant="danger"
                      loading={waiverBusy}
                      disabled={waiverBusy || !availability.canWaive || waiverReason.trim().length < 10}
                      onClick={() => void runWaiver()}
                    >
                      {waiverBusy ? t('waiving') : t('waiverSubmit')}
                    </Button>
                    {!availability.canWaive ? (
                      <span className="text-xs text-muted">{t('waiverNotAvailable')}</span>
                    ) : waiverReason.trim().length < 10 ? (
                      <span className="text-xs text-muted">{t('waiverRequiresReason')}</span>
                    ) : null}
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle as="h2">{t('transfersTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('transfersHint')}</p>
                </CardHeader>
                <CardContent className="space-y-3">
                  {transfers.length === 0 ? (
                    <EmptyState title={t('transfersEmpty')} />
                  ) : (
                    <div className="space-y-3">
                      {transfers.map((transfer) => (
                        <div
                          key={transfer.id}
                          className="rounded-none border border-border bg-surface-2/30 p-3 text-xs"
                        >
                          <dl className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                            <div>
                              <dt className="text-muted">{t('transferId')}</dt>
                              <dd className="break-all font-mono text-text">{transfer.id}</dd>
                            </div>
                            <div>
                              <dt className="text-muted">{t('transferStatus')}</dt>
                              <dd>
                                <Badge tone={statusBadgeTone(transfer.status)}>
                                  {statusText(transfer.status)}
                                </Badge>
                              </dd>
                            </div>
                            <div>
                              <dt className="text-muted">{t('transferAsset')}</dt>
                              <dd className="text-text">
                                {transfer.asset_kind ? assetKindText(transfer.asset_kind) : t('na')}
                                {transfer.asset_id ? ` · ${transfer.asset_id}` : ''}
                              </dd>
                            </div>
                            <div>
                              <dt className="text-muted">{t('transferAmount')}</dt>
                              <dd className="break-all font-mono text-text">
                                {transfer.amount_atomic || t('na')}
                              </dd>
                            </div>
                            <div>
                              <dt className="text-muted">{t('transferFee')}</dt>
                              <dd className="break-all font-mono text-text">
                                {transfer.fee_amount_atomic || t('na')}
                              </dd>
                            </div>
                            <div>
                              <dt className="text-muted">{t('transferTxHash')}</dt>
                              <dd className="break-all font-mono text-text">
                                {transfer.tx_hash || t('na')}
                              </dd>
                            </div>
                            <div>
                              <dt className="text-muted">{t('transferConfirmations')}</dt>
                              <dd className="font-mono text-text">
                                {transfer.confirmations ?? 0}
                              </dd>
                            </div>
                            <div>
                              <dt className="text-muted">{t('transferSkipReason')}</dt>
                              <dd className="break-all text-text">
                                {transfer.skip_reason || t('na')}
                              </dd>
                            </div>
                          </dl>
                          <div className="mt-3 space-y-2">
                            <h3 className="text-xs font-semibold text-text">{t('txEvidenceTitle')}</h3>
                            {!transfer.tx_evidence || transfer.tx_evidence.length === 0 ? (
                              <p className="text-muted">{t('txEvidenceEmpty')}</p>
                            ) : (
                              <div className="space-y-2">
                                {transfer.tx_evidence.map((tx) => (
                                  <div
                                    key={tx.id}
                                    className="rounded-none border border-border bg-bg p-2"
                                    data-testid={`tx-evidence-${tx.id}`}
                                  >
                                    <dl className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                                      <div>
                                        <dt className="text-muted">{t('txHash')}</dt>
                                        <dd className="break-all font-mono text-text">
                                          {tx.tx_hash || t('na')}
                                        </dd>
                                      </div>
                                      <div>
                                        <dt className="text-muted">{t('blockNumber')}</dt>
                                        <dd className="font-mono text-text">
                                          {tx.block_number ?? t('na')}
                                        </dd>
                                      </div>
                                      <div>
                                        <dt className="text-muted">{t('blockHash')}</dt>
                                        <dd className="break-all font-mono text-text">
                                          {tx.block_hash || t('na')}
                                        </dd>
                                      </div>
                                      <div>
                                        <dt className="text-muted">{t('confirmations')}</dt>
                                        <dd className="font-mono text-text">
                                          {tx.confirmations ?? 0}
                                        </dd>
                                      </div>
                                      <div>
                                        <dt className="text-muted">{t('verificationMode')}</dt>
                                        <dd className="text-text">
                                          {tx.verification_mode
                                            ? verifierModeText(tx.verification_mode)
                                            : t('na')}
                                        </dd>
                                      </div>
                                      <div>
                                        <dt className="text-muted">{t('verifierActor')}</dt>
                                        <dd className="text-text">{tx.verifier_actor || t('na')}</dd>
                                      </div>
                                      <div>
                                        <dt className="text-muted">{t('verifiedAt')}</dt>
                                        <dd className="text-text">{formatDate(tx.verified_at)}</dd>
                                      </div>
                                      <div>
                                        <dt className="text-muted">{t('rawResponseSha256')}</dt>
                                        <dd className="break-all font-mono text-text">
                                          {tx.raw_response_sha256 || t('na')}
                                        </dd>
                                      </div>
                                    </dl>
                                    {tx.receipt_json !== undefined && tx.receipt_json !== null ? (
                                      <details className="mt-2">
                                        <summary className="cursor-pointer text-[11px] text-muted">
                                          {t('receipt')}
                                        </summary>
                                        <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-none border border-border bg-surface-2 p-2 font-mono text-[11px] text-text">
                                          {JSON.stringify(tx.receipt_json, null, 2)}
                                        </pre>
                                      </details>
                                    ) : null}
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle as="h2">{t('capabilitiesTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('capabilitiesHint')}</p>
                </CardHeader>
                <CardContent className="space-y-3">
                  {capabilitiesError ? (
                    <ErrorState
                      title={t('capabilityLoadError')}
                      message={capabilitiesError}
                      onRetry={() => setCapabilitiesTick((value) => value + 1)}
                    />
                  ) : capabilitiesLoading && !capabilities ? (
                    <div className="space-y-2" aria-busy="true">
                      <p role="status" className="sr-only">
                        {t('loading')}
                      </p>
                      <Skeleton className="h-24" />
                    </div>
                  ) : capabilityRows.length === 0 ? (
                    <EmptyState title={t('capabilityEmpty')} />
                  ) : (
                    <>
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t('capabilityName')}</TableHead>
                            <TableHead>{t('capabilityStatus')}</TableHead>
                            <TableHead>{t('capabilityReason')}</TableHead>
                            <TableHead>{t('capabilityCheckedAt')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {capabilityRows.map((row, index) => (
                            <TableRow key={row.id || `${row.capability}:${index}`}>
                              <TableCell>{capabilityNameText(row.capability)}</TableCell>
                              <TableCell>
                                <Badge tone={capabilityStatusTone(row.status)}>
                                  {capabilityText(row.status)}
                                </Badge>
                              </TableCell>
                              <TableCell className="break-all text-muted">
                                {row.reason || t('na')}
                              </TableCell>
                              <TableCell>{formatDate(row.checked_at)}</TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                      {skippedCapabilityRows.length > 0 ? (
                        <div className="space-y-1">
                          <h3 className="text-xs font-semibold text-text">
                            {t('skippedCapabilitiesTitle')}
                          </h3>
                          <ul className="space-y-1 text-xs">
                            {skippedCapabilityRows.map((row, index) => (
                              <li
                                key={`skip:${String(row.capability)}:${index}`}
                                className="rounded-none border border-border bg-surface-2/30 p-2"
                              >
                                <Badge tone={capabilityStatusTone(row.status)}>
                                  {capabilityText(String(row.status || ''))}
                                </Badge>{' '}
                                <span className="font-medium text-text">
                                  {capabilityNameText(String(row.capability || ''))}
                                </span>{' '}
                                <span className="break-words text-muted">
                                  {String(row.reason || t('na'))}
                                </span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      ) : (
                        <p className="text-xs text-muted">{t('skippedCapabilitiesEmpty')}</p>
                      )}
                      {capabilities?.registry && capabilities.registry.length > 0 ? (
                        <div className="space-y-1">
                          <h3 className="text-xs font-semibold text-text">
                            {t('capabilityRegistryTitle')}
                          </h3>
                          <div className="flex flex-wrap gap-1">
                            {capabilities.registry.map((name) => (
                              <Badge key={name} tone="neutral">
                                {capabilityNameText(name)}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      ) : null}
                    </>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle as="h2">{t('triggersTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('triggersHint')}</p>
                </CardHeader>
                <CardContent className="space-y-3">
                  {triggersError && filteredTriggers.length === 0 ? (
                    <ErrorState
                      title={t('triggersLoadError')}
                      message={triggersError}
                      onRetry={() => setTriggersTick((value) => value + 1)}
                    />
                  ) : triggersLoading && filteredTriggers.length === 0 ? (
                    <div className="space-y-2" aria-busy="true">
                      <p role="status" className="sr-only">
                        {t('loading')}
                      </p>
                      <Skeleton className="h-24" />
                    </div>
                  ) : filteredTriggers.length === 0 ? (
                    <EmptyState title={t('triggersEmpty')} />
                  ) : (
                    <ul className="space-y-2">
                      {filteredTriggers.map((trigger) => {
                        const milestone = triggerMilestone(trigger);
                        const delivery = telegramDeliveryState(trigger);
                        return (
                          <li
                            key={trigger.id}
                            className="rounded-none border border-border bg-surface-2/30 p-3 text-xs"
                            data-testid={`crypto-trigger-${trigger.id}`}
                          >
                            <div className="flex flex-wrap items-center gap-2">
                              <Badge tone={trigger.phase === 'live' ? 'warning' : 'info'}>
                                {phaseText(trigger.phase)}
                              </Badge>
                              <Badge tone="neutral">{milestoneText(milestone)}</Badge>
                              <Badge tone={delivery.tone}>{t(delivery.labelKey)}</Badge>
                              <span className="text-muted">{formatDate(trigger.created_at)}</span>
                            </div>
                            <dl className="mt-2 grid gap-1 text-[11px] text-muted sm:grid-cols-2">
                              <div>
                                <dt className="inline">{t('triggerMilestone')}: </dt>
                                <dd className="inline text-text">{milestoneText(milestone)}</dd>
                              </div>
                              <div>
                                <dt className="inline">{t('triggerPhase')}: </dt>
                                <dd className="inline text-text">{phaseText(trigger.phase)}</dd>
                              </div>
                              <div>
                                <dt className="inline">{t('telegramDelivery')}: </dt>
                                <dd className="inline text-text">{t(delivery.labelKey)}</dd>
                              </div>
                              <div>
                                <dt className="inline">{t('triggerNotifiedAt')}: </dt>
                                <dd className="inline text-text">
                                  {trigger.notified_at ? formatDate(trigger.notified_at) : t('na')}
                                </dd>
                              </div>
                              <div className="sm:col-span-2">
                                <dt className="inline">{t('triggerDedupeKey')}: </dt>
                                <dd className="inline break-all font-mono text-text">
                                  {trigger.dedupe_key || t('na')}
                                </dd>
                              </div>
                            </dl>
                            {trigger.notify_error ? (
                              <p role="alert" className="mt-1 break-words text-[11px] text-danger">
                                {t('triggerNotifyError')}: {trigger.notify_error}
                              </p>
                            ) : null}
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </CardContent>
              </Card>

              {evidenceLoading && !evidenceLoaded ? (
                <Card>
                  <CardHeader>
                    <CardTitle as="h2">{t('evidencePanelTitle')}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-2" aria-busy="true">
                      <p role="status" className="sr-only">
                        {t('loading')}
                      </p>
                      <Skeleton className="h-32" />
                    </div>
                  </CardContent>
                </Card>
              ) : evidenceError && !evidenceLoaded ? (
                <ErrorState
                  title={t('evidenceLoadError')}
                  message={evidenceError}
                  onRetry={() => setEvidenceTick((value) => value + 1)}
                />
              ) : (
                <EvidencePanel
                  engagementId={engagementId}
                  rows={evidenceRows}
                  focusEvidenceId={focusEvidenceId}
                />
              )}
              {evidenceError && evidenceLoaded ? (
                <ErrorState
                  title={t('evidenceLoadError')}
                  message={evidenceError}
                  onRetry={() => setEvidenceTick((value) => value + 1)}
                />
              ) : null}
            </>
          ) : null}
        </>
      )}
    </section>
  );
}
