'use client';

import {useCallback, useEffect, useMemo, useRef, useState, type FormEvent} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ConfirmDialog,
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
import EvidenceValue from '@/components/EvidenceValue';
import SecretField from '@/components/ui/SecretField';
import {
  ApiError,
  createCredential,
  createLoot,
  listAssets,
  listCredentials,
  listEngagements,
  listLoot,
  revokeCredential,
  updateLoot,
} from '@/lib/api';
import {humanizeEnum, statusTone, truncate} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {classifyV2Error} from '@/lib/v2Errors.mjs';
import type {Asset, Engagement, LootItem, MaskedCredential} from '@/lib/types';

const CREDENTIAL_KINDS = [
  'password',
  'ntlm_hash',
  'aes_key',
  'kerberos_tgt',
  'kerberos_tgs',
  'ccache',
  'keytab',
  'certificate',
  'ssh_key',
  'api_token',
  'cloud_access_key',
  'cloud_session_token',
];

type CredentialForm = {
  kind: string;
  principal: string;
  domain: string;
  target: string;
  metadata: string;
};

type LootForm = {
  kind: string;
  title: string;
  assetId: string;
  artifactId: string;
  metadata: string;
  secretKind: string;
};

type LootEditForm = {
  title: string;
  metadata: string;
  secretKind: string;
  clearSecret: boolean;
};

type StepUpInfo = {
  approvalId: string;
  approvalHash: string;
  approvalKind: string;
  requiredClasses: string[];
  reason: string;
};

type CapNotice = {
  metric: string;
  limit?: number;
  value?: number;
};

const EMPTY_CREDENTIAL_FORM: CredentialForm = {
  kind: 'password',
  principal: '',
  domain: '',
  target: '',
  metadata: '{}',
};

const EMPTY_LOOT_FORM: LootForm = {
  kind: '',
  title: '',
  assetId: '',
  artifactId: '',
  metadata: '{}',
  secretKind: '',
};

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateQuery(updates: Record<string, string | null>) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  for (const [key, value] of Object.entries(updates)) {
    if (value === null || value === '') params.delete(key);
    else params.set(key, value);
  }
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function parseJsonObject(raw: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(raw);
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function editFormFromItem(item: LootItem): LootEditForm {
  return {
    title: item.title,
    metadata: item.metadata_json || '{}',
    secretKind: item.secret_kind || '',
    clearSecret: false,
  };
}

function VaultSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-28" />
      <Skeleton className="h-44" />
      <Skeleton className="h-44" />
    </div>
  );
}

export default function VaultClient() {
  const t = useTranslations('Vault');
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoaded, setEngagementsLoaded] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState('');

  const [credentials, setCredentials] = useState<MaskedCredential[]>([]);
  const [loot, setLoot] = useState<LootItem[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [reloadTick, setReloadTick] = useState(0);

  const [credentialForm, setCredentialForm] = useState<CredentialForm>(EMPTY_CREDENTIAL_FORM);
  const [credentialError, setCredentialError] = useState('');
  const [savingCredential, setSavingCredential] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<MaskedCredential | null>(null);
  const [revoking, setRevoking] = useState(false);

  const [lootForm, setLootForm] = useState<LootForm>(EMPTY_LOOT_FORM);
  const [lootError, setLootError] = useState('');
  const [savingLoot, setSavingLoot] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editForm, setEditForm] = useState<LootEditForm | null>(null);
  const [editError, setEditError] = useState('');
  const [savingEdit, setSavingEdit] = useState(false);

  const [stepUp, setStepUp] = useState<StepUpInfo | null>(null);
  const [capNotice, setCapNotice] = useState<CapNotice | null>(null);

  const credentialSecretRef = useRef<HTMLInputElement>(null);
  const lootSecretRef = useRef<HTMLInputElement>(null);
  const lootEditSecretRef = useRef<HTMLInputElement>(null);

  const clearSecretInputs = useCallback(() => {
    if (credentialSecretRef.current) credentialSecretRef.current.value = '';
    if (lootSecretRef.current) lootSecretRef.current.value = '';
    if (lootEditSecretRef.current) lootEditSecretRef.current.value = '';
  }, []);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setEngagements([]);
      setEngagementsLoaded(false);
      setEngagementsError('');
      setSelectedEngagementId('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setEngagementsError('');
    void listEngagements({signal})
      .then((list) => {
        if (signal.aborted) return;
        setEngagements(list);
        setEngagementsLoaded(true);
        const fromQuery = queryParam('engagement_id');
        const next = list.some((item) => item.id === fromQuery) ? fromQuery : (list[0]?.id ?? '');
        setSelectedEngagementId(next);
        if (next) updateQuery({engagement_id: next});
      })
      .catch((err) => {
        if (signal.aborted) return;
        setEngagementsError(errorMessage(err));
        setEngagementsLoaded(true);
      });
    return () => controller.abort();
  }, [ready, token, retryTick]);

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) {
      setCredentials([]);
      setLoot([]);
      setAssets([]);
      setLoaded(false);
      setLoading(false);
      setLoadError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setLoading(true);
    setLoadError('');
    void Promise.all([
      listCredentials(selectedEngagementId, {signal}),
      listLoot(selectedEngagementId, {signal}),
      listAssets(selectedEngagementId, {signal}).catch(() => [] as Asset[]),
    ])
      .then(([credentialList, lootList, assetList]) => {
        if (signal.aborted) return;
        setCredentials(credentialList);
        setLoot(lootList);
        setAssets(assetList);
        setLoaded(true);
        const queryLoot = queryParam('loot_id');
        if (queryLoot) {
          const found = lootList.find((item) => item.id === queryLoot);
          if (found) {
            setEditingId(found.id);
            setEditForm(editFormFromItem(found));
          } else {
            setEditingId(null);
            setEditForm(null);
            updateQuery({loot_id: null});
          }
        }
      })
      .catch((err) => {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setLoadError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, reloadTick]);

  useEffect(() => {
    const sync = () => {
      const lootId = queryParam('loot_id');
      if (!lootId) {
        setEditingId(null);
        setEditForm(null);
        return;
      }
      const found = loot.find((item) => item.id === lootId);
      if (found) {
        setEditingId(found.id);
        setEditForm(editFormFromItem(found));
      }
    };
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, [loot]);

  const assetNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const asset of assets) map.set(asset.id, asset.name);
    return map;
  }, [assets]);

  const editingItem = editingId ? loot.find((item) => item.id === editingId) ?? null : null;

  function selectEngagement(nextId: string) {
    if (nextId === selectedEngagementId) return;
    clearSecretInputs();
    setCredentials([]);
    setLoot([]);
    setAssets([]);
    setLoaded(false);
    setLoading(true);
    setLoadError('');
    setCredentialError('');
    setLootError('');
    setEditError('');
    setStepUp(null);
    setCapNotice(null);
    setEditingId(null);
    setEditForm(null);
    updateQuery({engagement_id: nextId || null, loot_id: null});
    setSelectedEngagementId(nextId);
  }

  function handleRequestError(err: unknown): StepUpInfo | CapNotice | null {
    if (!(err instanceof ApiError)) return null;
    // Flat 409 envelopes: step_up_required carries approval_id / approval_hash /
    // required_classes; cap_reached carries metric / limit / value.
    if (err.code === 'step_up_required') {
      const info: StepUpInfo = {
        approvalId: err.details.approvalId ?? '',
        approvalHash: err.details.approvalHash ?? '',
        approvalKind: err.details.approvalKind ?? '',
        requiredClasses: err.details.requiredClasses ?? [],
        reason: err.details.reason ?? err.message,
      };
      setStepUp(info);
      setCapNotice(null);
      return info;
    }
    if (err.code === 'cap_reached') {
      const notice: CapNotice = {
        metric: err.details.metric ?? '—',
        limit: err.details.limit,
        value: err.details.value,
      };
      setCapNotice(notice);
      setStepUp(null);
      return notice;
    }
    return null;
  }

  function readableError(err: unknown, notFoundMessage?: string): string {
    if (err instanceof ApiError) {
      if (notFoundMessage && (err.status === 404 || err.code === 'not_found')) {
        return notFoundMessage;
      }
      const {kind} = classifyV2Error(err);
      switch (kind) {
        case 'notFound':
          return notFoundMessage ?? t('notFound');
        case 'conflict':
          return t('alreadyExists');
        case 'invalidReference':
          return t('invalidReference');
        case 'validationMetadataJson':
          return t('validationMetadataJson');
        case 'validationSecretKindRequired':
          return t('validationSecretKindRequired');
        case 'validationSecretRequired':
          return t('validationSecretRequired');
        case 'validationKind':
          return t('validationKind');
        case 'validationName':
          return t('validationName');
        case 'validationTimestamp':
          return t('validationTimestamp');
        case 'validationConfidence':
          return t('validationConfidence');
        case 'validationTooLarge':
          return t('validationTooLarge');
        default:
          if (err.code) return t('requestError');
          break;
      }
    }
    return errorMessage(err);
  }

  async function submitCredential(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEngagementId) return;
    const principal = credentialForm.principal.trim();
    if (credentialForm.kind.trim() === '') {
      setCredentialError(t('validationKind'));
      return;
    }
    const secret = credentialSecretRef.current?.value ?? '';
    if (secret === '') {
      setCredentialError(t('validationSecretRequired'));
      return;
    }
    const metadata = parseJsonObject(credentialForm.metadata.trim() || '{}');
    if (!metadata) {
      setCredentialError(t('validationMetadataJson'));
      return;
    }
    setSavingCredential(true);
    setCredentialError('');
    setStepUp(null);
    setCapNotice(null);
    try {
      await createCredential(selectedEngagementId, {
        kind: credentialForm.kind,
        principal,
        domain: credentialForm.domain.trim(),
        target: credentialForm.target.trim(),
        secret,
        metadata_json: metadata,
      });
      if (credentialSecretRef.current) credentialSecretRef.current.value = '';
      setCredentialForm(EMPTY_CREDENTIAL_FORM);
      toast({title: t('credentialCreated'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      if (!handleRequestError(err)) {
        setCredentialError(readableError(err));
      }
    } finally {
      setSavingCredential(false);
    }
  }

  async function confirmRevoke() {
    if (!revokeTarget) return;
    setRevoking(true);
    try {
      await revokeCredential(revokeTarget.id);
      setRevokeTarget(null);
      toast({title: t('revoked'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      if (handleRequestError(err)) {
        setRevokeTarget(null);
      } else {
        toast({
          title: t('revokeError'),
          description: readableError(err),
          tone: 'danger',
        });
      }
    } finally {
      setRevoking(false);
    }
  }

  async function submitLoot(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEngagementId) return;
    const kind = lootForm.kind.trim();
    if (kind === '') {
      setLootError(t('validationKind'));
      return;
    }
    const title = lootForm.title.trim();
    if (title === '') {
      setLootError(t('validationName'));
      return;
    }
    const metadata = parseJsonObject(lootForm.metadata.trim() || '{}');
    if (!metadata) {
      setLootError(t('validationMetadataJson'));
      return;
    }
    const secret = lootSecretRef.current?.value ?? '';
    const secretKind = lootForm.secretKind.trim();
    if (secret !== '' && secretKind === '') {
      setLootError(t('validationSecretKindRequired'));
      return;
    }
    setSavingLoot(true);
    setLootError('');
    setStepUp(null);
    setCapNotice(null);
    try {
      await createLoot({
        engagement_id: selectedEngagementId,
        kind,
        title,
        asset_id: lootForm.assetId,
        artifact_id: lootForm.artifactId.trim(),
        metadata_json: metadata,
        ...(secret !== '' ? {secret, secret_kind: secretKind} : {}),
      });
      if (lootSecretRef.current) lootSecretRef.current.value = '';
      setLootForm(EMPTY_LOOT_FORM);
      toast({title: t('lootCreated'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      if (!handleRequestError(err)) {
        setLootError(readableError(err));
      }
    } finally {
      setSavingLoot(false);
    }
  }

  function startEdit(item: LootItem) {
    if (lootEditSecretRef.current) lootEditSecretRef.current.value = '';
    setEditingId(item.id);
    setEditForm(editFormFromItem(item));
    setEditError('');
    updateQuery({loot_id: item.id});
  }

  function cancelEdit() {
    if (lootEditSecretRef.current) lootEditSecretRef.current.value = '';
    setEditingId(null);
    setEditForm(null);
    setEditError('');
    updateQuery({loot_id: null});
  }

  async function submitLootUpdate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEngagementId || !editingId || !editForm || !editingItem) return;
    const title = editForm.title.trim();
    if (title === '') {
      setEditError(t('validationName'));
      return;
    }
    const metadata = parseJsonObject(editForm.metadata.trim() || '{}');
    if (!metadata) {
      setEditError(t('validationMetadataJson'));
      return;
    }
    const newSecret = lootEditSecretRef.current?.value ?? '';
    if (editForm.clearSecret && newSecret !== '') {
      setEditError(t('validationClearConflict'));
      return;
    }
    const secretKind = editForm.secretKind.trim();
    if (!editForm.clearSecret) {
      if (newSecret !== '' && secretKind === '') {
        setEditError(t('validationSecretKindRequired'));
        return;
      }
      if (newSecret === '' && editingItem.has_secret && secretKind === '') {
        setEditError(t('validationSecretKindRequired'));
        return;
      }
    }
    let payload: {
      engagement_id: string;
      title: string;
      metadata_json: Record<string, unknown>;
      secret?: string;
      secret_kind?: string;
    } = {
      engagement_id: selectedEngagementId,
      title,
      metadata_json: metadata,
    };
    if (editForm.clearSecret) {
      payload = {...payload, secret: '', secret_kind: ''};
    } else if (newSecret !== '') {
      payload = {...payload, secret: newSecret, secret_kind: secretKind};
    } else if (!editingItem.has_secret && secretKind !== '') {
      payload = {...payload, secret_kind: secretKind};
    }
    setSavingEdit(true);
    setEditError('');
    setStepUp(null);
    setCapNotice(null);
    try {
      await updateLoot(editingId, payload, selectedEngagementId);
      if (lootEditSecretRef.current) lootEditSecretRef.current.value = '';
      cancelEdit();
      toast({title: t('updateSuccess'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      if (!handleRequestError(err)) {
        setEditError(readableError(err, t('lootNotFound')));
      }
    } finally {
      setSavingEdit(false);
    }
  }

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>
      {ready && token ? (
        <Button
          variant="secondary"
          size="sm"
          loading={loading}
          onClick={() => setReloadTick((value) => value + 1)}
        >
          {t('refresh')}
        </Button>
      ) : null}
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6" data-testid="vault-page">
        {header}
        <VaultSkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6" data-testid="vault-page">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  if (engagementsError) {
    return (
      <div className="space-y-6" data-testid="vault-page">
        {header}
        <ErrorState
          title={t('loadError')}
          message={engagementsError}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      </div>
    );
  }

  if (!engagementsLoaded) {
    return (
      <div className="space-y-6" data-testid="vault-page">
        {header}
        <VaultSkeleton label={t('loading')} />
      </div>
    );
  }

  if (engagements.length === 0) {
    return (
      <div className="space-y-6" data-testid="vault-page">
        {header}
        <EmptyState
          title={t('noEngagements')}
          description={t('noEngagementsHint')}
          action={
            <Link
              href="/engagements"
              className="inline-flex h-8 items-center justify-center rounded-card border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('goToEngagements')}
            </Link>
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-6" data-testid="vault-page">
      {header}

      <Card>
        <CardContent className="space-y-3 pt-4">
          <div>
            <label htmlFor="vault-engagement" className="mb-1 block text-xs font-medium text-muted">
              {t('engagement')}
            </label>
            <Select
              id="vault-engagement"
              data-testid="vault-engagement-select"
              value={selectedEngagementId}
              onChange={(event) => selectEngagement(event.target.value)}
            >
              {engagements.map((engagement) => (
                <option key={engagement.id} value={engagement.id}>
                  {engagement.name} ({engagement.status})
                </option>
              ))}
            </Select>
          </div>
          <div className="rounded-card border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning">
            <div className="font-semibold">{t('securityTitle')}</div>
            <p className="mt-0.5">{t('securityNotice')}</p>
          </div>
        </CardContent>
      </Card>

      {stepUp ? (
        <div
          role="alert"
          data-testid="step-up-required"
          className="space-y-3 rounded-card border border-warning/40 bg-warning/10 p-4 text-sm text-text"
        >
          <div>
            <div className="font-semibold text-warning">{t('stepUpTitle')}</div>
            <p className="mt-0.5 text-xs text-muted">{t('stepUpDescription')}</p>
          </div>
          <dl className="grid gap-2 text-xs sm:grid-cols-2">
            <div className="min-w-0">
              <dt className="text-muted">{t('approvalId')}</dt>
              <dd data-testid="step-up-approval-id" className="break-all font-mono text-text">
                {stepUp.approvalId || '—'}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="text-muted">{t('approvalHash')}</dt>
              <dd data-testid="step-up-approval-hash" className="break-all font-mono text-text">
                {stepUp.approvalHash || '—'}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="text-muted">{t('approvalKind')}</dt>
              <dd className="break-all text-text">{stepUp.approvalKind || '—'}</dd>
            </div>
            <div className="min-w-0">
              <dt className="text-muted">{t('requiredClasses')}</dt>
              <dd data-testid="step-up-required-classes" className="break-words text-text">
                {stepUp.requiredClasses.length > 0 ? stepUp.requiredClasses.join(', ') : '—'}
              </dd>
            </div>
          </dl>
          <div className="flex flex-wrap items-center gap-2">
            <Link
              href={
                selectedEngagementId
                  ? {pathname: '/approvals', query: {engagement_id: selectedEngagementId}}
                  : '/approvals'
              }
              data-testid="step-up-approvals-link"
              className="text-sm font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('openApprovals')}
            </Link>
            <Button variant="secondary" size="sm" onClick={() => setStepUp(null)}>
              {t('dismiss')}
            </Button>
          </div>
        </div>
      ) : null}

      {capNotice ? (
        <div
          role="alert"
          data-testid="cap-reached"
          className="rounded-card border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-warning"
        >
          <div className="font-medium">{t('capReachedTitle')}</div>
          <div>
            {t('capReached', {
              metric: capNotice.metric,
              limit: String(capNotice.limit ?? '—'),
              value: String(capNotice.value ?? '—'),
            })}
          </div>
        </div>
      ) : null}

      {loadError ? (
        <ErrorState
          title={t('loadError')}
          message={loadError}
          onRetry={() => setReloadTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !loaded ? (
        <VaultSkeleton label={t('loading')} />
      ) : (
        <>
          <Card data-testid="vault-credentials">
            <CardHeader>
              <CardTitle>{t('credentialsTitle')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {credentials.length === 0 ? (
                <EmptyState title={t('credentialsEmpty')} className="py-6" />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('kind')}</TableHead>
                      <TableHead>{t('principal')}</TableHead>
                      <TableHead>{t('domain')}</TableHead>
                      <TableHead>{t('target')}</TableHead>
                      <TableHead>{t('secretMasked')}</TableHead>
                      <TableHead>{t('status')}</TableHead>
                      <TableHead>{t('actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {credentials.map((credential) => (
                      <TableRow key={credential.id}>
                        <TableCell>{humanizeEnum(credential.kind)}</TableCell>
                        <TableCell className="break-words font-medium">
                          {credential.principal || '—'}
                        </TableCell>
                        <TableCell>{credential.domain || '—'}</TableCell>
                        <TableCell>{credential.target || '—'}</TableCell>
                        <TableCell>
                          <SecretField
                            state={credential.has_secret ? 'set' : 'unset'}
                            masked={credential.has_secret ? credential.secret_masked || '****' : '—'}
                            lastUpdated={credential.updated_at || undefined}
                            testId="vault-credential-secret"
                          />
                        </TableCell>
                        <TableCell>
                          <Badge tone={statusTone(credential.status)}>
                            {humanizeEnum(credential.status)}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          {credential.status === 'active' ? (
                            <Button
                              variant="danger"
                              size="sm"
                              onClick={() => setRevokeTarget(credential)}
                            >
                              {t('revoke')}
                            </Button>
                          ) : (
                            <span className="text-xs text-muted">—</span>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}

              <form
                onSubmit={submitCredential}
                data-testid="credential-form"
                className="space-y-3 rounded-card border border-border bg-surface-2/40 p-3"
              >
                <h2 className="text-sm font-semibold text-text">{t('createCredential')}</h2>
                {credentialError ? (
                  <p role="alert" className="text-sm text-danger">
                    {credentialError}
                  </p>
                ) : null}
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <label htmlFor="credential-kind" className="mb-1 block text-xs text-muted">
                      {t('credentialKind')}
                    </label>
                    <Select
                      id="credential-kind"
                      value={credentialForm.kind}
                      onChange={(event) =>
                        setCredentialForm({...credentialForm, kind: event.target.value})
                      }
                    >
                      {CREDENTIAL_KINDS.map((kind) => (
                        <option key={kind} value={kind}>
                          {humanizeEnum(kind)}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="credential-principal" className="mb-1 block text-xs text-muted">
                      {t('principal')}
                    </label>
                    <Input
                      id="credential-principal"
                      value={credentialForm.principal}
                      onChange={(event) =>
                        setCredentialForm({...credentialForm, principal: event.target.value})
                      }
                    />
                  </div>
                  <div>
                    <label htmlFor="credential-domain" className="mb-1 block text-xs text-muted">
                      {t('domain')}
                    </label>
                    <Input
                      id="credential-domain"
                      value={credentialForm.domain}
                      onChange={(event) =>
                        setCredentialForm({...credentialForm, domain: event.target.value})
                      }
                    />
                  </div>
                  <div>
                    <label htmlFor="credential-target" className="mb-1 block text-xs text-muted">
                      {t('target')}
                    </label>
                    <Input
                      id="credential-target"
                      value={credentialForm.target}
                      onChange={(event) =>
                        setCredentialForm({...credentialForm, target: event.target.value})
                      }
                    />
                  </div>
                  <div>
                    <label htmlFor="credential-secret" className="mb-1 block text-xs text-muted">
                      {t('secret')}
                    </label>
                    <Input
                      id="credential-secret"
                      data-testid="credential-secret-input"
                      ref={credentialSecretRef}
                      type="password"
                      name="credential_secret"
                      autoComplete="off"
                      spellCheck={false}
                      placeholder={t('secretHint')}
                    />
                  </div>
                  <div className="sm:col-span-2 lg:col-span-3">
                    <label htmlFor="credential-metadata" className="mb-1 block text-xs text-muted">
                      {t('metadataJson')}
                    </label>
                    <Textarea
                      id="credential-metadata"
                      value={credentialForm.metadata}
                      onChange={(event) =>
                        setCredentialForm({...credentialForm, metadata: event.target.value})
                      }
                      className="min-h-10 font-mono text-xs"
                    />
                  </div>
                </div>
                <Button type="submit" size="sm" loading={savingCredential}>
                  {t('createCredential')}
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card data-testid="vault-loot">
            <CardHeader>
              <CardTitle>{t('lootTitle')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {loot.length === 0 ? (
                <EmptyState title={t('lootEmpty')} className="py-6" />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('lootName')}</TableHead>
                      <TableHead>{t('lootKind')}</TableHead>
                      <TableHead>{t('lootAsset')}</TableHead>
                      <TableHead>{t('lootArtifact')}</TableHead>
                      <TableHead>{t('secretMasked')}</TableHead>
                      <TableHead>{t('lootSecretKind')}</TableHead>
                      <TableHead>{t('actions')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {loot.map((item) => (
                      <TableRow key={item.id} data-loot-id={item.id}>
                        <TableCell className="break-words font-medium">
                          {item.title}
                          <div className="text-xs text-muted" title={item.metadata_json}>
                            {truncate(item.metadata_json, 60)}
                          </div>
                        </TableCell>
                        <TableCell>{humanizeEnum(item.kind)}</TableCell>
                        <TableCell>
                          {item.asset_id
                            ? assetNameById.get(item.asset_id) ?? item.asset_id
                            : '—'}
                        </TableCell>
                        <TableCell className="break-all font-mono text-xs">
                          {item.artifact_id || '—'}
                        </TableCell>
                        <TableCell>
                          {item.artifact_id ? (
                            <EvidenceValue
                              artifactId={item.artifact_id}
                              secretClass="target_evidence"
                              provenance={`loot:${item.kind || 'item'}`}
                              capturedAt={item.created_at}
                              engagementId={item.engagement_id}
                              surface="list"
                            />
                          ) : (
                            <span data-testid="loot-secret-masked" className="text-[11px] text-muted">
                              {t('evidenceNotLinked')}
                            </span>
                          )}
                        </TableCell>
                        <TableCell>{item.secret_kind || '—'}</TableCell>
                        <TableCell>
                          <Button variant="secondary" size="sm" onClick={() => startEdit(item)}>
                            {t('edit')}
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}

              {editingItem && editForm ? (
                <form
                  onSubmit={submitLootUpdate}
                  data-testid="loot-edit-form"
                  className="space-y-3 rounded-card border border-primary/40 bg-surface-2/40 p-3"
                >
                  <h2 className="text-sm font-semibold text-text">{t('editLootTitle')}</h2>
                  {editError ? (
                    <p role="alert" className="text-sm text-danger">
                      {editError}
                    </p>
                  ) : null}
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <label htmlFor="loot-edit-title" className="mb-1 block text-xs text-muted">
                        {t('lootName')}
                      </label>
                      <Input
                        id="loot-edit-title"
                        value={editForm.title}
                        onChange={(event) => setEditForm({...editForm, title: event.target.value})}
                      />
                    </div>
                    <div>
                      <label htmlFor="loot-edit-secret-kind" className="mb-1 block text-xs text-muted">
                        {t('lootSecretKind')}
                      </label>
                      <Input
                        id="loot-edit-secret-kind"
                        value={editForm.secretKind}
                        disabled={editForm.clearSecret}
                        onChange={(event) =>
                          setEditForm({...editForm, secretKind: event.target.value})
                        }
                      />
                    </div>
                    <div>
                      <label htmlFor="loot-edit-secret" className="mb-1 block text-xs text-muted">
                        {t('newSecret')}
                      </label>
                      <Input
                        id="loot-edit-secret"
                        data-testid="loot-edit-secret-input"
                        ref={lootEditSecretRef}
                        type="password"
                        name="loot_edit_secret"
                        autoComplete="off"
                        spellCheck={false}
                        disabled={editForm.clearSecret}
                        placeholder={
                          editingItem.has_secret ? t('secretKeepHint') : t('lootSecret')
                        }
                      />
                    </div>
                    <div className="sm:col-span-2">
                      <label htmlFor="loot-edit-metadata" className="mb-1 block text-xs text-muted">
                        {t('lootMetadata')}
                      </label>
                      <Textarea
                        id="loot-edit-metadata"
                        value={editForm.metadata}
                        onChange={(event) =>
                          setEditForm({...editForm, metadata: event.target.value})
                        }
                        className="min-h-10 font-mono text-xs"
                      />
                    </div>
                  </div>
                  <label className="flex items-start gap-2 text-xs text-text">
                    <input
                      type="checkbox"
                      data-testid="loot-clear-secret"
                      checked={editForm.clearSecret}
                      onChange={(event) => {
                        if (lootEditSecretRef.current) lootEditSecretRef.current.value = '';
                        setEditForm({...editForm, clearSecret: event.target.checked});
                      }}
                      className="mt-0.5"
                    />
                    <span>
                      <span className="font-medium">{t('clearSecret')}</span>
                      <span className="mt-0.5 block text-muted">{t('clearSecretHint')}</span>
                    </span>
                  </label>
                  <div className="flex flex-wrap gap-2">
                    <Button type="submit" size="sm" loading={savingEdit}>
                      {t('save')}
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={cancelEdit}
                      disabled={savingEdit}
                    >
                      {t('cancel')}
                    </Button>
                  </div>
                </form>
              ) : null}

              <form
                onSubmit={submitLoot}
                data-testid="loot-form"
                className="space-y-3 rounded-card border border-border bg-surface-2/40 p-3"
              >
                <h2 className="text-sm font-semibold text-text">{t('createLoot')}</h2>
                {lootError ? (
                  <p role="alert" className="text-sm text-danger">
                    {lootError}
                  </p>
                ) : null}
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <label htmlFor="loot-kind" className="mb-1 block text-xs text-muted">
                      {t('lootKind')}
                    </label>
                    <Input
                      id="loot-kind"
                      value={lootForm.kind}
                      onChange={(event) => setLootForm({...lootForm, kind: event.target.value})}
                    />
                  </div>
                  <div>
                    <label htmlFor="loot-name" className="mb-1 block text-xs text-muted">
                      {t('lootName')}
                    </label>
                    <Input
                      id="loot-name"
                      value={lootForm.title}
                      onChange={(event) => setLootForm({...lootForm, title: event.target.value})}
                    />
                  </div>
                  <div>
                    <label htmlFor="loot-asset" className="mb-1 block text-xs text-muted">
                      {t('lootAsset')}
                    </label>
                    <Select
                      id="loot-asset"
                      value={lootForm.assetId}
                      onChange={(event) => setLootForm({...lootForm, assetId: event.target.value})}
                    >
                      <option value="">{t('noAsset')}</option>
                      {assets.map((asset) => (
                        <option key={asset.id} value={asset.id}>
                          {asset.name}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="loot-artifact" className="mb-1 block text-xs text-muted">
                      {t('lootArtifact')}
                    </label>
                    <Input
                      id="loot-artifact"
                      value={lootForm.artifactId}
                      onChange={(event) =>
                        setLootForm({...lootForm, artifactId: event.target.value})
                      }
                    />
                  </div>
                  <div>
                    <label htmlFor="loot-secret-kind" className="mb-1 block text-xs text-muted">
                      {t('lootSecretKind')}
                    </label>
                    <Input
                      id="loot-secret-kind"
                      value={lootForm.secretKind}
                      onChange={(event) =>
                        setLootForm({...lootForm, secretKind: event.target.value})
                      }
                    />
                  </div>
                  <div>
                    <label htmlFor="loot-secret" className="mb-1 block text-xs text-muted">
                      {t('lootSecret')}
                    </label>
                    <Input
                      id="loot-secret"
                      data-testid="loot-secret-input"
                      ref={lootSecretRef}
                      type="password"
                      name="loot_secret"
                      autoComplete="off"
                      spellCheck={false}
                      placeholder={t('secretHint')}
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label htmlFor="loot-metadata" className="mb-1 block text-xs text-muted">
                      {t('lootMetadata')}
                    </label>
                    <Textarea
                      id="loot-metadata"
                      value={lootForm.metadata}
                      onChange={(event) =>
                        setLootForm({...lootForm, metadata: event.target.value})
                      }
                      className="min-h-10 font-mono text-xs"
                    />
                  </div>
                </div>
                <Button type="submit" size="sm" loading={savingLoot}>
                  {t('createLoot')}
                </Button>
              </form>
            </CardContent>
          </Card>
        </>
      )}

      <ConfirmDialog
        open={revokeTarget !== null}
        title={t('revokeTitle')}
        description={t('revokeConfirm')}
        confirmLabel={t('revoke')}
        cancelLabel={t('cancel')}
        tone="danger"
        loading={revoking}
        onConfirm={() => {
          void confirmRevoke();
        }}
        onCancel={() => {
          if (!revoking) setRevokeTarget(null);
        }}
      />
    </div>
  );
}
