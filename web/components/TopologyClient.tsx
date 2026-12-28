'use client';

import {useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type KeyboardEvent} from 'react';
import {useTranslations} from 'next-intl';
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
import NetworkDiagram from '@/components/NetworkDiagram';
import {Link} from '@/i18n/navigation';
import {ApiError, createAsset, createSegment, getTopology, listEngagements} from '@/lib/api';
import {humanizeEnum} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {classifyV2Error} from '@/lib/v2Errors.mjs';
import type {Engagement, Segment, Topology} from '@/lib/types';

const ASSET_KINDS = ['host', 'domain', 'url', 'ip', 'cidr', 'cloud_resource', 'repo'];
const SEGMENT_ZONES = ['internet', 'internal', 'dmz', 'lab'];
const SEGMENT_PROFILES = ['internal', 'proxy', 'l3', 'l2'];
const ASSETS_PER_PAGE = 8;

type SegmentForm = {
  name: string;
  zone: string;
  cidr: string;
  profile: string;
  pivot: string;
  attributes: string;
};

type AssetForm = {
  kind: string;
  name: string;
  ip: string;
  hostname: string;
  os: string;
  segmentId: string;
  status: string;
  source: string;
  ports: string;
  tech: string;
  attributes: string;
};

const EMPTY_SEGMENT_FORM: SegmentForm = {
  name: '',
  zone: 'internal',
  cidr: '',
  profile: 'l3',
  pivot: '',
  attributes: '{}',
};

const EMPTY_ASSET_FORM: AssetForm = {
  kind: 'host',
  name: '',
  ip: '',
  hostname: '',
  os: '',
  segmentId: '',
  status: 'observed',
  source: '',
  ports: '[]',
  tech: '[]',
  attributes: '{}',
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

function parseJsonArray(raw: string): unknown[] | null {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function isValidIpv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

function isValidIp(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === '') return true;
  if (isValidIpv4(trimmed)) return true;
  return trimmed.includes(':') && /^[0-9a-fA-F:]+$/.test(trimmed);
}

function isValidCidr(value: string): boolean {
  const trimmed = value.trim();
  const parts = trimmed.split('/');
  if (parts.length !== 2) return false;
  if (!/^\d{1,3}$/.test(parts[1])) return false;
  const prefix = Number(parts[1]);
  if (isValidIpv4(parts[0])) return prefix >= 0 && prefix <= 32;
  if (parts[0].includes(':') && /^[0-9a-fA-F:]+$/.test(parts[0])) {
    return prefix >= 0 && prefix <= 128;
  }
  return false;
}

function SegmentSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-24" />
      <Skeleton className="h-40" />
      <Skeleton className="h-32" />
    </div>
  );
}

export default function TopologyClient() {
  const t = useTranslations('Topology');
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoaded, setEngagementsLoaded] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState('');
  const [topology, setTopology] = useState<Topology | null>(null);
  const [loadingTopology, setLoadingTopology] = useState(false);
  const [topologyLoaded, setTopologyLoaded] = useState(false);
  const [topologyError, setTopologyError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [reloadTick, setReloadTick] = useState(0);

  const [segmentForm, setSegmentForm] = useState<SegmentForm>(EMPTY_SEGMENT_FORM);
  const [segmentError, setSegmentError] = useState('');
  const [savingSegment, setSavingSegment] = useState(false);
  const [assetForm, setAssetForm] = useState<AssetForm>(EMPTY_ASSET_FORM);
  const [assetError, setAssetError] = useState('');
  const [savingAsset, setSavingAsset] = useState(false);
  const [actionNotice, setActionNotice] = useState('');
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const graphRef = useRef<HTMLDivElement>(null);
  const graphNodeRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const [assetPage, setAssetPage] = useState(1);

  useEffect(() => {
    const sync = () => {
      const assetId = queryParam('asset_id');
      setSelectedAssetId(assetId.trim() === '' ? null : assetId);
    };
    sync();
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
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
      setTopology(null);
      setTopologyLoaded(false);
      setTopologyError('');
      setLoadingTopology(false);
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setLoadingTopology(true);
    setTopologyError('');
    void getTopology(selectedEngagementId, {signal})
      .then((data) => {
        if (signal.aborted) return;
        setTopology(data);
        setTopologyLoaded(true);
        setAssetPage(1);
      })
      .catch((err) => {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setTopologyError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) setLoadingTopology(false);
      });
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, reloadTick]);

  const segments = useMemo(() => topology?.segments ?? [], [topology]);
  const assets = useMemo(() => topology?.assets ?? [], [topology]);
  const servicesByAsset = useMemo(() => topology?.services_by_asset ?? {}, [topology]);
  const edges = useMemo(() => topology?.edges ?? [], [topology]);
  const assetNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const asset of assets) map.set(asset.id, asset.name);
    return map;
  }, [assets]);
  const segmentNameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const segment of segments) map.set(segment.id, segment.name);
    return map;
  }, [segments]);

  const allServices = useMemo(() => {
    const rows: Array<{assetId: string; assetName: string; service: Topology['services_by_asset'][string][number]}> = [];
    for (const asset of assets) {
      for (const service of servicesByAsset[asset.id] ?? []) {
        rows.push({assetId: asset.id, assetName: asset.name, service});
      }
    }
    return rows;
  }, [assets, servicesByAsset]);

  const totalPages = Math.max(1, Math.ceil(assets.length / ASSETS_PER_PAGE));
  const safePage = Math.min(assetPage, totalPages);
  const pagedAssets = assets.slice((safePage - 1) * ASSETS_PER_PAGE, safePage * ASSETS_PER_PAGE);
  const selectedAsset = selectedAssetId
    ? assets.find((asset) => asset.id === selectedAssetId) ?? null
    : null;

  function handleGraphNodeKeyDown(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      const asset = assets[index];
      if (asset) setSelectedAssetId(asset.id);
      return;
    }
    const delta = event.key === 'ArrowRight' || event.key === 'ArrowDown' ? 1 : event.key === 'ArrowLeft' || event.key === 'ArrowUp' ? -1 : 0;
    if (!delta || assets.length === 0) return;
    event.preventDefault();
    const next = (index + delta + assets.length) % assets.length;
    const target = assets[next];
    if (target) graphNodeRefs.current[target.id]?.focus();
  }

  function selectEngagement(nextId: string) {
    if (nextId === selectedEngagementId) return;
    setTopology(null);
    setTopologyLoaded(false);
    setTopologyError('');
    setActionNotice('');
    setSegmentError('');
    setAssetError('');
    setSelectedAssetId(null);
    updateQuery({engagement_id: nextId || null, asset_id: null});
    setSelectedEngagementId(nextId);
  }

  function selectAsset(assetId: string) {
    const next = selectedAssetId === assetId ? null : assetId;
    setSelectedAssetId(next);
    updateQuery({asset_id: next});
  }

  function handleActionError(err: unknown, setFormError: (message: string) => void) {
    if (err instanceof ApiError && err.code === 'cap_reached') {
      const metric = err.details.metric || '—';
      const limit = err.details.limit ?? '—';
      setActionNotice(t('capReached', {metric, limit: String(limit)}));
      setFormError('');
      return;
    }
    setActionNotice('');
    if (err instanceof ApiError) {
      const {kind, field} = classifyV2Error(err);
      const fieldLabels: Record<string, string> = {
        ports_services_json: t('portsServicesJson'),
        tech_json: t('techJson'),
        attributes_json: t('attributesJson'),
        name: t('name'),
        cidr: t('cidr'),
        ip: t('ip'),
        kind: t('kind'),
      };
      const label = fieldLabels[field] ?? t('validationField');
      switch (kind) {
        case 'invalidReference':
          setFormError(t('invalidReference'));
          return;
        case 'validationName':
          setFormError(t('validationName'));
          return;
        case 'validationCidr':
          setFormError(t('validationCidr'));
          return;
        case 'validationIp':
          setFormError(t('validationIp'));
          return;
        case 'validationKind':
          setFormError(t('validationKind'));
          return;
        case 'validationJsonObject':
          setFormError(t('validationJsonObject', {field: label}));
          return;
        case 'validationJsonArray':
          setFormError(t('validationJsonArray', {field: label}));
          return;
        case 'validationJson':
          setFormError(t('validationJson', {field: label}));
          return;
        case 'validationTimestamp':
          setFormError(t('validationTimestamp'));
          return;
        case 'validationTooLarge':
          setFormError(t('validationTooLarge', {field: label}));
          return;
        case 'conflict':
          setFormError(t('alreadyExists'));
          return;
        default:
          if (err.code) {
            setFormError(t('requestError'));
            return;
          }
          break;
      }
    }
    setFormError(errorMessage(err));
  }

  async function submitSegment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEngagementId) return;
    const name = segmentForm.name.trim();
    if (name === '') {
      setSegmentError(t('validationName'));
      return;
    }
    if (!isValidCidr(segmentForm.cidr)) {
      setSegmentError(t('validationCidr'));
      return;
    }
    const attributes = parseJsonObject(segmentForm.attributes.trim() || '{}');
    if (!attributes) {
      setSegmentError(t('validationJsonObject', {field: t('attributesJson')}));
      return;
    }
    setSavingSegment(true);
    setSegmentError('');
    setActionNotice('');
    try {
      await createSegment(selectedEngagementId, {
        name,
        zone: segmentForm.zone,
        cidr: segmentForm.cidr.trim(),
        profile: segmentForm.profile,
        pivot_via_session_id: segmentForm.pivot.trim(),
        attributes_json: attributes,
      });
      setSegmentForm(EMPTY_SEGMENT_FORM);
      toast({title: t('segmentCreated'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      handleActionError(err, setSegmentError);
    } finally {
      setSavingSegment(false);
    }
  }

  async function submitAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEngagementId) return;
    const name = assetForm.name.trim();
    if (name === '') {
      setAssetError(t('validationName'));
      return;
    }
    if (!isValidIp(assetForm.ip)) {
      setAssetError(t('validationIp'));
      return;
    }
    const ports = parseJsonArray(assetForm.ports.trim() || '[]');
    if (!ports) {
      setAssetError(t('validationJsonArray', {field: t('portsServicesJson')}));
      return;
    }
    const tech = parseJsonArray(assetForm.tech.trim() || '[]');
    if (!tech) {
      setAssetError(t('validationJsonArray', {field: t('techJson')}));
      return;
    }
    const attributes = parseJsonObject(assetForm.attributes.trim() || '{}');
    if (!attributes) {
      setAssetError(t('validationJsonObject', {field: t('attributesJson')}));
      return;
    }
    setSavingAsset(true);
    setAssetError('');
    setActionNotice('');
    try {
      await createAsset(selectedEngagementId, {
        kind: assetForm.kind,
        name,
        ip: assetForm.ip.trim(),
        hostname: assetForm.hostname.trim(),
        os: assetForm.os.trim(),
        segment_id: assetForm.segmentId,
        status: assetForm.status.trim(),
        source: assetForm.source.trim(),
        ports_services_json: ports,
        tech_json: tech,
        attributes_json: attributes,
      });
      setAssetForm((form) => ({
        ...EMPTY_ASSET_FORM,
        segmentId: form.segmentId,
      }));
      toast({title: t('assetCreated'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      handleActionError(err, setAssetError);
    } finally {
      setSavingAsset(false);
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
          loading={loadingTopology}
          onClick={() => setReloadTick((value) => value + 1)}
        >
          {t('refresh')}
        </Button>
      ) : null}
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6" data-testid="topology-page">
        {header}
        <SegmentSkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6" data-testid="topology-page">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  if (engagementsError) {
    return (
      <div className="space-y-6" data-testid="topology-page">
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
      <div className="space-y-6" data-testid="topology-page">
        {header}
        <SegmentSkeleton label={t('loading')} />
      </div>
    );
  }

  if (engagements.length === 0) {
    return (
      <div className="space-y-6" data-testid="topology-page">
        {header}
        <EmptyState
          title={t('noEngagements')}
          description={t('noEngagementsHint')}
          action={
            <Link
              href="/engagements"
              className="inline-flex h-8 items-center justify-center rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('goToEngagements')}
            </Link>
          }
        />
      </div>
    );
  }

  const selectedEngagement = engagements.find((item) => item.id === selectedEngagementId) ?? null;

  return (
    <div className="space-y-6" data-testid="topology-page">
      {header}

      <Card>
        <CardContent className="pt-4">
          <label htmlFor="topology-engagement" className="mb-1 block text-xs font-medium text-muted">
            {t('engagement')}
          </label>
          <Select
            id="topology-engagement"
            data-testid="topology-engagement-select"
            value={selectedEngagementId}
            onChange={(event) => selectEngagement(event.target.value)}
          >
            {engagements.map((engagement) => (
              <option key={engagement.id} value={engagement.id}>
                {engagement.name} ({engagement.status})
              </option>
            ))}
          </Select>
          {selectedEngagement ? (
            <p className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted">
              <Badge tone="neutral">
                {t('profile')}: {humanizeEnum(selectedEngagement.profile ?? 'web')}
              </Badge>
              <Badge tone="neutral">{humanizeEnum(selectedEngagement.environment ?? 'production')}</Badge>
            </p>
          ) : null}
        </CardContent>
      </Card>

      {actionNotice ? (
        <div
          role="alert"
          data-testid="topology-cap-reached"
          className="rounded-none border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-warning"
        >
          <div className="font-medium">{t('capReachedTitle')}</div>
          <div>{actionNotice}</div>
        </div>
      ) : null}

      {topologyError ? (
        <ErrorState
          title={t('loadError')}
          message={topologyError}
          onRetry={() => setReloadTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : null}

      {!topology && !topologyError ? (
        <SegmentSkeleton label={t('loading')} />
      ) : null}

      {topology || (topologyLoaded && !topologyError) ? (
        <>
          <Card data-testid="topology-graph">
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle>{t('graphTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('graphHint')}</p>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  data-testid="topology-fit-button"
                  onClick={() => {
                    setSelectedAssetId(null);
                    graphRef.current?.focus();
                  }}
                >
                  {t('fit')}
                </Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {assets.length === 0 ? (
                <EmptyState title={t('graphEmpty')} className="py-6" />
              ) : (
                <NetworkDiagram
                  segments={segments}
                  assets={assets}
                  servicesByAsset={servicesByAsset}
                  edges={edges}
                  selectedAssetId={selectedAssetId}
                  onSelectAsset={(assetId) =>
                    setSelectedAssetId((current) => (current === assetId ? null : assetId))
                  }
                  ariaLabel={t('diagramAriaLabel')}
                />
              )}
              {assets.length > 0 ? (
                <div
                  ref={graphRef}
                  tabIndex={-1}
                  aria-label={t('graphAccessibleListLabel')}
                  className="flex flex-wrap gap-2 rounded-none border border-border bg-surface-2/40 p-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {assets.map((asset, index) => (
                    <button
                      key={asset.id}
                      ref={(el) => {
                        graphNodeRefs.current[asset.id] = el;
                      }}
                      type="button"
                      tabIndex={0}
                      data-testid={`topology-node-${asset.id}`}
                      aria-pressed={selectedAssetId === asset.id}
                      onKeyDown={(event) => handleGraphNodeKeyDown(event, index)}
                      onClick={() => setSelectedAssetId(asset.id)}
                      className="rounded-none border border-border bg-surface px-2.5 py-1.5 text-left text-xs text-text hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring aria-pressed:border-primary aria-pressed:text-primary"
                    >
                      <span className="block font-medium">{asset.name}</span>
                      <span className="block font-mono text-[10px] text-muted">{asset.kind}{asset.ip ? ` · ${asset.ip}` : ''}</span>
                    </button>
                  ))}
                </div>
              ) : null}
            </CardContent>
          </Card>

          <Card data-testid="topology-segments">
            <CardHeader>
              <CardTitle>{t('segmentsTitle')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {segments.length === 0 ? (
                <EmptyState title={t('segmentsEmpty')} className="py-6" />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('segmentName')}</TableHead>
                      <TableHead>{t('segmentZone')}</TableHead>
                      <TableHead>{t('segmentProfile')}</TableHead>
                      <TableHead>{t('segmentCidr')}</TableHead>
                      <TableHead>{t('segmentPivot')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {segments.map((segment: Segment) => (
                      <TableRow key={segment.id}>
                        <TableCell className="font-medium">{segment.name}</TableCell>
                        <TableCell>{humanizeEnum(segment.zone)}</TableCell>
                        <TableCell>{humanizeEnum(segment.profile)}</TableCell>
                        <TableCell className="font-mono text-xs">{segment.cidr}</TableCell>
                        <TableCell className="font-mono text-xs">
                          {segment.pivot_via_session_id || t('none')}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}

              <form
                onSubmit={submitSegment}
                data-testid="segment-form"
                className="space-y-3 rounded-none border border-border bg-surface-2/40 p-3"
              >
                <h2 className="text-sm font-semibold text-text">{t('createSegment')}</h2>
                {segmentError ? (
                  <p role="alert" className="text-sm text-danger">
                    {segmentError}
                  </p>
                ) : null}
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <label htmlFor="segment-name" className="mb-1 block text-xs text-muted">
                      {t('name')}
                    </label>
                    <Input
                      id="segment-name"
                      value={segmentForm.name}
                      onChange={(event) => setSegmentForm({...segmentForm, name: event.target.value})}
                    />
                  </div>
                  <div>
                    <label htmlFor="segment-zone" className="mb-1 block text-xs text-muted">
                      {t('zone')}
                    </label>
                    <Select
                      id="segment-zone"
                      value={segmentForm.zone}
                      onChange={(event) => setSegmentForm({...segmentForm, zone: event.target.value})}
                    >
                      {SEGMENT_ZONES.map((zone) => (
                        <option key={zone} value={zone}>
                          {humanizeEnum(zone)}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="segment-cidr" className="mb-1 block text-xs text-muted">
                      {t('cidr')}
                    </label>
                    <Input
                      id="segment-cidr"
                      value={segmentForm.cidr}
                      onChange={(event) => setSegmentForm({...segmentForm, cidr: event.target.value})}
                      placeholder="10.10.0.0/24"
                    />
                  </div>
                  <div>
                    <label htmlFor="segment-profile" className="mb-1 block text-xs text-muted">
                      {t('profile')}
                    </label>
                    <Select
                      id="segment-profile"
                      value={segmentForm.profile}
                      onChange={(event) =>
                        setSegmentForm({...segmentForm, profile: event.target.value})
                      }
                    >
                      {SEGMENT_PROFILES.map((profile) => (
                        <option key={profile} value={profile}>
                          {humanizeEnum(profile)}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="segment-pivot" className="mb-1 block text-xs text-muted">
                      {t('pivot')}
                    </label>
                    <Input
                      id="segment-pivot"
                      value={segmentForm.pivot}
                      onChange={(event) => setSegmentForm({...segmentForm, pivot: event.target.value})}
                    />
                  </div>
                  <div className="sm:col-span-2 lg:col-span-3">
                    <label htmlFor="segment-attrs" className="mb-1 block text-xs text-muted">
                      {t('attributesJson')}
                    </label>
                    <Textarea
                      id="segment-attrs"
                      value={segmentForm.attributes}
                      onChange={(event) =>
                        setSegmentForm({...segmentForm, attributes: event.target.value})
                      }
                      className="min-h-10 font-mono text-xs"
                    />
                  </div>
                </div>
                <Button type="submit" size="sm" loading={savingSegment}>
                  {t('createSegment')}
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card data-testid="topology-assets">
            <CardHeader>
              <CardTitle>{t('assetsTitle')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {assets.length === 0 ? (
                <EmptyState title={t('assetsEmpty')} className="py-6" />
              ) : (
                <>
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('assetName')}</TableHead>
                        <TableHead>{t('assetKind')}</TableHead>
                        <TableHead>{t('assetAddress')}</TableHead>
                        <TableHead>{t('assetOs')}</TableHead>
                        <TableHead>{t('assetSegment')}</TableHead>
                        <TableHead>{t('status')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {pagedAssets.map((asset) => {
                        const serviceCount = (servicesByAsset[asset.id] ?? []).length;
                        const selected = selectedAssetId === asset.id;
                        return (
                          <TableRow key={asset.id} data-selected={selected || undefined}>
                            <TableCell>
                              <button
                                type="button"
                                onClick={() => selectAsset(asset.id)}
                                aria-pressed={selected}
                                className="break-all font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                              >
                                {asset.name}
                              </button>
                              <div className="text-xs text-muted">
                                {t('servicesCount', {count: String(serviceCount)})}
                              </div>
                            </TableCell>
                            <TableCell>{humanizeEnum(asset.kind)}</TableCell>
                            <TableCell className="font-mono text-xs">
                              {asset.ip || asset.hostname || t('none')}
                            </TableCell>
                            <TableCell>{asset.os || t('none')}</TableCell>
                            <TableCell>
                              {segmentNameById.get(asset.segment_id) ?? t('noSegment')}
                            </TableCell>
                            <TableCell>
                              <Badge tone="neutral">{humanizeEnum(asset.status || 'observed')}</Badge>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                  {totalPages > 1 ? (
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
                      <span>{t('paginationInfo', {page: String(safePage), pages: String(totalPages)})}</span>
                      <div className="flex gap-2">
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={safePage <= 1}
                          onClick={() => setAssetPage((page) => Math.max(1, page - 1))}
                        >
                          {t('paginationPrev')}
                        </Button>
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={safePage >= totalPages}
                          onClick={() => setAssetPage((page) => Math.min(totalPages, page + 1))}
                        >
                          {t('paginationNext')}
                        </Button>
                      </div>
                    </div>
                  ) : null}
                </>
              )}

              {selectedAsset ? (
                <div className="rounded-none border border-border bg-surface-2/40 p-3 text-sm" data-testid="topology-inspector">
                  <h3 className="font-semibold text-text">{t('inspectorTitle')}: {selectedAsset.name}</h3>
                  <dl className="mt-2 grid gap-2 text-xs sm:grid-cols-2">
                    <div>
                      <dt className="text-muted">{t('hostname')}</dt>
                      <dd className="break-all font-mono text-text">
                        {selectedAsset.hostname || t('none')}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('source')}</dt>
                      <dd className="break-all text-text">{selectedAsset.source || t('none')}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('techJson')}</dt>
                      <dd className="break-all font-mono text-text">{selectedAsset.tech_json}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('attributesJson')}</dt>
                      <dd className="break-all font-mono text-text">{selectedAsset.attributes_json}</dd>
                    </div>
                  </dl>
                </div>
              ) : null}

              <form
                onSubmit={submitAsset}
                data-testid="asset-form"
                className="space-y-3 rounded-none border border-border bg-surface-2/40 p-3"
              >
                <h2 className="text-sm font-semibold text-text">{t('createAsset')}</h2>
                {assetError ? (
                  <p role="alert" className="text-sm text-danger">
                    {assetError}
                  </p>
                ) : null}
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <label htmlFor="asset-kind" className="mb-1 block text-xs text-muted">
                      {t('kind')}
                    </label>
                    <Select
                      id="asset-kind"
                      value={assetForm.kind}
                      onChange={(event) => setAssetForm({...assetForm, kind: event.target.value})}
                    >
                      {ASSET_KINDS.map((kind) => (
                        <option key={kind} value={kind}>
                          {humanizeEnum(kind)}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="asset-name" className="mb-1 block text-xs text-muted">
                      {t('name')}
                    </label>
                    <Input
                      id="asset-name"
                      value={assetForm.name}
                      onChange={(event) => setAssetForm({...assetForm, name: event.target.value})}
                    />
                  </div>
                  <div>
                    <label htmlFor="asset-ip" className="mb-1 block text-xs text-muted">
                      {t('ip')}
                    </label>
                    <Input
                      id="asset-ip"
                      value={assetForm.ip}
                      onChange={(event) => setAssetForm({...assetForm, ip: event.target.value})}
                      placeholder="10.10.0.5"
                    />
                  </div>
                  <div>
                    <label htmlFor="asset-hostname" className="mb-1 block text-xs text-muted">
                      {t('hostname')}
                    </label>
                    <Input
                      id="asset-hostname"
                      value={assetForm.hostname}
                      onChange={(event) =>
                        setAssetForm({...assetForm, hostname: event.target.value})
                      }
                    />
                  </div>
                  <div>
                    <label htmlFor="asset-os" className="mb-1 block text-xs text-muted">
                      {t('os')}
                    </label>
                    <Input
                      id="asset-os"
                      value={assetForm.os}
                      onChange={(event) => setAssetForm({...assetForm, os: event.target.value})}
                    />
                  </div>
                  <div>
                    <label htmlFor="asset-segment" className="mb-1 block text-xs text-muted">
                      {t('segment')}
                    </label>
                    <Select
                      id="asset-segment"
                      value={assetForm.segmentId}
                      onChange={(event) =>
                        setAssetForm({...assetForm, segmentId: event.target.value})
                      }
                    >
                      <option value="">{t('noSegment')}</option>
                      {segments.map((segment) => (
                        <option key={segment.id} value={segment.id}>
                          {segment.name}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="asset-status" className="mb-1 block text-xs text-muted">
                      {t('status')}
                    </label>
                    <Input
                      id="asset-status"
                      value={assetForm.status}
                      onChange={(event) => setAssetForm({...assetForm, status: event.target.value})}
                    />
                  </div>
                  <div>
                    <label htmlFor="asset-source" className="mb-1 block text-xs text-muted">
                      {t('source')}
                    </label>
                    <Input
                      id="asset-source"
                      value={assetForm.source}
                      onChange={(event) => setAssetForm({...assetForm, source: event.target.value})}
                    />
                  </div>
                  <div>
                    <label htmlFor="asset-ports" className="mb-1 block text-xs text-muted">
                      {t('portsServicesJson')}
                    </label>
                    <Textarea
                      id="asset-ports"
                      value={assetForm.ports}
                      onChange={(event) => setAssetForm({...assetForm, ports: event.target.value})}
                      className="min-h-10 font-mono text-xs"
                    />
                  </div>
                  <div>
                    <label htmlFor="asset-tech" className="mb-1 block text-xs text-muted">
                      {t('techJson')}
                    </label>
                    <Textarea
                      id="asset-tech"
                      value={assetForm.tech}
                      onChange={(event) => setAssetForm({...assetForm, tech: event.target.value})}
                      className="min-h-10 font-mono text-xs"
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label htmlFor="asset-attrs" className="mb-1 block text-xs text-muted">
                      {t('attributesJson')}
                    </label>
                    <Textarea
                      id="asset-attrs"
                      value={assetForm.attributes}
                      onChange={(event) =>
                        setAssetForm({...assetForm, attributes: event.target.value})
                      }
                      className="min-h-10 font-mono text-xs"
                    />
                  </div>
                </div>
                <Button type="submit" size="sm" loading={savingAsset}>
                  {t('createAsset')}
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card data-testid="topology-services">
            <CardHeader>
              <CardTitle>{t('servicesTitle')}</CardTitle>
            </CardHeader>
            <CardContent>
              {allServices.length === 0 ? (
                <EmptyState title={t('servicesEmpty')} className="py-6" />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('serviceAsset')}</TableHead>
                      <TableHead>{t('servicePort')}</TableHead>
                      <TableHead>{t('serviceProtocol')}</TableHead>
                      <TableHead>{t('serviceBanner')}</TableHead>
                      <TableHead>{t('serviceTech')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {allServices.map(({service, assetName}) => (
                      <TableRow key={service.id}>
                        <TableCell>{assetName}</TableCell>
                        <TableCell className="tabular-nums">{service.port}</TableCell>
                        <TableCell>{service.protocol}</TableCell>
                        <TableCell className="break-all">{service.banner || t('none')}</TableCell>
                        <TableCell className="break-all">{service.tech || t('none')}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>

          <Card data-testid="topology-edges">
            <CardHeader>
              <CardTitle>{t('edgesTitle')}</CardTitle>
            </CardHeader>
            <CardContent>
              {edges.length === 0 ? (
                <EmptyState title={t('edgesEmpty')} className="py-6" />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('edgeFrom')}</TableHead>
                      <TableHead>{t('edgeTo')}</TableHead>
                      <TableHead>{t('edgeKind')}</TableHead>
                      <TableHead>{t('edgeEvidence')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {edges.map((edge) => (
                      <TableRow key={edge.id}>
                        <TableCell>{assetNameById.get(edge.from_asset_id) ?? edge.from_asset_id}</TableCell>
                        <TableCell>{assetNameById.get(edge.to_asset_id) ?? edge.to_asset_id}</TableCell>
                        <TableCell>{humanizeEnum(edge.kind)}</TableCell>
                        <TableCell className="break-all font-mono text-xs">
                          {edge.evidence_ref || t('none')}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </>
      ) : null}
    </div>
  );
}
