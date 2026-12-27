'use client';

import {useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Input,
  Select,
  Skeleton,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import EvidencePanel from '@/components/EvidencePanel';
import SecretField from '@/components/ui/SecretField';
import {apiFetch} from '@/lib/api';
import {
  addPartnerTarget,
  configurePartnerEngagement,
  deletePartnerTarget,
  getAnonymitySettings,
  getPartnerBundle,
  getPartnerOperationAnonymity,
  getPartnerOperationScorecard,
  listEngagements,
  listPartnerOperations,
  rotatePartnerAnonymity,
  updateAnonymitySettings,
} from '@/lib/api';
import {apiPaths} from '@/lib/apiPaths.mjs';
import {formatDateTimeLocal, formatNumber, humanizeEnum} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {statusLabelKey} from '@/lib/v4Platform.mjs';
import type {
  AnonymitySettings,
  Engagement,
  PartnerAnonymityProofSummary,
  PartnerBundle,
  PartnerOperation,
  PartnerOperationScorecard,
} from '@/lib/types';

const PARTNER_TARGET_KINDS = ['honeypot', 'web', 'ad', 'saas', 'k8s'];
const PARTNER_TARGET_ROW_KINDS = ['host', 'ip', 'cidr', 'url', 'k8s_cluster', 'saas_tenant'];
const EGRESS_MODES = ['tor_only', 'tor_or_jump'];
const TELEMETRY_MODES = ['not_available', 'available', 'on_request'];

export default function PartnerClient() {
  const t = useTranslations('Partner');
  const tPlatforms = useTranslations('Platforms');
  const locale = useLocale();
  const {token, ready} = useToken();
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoading, setEngagementsLoading] = useState(true);
  const [engagementsError, setEngagementsError] = useState('');
  const [engagementId, setEngagementId] = useState('');
  const [bundle, setBundle] = useState<PartnerBundle | null>(null);
  const [bundleError, setBundleError] = useState('');
  const [settings, setSettings] = useState<AnonymitySettings | null>(null);
  const [settingsLoading, setSettingsLoading] = useState(true);
  const [settingsError, setSettingsError] = useState('');
  const [reloadTick, setReloadTick] = useState(0);
  const [operations, setOperations] = useState<PartnerOperation[]>([]);
  const [proofs, setProofs] = useState<PartnerAnonymityProofSummary[]>([]);
  const [scorecard, setScorecard] = useState<PartnerOperationScorecard | null>(null);
  const [collections, setCollections] = useState<Array<{id: string; run_id?: string; operation_id?: string; category?: string; artifact_id?: string; sha256?: string; size_bytes?: number; custody_status?: string; retention_until?: string; created_at?: string}>>([]);
  const [reports, setReports] = useState<Array<{id: string; run_id?: string; size?: number; provenance?: string; created_at?: string}>>([]);
  const [flags, setFlags] = useState<Array<{id: string; label?: string; path?: string; filename?: string; format?: string; sha256?: string; chain?: string; key_type?: string; fingerprint?: string; raw_value?: string; captured?: boolean}>>([]);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const [partnerName, setPartnerName] = useState('');
  const [targetKind, setTargetKind] = useState('web');
  const [artifactID, setArtifactID] = useState('');
  const [contact, setContact] = useState('');
  const [egressMode, setEgressMode] = useState('tor_only');
  const [telemetry, setTelemetry] = useState('not_available');

  const [label, setLabel] = useState('');
  const [kind, setKind] = useState('host');
  const [endpoint, setEndpoint] = useState('');
  const [port, setPort] = useState('443');
  const [fingerprintKind, setFingerprintKind] = useState('');
  const [expectedFingerprint, setExpectedFingerprint] = useState('');
  const [bridges, setBridges] = useState('');
  const [controlEnabled, setControlEnabled] = useState(false);

  function targetKindText(value: string): string {
    switch (value) {
      case 'honeypot':
        return t('targetKindHoneypot');
      case 'web':
        return t('targetKindWeb');
      case 'ad':
        return t('targetKindAd');
      case 'saas':
        return t('targetKindSaas');
      case 'k8s':
        return t('targetKindK8s');
      case 'host':
        return t('targetKindHost');
      case 'ip':
        return t('targetKindIp');
      case 'cidr':
        return t('targetKindCidr');
      case 'url':
        return t('targetKindUrl');
      case 'k8s_cluster':
        return t('targetKindK8sCluster');
      case 'saas_tenant':
        return t('targetKindSaasTenant');
      default:
        return humanizeEnum(value);
    }
  }

  function egressModeText(value: string): string {
    if (value === 'tor_only') return t('egressTorOnly');
    if (value === 'tor_or_jump') return t('egressTorOrJump');
    return humanizeEnum(value);
  }

  function telemetryText(value: string): string {
    if (value === 'not_available') return t('telemetryNotAvailable');
    if (value === 'available') return t('telemetryAvailable');
    if (value === 'on_request') return t('telemetryOnRequest');
    return humanizeEnum(value);
  }

  function operationKindText(value: string): string {
    switch (value) {
      case 'recon':
        return t('operationKindRecon');
      case 'collection':
        return t('operationKindCollection');
      case 'source_capture':
        return t('operationKindSourceCapture');
      case 'impact':
        return t('operationKindImpact');
      case 'validation':
        return t('operationKindValidation');
      case 'dev_report':
        return t('operationKindDevReport');
      default:
        return humanizeEnum(value);
    }
  }

  function operationStatusText(value: string): string {
    const key = statusLabelKey(value);
    return key ? tPlatforms(key) : humanizeEnum(value);
  }

  function proofStatusText(value: string): string {
    if (value === 'passed') return t('proofStatusPassed');
    if (value === 'failed') return t('proofStatusFailed');
    if (value === 'inconclusive') return t('proofStatusInconclusive');
    return humanizeEnum(value);
  }

  function custodyText(value: string): string {
    switch (value) {
      case 'collected':
        return t('custodyCollected');
      case 'operator_custody':
        return t('custodyOperator');
      case 'transferred':
        return t('custodyTransferred');
      case 'returned':
        return t('custodyReturned');
      case 'destroyed':
        return t('custodyDestroyed');
      case 'retained':
        return t('custodyRetained');
      default:
        return humanizeEnum(value);
    }
  }

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const q = params.get('engagement_id') ?? '';
    if (q) setEngagementId(q);
  }, []);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setEngagements([]);
      setEngagementsLoading(false);
      setEngagementsError('');
      setSettings(null);
      setSettingsLoading(false);
      setSettingsError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setEngagementsLoading(true);
    setEngagementsError('');
    listEngagements({signal})
      .then((list) => {
        if (signal.aborted) return;
        const items = Array.isArray(list) ? list : [];
        setEngagements(items);
        setEngagementId((current) => {
          if (current && items.some((item) => item.id === current)) return current;
          const fromQuery = new URLSearchParams(window.location.search).get('engagement_id') ?? '';
          if (fromQuery && items.some((item) => item.id === fromQuery)) return fromQuery;
          return items[0]?.id ?? '';
        });
      })
      .catch((err) => {
        if (signal.aborted) return;
        setEngagements([]);
        setEngagementsError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) setEngagementsLoading(false);
      });

    setSettingsLoading(true);
    setSettingsError('');
    getAnonymitySettings({signal})
      .then((res) => {
        if (signal.aborted) return;
        setSettings(res);
        setControlEnabled(res.control_enabled);
      })
      .catch((err) => {
        if (signal.aborted) return;
        setSettings(null);
        setSettingsError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) setSettingsLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, reloadTick]);

  useEffect(() => {
    if (!ready || !token || !engagementId.trim()) {
      setBundle(null);
      setBundleError('');
      setCollections([]);
      setReports([]);
      setOperations([]);
      setProofs([]);
      setScorecard(null);
      setFlags([]);
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    const id = engagementId.trim();
    setBundleError('');
    getPartnerBundle(id, {signal})
      .then((res) => {
        if (signal.aborted) return;
        setBundle(res);
        setPartnerName(res.partner.partner_name);
        setTargetKind(res.partner.target_kind);
        setArtifactID(res.partner.authorization_record_artifact_id);
        setContact(res.partner.partner_contact);
        setEgressMode(res.partner.egress_mode);
        setTelemetry(res.partner.blue_team_telemetry);
      })
      .catch((err) => {
        if (signal.aborted) return;
        setBundle(null);
        setBundleError(errorMessage(err));
      });
    apiFetch<{collections?: typeof collections}>(apiPaths.partnerCollections(id))
      .then((res) => {
        if (!signal.aborted) setCollections(Array.isArray(res.collections) ? res.collections : []);
      })
      .catch(() => {
        if (!signal.aborted) setCollections([]);
      });
    apiFetch<{reports?: typeof reports}>(apiPaths.partnerReports(id))
      .then((res) => {
        if (!signal.aborted) setReports(Array.isArray(res.reports) ? res.reports : []);
      })
      .catch(() => {
        if (!signal.aborted) setReports([]);
      });
    listPartnerOperations(id, {signal})
      .then((res) => {
        if (signal.aborted) return;
        const ops = res.operations ?? [];
        setOperations(ops);
        if (ops.length > 0) {
          getPartnerOperationAnonymity(ops[0].id)
            .then((p) => setProofs(p.proofs ?? []))
            .catch(() => setProofs([]));
          getPartnerOperationScorecard(ops[0].id)
            .then((sc) => setScorecard(sc))
            .catch(() => setScorecard(null));
          apiFetch<{flags?: typeof flags}>(apiPaths.partnerOperationFlags(ops[0].id))
            .then((res) => setFlags(Array.isArray(res.flags) ? res.flags : []))
            .catch(() => setFlags([]));
        } else {
          setProofs([]);
          setScorecard(null);
          setFlags([]);
        }
      })
      .catch(() => {
        if (signal.aborted) return;
        setOperations([]);
        setProofs([]);
        setScorecard(null);
        setFlags([]);
      });
    return () => controller.abort();
  }, [ready, token, engagementId]);

  const savePartner = async () => {
    setError('');
    setNotice('');
    try {
      await configurePartnerEngagement(engagementId.trim(), {
        partner_name: partnerName.trim(),
        target_kind: targetKind,
        authorization_record_artifact_id: artifactID.trim(),
        partner_contact: contact.trim(),
        egress_mode: egressMode,
        blue_team_telemetry: telemetry,
      });
      const refreshed = await getPartnerBundle(engagementId.trim());
      setBundle(refreshed);
      setNotice(t('saved'));
    } catch {
      setError(t('error'));
    }
  };

  const createTarget = async () => {
    setError('');
    setNotice('');
    try {
      await addPartnerTarget(engagementId.trim(), {
        label: label.trim(),
        kind,
        endpoint: endpoint.trim(),
        port: Number.parseInt(port, 10) || 0,
        fingerprint_kind: fingerprintKind.trim(),
        expected_fingerprint: expectedFingerprint.trim(),
      });
      setBundle(await getPartnerBundle(engagementId.trim()));
      setLabel('');
      setEndpoint('');
      setExpectedFingerprint('');
    } catch {
      setError(t('error'));
    }
  };

  const removeTarget = async (targetId: string) => {
    setError('');
    try {
      await deletePartnerTarget(engagementId.trim(), targetId);
      setBundle(await getPartnerBundle(engagementId.trim()));
    } catch {
      setError(t('error'));
    }
  };

  const rotateCircuit = async () => {
    setError('');
    try {
      await rotatePartnerAnonymity(engagementId.trim());
      setBundle(await getPartnerBundle(engagementId.trim()));
    } catch {
      setError(t('error'));
    }
  };

  const saveSettings = async () => {
    if (!settings) return;
    setError('');
    setNotice('');
    try {
      const updated = await updateAnonymitySettings({
        enabled: settings.enabled,
        socks_port: settings.socks_port,
        dns_port: settings.dns_port,
        control_port: settings.control_port,
        control_enabled: controlEnabled,
        bridge_transport: settings.bridge_transport,
        bridges: bridges.trim() || undefined,
        bootstrap_timeout_seconds: settings.bootstrap_timeout_seconds,
        max_retry_attempts: settings.max_retry_attempts,
        retry_base_ms: settings.retry_base_ms,
        retry_max_ms: settings.retry_max_ms,
        rotation_strategy: settings.rotation_strategy,
        request_timeout_seconds: settings.request_timeout_seconds,
        oast_mode: settings.oast_mode,
        updated_by: settings.updated_by,
      });
      setSettings(updated);
      setBridges('');
      setNotice(t('saved'));
    } catch {
      setError(t('error'));
    }
  };

  const header = (
    <header className="space-y-1">
      <h1 className="text-2xl font-semibold">{t('title')}</h1>
      <p className="text-sm opacity-80">{t('subtitle')}</p>
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6" data-testid="partner-page" aria-busy="true">
        {header}
        <p role="status" className="sr-only">{t('loading')}</p>
        <Skeleton className="h-24" />
        <Skeleton className="h-48" />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6" data-testid="partner-page">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  return (
    <div className="space-y-6" data-testid="partner-page">
      {header}
      {error ? <p role="alert" className="text-sm text-danger">{error}</p> : null}
      {notice ? <p role="status" className="text-sm text-success">{notice}</p> : null}

      <Card>
        <CardHeader><CardTitle>{t('engagement')}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          {engagementsError ? (
            <ErrorState
              title={t('error')}
              message={engagementsError}
              onRetry={() => setReloadTick((value) => value + 1)}
            />
          ) : engagementsLoading ? (
            <Skeleton className="h-10" />
          ) : engagements.length === 0 ? (
            <EmptyState title={t('noEngagements')} />
          ) : (
            <Select
              aria-label={t('selectEngagement')}
              value={engagementId}
              onChange={(e) => setEngagementId(e.target.value)}
            >
              <option value="">{t('selectEngagement')}</option>
              {engagements.map((eng) => (
                <option key={eng.id} value={eng.id}>{eng.name || eng.id}</option>
              ))}
            </Select>
          )}
          {bundle ? (
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <Badge tone={bundle.tor.enabled ? 'success' : 'warning'}>
                {bundle.tor.enabled ? t('torReady') : t('torUnavailable')}
              </Badge>
              <span>{t('circuit')}: {formatNumber(bundle.tor.circuit_generation, locale)}</span>
              <button type="button" className="rounded-none border px-3 py-1" onClick={rotateCircuit}>
                {t('rotate')}
              </button>
            </div>
          ) : bundleError ? (
            <p className="text-xs text-muted">{bundleError}</p>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>{t('configure')}</CardTitle></CardHeader>
        <CardContent className="grid gap-3 md:grid-cols-2">
          <Input aria-label={t('partnerName')} placeholder={t('partnerName')} value={partnerName} onChange={(e) => setPartnerName(e.target.value)} />
          <Select aria-label={t('targetKind')} value={targetKind} onChange={(e) => setTargetKind(e.target.value)}>
            {PARTNER_TARGET_KINDS.map((x) => <option key={x} value={x}>{targetKindText(x)}</option>)}
          </Select>
          <Input aria-label={t('authorizationArtifact')} placeholder={t('authorizationArtifact')} value={artifactID} onChange={(e) => setArtifactID(e.target.value)} />
          <Input aria-label={t('partnerContact')} placeholder={t('partnerContact')} value={contact} onChange={(e) => setContact(e.target.value)} />
          <Select aria-label={t('egressMode')} value={egressMode} onChange={(e) => setEgressMode(e.target.value)}>
            {EGRESS_MODES.map((x) => <option key={x} value={x}>{egressModeText(x)}</option>)}
          </Select>
          <Select aria-label={t('blueTeamTelemetry')} value={telemetry} onChange={(e) => setTelemetry(e.target.value)}>
            {TELEMETRY_MODES.map((x) => <option key={x} value={x}>{telemetryText(x)}</option>)}
          </Select>
          <button type="button" className="rounded-none border px-3 py-1 text-sm md:col-span-2" onClick={savePartner} disabled={!engagementId.trim()}>
            {t('save')}
          </button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>{t('targets')}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          {!bundle || bundle.targets.length === 0 ? (
            <EmptyState title={t('empty')} description={t('addTarget')} />
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr>
                  <th align="left">{t('label')}</th>
                  <th align="left">{t('kind')}</th>
                  <th align="left">{t('endpoint')}</th>
                  <th align="left">{t('port')}</th>
                  <th align="left">{t('fingerprintKind')}</th>
                  <th align="left">{t('expectedFingerprint')}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {bundle.targets.map((target) => (
                  <tr key={target.id}>
                    <td>{target.label}</td>
                    <td>{targetKindText(target.kind)}</td>
                    <td>{target.endpoint}</td>
                    <td>{formatNumber(target.port, locale)}</td>
                    <td>{target.fingerprint_kind ? humanizeEnum(target.fingerprint_kind) : '—'}</td>
                    <td className="break-all">{target.expected_fingerprint}</td>
                    <td>
                      <button type="button" className="rounded-none border px-2 py-1" onClick={() => removeTarget(target.id)}>
                        {t('delete')}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div className="grid gap-2 md:grid-cols-3">
            <Input aria-label={t('label')} placeholder={t('label')} value={label} onChange={(e) => setLabel(e.target.value)} />
            <Select aria-label={t('kind')} value={kind} onChange={(e) => setKind(e.target.value)}>
              {PARTNER_TARGET_ROW_KINDS.map((x) => <option key={x} value={x}>{targetKindText(x)}</option>)}
            </Select>
            <Input aria-label={t('endpoint')} placeholder={t('endpoint')} value={endpoint} onChange={(e) => setEndpoint(e.target.value)} />
            <Input aria-label={t('port')} placeholder={t('port')} value={port} onChange={(e) => setPort(e.target.value)} />
            <Input aria-label={t('fingerprintKind')} placeholder={t('fingerprintKind')} value={fingerprintKind} onChange={(e) => setFingerprintKind(e.target.value)} />
            <Input aria-label={t('expectedFingerprint')} placeholder={t('expectedFingerprint')} value={expectedFingerprint} onChange={(e) => setExpectedFingerprint(e.target.value)} />
          </div>
          <button type="button" className="rounded-none border px-3 py-1 text-sm" onClick={createTarget} disabled={!engagementId.trim()}>
            {t('addTarget')}
          </button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>{t('operations')}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          {operations.length === 0 ? (
            <p className="text-sm opacity-80">{t('empty')}</p>
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr>
                  <th align="left">{t('label')}</th>
                  <th align="left">{t('kind')}</th>
                  <th align="left">{t('status')}</th>
                </tr>
              </thead>
              <tbody>
                {operations.map((op) => (
                  <tr key={op.id}>
                    <td>{op.id}</td>
                    <td>{operationKindText(op.kind)}</td>
                    <td><Badge tone={op.status === 'running' ? 'success' : 'neutral'}>{operationStatusText(op.status)}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {proofs.length > 0 ? (
            <div className="flex flex-wrap gap-2 text-sm">
              {proofs.map((proof) => (
                <Badge key={proof.id} tone={proof.status === 'passed' ? 'success' : 'warning'}>
                  {t('anonymityProof')}: {proofStatusText(proof.status)}
                </Badge>
              ))}
            </div>
          ) : null}
          {scorecard ? (
            <p className="text-sm">
              {t('scorecard')}:{' '}
              {t('scorecardSummary', {
                status: operationStatusText(scorecard.status),
                detected: formatNumber(scorecard.detected, locale),
                missed: formatNumber(scorecard.missed, locale),
                mttd: formatNumber(scorecard.mttd_seconds, locale),
              })}
            </p>
          ) : null}
        </CardContent>
      </Card>

      <Card data-testid="partner-evidence">
        <CardHeader>
          <CardTitle>{t('evidenceTitle')}</CardTitle>
          <p className="text-xs opacity-80">{t('evidenceNote')}</p>
        </CardHeader>
        <CardContent>
          {engagementId.trim() ? (
            <EvidencePanel engagementId={engagementId.trim()} />
          ) : (
            <p className="text-sm opacity-80">{t('selectEngagement')}</p>
          )}
        </CardContent>
      </Card>

      <Card data-testid="partner-collections">
        <CardHeader>
          <CardTitle>{t('collectionsTitle')}</CardTitle>
          <p className="text-xs opacity-80">{t('collectionsHint')}</p>
        </CardHeader>
        <CardContent className="space-y-3">
          {collections.length === 0 ? (
            <p className="text-sm opacity-80">{t('noCollections')}</p>
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr>
                  <th align="left">{t('label')}</th>
                  <th align="left">{t('kind')}</th>
                  <th align="left">{t('artifact')}</th>
                  <th align="left">{t('custody')}</th>
                  <th align="left">{t('retention')}</th>
                </tr>
              </thead>
              <tbody>
                {collections.map((row) => (
                  <tr key={row.id}>
                    <td className="break-all font-mono text-xs">{row.id}</td>
                    <td>{row.category || '-'}</td>
                    <td className="break-all font-mono text-xs">{row.artifact_id || '-'}</td>
                    <td>{row.custody_status ? custodyText(row.custody_status) : t('custodyNotReturned')}</td>
                    <td>
                      {row.retention_until
                        ? formatDateTimeLocal(row.retention_until, locale)
                        : '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>

      <Card data-testid="partner-flags">
        <CardHeader>
          <CardTitle>{t('flagsTitle')}</CardTitle>
          <p className="text-xs opacity-80">{t('flagsHint')}</p>
        </CardHeader>
        <CardContent className="space-y-3">
          {flags.length === 0 ? (
            <p className="text-sm opacity-80">{t('noFlags')}</p>
          ) : (
            <ul className="space-y-2 text-sm">
              {flags.map((flag) => (
                <li key={flag.id} className="space-y-1 rounded-none border border-border bg-surface-2/40 p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{flag.label || flag.id}</span>
                    {flag.chain ? <Badge tone="info">{flag.chain}</Badge> : null}
                    {flag.key_type ? <Badge tone="neutral">{flag.key_type}</Badge> : null}
                    {flag.captured ? <Badge tone="success">{t('captured')}</Badge> : null}
                  </div>
                  {flag.fingerprint ? <p className="break-all font-mono text-xs opacity-80">{flag.fingerprint}</p> : null}
                  {flag.raw_value ? (
                    <div className="space-y-1">
                      <div className="text-xs opacity-80">{t('targetFlagRaw')}</div>
                      <code data-testid={`partner-flag-raw-${flag.id}`} className="block break-all rounded-none border border-border bg-surface p-2 font-mono text-xs">
                        {flag.raw_value}
                      </code>
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card data-testid="partner-reports">
        <CardHeader><CardTitle>{t('reportsTitle')}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          {reports.length === 0 ? (
            <p className="text-sm opacity-80">{t('noReports')}</p>
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr>
                  <th align="left">{t('report')}</th>
                  <th align="left">{t('runId')}</th>
                  <th align="left">{t('size')}</th>
                  <th align="left">{t('createdAt')}</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((report) => (
                  <tr key={report.id}>
                    <td className="break-all font-mono text-xs">{report.id}</td>
                    <td className="break-all font-mono text-xs">{report.run_id || '-'}</td>
                    <td>
                      {typeof report.size === 'number'
                        ? formatNumber(report.size, locale)
                        : '-'}
                    </td>
                    <td>
                      {report.created_at
                        ? formatDateTimeLocal(report.created_at, locale)
                        : '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader><CardTitle>{t('settingsTitle')}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          {settingsError ? (
            <ErrorState
              title={t('error')}
              message={settingsError}
              onRetry={() => setReloadTick((value) => value + 1)}
            />
          ) : settingsLoading ? (
            <Skeleton className="h-24" />
          ) : settings ? (
            <>
              <p className="rounded-none border border-border bg-surface-2/40 p-2 text-xs opacity-80" data-testid="partner-anonymity-limits">
                {t('anonymityLimits')}
              </p>
              <div className="flex flex-wrap gap-2">
                <SecretField
                  state={settings.has_control_password ? 'set' : 'unset'}
                  masked={settings.has_control_password ? '****' : '-'}
                  testId="partner-control-secret"
                />
                <SecretField
                  state={settings.has_bridges ? 'set' : 'unset'}
                  masked={settings.has_bridges ? '****' : '-'}
                  testId="partner-bridges-secret"
                />
              </div>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={controlEnabled} onChange={(e) => setControlEnabled(e.target.checked)} />
                {t('controlEnabled')}
              </label>
              <Input type="password" autoComplete="off" aria-label={t('bridgesPlaceholder')} placeholder={t('bridgesPlaceholder')} value={bridges} onChange={(e) => setBridges(e.target.value)} />
              <button type="button" className="rounded-none border px-3 py-1 text-sm" onClick={saveSettings}>
                {t('saveSettings')}
              </button>
            </>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
