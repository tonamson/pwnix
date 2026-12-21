'use client';

import {useCallback, useEffect, useState} from 'react';
import type {ChangeEvent} from 'react';
import {useTranslations} from 'next-intl';
import {
  campaignLabAction,
  createCampaignLab,
  listCampaignLabs,
  promoteCampaignLab,
  uploadCampaignLabSource,
} from '@/lib/api';
import {formatDateTimeUTC, humanizeEnum, statusTone} from '@/lib/format';
import {
  buildLabPromotePayload,
  createAbortableTask,
  isAbortError,
  maskSeedRows,
  validateLabCreateInput,
} from '@/lib/campaign.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {useLocale} from 'next-intl';
import type {CampaignLab} from '@/lib/types';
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
  Skeleton,
  Textarea,
  useToast,
} from '@/components/ui';

type LabReplayPanelProps = {
  engagementId: string;
};

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return null;
}

function specField(spec: unknown, key: string): string {
  const record = asRecord(spec);
  if (!record) return '';
  const value = record[key];
  if (typeof value === 'string') return value;
  if (typeof value === 'number') return String(value);
  return '';
}

export default function LabReplayPanel({engagementId}: LabReplayPanelProps) {
  const t = useTranslations('campaign');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [labs, setLabs] = useState<CampaignLab[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);
  const [sourceArtifactId, setSourceArtifactId] = useState('');
  const [serviceName, setServiceName] = useState('web');
  const [servicePort, setServicePort] = useState('8080');
  const [sourceUploading, setSourceUploading] = useState(false);
  const [opsecPlan, setOpsecPlan] = useState('');
  const [busy, setBusy] = useState('');
  const [promoteNotice, setPromoteNotice] = useState('');

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setLabs([]);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const list = await listCampaignLabs(engagementId, {signal});
        if (signal?.aborted) return;
        setLabs(Array.isArray(list) ? list : []);
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        if (isAbortError(err, signal)) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const task = createAbortableTask((signal) => load(signal));
    return () => task.abort();
  }, [ready, load, tick]);

  async function runAction(lab: CampaignLab, action: 'start' | 'stop' | 'replay') {
    setBusy(`${lab.id}:${action}`);
    try {
      await campaignLabAction(engagementId, lab.id, action);
      toast({title: t('labActionQueued'), tone: 'success'});
      setTick((value) => value + 1);
    } catch (err) {
      toast({title: t('labActionError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setBusy('');
    }
  }

  async function handleSourceUpload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file || !token) return;
    setSourceUploading(true);
    try {
      const uploaded = await uploadCampaignLabSource(engagementId, file);
      setSourceArtifactId(uploaded.artifact_id);
      toast({title: t('sourceUploaded'), tone: 'success'});
    } catch (err) {
      toast({title: t('sourceUploadError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setSourceUploading(false);
    }
  }

  async function createLab() {
    if (!token || busy !== '') return;
    const validated = validateLabCreateInput({sourceArtifactId, serviceName, port: servicePort});
    if (!validated.ok) {
      toast({title: t('labCreateError'), description: t(validated.errorKey), tone: 'danger'});
      return;
    }
    setBusy('create');
    try {
      await createCampaignLab(engagementId, validated.payload);
      setSourceArtifactId('');
      toast({title: t('labCreated'), tone: 'success'});
      setTick((value) => value + 1);
    } catch (err) {
      toast({title: t('labCreateError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setBusy('');
    }
  }

  async function promote(lab: CampaignLab) {
    if (lab.status !== 'verified') {
      setPromoteNotice(t('labPromoteRequiresVerified'));
      toast({title: t('labPromoteRequiresVerified'), tone: 'info'});
      return;
    }
    const payload = buildLabPromotePayload(opsecPlan);
    if (!payload) {
      setPromoteNotice(t('labPromoteOpsecRequired'));
      toast({title: t('labPromoteOpsecRequired'), tone: 'info'});
      return;
    }
    setBusy(`${lab.id}:promote`);
    setPromoteNotice('');
    try {
      await promoteCampaignLab(engagementId, lab.id, payload);
      setOpsecPlan('');
      toast({title: t('labPromoteQueued'), tone: 'success'});
      setTick((value) => value + 1);
    } catch (err) {
      const message = errorMessage(err);
      setPromoteNotice(message);
      toast({title: t('labPromoteError'), description: message, tone: 'danger'});
    } finally {
      setBusy('');
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle as="h3">{t('labTitle')}</CardTitle>
        <p className="text-xs text-muted">{t('labHint')}</p>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-3 rounded-card border border-border bg-surface-2/30 p-3">
          <label className="block space-y-1 text-xs text-muted">
            <span>{t('sourceArtifactId')}</span>
            <Input
              value={sourceArtifactId}
              placeholder={t('sourceArtifactPlaceholder')}
              onChange={(event) => setSourceArtifactId(event.target.value)}
              disabled={!token || busy !== ''}
            />
            <span className="block text-[11px]">{t('sourceArtifactHint')}</span>
          </label>
          <div className="grid gap-2 sm:grid-cols-3">
            <label className="block space-y-1 text-xs text-muted">
              <span>{t('serviceName')}</span>
              <Input
                value={serviceName}
                onChange={(event) => setServiceName(event.target.value)}
                disabled={!token || busy !== ''}
              />
            </label>
            <label className="block space-y-1 text-xs text-muted">
              <span>{t('servicePort')}</span>
              <Input
                value={servicePort}
                inputMode="numeric"
                onChange={(event) => setServicePort(event.target.value)}
                disabled={!token || busy !== ''}
              />
            </label>
            <label className="block space-y-1 text-xs text-muted">
              <span>{t('sourceUpload')}</span>
              <input
                type="file"
                accept=".zip,.tar,.tar.gz,.tgz"
                aria-label={t('sourceUpload')}
                className="block w-full text-xs text-text file:mr-2 file:rounded-card file:border file:border-border file:bg-surface file:px-2 file:py-1 file:text-xs file:text-text"
                onChange={(event) => void handleSourceUpload(event)}
                disabled={!token || sourceUploading || busy !== ''}
              />
              <span className="block text-[11px]">{t('sourceUploadHint')}</span>
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              loading={busy === 'create'}
              disabled={!token || busy !== '' || sourceArtifactId.trim() === ''}
              onClick={() => void createLab()}
            >
              {busy === 'create' ? t('creatingLab') : t('createLab')}
            </Button>
            {sourceUploading ? <span className="text-[11px] text-muted">{t('sourceUploading')}</span> : null}
          </div>
        </div>

        <label className="block space-y-1 text-xs text-muted">
          <span>{t('labPromoteOpsecLabel')}</span>
          <Textarea
            rows={2}
            value={opsecPlan}
            placeholder={t('labPromoteOpsecPlaceholder')}
            onChange={(event) => setOpsecPlan(event.target.value)}
            disabled={!token || busy !== ''}
          />
          <span className="block text-[11px]">{t('labPromoteOpsecHint')}</span>
        </label>

        {promoteNotice ? (
          <p role="status" className="rounded-card border border-border bg-surface-2/40 p-2 text-xs text-muted">
            {promoteNotice}
          </p>
        ) : null}

        {error && labs.length === 0 ? (
          <ErrorState
            title={t('labLoadError')}
            message={error}
            onRetry={() => setTick((value) => value + 1)}
          />
        ) : loading && labs.length === 0 ? (
          <div aria-busy="true" className="space-y-2">
            <p role="status" className="sr-only">
              {t('loading')}
            </p>
            <Skeleton className="h-28" />
          </div>
        ) : labs.length === 0 ? (
          <EmptyState title={t('labEmpty')} description={t('labHint')} />
        ) : (
          <ul className="space-y-3">
            {labs.map((lab) => {
              const seeds = maskSeedRows(lab.spec);
              const canReplay = ['ready', 'running', 'verified'].includes(lab.status);
              return (
                <li key={lab.id} className="rounded-card border border-border bg-surface-2/30 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs text-text">{lab.id}</span>
                        <Badge tone={statusTone(lab.status)}>{humanizeEnum(lab.status)}</Badge>
                      </div>
                      <div className="text-xs text-muted">
                        {t('labStatus')}: {humanizeEnum(lab.status)} · {t('sourceArtifactId')}:{' '}
                        {lab.source_artifact_id || '—'}
                      </div>
                      {lab.created_at ? (
                        <div className="text-[11px] text-muted">
                          {t('updated')}: {formatDateTimeUTC(lab.updated_at || lab.created_at, locale)}
                        </div>
                      ) : null}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        size="sm"
                        disabled={!token || !['planned', 'ready'].includes(lab.status) || busy !== ''}
                        loading={busy === `${lab.id}:start`}
                        onClick={() => void runAction(lab, 'start')}
                      >
                        {t('labStart')}
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={!token || !canReplay || busy !== ''}
                        loading={busy === `${lab.id}:replay`}
                        onClick={() => void runAction(lab, 'replay')}
                      >
                        {t('labReplay')}
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={!token || busy !== ''}
                        loading={busy === `${lab.id}:stop`}
                        onClick={() => void runAction(lab, 'stop')}
                      >
                        {t('labStop')}
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={lab.status !== 'verified' || busy !== ''}
                        loading={busy === `${lab.id}:promote`}
                        title={lab.status !== 'verified' ? t('labPromoteRequiresVerified') : undefined}
                        onClick={() => void promote(lab)}
                      >
                        {t('labPromoteLive')}
                      </Button>
                    </div>
                  </div>

                  <dl className="mt-3 grid gap-2 text-xs sm:grid-cols-2">
                    <div>
                      <dt className="text-muted">{t('labSpec')}</dt>
                      <dd className="break-words text-text">
                        {specField(lab.spec, 'kind') || '—'} · {specField(lab.spec, 'service_name') || '—'}:{' '}
                        {specField(lab.spec, 'port') || '—'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('labSeedAccounts')}</dt>
                      <dd className="space-y-0.5 text-text">
                        {seeds.length === 0 ? (
                          <span>—</span>
                        ) : (
                          seeds.map((seed, index) => (
                            <div key={`${lab.id}-seed-${index}`} className="font-mono text-[11px]">
                              {seed.role}: {seed.username} / {seed.credential}
                            </div>
                          ))
                        )}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('labEvidenceRefs')}</dt>
                      <dd className="break-words font-mono text-[11px] text-text">
                        {Array.isArray(lab.evidence_refs) && lab.evidence_refs.length > 0
                          ? (lab.evidence_refs as unknown[]).map(String).join(', ')
                          : '—'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('planTitle')}</dt>
                      <dd className="break-all font-mono text-[11px] text-text">{lab.plan_id || '—'}</dd>
                    </div>
                  </dl>
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}
