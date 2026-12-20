'use client';

import {useCallback, useEffect, useState, type FormEvent} from 'react';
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
import {
  createPlatformLab,
  listImpactProofsForEngagement,
  listPlatformLabsForEngagement,
  platformLabAction,
} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone, truncate} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {
  LAB_KIND_LABEL_KEYS,
  PLATFORM_LAB_KINDS,
  PLATFORM_LAB_PROFILES,
  labCreatePayload,
  statusLabelKey,
} from '@/lib/v4Platform.mjs';
import type {ImpactProof, PlatformLab} from '@/lib/types';

type PlatformLabPanelProps = {
  engagementId: string;
};

export default function PlatformLabPanel({engagementId}: PlatformLabPanelProps) {
  const t = useTranslations('PlatformLabs');
  const tPlatforms = useTranslations('Platforms');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [labs, setLabs] = useState<PlatformLab[]>([]);
  const [proofs, setProofs] = useState<ImpactProof[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);
  const [busyKey, setBusyKey] = useState('');

  const [kind, setKind] = useState('mobile');
  const [profile, setProfile] = useState('');
  const [targetId, setTargetId] = useState('');
  const [appArtifactId, setAppArtifactId] = useState('');
  const [iapFixtureId, setIapFixtureId] = useState('');
  const [requiredGoals, setRequiredGoals] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState('');

  function statusText(value: string): string {
    const key = statusLabelKey(value);
    return key ? tPlatforms(key) : humanizeEnum(value);
  }

  function labKindText(value: string): string {
    const key = LAB_KIND_LABEL_KEYS[value];
    return key ? t(key) : humanizeEnum(value);
  }

  function refsText(value: unknown): string {
    if (value === null || value === undefined) return '—';
    if (typeof value === 'string') return value ? truncate(value, 120) : '—';
    if (Array.isArray(value) && value.length === 0) return '—';
    try {
      return truncate(JSON.stringify(value), 120) || '—';
    } catch {
      return '—';
    }
  }

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setLabs([]);
        setProofs([]);
        setLoaded(false);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const [labRows, proofRows] = await Promise.all([
          listPlatformLabsForEngagement(engagementId, {signal}),
          listImpactProofsForEngagement(engagementId, {signal}),
        ]);
        if (signal?.aborted) return;
        setLabs(Array.isArray(labRows) ? labRows : []);
        setProofs(Array.isArray(proofRows) ? proofRows : []);
        setError('');
        setLoaded(true);
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [ready, load, tick]);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!kind.trim()) {
      setCreateError(t('labKindRequired'));
      return;
    }
    setCreating(true);
    setCreateError('');
    try {
      const payload = labCreatePayload({
        kind,
        profile,
        target_id: targetId,
        app_artifact_id: appArtifactId,
        iap_fixture_id: iapFixtureId,
        required_goals: requiredGoals,
      });
      await createPlatformLab(engagementId, payload);
      setTargetId('');
      setAppArtifactId('');
      setIapFixtureId('');
      setRequiredGoals('');
      toast({title: t('labCreated'), tone: 'success'});
      await load();
    } catch (err) {
      setCreateError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  }

  async function handleAction(lab: PlatformLab, action: 'start' | 'stop' | 'replay') {
    const key = `${lab.id}:${action}`;
    setBusyKey(key);
    try {
      await platformLabAction(engagementId, lab.id, action);
      toast({title: t('actionQueued'), tone: 'success'});
      await load();
    } catch (err) {
      toast({title: t('actionError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setBusyKey('');
    }
  }

  if (!ready) {
    return (
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-40" />
      </div>
    );
  }

  return (
    <section className="space-y-4" aria-labelledby="platform-labs-heading">
      <header className="space-y-1">
        <h2 id="platform-labs-heading" className="text-lg font-semibold text-text">
          {t('title')}
        </h2>
        <p className="text-sm text-muted">{t('hint')}</p>
      </header>

      <Card>
        <CardHeader>
          <CardTitle as="h3">{t('createTitle')}</CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleCreate} noValidate className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-1">
                <label htmlFor="platform-lab-kind" className="text-xs font-medium text-muted">
                  {t('labKind')}
                </label>
                <Select id="platform-lab-kind" value={kind} onChange={(event) => setKind(event.target.value)}>
                  <option value="">{t('selectOption')}</option>
                  {PLATFORM_LAB_KINDS.map((value) => (
                    <option key={value} value={value}>
                      {labKindText(value)}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-lab-profile" className="text-xs font-medium text-muted">
                  {t('labProfile')}
                </label>
                <Select id="platform-lab-profile" value={profile} onChange={(event) => setProfile(event.target.value)}>
                  <option value="">{t('labProfileNone')}</option>
                  {PLATFORM_LAB_PROFILES.map((value) => (
                    <option key={value} value={value}>
                      {value}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-lab-target" className="text-xs font-medium text-muted">
                  {t('labTargetId')}
                </label>
                <Input id="platform-lab-target" value={targetId} onChange={(event) => setTargetId(event.target.value)} />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-lab-artifact" className="text-xs font-medium text-muted">
                  {t('labAppArtifactId')}
                </label>
                <Input id="platform-lab-artifact" value={appArtifactId} onChange={(event) => setAppArtifactId(event.target.value)} />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-lab-iap" className="text-xs font-medium text-muted">
                  {t('labIAPFixtureId')}
                </label>
                <Input id="platform-lab-iap" value={iapFixtureId} onChange={(event) => setIapFixtureId(event.target.value)} />
              </div>
              <div className="space-y-1 sm:col-span-2 lg:col-span-3">
                <label htmlFor="platform-lab-goals" className="text-xs font-medium text-muted">
                  {t('labRequiredGoals')}
                </label>
                <Textarea
                  id="platform-lab-goals"
                  rows={2}
                  value={requiredGoals}
                  onChange={(event) => setRequiredGoals(event.target.value)}
                  placeholder={t('labRequiredGoalsHint')}
                />
              </div>
            </div>
            {createError ? (
              <p role="alert" className="text-xs text-danger">
                {createError}
              </p>
            ) : null}
            <Button type="submit" loading={creating}>
              {creating ? t('creatingLab') : t('createLab')}
            </Button>
          </form>
        </CardContent>
      </Card>

      {error && !loaded ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={error}
          onRetry={() => setTick((value) => value + 1)}
        />
      ) : !loaded && loading ? (
        <div className="space-y-2" aria-busy="true">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-32" />
        </div>
      ) : (
        <>
          {error ? (
            <ErrorState
              title={t('loadErrorTitle')}
              message={error}
              onRetry={() => setTick((value) => value + 1)}
            />
          ) : null}
          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('labsTitle')}</CardTitle>
            </CardHeader>
            <CardContent>
              {labs.length === 0 ? (
                <EmptyState title={t('labsEmpty')} />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('labKind')}</TableHead>
                      <TableHead>{t('labStatus')}</TableHead>
                      <TableHead>{t('labSpec')}</TableHead>
                      <TableHead>{t('labEvidenceRefs')}</TableHead>
                      <TableHead>{t('labCreatedAt')}</TableHead>
                      <TableHead>
                        <span className="sr-only">{tPlatforms('columnActions')}</span>
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {labs.map((lab) => {
                      const startBusy = busyKey === `${lab.id}:start`;
                      const stopBusy = busyKey === `${lab.id}:stop`;
                      const replayBusy = busyKey === `${lab.id}:replay`;
                      const specKind = lab.spec?.kind ?? '';
                      return (
                        <TableRow key={lab.id} data-testid={`platform-lab-row-${lab.id}`}>
                          <TableCell>
                            <div className="font-medium text-text">
                              {specKind ? labKindText(specKind) : '—'}
                            </div>
                            <div className="break-all font-mono text-xs text-muted">{lab.id}</div>
                          </TableCell>
                          <TableCell>
                            <Badge tone={statusTone(lab.status)}>{statusText(lab.status)}</Badge>
                          </TableCell>
                          <TableCell className="text-xs text-muted">
                            {lab.spec?.profile || '—'}
                          </TableCell>
                          <TableCell className="max-w-[14rem] break-all font-mono text-xs">
                            {refsText(lab.evidence_refs)}
                          </TableCell>
                          <TableCell className="text-xs text-muted">
                            {lab.created_at ? formatDateTimeLocal(lab.created_at, locale) : '—'}
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-wrap gap-1.5">
                              <Button
                                variant="secondary"
                                size="sm"
                                loading={startBusy}
                                disabled={busyKey !== ''}
                                onClick={() => void handleAction(lab, 'start')}
                              >
                                {startBusy ? t('actingLab') : t('startLab')}
                              </Button>
                              <Button
                                variant="secondary"
                                size="sm"
                                loading={stopBusy}
                                disabled={busyKey !== ''}
                                onClick={() => void handleAction(lab, 'stop')}
                              >
                                {stopBusy ? t('actingLab') : t('stopLab')}
                              </Button>
                              <Button
                                variant="secondary"
                                size="sm"
                                loading={replayBusy}
                                disabled={busyKey !== ''}
                                onClick={() => void handleAction(lab, 'replay')}
                              >
                                {replayBusy ? t('actingLab') : t('replayLab')}
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('proofsTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('proofsHint')}</p>
            </CardHeader>
            <CardContent>
              {proofs.length === 0 ? (
                <EmptyState title={t('proofsEmpty')} />
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t('proofGoal')}</TableHead>
                      <TableHead>{t('proofKind')}</TableHead>
                      <TableHead>{t('proofStatus')}</TableHead>
                      <TableHead>{t('proofSha')}</TableHead>
                      <TableHead>{t('proofVerifiedBy')}</TableHead>
                      <TableHead>{t('proofEvidenceIds')}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {proofs.map((proof) => (
                      <TableRow key={proof.id}>
                        <TableCell className="break-all text-xs">{proof.goal}</TableCell>
                        <TableCell className="text-xs">{proof.kind}</TableCell>
                        <TableCell>
                          <Badge tone={statusTone(proof.status)}>{statusText(proof.status)}</Badge>
                        </TableCell>
                        <TableCell className="max-w-[14rem] break-all font-mono text-xs">
                          {proof.proof_sha256}
                        </TableCell>
                        <TableCell className="text-xs">{proof.verified_by || '—'}</TableCell>
                        <TableCell className="break-all font-mono text-xs">
                          {proof.evidence_ids?.length ? proof.evidence_ids.join(', ') : '—'}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </section>
  );
}
