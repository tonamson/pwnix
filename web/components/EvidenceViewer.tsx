'use client';

import {useCallback, useEffect, useRef, useState} from 'react';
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
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  getEvidenceRaw,
  listEvidenceForEngagement,
  verifyEvidence,
} from '@/lib/api';
import {triggerBlobDownload} from '@/lib/download.mjs';
import {formatBytes, formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {evidenceCanReveal, statusLabelKey} from '@/lib/v4Platform.mjs';
import type {EvidenceRow} from '@/lib/types';

type EvidenceViewerProps = {
  rows?: EvidenceRow[];
  engagementId?: string;
  focusEvidenceId?: string;
};

export default function EvidenceViewer({rows: providedRows, engagementId, focusEvidenceId}: EvidenceViewerProps) {
  const t = useTranslations('PlatformEvidence');
  const tPlatforms = useTranslations('Platforms');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();
  const rawRefs = useRef<Record<string, HTMLPreElement | null>>({});
  const revealButtonRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  const internal = providedRows === undefined;
  const [loadedRows, setLoadedRows] = useState<EvidenceRow[]>([]);
  const [loaded, setLoaded] = useState(!internal);
  const [fetching, setFetching] = useState(internal);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);

  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [revealingId, setRevealingId] = useState<string | null>(null);
  const [revealErrors, setRevealErrors] = useState<Record<string, string>>({});
  const [actionKey, setActionKey] = useState('');
  const [verifyBusyId, setVerifyBusyId] = useState('');
  const [focusRequest, setFocusRequest] = useState<{
    rowId: string;
    target: 'raw' | 'reveal';
  } | null>(null);
  const [announcement, setAnnouncement] = useState('');

  const rows = providedRows ?? loadedRows;

  function statusText(value: string): string {
    const key = statusLabelKey(value);
    return key ? tPlatforms(key) : humanizeEnum(value);
  }

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!internal || !engagementId || !token) {
        setLoadedRows([]);
        setLoaded(true);
        setFetching(false);
        setError('');
        return;
      }
      setFetching(true);
      try {
        const list = await listEvidenceForEngagement(engagementId, {signal});
        if (signal?.aborted) return;
        setLoadedRows(Array.isArray(list) ? list : []);
        setRevealed({});
        setRevealErrors({});
        setError('');
        setLoaded(true);
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setFetching(false);
      }
    },
    [engagementId, internal, token],
  );

  useEffect(() => {
    if (!internal) return;
    if (!ready) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [internal, ready, load, tick]);

  useEffect(() => {
    if (!focusRequest) return;
    const node =
      focusRequest.target === 'raw'
        ? rawRefs.current[focusRequest.rowId]
        : revealButtonRefs.current[focusRequest.rowId];
    if (node) node.focus();
    setFocusRequest(null);
  }, [focusRequest, revealed]);

  useEffect(() => {
    if (!focusEvidenceId) return;
    const container = document.querySelector(`[data-testid="evidence-row-${CSS.escape(focusEvidenceId)}"]`);
    if (!container) return;
    container.scrollIntoView({block: 'center', behavior: 'smooth'});
    const revealButton = revealButtonRefs.current[focusEvidenceId];
    if (revealButton) revealButton.focus();
  }, [focusEvidenceId, rows]);

  async function revealRow(row: EvidenceRow) {
    if (!evidenceCanReveal(row) || revealingId !== null) return;
    setRevealingId(row.id);
    setRevealErrors((current) => {
      const next = {...current};
      delete next[row.id];
      return next;
    });
    try {
      const {blob} = await getEvidenceRaw(row.id);
      const text = await blob.text();
      setRevealed((current) => ({...current, [row.id]: text}));
      setAnnouncement(t('revealAnnouncement'));
      setFocusRequest({rowId: row.id, target: 'raw'});
    } catch (err) {
      setRevealErrors((current) => ({...current, [row.id]: errorMessage(err)}));
    } finally {
      setRevealingId(null);
    }
  }

  function hideRow(rowId: string) {
    setRevealed((current) => {
      const next = {...current};
      delete next[rowId];
      return next;
    });
    setAnnouncement(t('hideAnnouncement'));
    setFocusRequest({rowId, target: 'reveal'});
  }

  async function copyRaw(row: EvidenceRow) {
    setActionKey(`copy:${row.id}`);
    try {
      const {blob} = await getEvidenceRaw(row.id);
      const text = await blob.text();
      if (typeof navigator === 'undefined' || !navigator.clipboard) {
        toast({title: t('copyError'), tone: 'danger'});
        return;
      }
      await navigator.clipboard.writeText(text);
      toast({title: t('copied'), tone: 'success'});
    } catch (err) {
      toast({title: t('copyError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setActionKey('');
    }
  }

  async function downloadRaw(row: EvidenceRow) {
    setActionKey(`download:${row.id}`);
    try {
      const {blob, filename} = await getEvidenceRaw(row.id);
      triggerBlobDownload(blob, filename || `evidence-${row.id}.bin`);
      toast({title: t('downloaded'), tone: 'success'});
    } catch (err) {
      toast({title: t('downloadError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setActionKey('');
    }
  }

  async function verifyRow(row: EvidenceRow) {
    setVerifyBusyId(row.id);
    try {
      await verifyEvidence(row.id);
      toast({title: t('verified'), tone: 'success'});
      if (internal) setTick((value) => value + 1);
    } catch (err) {
      toast({title: t('verifyError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setVerifyBusyId('');
    }
  }

  if (internal && !ready) {
    return (
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-44" />
      </div>
    );
  }

  if (internal && !token) {
    return <ApiUnavailable />;
  }

  return (
    <section id="evidence-viewer" className="space-y-4" aria-labelledby="platform-evidence-heading" data-testid="evidence-viewer">
      <header className="space-y-1">
        <h2 id="platform-evidence-heading" className="text-lg font-semibold text-text">
          {t('title')}
        </h2>
        <p className="text-sm text-muted">{t('hint')}</p>
      </header>

      <p
        role="status"
        aria-live="polite"
        aria-atomic="true"
        className="sr-only"
        data-testid="evidence-announcement"
      >
        {announcement}
      </p>

      <Card>
        <CardHeader>
          <CardTitle as="h3">{t('listTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('maskedNotice')}</p>
          <p className="text-xs text-muted">{t('auditNotice')}</p>
        </CardHeader>
        <CardContent>
          {error && !loaded ? (
            <ErrorState
              title={t('loadErrorTitle')}
              message={error}
              onRetry={() => setTick((value) => value + 1)}
            />
          ) : internal && !loaded && fetching ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-28" />
            </div>
          ) : internal && fetching && rows.length === 0 ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-28" />
            </div>
          ) : rows.length === 0 ? (
            <EmptyState title={t('emptyTitle')} description={t('emptyHint')} />
          ) : (
            <>
              {error ? (
                <ErrorState
                  title={t('loadErrorTitle')}
                  message={error}
                  onRetry={() => setTick((value) => value + 1)}
                />
              ) : null}
              <div className="space-y-4">
                {rows.map((row) => {
                  const canReveal = evidenceCanReveal(row);
                  const isRevealed = revealed[row.id] !== undefined;
                  const revealing = revealingId === row.id;
                  const rowError = revealErrors[row.id];
                  const copyBusy = actionKey === `copy:${row.id}`;
                  const downloadBusy = actionKey === `download:${row.id}`;
                  const verifyBusy = verifyBusyId === row.id;
                  return (
                    <div
                      key={row.id}
                      className="rounded-none border border-border bg-surface-2/30 p-3"
                      id={`evidence-row-${row.id}`}
                      tabIndex={-1}
                      data-testid={`evidence-row-${row.id}`}
                    >
                      <div className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-5">
                        <div>
                          <div className="text-muted">{t('columnKind')}</div>
                          <div className="break-all font-medium text-text">{row.kind}</div>
                        </div>
                        <div>
                          <div className="text-muted">{t('columnClass')}</div>
                          <div className="break-all font-mono text-text">{row.secret_class}</div>
                        </div>
                        <div>
                          <div className="text-muted">{t('columnPreview')}</div>
                          <div className="break-all font-mono text-text">{row.masked_preview}</div>
                        </div>
                        <div>
                          <div className="text-muted">{t('columnCustody')}</div>
                          <Badge tone={statusTone(row.custody)}>{statusText(row.custody)}</Badge>
                        </div>
                        <div>
                          <div className="text-muted">{t('columnRaw')}</div>
                          <div className="text-text">
                            {canReveal ? t('rawAvailable') : t('rawUnavailable')}
                          </div>
                          {row.created_at ? (
                            <div className="mt-1 text-muted">
                              {formatDateTimeLocal(row.created_at, locale)}
                            </div>
                          ) : null}
                          {typeof row.size_bytes === 'number' ? (
                            <div className="text-muted">
                              {formatBytes(row.size_bytes, locale)}
                            </div>
                          ) : null}
                        </div>
                      </div>

                      <div className="mt-3 flex flex-wrap items-center gap-2">
                        {!isRevealed ? (
                          <Button
                            ref={(node) => {
                              revealButtonRefs.current[row.id] = node;
                            }}
                            variant="secondary"
                            size="sm"
                            loading={revealing}
                            disabled={!evidenceCanReveal(row) || revealingId !== null}
                            onClick={() => void revealRow(row)}
                          >
                            {revealing ? t('revealing') : t('reveal')}
                          </Button>
                        ) : (
                          <>
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => hideRow(row.id)}
                            >
                              {t('hide')}
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              loading={copyBusy}
                              disabled={actionKey !== ''}
                              onClick={() => void copyRaw(row)}
                            >
                              {copyBusy ? t('copying') : t('copy')}
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              loading={downloadBusy}
                              disabled={actionKey !== ''}
                              onClick={() => void downloadRaw(row)}
                            >
                              {downloadBusy ? t('downloading') : t('download')}
                            </Button>
                          </>
                        )}
                        <Button
                          variant="secondary"
                          size="sm"
                          loading={verifyBusy}
                          disabled={verifyBusyId !== ''}
                          onClick={() => void verifyRow(row)}
                        >
                          {verifyBusy ? t('verifying') : t('verify')}
                        </Button>
                        <span className="break-all font-mono text-xs text-muted">{row.id}</span>
                      </div>

                      {rowError ? (
                        <p role="alert" className="mt-2 break-words text-xs text-danger">
                          {rowError}
                        </p>
                      ) : null}

                      {revealed[row.id] !== undefined ? (
                        <div
                          className="mt-3 space-y-1"
                          role="region"
                          aria-label={t('rawTitle')}
                          data-testid={`evidence-raw-region-${row.id}`}
                        >
                          <div className="text-xs font-medium text-muted">{t('rawTitle')}</div>
                          <pre
                            ref={(node) => {
                              rawRefs.current[row.id] = node;
                            }}
                            tabIndex={0}
                            aria-label={t('rawTitle')}
                            data-testid={`evidence-raw-${row.id}`}
                            className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-none border border-border bg-bg p-3 font-mono text-xs text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            {revealed[row.id]}
                          </pre>
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </section>
  );
}
