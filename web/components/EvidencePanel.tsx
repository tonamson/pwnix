'use client';

import {useCallback, useEffect, useMemo, useRef, useState} from 'react';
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
  Select,
  Skeleton,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import EvidenceValue from '@/components/EvidenceValue';
import {getEvidenceRawForPurpose, listCryptoEvidenceForEngagement} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {statusLabelKey} from '@/lib/v4Platform.mjs';
import {
  CRYPTO_CHAIN_LABEL_KEYS,
  CRYPTO_EVIDENCE_KIND_LABEL_KEYS,
  CRYPTO_KEY_FORMAT_LABEL_KEYS,
  CRYPTO_SECRET_CLASS_LABEL_KEYS,
  decodeRawEvidenceBytes,
  evidenceCanReveal,
  evidenceClassOf,
  evidenceDisplayPreview,
  evidenceRawNoticeKey,
  isPromotedLabSeed,
  labelKeyFor,
} from '@/lib/cryptoUi.mjs';
import type {CryptoEvidenceRow} from '@/lib/types';

type EvidenceRevealControlProps = {
  row: CryptoEvidenceRow;
  announce?: (message: string) => void;
  testIdPrefix?: string;
};

type DecodedRawEvidence = {
  kind: 'text' | 'binary';
  encoding: 'utf-8' | 'hex';
  text: string;
};

// The only place in the web UI that fetches raw evidence. Raw bytes stay in
// component state, are rendered only after an explicit click and are never
// persisted in browser storage, console output or the URL.
export function EvidenceRevealControl({
  row,
  announce,
  testIdPrefix = 'evidence',
}: EvidenceRevealControlProps) {
  const t = useTranslations('Crypto');
  const [raw, setRaw] = useState<DecodedRawEvidence | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const buttonRef = useRef<HTMLButtonElement>(null);
  const rawRef = useRef<HTMLPreElement>(null);

  const canReveal = evidenceCanReveal(row);
  const noticeKey = evidenceRawNoticeKey(row);

  useEffect(() => {
    if (raw !== null && rawRef.current) {
      rawRef.current.focus();
    }
  }, [raw]);

  async function reveal() {
    if (!canReveal || busy) return;
    setBusy(true);
    setError('');
    try {
      const {blob} = await getEvidenceRawForPurpose(row.id, 'ui_reveal');
      const buffer = await blob.arrayBuffer();
      const decoded = decodeRawEvidenceBytes(new Uint8Array(buffer));
      setRaw(decoded);
      announce?.(t('revealedAnnouncement'));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function hide() {
    setRaw(null);
    setError('');
    announce?.(t('hiddenAnnouncement'));
    if (buttonRef.current) buttonRef.current.focus();
  }

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        {raw === null ? (
          <Button
            ref={buttonRef}
            type="button"
            variant="secondary"
            size="sm"
            loading={busy}
            disabled={!canReveal || busy}
            onClick={() => void reveal()}
            data-testid={`${testIdPrefix}-reveal-${row.id}`}
          >
            {busy ? t('revealing') : t('revealRaw')}
          </Button>
        ) : (
          <Button
            ref={buttonRef}
            type="button"
            variant="secondary"
            size="sm"
            onClick={hide}
            data-testid={`${testIdPrefix}-hide-${row.id}`}
          >
            {t('hideRaw')}
          </Button>
        )}
        {noticeKey && !canReveal ? (
          <span className="text-xs text-muted">{t(noticeKey)}</span>
        ) : null}
      </div>

      {error ? (
        <p role="alert" className="break-words text-xs text-danger">
          {t('rawError')}: {error}
        </p>
      ) : null}

      {raw !== null ? (
        <div
          className="space-y-1"
          role="region"
          aria-label={t('rawTargetEvidence')}
          data-testid={`${testIdPrefix}-raw-region-${row.id}`}
        >
          <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-danger">
            {t('rawTargetEvidence')}
          </div>
          {raw.kind === 'binary' ? (
            <p className="text-[11px] text-muted" data-testid={`${testIdPrefix}-raw-binary-${row.id}`}>
              {t('rawBinaryNotice')}
            </p>
          ) : null}
          <pre
            ref={rawRef}
            tabIndex={0}
            aria-label={t('rawTargetEvidence')}
            data-testid={`${testIdPrefix}-raw-${row.id}`}
            className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-none border border-danger/40 bg-bg p-3 font-mono text-xs text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {raw.text}
          </pre>
          <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-muted">
            <span>{t('rawPurposeNote')}</span>
            <span>{t('rawNoStoreNote')}</span>
          </div>
        </div>
      ) : null}
    </div>
  );
}

export type EvidencePanelProps = {
  engagementId?: string;
  rows?: CryptoEvidenceRow[];
  focusEvidenceId?: string;
};

export default function EvidencePanel({
  engagementId,
  rows: providedRows,
  focusEvidenceId,
}: EvidencePanelProps) {
  const t = useTranslations('Crypto');
  const tPlatforms = useTranslations('Platforms');
  const locale = useLocale();
  const {token, ready} = useToken();

  const internal = providedRows === undefined;
  const [loadedRows, setLoadedRows] = useState<CryptoEvidenceRow[]>([]);
  const [loaded, setLoaded] = useState(!internal);
  const [loading, setLoading] = useState(internal);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);
  const [classFilter, setClassFilter] = useState('');
  const [kindFilter, setKindFilter] = useState('');
  const [chainFilter, setChainFilter] = useState('');
  const [announcement, setAnnouncement] = useState('');
  const rowRefs = useRef<Record<string, HTMLDivElement | null>>({});

  const rows = providedRows ?? loadedRows;

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!internal || !engagementId || !token) {
        setLoadedRows([]);
        setLoaded(true);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const list = await listCryptoEvidenceForEngagement(engagementId, {signal});
        if (signal?.aborted) return;
        setLoadedRows(Array.isArray(list) ? list : []);
        setError('');
        setLoaded(true);
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setError(errorMessage(err));
        setLoaded(true);
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, internal, token],
  );

  useEffect(() => {
    if (!internal || !ready) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [internal, ready, load, tick]);

  useEffect(() => {
    if (!focusEvidenceId) return;
    const node = rowRefs.current[focusEvidenceId];
    if (node) {
      node.scrollIntoView({block: 'center', behavior: 'smooth'});
      node.focus();
    }
  }, [focusEvidenceId, rows]);

  const kindOptions = useMemo(() => {
    const seen = new Set<string>();
    for (const row of rows) {
      const kind = typeof row?.kind === 'string' ? row.kind.trim() : '';
      if (kind) seen.add(kind);
    }
    return Array.from(seen).sort();
  }, [rows]);

  const filteredRows = useMemo(() => {
    return rows.filter((row) => {
      if (!row) return false;
      if (classFilter && evidenceClassOf(row) !== classFilter) return false;
      if (kindFilter && String(row.kind ?? '') !== kindFilter) return false;
      if (chainFilter && String(row.chain ?? '') !== chainFilter) return false;
      return true;
    });
  }, [rows, classFilter, kindFilter, chainFilter]);

  function statusText(value: string): string {
    const key = statusLabelKey(value);
    return key ? tPlatforms(key) : humanizeEnum(value);
  }

  function chainText(value: string): string {
    const key = labelKeyFor(CRYPTO_CHAIN_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function classText(value: string): string {
    const key = labelKeyFor(CRYPTO_SECRET_CLASS_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function kindText(value: string): string {
    const key = labelKeyFor(CRYPTO_EVIDENCE_KIND_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  function formatText(value: string): string {
    const key = labelKeyFor(CRYPTO_KEY_FORMAT_LABEL_KEYS, value);
    return key ? t(key) : humanizeEnum(value);
  }

  if (internal && !ready) {
    return (
      <div className="space-y-2" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-40" />
      </div>
    );
  }

  if (internal && !token) {
    return <ApiUnavailable />;
  }

  return (
    <section
      id="crypto-evidence-panel"
      className="space-y-4"
      aria-labelledby="crypto-evidence-heading"
      data-testid="evidence-panel"
    >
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
          <CardTitle as="h3" id="crypto-evidence-heading">
            {t('evidencePanelTitle')}
          </CardTitle>
          <p className="text-xs text-muted">{t('evidencePanelHint')}</p>
          <p className="text-xs text-muted">{t('evidenceMaskedNotice')}</p>
          <p className="text-xs text-muted">{t('evidenceAuditNotice')}</p>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="space-y-1 text-xs text-muted">
              <span className="block">{t('evidenceFilterClass')}</span>
              <Select
                aria-label={t('evidenceFilterClass')}
                value={classFilter}
                onChange={(event) => setClassFilter(event.target.value)}
              >
                <option value="">{t('evidenceFilterAll')}</option>
                <option value="target_evidence">{t('secretClassTargetEvidence')}</option>
                <option value="lab_seed">{t('secretClassLabSeed')}</option>
                <option value="operator">{t('secretClassOperator')}</option>
              </Select>
            </label>
            <label className="space-y-1 text-xs text-muted">
              <span className="block">{t('evidenceFilterKind')}</span>
              <Select
                aria-label={t('evidenceFilterKind')}
                value={kindFilter}
                onChange={(event) => setKindFilter(event.target.value)}
              >
                <option value="">{t('evidenceFilterAll')}</option>
                {kindOptions.map((kind) => (
                  <option key={kind} value={kind}>
                    {kindText(kind)}
                  </option>
                ))}
              </Select>
            </label>
            <label className="space-y-1 text-xs text-muted">
              <span className="block">{t('evidenceFilterChain')}</span>
              <Select
                aria-label={t('evidenceFilterChain')}
                value={chainFilter}
                onChange={(event) => setChainFilter(event.target.value)}
              >
                <option value="">{t('evidenceFilterAll')}</option>
                <option value="evm">{t('chainEvm')}</option>
                <option value="solana">{t('chainSolana')}</option>
                <option value="bitcoin">{t('chainBitcoin')}</option>
              </Select>
            </label>
          </div>

          {internal && error && !loaded ? (
            <ErrorState
              title={t('evidenceLoadError')}
              message={error}
              onRetry={() => setTick((value) => value + 1)}
            />
          ) : internal && loading && !loaded ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-32" />
            </div>
          ) : internal && loading && rows.length === 0 ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-32" />
            </div>
          ) : rows.length === 0 ? (
            <EmptyState
              title={t('evidenceEmpty')}
              description={t('evidenceMaskedNotice')}
            />
          ) : filteredRows.length === 0 ? (
            <EmptyState
              title={t('evidenceEmptyFiltered')}
              description={t('evidenceFilterAll')}
            />
          ) : (
            <>
              {internal && error ? (
                <ErrorState
                  title={t('evidenceLoadError')}
                  message={error}
                  onRetry={() => setTick((value) => value + 1)}
                />
              ) : null}
              <div className="space-y-3">
                {filteredRows.map((row) => {
                  const cls = evidenceClassOf(row);
                  const preview = evidenceDisplayPreview(row);
                  return (
                    <div
                      key={row.id}
                      ref={(node) => {
                        rowRefs.current[row.id] = node;
                      }}
                      tabIndex={-1}
                      data-testid={`evidence-row-${row.id}`}
                      className="rounded-none border border-border bg-surface-2/30 p-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <dl className="grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-4">
                        <div>
                          <dt className="text-muted">{t('evidenceId')}</dt>
                          <dd className="break-all font-mono text-text">{row.id}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('evidenceClass')}</dt>
                          <dd className="text-text">{classText(cls)}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('evidenceKind')}</dt>
                          <dd className="text-text">{kindText(row.kind)}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('evidenceFormat')}</dt>
                          <dd className="break-all text-text">
                            {row.format ? formatText(row.format) : 'N/A'}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('evidenceChain')}</dt>
                          <dd className="text-text">{row.chain ? chainText(row.chain) : 'N/A'}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('evidenceSource')}</dt>
                          <dd className="break-all text-text">{row.source || 'N/A'}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('evidenceCustody')}</dt>
                          <dd>
                            {row.custody ? (
                              <Badge tone={statusTone(row.custody)}>
                                {statusText(row.custody)}
                              </Badge>
                            ) : (
                              'N/A'
                            )}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('evidenceExempt')}</dt>
                          <dd className="text-text">
                            {row.exempt ? t('yesLabel') : t('noLabel')}
                          </dd>
                        </div>
                        <div className="sm:col-span-2">
                          <dt className="text-muted">{t('evidenceMaskedPreview')}</dt>
                          <dd
                            className="break-all font-mono text-text"
                            data-testid={`evidence-masked-preview-${row.id}`}
                          >
                            {preview}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('evidenceRetention')}</dt>
                          <dd className="text-text">
                            {row.retention_until
                              ? formatDateTimeLocal(row.retention_until, locale)
                              : 'N/A'}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('evidenceCapturedAt')}</dt>
                          <dd className="text-text">
                            {row.captured_at
                              ? formatDateTimeLocal(row.captured_at, locale)
                              : 'N/A'}
                          </dd>
                        </div>
                        {row.key_fingerprint ? (
                          <div className="sm:col-span-2">
                            <dt className="text-muted">{t('evidenceKeyFingerprint')}</dt>
                            <dd className="break-all font-mono text-text">
                              {row.key_fingerprint}
                            </dd>
                          </div>
                        ) : null}
                      </dl>
                      {isPromotedLabSeed(row) ? (
                        <div className="mt-2">
                          <Badge tone="info">{t('promotedLabSeed')}</Badge>
                        </div>
                      ) : null}
                      <div className="mt-3">
                        <EvidenceRevealControl
                          row={row}
                          announce={setAnnouncement}
                          testIdPrefix="evidence"
                        />
                      </div>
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

export type ArtifactEvidencePanelProps = {
  artifactId: string;
  secretClass: string;
  provenance?: string;
  sha256?: string;
  size?: number;
  capturedAt?: string;
  custody?: string;
  engagementId?: string;
  surface?: 'detail' | 'report';
};

// ArtifactEvidencePanel renders the scoped artifact evidence block (metadata +
// value) for artifact-backed proof on findings/reports/vault detail surfaces.
export function ArtifactEvidencePanel({
  artifactId,
  secretClass,
  provenance,
  sha256,
  size,
  capturedAt,
  custody,
  engagementId,
  surface = 'detail',
}: ArtifactEvidencePanelProps) {
  const t = useTranslations('Evidence');
  return (
    <section className="space-y-2 rounded-none border border-border bg-surface p-3" data-testid={`artifact-evidence-panel-${artifactId}`}>
      <h3 className="font-mono text-xs uppercase tracking-wider text-muted">{t('title')}</h3>
      <EvidenceValue
        artifactId={artifactId}
        secretClass={secretClass}
        provenance={provenance}
        sha256={sha256}
        size={size}
        capturedAt={capturedAt}
        custody={custody}
        engagementId={engagementId}
        surface={surface}
      />
    </section>
  );
}
