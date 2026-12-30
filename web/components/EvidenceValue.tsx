'use client';

import {useCallback, useEffect, useRef, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Badge, Button, Skeleton} from '@/components/ui';
import {getArtifact, getArtifactContent, postArtifactAccess} from '@/lib/api';
import {formatDateTimeLocal, formatNumber} from '@/lib/format';
import {
  accessEventPayload,
  accessSurfaceForEvidence,
  displayPolicy,
  hashPrefix,
  isLabSeed,
  isTargetEvidence,
  maskEvidence,
  type EvidenceSurface,
  type SecretClass,
} from '@/lib/evidence.mjs';
import type {Artifact} from '@/lib/types';

export type EvidenceValueProps = {
  artifactId: string;
  /** Legacy hint kept for callers; the artifact API's secret_class is authoritative. */
  secretClass?: SecretClass | string;
  value?: string;
  encoding?: string;
  provenance?: string;
  sha256?: string;
  size?: number;
  capturedAt?: string;
  custody?: string;
  surface: EvidenceSurface;
  engagementId?: string;
  onReveal?: () => void;
  announce?: (message: string) => void;
};

const SURFACE_DATA_TESTID = {
  list: 'evidence-list',
  detail: 'evidence-detail',
  report: 'evidence-report',
} as const;

export default function EvidenceValue({
  artifactId,
  value,
  encoding,
  provenance,
  sha256,
  size,
  capturedAt,
  custody,
  surface,
  engagementId,
  onReveal,
  announce,
}: EvidenceValueProps) {
  const t = useTranslations('Evidence');
  const tCommon = useTranslations('Common');
  const locale = useLocale();
  const [valueText, setValueText] = useState<string | null>(value ?? null);
  const [concealed, setConcealed] = useState(true);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState('');
  const [meta, setMeta] = useState<Partial<Artifact> | null>(null);
  const [metaResolved, setMetaResolved] = useState(false);
  const [rawExpanded, setRawExpanded] = useState(false);
  const valueRef = useRef<HTMLPreElement>(null);
  const didAutoReveal = useRef(false);

  // The artifact record is the only trusted source for secret_class. Never
  // reveal or auto-reveal until that classification has resolved; a failed or
  // incomplete lookup falls through to displayPolicy('') = operator-restricted.
  const resolvedClass = metaResolved
    ? String(meta && meta.secret_class ? meta.secret_class : '').trim().toLowerCase()
    : '';
  const policy = displayPolicy(resolvedClass, surface);

  const effectiveProvenance = meta?.provenance || provenance || '';
  const effectiveSHA = meta?.sha256 || sha256 || '';
  const effectiveSize = typeof meta?.size === 'number' ? meta.size : size;
  const effectiveCaptured = meta?.created_at || capturedAt || '';
  const effectiveEngagement = meta?.engagement_id ?? engagementId ?? '';
  const effectiveEncoding = encoding || 'utf8';

  useEffect(() => {
    let active = true;
    didAutoReveal.current = false;
    setMeta(null);
    setMetaResolved(false);
    setConcealed(true);
    setCopied(false);
    setError('');
    setRawExpanded(false);
    if (!artifactId) {
      setMetaResolved(true);
      return;
    }
    getArtifact(artifactId)
      .then((artifact) => {
        if (!active) return;
        setMeta(artifact && typeof artifact === 'object' ? artifact : {});
      })
      .catch(() => {
        // Classification failure fails closed to restricted rendering.
        if (active) setMeta({});
      })
      .finally(() => {
        if (active) setMetaResolved(true);
      });
    return () => {
      active = false;
    };
  }, [artifactId]);

  const fetchValue = useCallback(
    async (purpose: 'reveal' | 'download'): Promise<string | null> => {
      if (!artifactId || !metaResolved) return null;
      if (!policy.renderable) return null;
      if (purpose === 'reveal' && !policy.reveal) return null;
      if (purpose === 'download' && !policy.download) return null;
      setBusy(true);
      setError('');
      try {
        const text = await getArtifactContent(artifactId, {purpose});
        if (purpose === 'reveal') {
          setValueText(text);
          setConcealed(false);
          setCopied(false);
          onReveal?.();
          announce?.(t('revealedAnnouncement'));
          window.setTimeout(() => valueRef.current?.focus(), 0);
        }
        return text;
      } catch {
        setError(purpose === 'reveal' ? t('loadError') : t('downloadError'));
        return null;
      } finally {
        setBusy(false);
      }
    },
    [announce, artifactId, metaResolved, onReveal, policy.download, policy.renderable, policy.reveal, t],
  );

  // Detail/report default is exposed: load once after the artifact class has
  // resolved and only for renderable target evidence. Lists stay masked until
  // an explicit Reveal click; operator and lab-seed classes never auto-fetch.
  useEffect(() => {
    if (didAutoReveal.current || !metaResolved) return;
    if (value !== undefined || policy.maskedByDefault || !policy.renderable) return;
    didAutoReveal.current = true;
    void fetchValue('reveal');
  }, [fetchValue, metaResolved, policy.maskedByDefault, policy.renderable, value]);

  async function reveal() {
    if (!metaResolved || !policy.reveal || busy) return;
    // An explicit reveal means the operator asked to see the full value.
    setRawExpanded(true);
    await fetchValue('reveal');
  }

  async function copy() {
    if (!metaResolved || !policy.copy || busy) return;
    if (valueText === null) return;
    setBusy(true);
    setError('');
    try {
      // Audit server-side BEFORE the clipboard write; an audit failure leaves
      // the clipboard untouched.
      await postArtifactAccess(artifactId, accessEventPayload(artifactId, 'copy', accessSurfaceForEvidence(surface)));
      await navigator.clipboard.writeText(valueText);
      setCopied(true);
    } catch {
      setError(t('copyError'));
    } finally {
      setBusy(false);
    }
  }

  async function download() {
    if (!metaResolved || !policy.download || busy) return;
    setBusy(true);
    setError('');
    try {
      const text = await getArtifactContent(artifactId, {purpose: 'download'});
      const blob = new Blob([text], {type: 'text/plain;charset=utf-8'});
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `artifact-${artifactId.replace(/[^A-Za-z0-9._-]/g, '_')}.txt`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch {
      setError(t('downloadError'));
    } finally {
      setBusy(false);
    }
  }

  function conceal() {
    setValueText(null);
    setConcealed(true);
    setCopied(false);
    setRawExpanded(false);
    announce?.(t('hiddenAnnouncement'));
  }

  if (!metaResolved) {
    return (
      <div
        className="space-y-1 text-xs"
        data-testid={`evidence-resolving-${artifactId}`}
        aria-busy="true"
      >
        <p role="status" className="sr-only">
          {tCommon('loading')}
        </p>
        <Skeleton className="h-6 w-40" />
      </div>
    );
  }

  if (!policy.renderable) {
    return (
      <div
        className="space-y-1 text-xs"
        data-testid={`evidence-restricted-${artifactId}`}
        data-secret-class={resolvedClass || 'unknown'}
      >
        <Badge tone="danger">{t(policy.badgeKey)}</Badge>
        <p className="text-muted">{t('restrictedOperator')}</p>
      </div>
    );
  }

  const masked = policy.maskedByDefault ? (concealed || valueText === null) : concealed || valueText === null;
  const badgeTone = isLabSeed(resolvedClass) ? 'warning' : 'info';

  return (
    <div className="space-y-2 text-xs" data-testid={`evidence-value-${artifactId}`} data-surface={SURFACE_DATA_TESTID[surface]}>
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={badgeTone} data-testid={`evidence-badge-${artifactId}`}>
          {t(policy.badgeKey)}
        </Badge>
        {effectiveSHA ? (
          <code className="font-mono text-[11px] text-muted" title={effectiveSHA}>
            {t('hash')}: {hashPrefix(effectiveSHA)}
          </code>
        ) : null}
        {typeof effectiveSize === 'number' ? (
          <span className="text-[11px] text-muted">{t('size')}: {formatNumber(effectiveSize, locale)}</span>
        ) : null}
        <span className="text-[11px] text-muted">{t('encoding')}: {effectiveEncoding}</span>
      </div>

      {effectiveProvenance ? (
        <p className="break-words text-[11px] text-muted">
          {t('provenance')}: <code className="font-mono">{effectiveProvenance}</code>
        </p>
      ) : null}
      {effectiveCaptured ? (
        <p className="text-[11px] text-muted">
          {t('capturedAt')}: {formatDateTimeLocal(effectiveCaptured, locale)}
        </p>
      ) : null}
      {!effectiveEngagement && isTargetEvidence(resolvedClass) ? (
        <p className="text-[11px] text-warning" data-testid={`evidence-unclassified-${artifactId}`}>{t('unclassified')}</p>
      ) : null}

      {isLabSeed(resolvedClass) ? (
        <div className="space-y-1" data-testid={`evidence-lab-seed-${artifactId}`}>
          <code className="block rounded-none border border-border bg-surface-2 px-2 py-1 font-mono" data-testid={`evidence-masked-${artifactId}`}>
            {maskEvidence('')}
          </code>
          <p className="text-warning">{t('labSeedMasked')}</p>
          <p className="text-muted">{t('labSeedExplanation')}</p>
        </div>
      ) : masked ? (
        <div className="space-y-2">
          <code className="block rounded-none border border-border bg-surface-2 px-2 py-1 font-mono" data-testid={`evidence-masked-${artifactId}`}>
            {maskEvidence(valueText ?? '')}
          </code>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            loading={busy}
            disabled={!policy.reveal || busy}
            onClick={() => void reveal()}
            data-testid={`evidence-reveal-${artifactId}`}
          >
            {busy ? t('revealing') : t('reveal')}
          </Button>
        </div>
      ) : (
        <div className="space-y-2" role="region" aria-label={t('valueLabel')}>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] font-medium text-text">{t('rawResponseLabel')}</span>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={() => setRawExpanded((open) => !open)}
              data-testid={`evidence-expand-${artifactId}`}
              aria-expanded={rawExpanded}
            >
              {rawExpanded ? t('collapseRaw') : t('expandRaw')}
            </Button>
          </div>
          <p className="text-[11px] text-muted">{t('rawResponseHint')}</p>
          {rawExpanded ? (
            <>
              <pre
                ref={valueRef}
                tabIndex={0}
                aria-label={t('valueLabel')}
                data-testid={`evidence-plaintext-${artifactId}`}
                className="max-h-[36rem] overflow-auto whitespace-pre-wrap break-all rounded-none border border-danger/40 bg-bg p-3 font-mono text-xs text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {valueText}
              </pre>
              <div className="flex flex-wrap items-center gap-2">
                {policy.copy ? (
                  <Button type="button" size="sm" variant="secondary" disabled={busy} onClick={() => void copy()} data-testid={`evidence-copy-${artifactId}`}>
                    {copied ? t('copied') : t('copy')}
                  </Button>
                ) : null}
                {policy.download ? (
                  <Button type="button" size="sm" variant="secondary" disabled={busy} onClick={() => void download()} data-testid={`evidence-download-${artifactId}`}>
                    {t('download')}
                  </Button>
                ) : null}
                <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={conceal} data-testid={`evidence-conceal-${artifactId}`}>
                  {t('conceal')}
                </Button>
              </div>
              {policy.copy ? <p className="text-[11px] text-muted">{t('copyAuditNote')}</p> : null}
            </>
          ) : null}
        </div>
      )}

      {custody ? (
        <p className="text-[11px] text-muted">{t('custody')}: {custody}</p>
      ) : (
        <p className="text-[11px] text-muted">{t('noCustody')}</p>
      )}
      {error ? (
        <p role="alert" className="break-words text-xs text-danger" data-testid={`evidence-error-${artifactId}`}>{error}</p>
      ) : null}
    </div>
  );
}
