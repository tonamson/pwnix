'use client';

import {useCallback, useEffect, useRef, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Badge, Button} from '@/components/ui';
import {getArtifact, getArtifactContent, postArtifactAccess} from '@/lib/api';
import {
  accessEventPayload,
  accessSurfaceForEvidence,
  displayPolicy,
  hashPrefix,
  maskEvidence,
  type EvidenceSurface,
  type SecretClass,
} from '@/lib/evidence.mjs';
import type {Artifact} from '@/lib/types';

export type EvidenceValueProps = {
  artifactId: string;
  secretClass: SecretClass | string;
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
  secretClass,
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
  const policy = displayPolicy(secretClass, surface);
  const [valueText, setValueText] = useState<string | null>(value ?? null);
  const [concealed, setConcealed] = useState(policy.maskedByDefault);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState('');
  const [meta, setMeta] = useState<Partial<Artifact>>({});
  const valueRef = useRef<HTMLPreElement>(null);
  const didAutoReveal = useRef(false);

  const effectiveProvenance = meta.provenance || provenance || '';
  const effectiveSHA = meta.sha256 || sha256 || '';
  const effectiveSize = typeof meta.size === 'number' ? meta.size : size;
  const effectiveCaptured = meta.created_at || capturedAt || '';
  const effectiveEngagement = meta.engagement_id ?? engagementId ?? '';
  const effectiveEncoding = encoding || 'utf8';

  const loadMetadata = useCallback(async () => {
    if (!artifactId || policy.renderable === false) return;
    if (effectiveSHA && effectiveProvenance && effectiveSize !== undefined) return;
    try {
      const artifact = await getArtifact(artifactId);
      setMeta(artifact);
    } catch {
      // Metadata failure never blocks the scoped evidence value itself.
    }
  }, [artifactId, effectiveProvenance, effectiveSHA, effectiveSize, policy.renderable]);

  useEffect(() => {
    if (policy.renderable === false) return;
    void loadMetadata();
  }, [loadMetadata, policy.renderable]);

  const fetchValue = useCallback(
    async (purpose: 'reveal' | 'download'): Promise<string | null> => {
      if (!artifactId || !policy.reveal && purpose === 'reveal') return null;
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
    [announce, artifactId, onReveal, policy.reveal, t],
  );

  // Detail/report default is exposed: load once on mount when no value was
  // supplied. List remains masked until an explicit Reveal click.
  useEffect(() => {
    if (didAutoReveal.current) return;
    if (value !== undefined || policy.maskedByDefault || !policy.renderable) return;
    didAutoReveal.current = true;
    void fetchValue('reveal');
  }, [fetchValue, policy.maskedByDefault, policy.renderable, value]);

  async function reveal() {
    if (!policy.reveal || busy) return;
    await fetchValue('reveal');
  }

  async function copy() {
    if (!policy.copy || busy) return;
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
    if (!policy.download || busy) return;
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
    announce?.(t('hiddenAnnouncement'));
  }

  if (!policy.renderable) {
    return (
      <div className="space-y-1 text-xs" data-testid={`evidence-restricted-${artifactId}`}>
        <Badge tone="danger">{t(policy.badgeKey)}</Badge>
        <p className="text-muted">{t('restrictedOperator')}</p>
      </div>
    );
  }

  const masked = policy.maskedByDefault ? (concealed || valueText === null) : concealed || valueText === null;
  const badgeTone = secretClass === 'lab_seed' ? 'warning' : 'info';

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
          <span className="text-[11px] text-muted">{t('size')}: {effectiveSize}</span>
        ) : null}
        <span className="text-[11px] text-muted">{t('encoding')}: {effectiveEncoding}</span>
      </div>

      {effectiveProvenance ? (
        <p className="break-words text-[11px] text-muted">
          {t('provenance')}: <code className="font-mono">{effectiveProvenance}</code>
        </p>
      ) : null}
      {effectiveCaptured ? (
        <p className="text-[11px] text-muted">{t('capturedAt')}: {effectiveCaptured}</p>
      ) : null}
      {!effectiveEngagement && secretClass === 'target_evidence' ? (
        <p className="text-[11px] text-warning" data-testid={`evidence-unclassified-${artifactId}`}>{t('unclassified')}</p>
      ) : null}

      {secretClass === 'lab_seed' ? (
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
          <pre
            ref={valueRef}
            tabIndex={0}
            aria-label={t('valueLabel')}
            data-testid={`evidence-plaintext-${artifactId}`}
            className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded-none border border-danger/40 bg-bg p-3 font-mono text-xs text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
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
