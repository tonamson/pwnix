'use client';

import type {ReactNode} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {Badge, Card, CardContent, Skeleton} from '@/components/ui';
import {capFromError, stepUpFromError} from '@/lib/servicesCloudUi.mjs';
import {statusLabelKey} from '@/lib/researchUi.mjs';
import {humanizeEnum} from '@/lib/format';

export function StepUpNotice({
  error,
  engagementId,
}: {
  error: unknown;
  engagementId?: string;
}) {
  const t = useTranslations('Research');
  const step = stepUpFromError(error);
  if (!step) return null;
  return (
    <Card className="border-warning/40 bg-warning/10" role="alert">
      <CardContent className="space-y-2 p-4 text-xs">
        <p className="text-sm font-semibold text-warning">{t('stepUpTitle')}</p>
        <p className="text-muted">{t('stepUpDescription')}</p>
        <dl className="grid gap-1 sm:grid-cols-2">
          <div>
            <dt className="text-muted">{t('approvalId')}</dt>
            <dd className="break-all font-mono text-text">{step.approvalId}</dd>
          </div>
          <div>
            <dt className="text-muted">{t('approvalHash')}</dt>
            <dd className="break-all font-mono text-text">{step.approvalHash}</dd>
          </div>
          <div>
            <dt className="text-muted">{t('requiredClasses')}</dt>
            <dd className="break-words text-text">
              {step.requiredClasses.length > 0 ? step.requiredClasses.join(', ') : t('none')}
            </dd>
          </div>
          <div>
            <dt className="text-muted">{t('stepUpReason')}</dt>
            <dd className="break-words text-text">{step.reason || t('na')}</dd>
          </div>
        </dl>
        <Link
          href={{
            pathname: '/approvals',
            query: engagementId
              ? {engagement_id: engagementId, id: step.approvalId}
              : {id: step.approvalId},
          }}
          className="inline-flex text-xs font-medium text-primary hover:underline"
        >
          {t('openApprovals')}
        </Link>
      </CardContent>
    </Card>
  );
}

export function CapNotice({error}: {error: unknown}) {
  const t = useTranslations('Research');
  const cap = capFromError(error);
  if (!cap) return null;
  return (
    <div role="alert" className="rounded-card border border-danger/40 bg-danger/10 p-3 text-xs text-danger">
      <p className="font-semibold">{t('capTitle')}</p>
      <p className="mt-1 text-muted">{t('capDescription')}</p>
      {cap.metric ? (
        <p className="mt-1 font-mono">
          {cap.metric}
          {typeof cap.limit === 'number' ? ` (limit ${cap.limit})` : ''}
          {typeof cap.value === 'number' ? ` value ${cap.value}` : ''}
        </p>
      ) : null}
    </div>
  );
}

export function ToolUnavailableNotice({message}: {message?: string}) {
  const t = useTranslations('Research');
  return (
    <div role="status" className="rounded-card border border-warning/40 bg-warning/10 p-3 text-xs text-warning">
      <p className="font-semibold">{t('toolUnavailableTitle')}</p>
      <p className="mt-1 text-muted">{message || t('toolUnavailableDescription')}</p>
    </div>
  );
}

export function JobNotice({jobId, label}: {jobId: string; label: string}) {
  const t = useTranslations('Research');
  if (!jobId) return null;
  return (
    <div role="status" className="rounded-card border border-border bg-surface-2 p-3 text-xs text-text">
      <p className="font-semibold">{label}</p>
      <p className="mt-1 font-mono">
        {t('jobId')}: {jobId}
      </p>
      <p className="mt-1 text-muted">{t('pollingProgress')}</p>
    </div>
  );
}

export function LoadingBlock({label}: {label: string}) {
  return (
    <div className="space-y-3" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-8 w-48" />
      <Skeleton className="h-28" />
    </div>
  );
}

export function StatusBadge({status, label}: {status: string; label?: ReactNode}) {
  const t = useTranslations('Research');
  const key = statusLabelKey(status);
  const normalized = String(status ?? '').toLowerCase();
  const tone =
    normalized === 'verified' || normalized === 'passed' || normalized === 'completed' || normalized === 'build_ok'
      ? 'success'
      : normalized === 'failed' || normalized === 'rejected' || normalized === 'build_failed' || normalized === 'skipped'
        ? 'danger'
        : normalized === 'candidate' || normalized === 'unverified' || normalized === 'queued' || normalized === 'uploaded'
          ? 'warning'
          : 'info';
  const text = label ?? (key ? t(key) : humanizeEnum(status));
  return <Badge tone={tone}>{text}</Badge>;
}

export function ResearchPre({
  children,
  className = '',
  title,
}: {
  children: ReactNode;
  className?: string;
  title?: string;
}) {
  return (
    <div className="overflow-hidden rounded-card border border-border bg-surface-2">
      {title ? (
        <div className="border-b border-border px-3 py-1 font-mono text-[11px] uppercase tracking-wide text-muted">
          {title}
        </div>
      ) : null}
      <pre className={`max-h-96 overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-xs leading-5 text-text ${className}`}>
        {children}
      </pre>
    </div>
  );
}
