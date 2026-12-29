'use client';

import {SEVERITY_COLOR, SEVERITY_ORDER, severityCounts} from '@/lib/severity.mjs';

// The shared palette comes from a .mjs module, so re-type it for indexing here.
const COLOR = SEVERITY_COLOR as Record<string, string>;
const ORDER = SEVERITY_ORDER as string[];

type ResultFinding = {severity?: string};

type Props = {
  sections: {
    verified: ResultFinding[];
    unverified: ResultFinding[];
    rejected: ResultFinding[];
  };
  // Display strings are passed in so this component carries no i18n of its own.
  labels: {
    found: string;
    unverified: string;
    clean: string;
    impact: string;
    generatedAt: string;
    severityHeading: string;
  };
  impactValue: string;
  impactTone: 'present' | 'not_performed' | 'unknown';
  severityLabel: (sev: string) => string;
};

// Visual "results at a glance" for a report: outcome tiles (found / unverified /
// tested-clean), the severity breakdown of the confirmed findings, and an
// impact indicator. Replaces the old row of text badges.
export default function ReportResultsSummary({
  sections,
  labels,
  impactValue,
  impactTone,
  severityLabel,
}: Props) {
  const counts = severityCounts(sections.verified) as Record<string, number>;
  const total = sections.verified.length;

  const outcomes = [
    {key: 'found', label: labels.found, value: sections.verified.length, color: 'var(--danger)'},
    {key: 'unverified', label: labels.unverified, value: sections.unverified.length, color: 'var(--warning)'},
    {key: 'clean', label: labels.clean, value: sections.rejected.length, color: 'var(--muted)'},
  ];

  const impactColor =
    impactTone === 'present'
      ? 'var(--danger)'
      : impactTone === 'not_performed'
        ? 'var(--warning)'
        : 'var(--muted)';

  return (
    <section className="space-y-3" data-testid="report-results-summary">
      <div className="grid grid-cols-3 gap-2">
        {outcomes.map((o) => (
          <div
            key={o.key}
            className="flex flex-col gap-1 rounded-none border border-border bg-surface-2/40 px-3 py-2.5"
          >
            <span className="flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="h-2.5 w-2.5 shrink-0"
                style={{backgroundColor: o.color}}
              />
              <span className="text-2xl font-semibold leading-none tabular-nums text-text">{o.value}</span>
            </span>
            <span className="text-[11px] font-medium uppercase tracking-wide text-muted">{o.label}</span>
          </div>
        ))}
      </div>

      {total > 0 ? (
        <div className="space-y-2" data-testid="report-severity-breakdown">
          <div className="text-xs font-medium uppercase tracking-wide text-muted">
            {labels.severityHeading}
          </div>
          <div
            className="flex h-2 w-full overflow-hidden rounded-none border border-border"
            role="img"
            aria-label={labels.severityHeading}
          >
            {ORDER.map((sev) => {
              const c = counts[sev] ?? 0;
              if (!c) return null;
              return (
                <span
                  key={sev}
                  style={{width: `${(c / total) * 100}%`, backgroundColor: COLOR[sev]}}
                  title={`${severityLabel(sev)}: ${c}`}
                />
              );
            })}
          </div>
          <div className="grid grid-cols-5 gap-2">
            {ORDER.map((sev) => {
              const c = counts[sev] ?? 0;
              return (
                <div
                  key={sev}
                  className={`flex flex-col items-start gap-1 rounded-none border border-border bg-surface-2/40 px-2 py-1.5 ${
                    c === 0 ? 'opacity-45' : ''
                  }`}
                >
                  <span className="flex items-center gap-1.5">
                    <span
                      aria-hidden="true"
                      className="h-2 w-2 shrink-0"
                      style={{backgroundColor: COLOR[sev]}}
                    />
                    <span className="text-base font-semibold leading-none tabular-nums text-text">{c}</span>
                  </span>
                  <span className="text-[10px] font-medium uppercase tracking-wide text-muted">
                    {severityLabel(sev)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-2">
        <span
          data-testid="report-impact-indicator"
          className="inline-flex items-center gap-1.5 rounded-none border px-2.5 py-1 text-xs font-medium"
          style={{borderColor: impactColor, color: impactColor}}
        >
          <span aria-hidden="true" className="h-2 w-2" style={{backgroundColor: impactColor}} />
          {labels.impact}: {impactValue}
        </span>
        <span className="text-xs text-muted">{labels.generatedAt}</span>
      </div>
    </section>
  );
}
