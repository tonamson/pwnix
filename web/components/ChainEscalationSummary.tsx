'use client';

import {SEVERITY_COLOR} from '@/lib/severity.mjs';

// Shared palette lives in a .mjs module, so re-type it for string indexing.
const COLOR = SEVERITY_COLOR as Record<string, string>;

export type ChainStats = {
  totalChains: number;
  verifiedChains: number;
  maxSteps: number;
  findingsInChains: number;
  topSeverity: string;
};

type Props = {
  stats: ChainStats;
  // Display strings passed in so the component carries no i18n of its own.
  labels: {
    chains: string;
    verified: string;
    maxSteps: string;
    findingsChained: string;
    topSeverity: string;
  };
  severityLabel: (sev: string) => string;
};

function Tile({value, label, accent}: {value: number; label: string; accent?: string}) {
  return (
    <div className="rounded-none border border-border bg-surface-2 px-3 py-2.5">
      <div
        className="text-2xl font-semibold leading-none tabular-nums"
        style={accent ? {color: accent} : undefined}
      >
        {value}
      </div>
      <div className="mt-1 text-xs text-muted">{label}</div>
    </div>
  );
}

// Visual "how far findings escalated" banner for the results view: a few count
// tiles plus the highest severity any chain reached. Minimal text by design.
export default function ChainEscalationSummary({stats, labels, severityLabel}: Props) {
  const sev = (stats.topSeverity || '').toLowerCase();
  const sevColor = COLOR[sev];
  return (
    <div className="space-y-3" data-testid="chain-escalation-summary">
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <Tile value={stats.totalChains} label={labels.chains} />
        <Tile value={stats.verifiedChains} label={labels.verified} accent="var(--success)" />
        <Tile value={stats.maxSteps} label={labels.maxSteps} />
        <Tile value={stats.findingsInChains} label={labels.findingsChained} />
      </div>
      {sev && sevColor ? (
        <div className="flex items-center gap-2 text-xs text-muted">
          <span>{labels.topSeverity}</span>
          <span
            className="inline-flex items-center rounded-none px-2.5 py-0.5 text-xs font-medium text-white"
            style={{backgroundColor: sevColor}}
            data-testid="chain-escalation-top-severity"
          >
            {severityLabel(sev)}
          </span>
        </div>
      ) : null}
    </div>
  );
}
