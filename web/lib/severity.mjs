// Shared severity palette + counting for the visual summaries (Findings tiles,
// report results summary). Built from the design tokens so it tracks
// light/dark, stepping red -> orange -> amber -> tan -> grey via color-mix.

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_COLOR = {
  critical: 'var(--danger)',
  high: 'color-mix(in srgb, var(--danger) 55%, var(--warning))',
  medium: 'var(--warning)',
  low: 'color-mix(in srgb, var(--warning) 35%, var(--muted))',
  info: 'var(--muted)',
};

// Tally findings by lowercased severity. Accepts anything with a `severity`
// string; unknown/blank severities are skipped.
export function severityCounts(findings) {
  const counts = {};
  for (const finding of findings || []) {
    const key = (finding?.severity ?? '').trim().toLowerCase();
    if (key) counts[key] = (counts[key] ?? 0) + 1;
  }
  return counts;
}
