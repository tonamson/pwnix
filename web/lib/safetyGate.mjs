// Pure safety-gate helpers. React-free for node --test.

const STOPPABLE = new Set(['queued', 'running', 'pausing', 'paused', 'stopping']);

// canRunActions gates every operator action (start / retest / rescan / stop):
// only an active engagement may act.
export function canRunActions(engagement) {
  return engagement != null && engagement.status === 'active';
}

// isLab reports whether this engagement runs against a lab (Tor-exempt,
// auto-approve eligible) vs a real/production target.
export function isLab(engagement) {
  return engagement != null && engagement.environment === 'lab';
}

export function isStoppable(status) {
  return STOPPABLE.has(status);
}

// activeRun returns the newest still-running run (the one a Stop button acts
// on), or null when nothing is running. Runs arrive oldest-first.
export function activeRun(runs) {
  if (!Array.isArray(runs)) return null;
  for (let i = runs.length - 1; i >= 0; i -= 1) {
    if (isStoppable(runs[i].status)) return runs[i];
  }
  return null;
}
