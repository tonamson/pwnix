// Pure helpers for the live-refetch hook, kept DOM/React-free so Node --test
// can exercise them. The React hook lives in useLiveRefetch.ts.

// debounceSignal coalesces a burst of trigger() calls into a single fn() call
// that fires ms after the last trigger. cancel() clears any pending call.
export function debounceSignal(fn, ms) {
  let timer = null;
  return {
    trigger() {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        fn();
      }, ms);
    },
    cancel() {
      if (timer) clearTimeout(timer);
      timer = null;
    },
  };
}

// livenessLabel turns the last-event timestamp into a human liveness string:
// "—" when never, "vừa xong" when fresh (<2s), else "đứng im Ns".
export function livenessLabel(lastEventAt, now) {
  if (lastEventAt == null) return '—';
  const ageMs = now - lastEventAt;
  if (ageMs < 2000) return 'vừa xong';
  return `đứng im ${Math.floor(ageMs / 1000)}s`;
}
