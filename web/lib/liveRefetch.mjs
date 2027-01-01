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

// shouldPollMessages gates the chat's fallback message poll: the stream is down,
// or a reply is pending that the stream may never announce.
export function shouldPollMessages(disconnected, awaitingReply) {
  return disconnected || awaitingReply;
}

// livenessLabel turns the last-event timestamp into a localized liveness string:
// "—" when never, fresh (<2s), else idle for N seconds. t is the campaign
// namespace translator.
export function livenessLabel(lastEventAt, now, t) {
  if (lastEventAt == null) return '—';
  const ageMs = now - lastEventAt;
  if (ageMs < 2000) return t('livenessFresh');
  return t('livenessIdle', {seconds: Math.floor(ageMs / 1000)});
}
