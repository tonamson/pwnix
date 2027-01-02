'use client';

import {useEffect, useRef, useState} from 'react';

import {subscribeSSE} from '@/lib/sse';
import {debounceSignal, livenessLabel} from '@/lib/liveRefetch.mjs';
import {useToken} from '@/lib/token';

export {livenessLabel};

export type LiveRefetchState = {
  lastEventAt: number | null;
  connected: boolean;
};

// useLiveRefetch opens the campaign SSE stream as a pure signal (approach B):
// every event bumps lastEventAt (liveness) and schedules one debounced
// onSignal() to refetch REST snapshots. It never reads SSE payloads into UI
// state. Passing path=null leaves the stream closed.
export function useLiveRefetch(
  path: string | null,
  onSignal: () => void,
  opts: {debounceMs?: number} = {},
): LiveRefetchState {
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);
  const [connected, setConnected] = useState(false);
  const onSignalRef = useRef(onSignal);
  onSignalRef.current = onSignal;

  const debounceMs = opts.debounceMs ?? 600;

  // The SSE stream is a fetch with an Authorization header, so it must not be
  // opened before the operator token is bootstrapped: on a cold load of a
  // project URL the request went out empty, the server answered 401 and the
  // stream never reconnected (401 is not a retryable status) — live progress
  // stayed dead until a manual refresh. Wait for the token instead.
  const {token, ready} = useToken();

  useEffect(() => {
    if (!path || !ready || !token) {
      setConnected(false);
      return;
    }
    const deb = debounceSignal(() => onSignalRef.current(), debounceMs);
    const sub = subscribeSSE(path, {
      onOpen: () => setConnected(true),
      onError: () => setConnected(false),
      onEvent: () => {
        setLastEventAt(Date.now());
        deb.trigger();
      },
    });
    return () => {
      deb.cancel();
      sub.close();
    };
  }, [path, debounceMs, ready, token]);

  return {lastEventAt, connected};
}
