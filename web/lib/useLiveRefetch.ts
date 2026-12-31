'use client';

import {useEffect, useRef, useState} from 'react';

import {subscribeSSE} from '@/lib/sse';
import {debounceSignal, livenessLabel} from '@/lib/useLiveRefetch.mjs';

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

  useEffect(() => {
    if (!path) {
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
  }, [path, debounceMs]);

  return {lastEventAt, connected};
}
