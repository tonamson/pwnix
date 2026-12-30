'use client';

import {useCallback, useEffect, useRef, useState} from 'react';
import RunWorkersPanel from '@/components/RunWorkersPanel';
import {useUiMode} from '@/components/use-ui-mode';
import {listRunsByEngagement} from '@/lib/api';
import {useToken} from '@/lib/token';
import type {Run} from '@/lib/types';

type EngagementWorkersCardProps = {
  engagementId: string;
};

function isActiveRun(run: Run): boolean {
  const status = run.status as string;
  return (
    status === 'running' ||
    status === 'queued' ||
    status === 'pausing' ||
    status === 'paused' ||
    status === 'stopping'
  );
}

// EngagementWorkersCard keeps the currently active (or most recent) run's
// worker activity visible directly on the engagement overview page. The inner
// RunWorkersPanel handles its own live polling while the run is active.
export default function EngagementWorkersCard({engagementId}: EngagementWorkersCardProps) {
  const {token, ready} = useToken();
  const [uiMode] = useUiMode();
  const [run, setRun] = useState<Run | null>(null);
  const seqRef = useRef(0);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token || !engagementId) return;
      const seq = seqRef.current + 1;
      seqRef.current = seq;
      try {
        const runs = await listRunsByEngagement(engagementId, {signal});
        if (signal?.aborted || seq !== seqRef.current) return;
        // Only surface the live worker panel while a run is actually active.
        // A finished engagement showed an empty "no worker activity" card that
        // added a wall of dead space to the overview; collapse it instead.
        const active = runs.find(isActiveRun) ?? null;
        setRun(active);
      } catch {
        // Keep the last known run/worker panel; transient refresh errors must
        // not blank the live view.
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready || !token) {
      setRun(null);
      return;
    }
    const controller = new AbortController();
    void load(controller.signal);
    const timer = setInterval(() => {
      void load();
    }, 5000);
    return () => {
      clearInterval(timer);
      controller.abort();
      seqRef.current += 1;
    };
  }, [ready, token, load]);

  if (!run) return null;
  // Simple mode: a compact, one-line-per-worker summary (role + what it's doing
  // now), with raw request/response bodies kept to the full run view behind
  // "View details". Advanced mode shows the full live panel inline.
  const compact = uiMode !== 'advanced';
  return (
    <RunWorkersPanel
      runId={run.id}
      active={isActiveRun(run)}
      compact={compact}
      detailsHref={
        compact ? {pathname: '/runs', query: {engagement_id: engagementId, id: run.id}} : undefined
      }
    />
  );
}
