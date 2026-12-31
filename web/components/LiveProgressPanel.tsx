'use client';

import {useEffect, useState} from 'react';

import {listRunWorkers} from '@/lib/api';
import {workerLines} from '@/lib/liveProgress.mjs';
import {livenessLabel, type LiveRefetchState} from '@/lib/useLiveRefetch';
import type {RunWorker} from '@/lib/types';
import CoveragePanel from '@/components/CoveragePanel';
import {Badge, Card, CardContent, CardHeader, CardTitle} from '@/components/ui';

type LiveProgressPanelProps = {
  engagementId: string;
  runId?: string;
  live: LiveRefetchState;
  tick: number;
};

// LiveProgressPanel shows coarse progress + liveness for the campaign's current
// run: one line per worker (role + current tool + status + objective), the
// coverage counts, and a liveness badge. It refetches worker snapshots whenever
// `tick` bumps (driven by the live SSE signal) — it never reads SSE payloads or
// any LLM transcript.
export default function LiveProgressPanel({engagementId, runId, live, tick}: LiveProgressPanelProps) {
  const [workers, setWorkers] = useState<RunWorker[]>([]);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (!runId) {
      setWorkers([]);
      return;
    }
    let cancelled = false;
    listRunWorkers(runId)
      .then((res) => {
        if (!cancelled) setWorkers(res.workers ?? []);
      })
      .catch(() => {
        if (!cancelled) setWorkers([]);
      });
    return () => {
      cancelled = true;
    };
  }, [runId, tick]);

  // Tick a local clock so the liveness label ages even without new events.
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  const lines = workerLines(workers);

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-2">
        <CardTitle>Tiến độ</CardTitle>
        <Badge tone={live.connected ? 'success' : 'neutral'}>
          {live.connected ? 'live' : 'ngắt'} · {livenessLabel(live.lastEventAt, now)}
        </Badge>
      </CardHeader>
      <CardContent className="space-y-3">
        {lines.length === 0 ? (
          <p className="text-sm text-muted-foreground">Chưa có worker nào chạy.</p>
        ) : (
          <ul className="space-y-1 text-sm">
            {lines.map((l, i) => (
              <li key={i} className="flex flex-wrap items-center gap-x-2">
                <span className="font-medium">{l.role}:</span>
                <span>{l.label}</span>
                <span className="text-muted-foreground">· {l.status}</span>
                {l.context ? <span className="text-muted-foreground">@ {l.context}</span> : null}
              </li>
            ))}
          </ul>
        )}
        <CoveragePanel engagementId={engagementId} />
      </CardContent>
    </Card>
  );
}
