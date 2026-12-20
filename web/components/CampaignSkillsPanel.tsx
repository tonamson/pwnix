'use client';

import {useCallback, useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {listAgentSkills} from '@/lib/api';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {CampaignSkill} from '@/lib/types';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Skeleton,
} from '@/components/ui';

export default function CampaignSkillsPanel() {
  const t = useTranslations('campaign');
  const {token, ready} = useToken();
  const [skills, setSkills] = useState<CampaignSkill[]>([]);
  const [promptVersion, setPromptVersion] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);
  const [open, setOpen] = useState<Record<string, boolean>>({});

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setSkills([]);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const response = await listAgentSkills({signal});
        if (signal?.aborted) return;
        setSkills(Array.isArray(response?.data) ? response.data : []);
        setPromptVersion(response?.prompt_schema_version ?? '');
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [ready, load, tick]);

  return (
    <Card>
      <CardHeader>
        <CardTitle as="h3">{t('skillsTitle')}</CardTitle>
        <p className="text-xs text-muted">{t('skillsHint')}</p>
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted">
          <Badge tone="info">{t('skillsReadOnly')}</Badge>
          {promptVersion ? (
            <span className="font-mono">
              {t('skillsPromptVersion')}: {promptVersion}
            </span>
          ) : null}
        </div>
      </CardHeader>
      <CardContent className="space-y-2">
        {error && skills.length === 0 ? (
          <ErrorState title={t('skillsLoadError')} message={error} onRetry={() => setTick((value) => value + 1)} />
        ) : loading && skills.length === 0 ? (
          <div aria-busy="true" className="space-y-2">
            <p role="status" className="sr-only">
              {t('skillsLoading')}
            </p>
            <Skeleton className="h-24" />
          </div>
        ) : skills.length === 0 ? (
          <EmptyState title={t('skillsEmpty')} description={t('skillsHint')} />
        ) : (
          <ul className="space-y-2">
            {skills.map((skill) => {
              const key = skill.name || skill.role;
              const expanded = Boolean(open[key]);
              return (
                <li key={key} className="rounded-card border border-border bg-surface-2/30 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-text">{skill.role || skill.name}</span>
                        <Badge tone="neutral">{t('skillsReadOnly')}</Badge>
                        <span className="font-mono text-[11px] text-muted">
                          {t('skillsVersion')}: {skill.version}
                        </span>
                      </div>
                      <div className="break-all font-mono text-[11px] text-muted">
                        {t('skillsHash')}: {skill.hash}
                      </div>
                    </div>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => setOpen((current) => ({...current, [key]: !expanded}))}
                    >
                      {expanded ? t('skillsHideContent') : t('skillsShowContent')}
                    </Button>
                  </div>
                  {expanded ? (
                    <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface-2 p-2 font-mono text-[11px] text-text">
                      {skill.content}
                    </pre>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}
