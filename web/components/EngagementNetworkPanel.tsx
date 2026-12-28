'use client';

import {useEffect, useMemo, useState} from 'react';
import {useTranslations} from 'next-intl';
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Skeleton,
} from '@/components/ui';
import NetworkDiagram from '@/components/NetworkDiagram';
import {getTopology} from '@/lib/api';
import {humanizeEnum} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {Topology} from '@/lib/types';

type EngagementNetworkPanelProps = {
  engagementId: string;
};

export default function EngagementNetworkPanel({engagementId}: EngagementNetworkPanelProps) {
  const t = useTranslations('Topology');
  const {token, ready} = useToken();
  const [topology, setTopology] = useState<Topology | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [reloadTick, setReloadTick] = useState(0);
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setTopology(null);
      setLoading(false);
      setError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setLoading(true);
    setError('');
    void getTopology(engagementId, {signal})
      .then((data) => {
        if (signal.aborted) return;
        setTopology(data);
      })
      .catch((err) => {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, engagementId, reloadTick]);

  const segments = useMemo(() => topology?.segments ?? [], [topology]);
  const assets = useMemo(() => topology?.assets ?? [], [topology]);
  const servicesByAsset = useMemo(() => topology?.services_by_asset ?? {}, [topology]);
  const edges = useMemo(() => topology?.edges ?? [], [topology]);

  const selectedAsset = selectedAssetId
    ? assets.find((asset) => asset.id === selectedAssetId) ?? null
    : null;
  const selectedServices = selectedAsset ? servicesByAsset[selectedAsset.id] ?? [] : [];
  const segmentName = selectedAsset
    ? segments.find((segment) => segment.id === selectedAsset.segment_id)?.name
    : undefined;

  return (
    <div className="space-y-6">
      <Card data-testid="engagement-network">
        <CardHeader>
          <div>
            <CardTitle>{t('diagramTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('diagramHint')}</p>
          </div>
        </CardHeader>
        <CardContent>
          {loading ? (
            <Skeleton className="h-[60vh] w-full" />
          ) : error ? (
            <ErrorState
              title={t('loadError')}
              message={error}
              onRetry={() => setReloadTick((value) => value + 1)}
              retryLabel={t('retry')}
            />
          ) : assets.length === 0 ? (
            <EmptyState title={t('graphEmpty')} description={t('diagramEmptyHint')} className="py-8" />
          ) : (
            <NetworkDiagram
              segments={segments}
              assets={assets}
              servicesByAsset={servicesByAsset}
              edges={edges}
              selectedAssetId={selectedAssetId}
              onSelectAsset={(assetId) =>
                setSelectedAssetId((current) => (current === assetId ? null : assetId))
              }
              ariaLabel={t('diagramAriaLabel')}
            />
          )}
        </CardContent>
      </Card>

      {selectedAsset ? (
        <Card data-testid="engagement-network-inspector">
          <CardHeader>
            <CardTitle as="h3">
              {t('inspectorTitle')}: {selectedAsset.name}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4 text-sm">
            <dl className="grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <dt className="text-muted">{t('kind')}</dt>
                <dd className="text-text">{humanizeEnum(selectedAsset.kind)}</dd>
              </div>
              <div>
                <dt className="text-muted">{t('ip')}</dt>
                <dd className="break-all font-mono text-text">{selectedAsset.ip || t('none')}</dd>
              </div>
              <div>
                <dt className="text-muted">{t('hostname')}</dt>
                <dd className="break-all font-mono text-text">{selectedAsset.hostname || t('none')}</dd>
              </div>
              <div>
                <dt className="text-muted">{t('os')}</dt>
                <dd className="break-all text-text">{selectedAsset.os || t('none')}</dd>
              </div>
              <div>
                <dt className="text-muted">{t('segment')}</dt>
                <dd className="break-all text-text">{segmentName || t('noSegment')}</dd>
              </div>
              <div>
                <dt className="text-muted">{t('source')}</dt>
                <dd className="break-all text-text">{selectedAsset.source || t('none')}</dd>
              </div>
            </dl>

            <div>
              <div className="mb-1.5 text-xs font-medium uppercase tracking-wide text-muted">
                {t('servicesTitle')}
              </div>
              {selectedServices.length === 0 ? (
                <p className="text-xs text-muted">{t('servicesEmpty')}</p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {selectedServices.map((service) => (
                    <Badge key={service.id} tone="neutral">
                      <span className="font-mono">
                        {service.port}/{service.protocol || 'tcp'}
                      </span>
                      {service.tech ? <span className="ml-1 text-muted">{service.tech}</span> : null}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
