'use client';

import {useCallback, useEffect, useState, type FormEvent} from 'react';
import {useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Input,
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import {
  getIAPFixtureLedger,
  listIAPFixtures,
  resetIAPFixture,
} from '@/lib/api';
import {humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {statusLabelKey} from '@/lib/v4Platform.mjs';
import type {IAPFixture, IAPFixtureLedgerResponse} from '@/lib/types';

type IAPLedgerPanelProps = {
  engagementId: string;
};

export default function IAPLedgerPanel({engagementId}: IAPLedgerPanelProps) {
  const t = useTranslations('PlatformIAP');
  const tPlatforms = useTranslations('Platforms');
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [fixtures, setFixtures] = useState<IAPFixture[]>([]);
  const [fixturesLoaded, setFixturesLoaded] = useState(false);
  const [fixturesLoading, setFixturesLoading] = useState(true);
  const [fixturesError, setFixturesError] = useState('');
  const [fixturesTick, setFixturesTick] = useState(0);
  const [selectedFixtureId, setSelectedFixtureId] = useState('');
  const [accountInput, setAccountInput] = useState('');
  const [accountFilter, setAccountFilter] = useState('');

  const [ledger, setLedger] = useState<IAPFixtureLedgerResponse | null>(null);
  const [ledgerLoading, setLedgerLoading] = useState(false);
  const [ledgerError, setLedgerError] = useState('');
  const [ledgerTick, setLedgerTick] = useState(0);

  const [approvalId, setApprovalId] = useState('');
  const [resetError, setResetError] = useState('');
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [resetting, setResetting] = useState(false);

  function statusText(value: string): string {
    const key = statusLabelKey(value);
    return key ? tPlatforms(key) : humanizeEnum(value);
  }

  const loadFixtures = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setFixtures([]);
        setFixturesLoaded(false);
        setFixturesLoading(false);
        setFixturesError('');
        return;
      }
      setFixturesLoading(true);
      try {
        const rows = await listIAPFixtures(engagementId, {signal});
        if (signal?.aborted) return;
        const list = Array.isArray(rows) ? rows : [];
        setFixtures(list);
        setFixturesError('');
        setFixturesLoaded(true);
        setSelectedFixtureId((current) => {
          if (current && list.some((item) => item.id === current)) return current;
          return list[0]?.id ?? '';
        });
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setFixturesError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setFixturesLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void loadFixtures(controller.signal);
    return () => controller.abort();
  }, [ready, loadFixtures, fixturesTick]);

  useEffect(() => {
    if (!ready || !token || !selectedFixtureId) {
      setLedger(null);
      setLedgerError('');
      setLedgerLoading(false);
      return;
    }
    const controller = new AbortController();
    setLedgerLoading(true);
    getIAPFixtureLedger(selectedFixtureId, accountFilter || undefined, {
      signal: controller.signal,
    })
      .then((result) => {
        if (controller.signal.aborted) return;
        setLedger(result);
        setLedgerError('');
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setLedgerError(errorMessage(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) setLedgerLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, selectedFixtureId, accountFilter, ledgerTick]);

  function applyFilter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setAccountFilter(accountInput.trim());
    setLedgerTick((value) => value + 1);
  }

  function requestReset() {
    if (!selectedFixtureId) return;
    if (!approvalId.trim()) {
      setResetError(t('approvalRequired'));
      return;
    }
    setResetError('');
    setConfirmOpen(true);
  }

  async function confirmReset() {
    if (!selectedFixtureId || !approvalId.trim()) return;
    setResetting(true);
    setResetError('');
    try {
      await resetIAPFixture(selectedFixtureId, approvalId.trim());
      setConfirmOpen(false);
      setApprovalId('');
      toast({title: t('resetDone'), tone: 'success'});
      setLedgerTick((value) => value + 1);
      setFixturesTick((value) => value + 1);
    } catch (err) {
      setConfirmOpen(false);
      setResetError(errorMessage(err));
      toast({title: t('resetError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setResetting(false);
    }
  }

  if (!ready) {
    return (
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-44" />
      </div>
    );
  }

  return (
    <section className="space-y-4" aria-labelledby="platform-iap-heading">
      <header className="space-y-1">
        <h2 id="platform-iap-heading" className="text-lg font-semibold text-text">
          {t('title')}
        </h2>
        <p className="text-sm text-muted">{t('hint')}</p>
      </header>

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle as="h3">{t('fixturesTitle')}</CardTitle>
            <Button
              variant="secondary"
              size="sm"
              loading={fixturesLoading}
              onClick={() => setFixturesTick((value) => value + 1)}
            >
              {t('refresh')}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {fixturesError && !fixturesLoaded ? (
            <ErrorState
              title={t('loadErrorTitle')}
              message={fixturesError}
              onRetry={() => setFixturesTick((value) => value + 1)}
            />
          ) : !fixturesLoaded && fixturesLoading ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-20" />
            </div>
          ) : fixtures.length === 0 ? (
            <EmptyState title={t('fixturesEmpty')} />
          ) : (
            <>
              {fixturesError ? (
                <ErrorState
                  title={t('loadErrorTitle')}
                  message={fixturesError}
                  onRetry={() => setFixturesTick((value) => value + 1)}
                />
              ) : null}
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="platform-iap-fixture" className="text-xs font-medium text-muted">
                    {t('fixture')}
                  </label>
                  <Select
                    id="platform-iap-fixture"
                    value={selectedFixtureId}
                    onChange={(event) => setSelectedFixtureId(event.target.value)}
                  >
                    {fixtures.map((fixture) => (
                      <option key={fixture.id} value={fixture.id}>
                        {fixture.name} ({fixture.id})
                      </option>
                    ))}
                  </Select>
                </div>
                <form onSubmit={applyFilter} className="flex items-end gap-2">
                  <div className="min-w-0 flex-1 space-y-1">
                    <label htmlFor="platform-iap-account" className="text-xs font-medium text-muted">
                      {t('accountFilter')}
                    </label>
                    <Input
                      id="platform-iap-account"
                      value={accountInput}
                      onChange={(event) => setAccountInput(event.target.value)}
                      placeholder={t('accountFilterPlaceholder')}
                    />
                  </div>
                  <Button type="submit" variant="secondary" size="sm">
                    {t('applyFilter')}
                  </Button>
                </form>
              </div>
              {ledger?.fixture ? (
                <p className="text-xs text-muted">
                  {t('fixtureStatus')}:{' '}
                  <Badge tone={statusTone(ledger.fixture.status)}>
                    {statusText(ledger.fixture.status)}
                  </Badge>
                </p>
              ) : null}
            </>
          )}
        </CardContent>
      </Card>

      {selectedFixtureId ? (
        <>
          {ledgerError && !ledger ? (
            <ErrorState
              title={t('loadErrorTitle')}
              message={ledgerError}
              onRetry={() => setLedgerTick((value) => value + 1)}
            />
          ) : ledgerLoading && !ledger ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-32" />
            </div>
          ) : ledger ? (
            <>
              {ledgerError ? (
                <ErrorState
                  title={t('loadErrorTitle')}
                  message={ledgerError}
                  onRetry={() => setLedgerTick((value) => value + 1)}
                />
              ) : null}

              <Card>
                <CardHeader>
                  <CardTitle as="h3">{t('catalogTitle')}</CardTitle>
                </CardHeader>
                <CardContent>
                  {ledger.catalog.length === 0 ? (
                    <EmptyState title={t('catalogEmpty')} />
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('sku')}</TableHead>
                          <TableHead>{t('skuKind')}</TableHead>
                          <TableHead>{t('priceCents')}</TableHead>
                          <TableHead>{t('currency')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {ledger.catalog.map((sku) => (
                          <TableRow key={sku.id}>
                            <TableCell className="font-mono text-xs">{sku.sku}</TableCell>
                            <TableCell className="text-xs">{sku.kind}</TableCell>
                            <TableCell className="font-mono text-xs">{sku.price_cents}</TableCell>
                            <TableCell className="font-mono text-xs">{sku.currency}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle as="h3">{t('ledgerTitle')}</CardTitle>
                </CardHeader>
                <CardContent>
                  {ledger.ledger.length === 0 ? (
                    <EmptyState title={t('ledgerEmpty')} />
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t('account')}</TableHead>
                          <TableHead>{t('currency')}</TableHead>
                          <TableHead>{t('delta')}</TableHead>
                          <TableHead>{t('balanceAfter')}</TableHead>
                          <TableHead>{t('reason')}</TableHead>
                          <TableHead>{t('createdAt')}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {ledger.ledger.map((entry) => (
                          <TableRow key={entry.id}>
                            <TableCell className="font-mono text-xs">{entry.account_id}</TableCell>
                            <TableCell className="font-mono text-xs">{entry.currency}</TableCell>
                            <TableCell className="font-mono text-xs">{entry.delta}</TableCell>
                            <TableCell className="font-mono text-xs">{entry.balance_after}</TableCell>
                            <TableCell className="max-w-[18rem] break-words text-xs">{entry.reason}</TableCell>
                            <TableCell className="text-xs text-muted">{entry.created_at || '—'}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>

              <div className="grid gap-4 xl:grid-cols-2">
                <Card>
                  <CardHeader>
                    <CardTitle as="h3">{t('ordersTitle')}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    {ledger.orders.length === 0 ? (
                      <EmptyState title={t('ordersEmpty')} />
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t('orderAccount')}</TableHead>
                            <TableHead>{t('orderSku')}</TableHead>
                            <TableHead>{t('quantity')}</TableHead>
                            <TableHead>{t('totalCents')}</TableHead>
                            <TableHead>{t('orderStatus')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {ledger.orders.map((order) => (
                            <TableRow key={order.id}>
                              <TableCell className="font-mono text-xs">{order.account_id}</TableCell>
                              <TableCell className="font-mono text-xs">{order.sku}</TableCell>
                              <TableCell className="font-mono text-xs">{order.quantity}</TableCell>
                              <TableCell className="font-mono text-xs">{order.total_cents}</TableCell>
                              <TableCell>
                                <Badge tone={statusTone(order.status)}>{statusText(order.status)}</Badge>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    )}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle as="h3">{t('receiptsTitle')}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    {ledger.receipts.length === 0 ? (
                      <EmptyState title={t('receiptsEmpty')} />
                    ) : (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>{t('receiptAccount')}</TableHead>
                            <TableHead>{t('receiptSku')}</TableHead>
                            <TableHead>{t('receiptHash')}</TableHead>
                            <TableHead>{t('receiptStatus')}</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {ledger.receipts.map((receipt) => (
                            <TableRow key={receipt.id}>
                              <TableCell className="font-mono text-xs">{receipt.account_id}</TableCell>
                              <TableCell className="font-mono text-xs">{receipt.sku}</TableCell>
                              <TableCell className="max-w-[12rem] break-all font-mono text-xs">
                                {receipt.receipt_hash}
                              </TableCell>
                              <TableCell>
                                <Badge tone={statusTone(receipt.status)}>{statusText(receipt.status)}</Badge>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    )}
                  </CardContent>
                </Card>
              </div>
            </>
          ) : null}

          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('resetTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('resetHint')}</p>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="space-y-1 sm:max-w-sm">
                <label htmlFor="platform-iap-approval" className="text-xs font-medium text-muted">
                  {t('approvalId')}
                </label>
                <Input
                  id="platform-iap-approval"
                  value={approvalId}
                  onChange={(event) => {
                    setApprovalId(event.target.value);
                    if (resetError) setResetError('');
                  }}
                />
              </div>
              {resetError ? (
                <p role="alert" className="text-xs text-danger">
                  {resetError}
                </p>
              ) : null}
              <Button variant="danger" size="sm" onClick={requestReset} disabled={!selectedFixtureId}>
                {t('resetButton')}
              </Button>
            </CardContent>
          </Card>
        </>
      ) : fixturesLoaded ? (
        <p className="text-xs text-muted">{t('selectFixture')}</p>
      ) : null}

      <ConfirmDialog
        open={confirmOpen}
        title={t('resetConfirmTitle')}
        description={t('resetConfirmDescription')}
        confirmLabel={resetting ? t('resetting') : t('resetButton')}
        loading={resetting}
        onConfirm={() => void confirmReset()}
        onCancel={() => setConfirmOpen(false)}
      />
    </section>
  );
}
