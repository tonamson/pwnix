'use client';

import {useCallback, useEffect, useId, useState} from 'react';
import {useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ConfirmDialog,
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
  Textarea,
  useToast,
} from '@/components/ui';
import {
  createScopeRule,
  deleteScopeRule,
  getPolicy,
  listScopeRules,
  updatePolicy,
} from '@/lib/api';
import {humanizeEnum} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import type {Policy, ScopeRule} from '@/lib/types';
import {useToken} from '@/lib/token';

const SCOPE_RULE_TYPES = ['domain', 'wildcard', 'url', 'ip', 'cidr', 'port', 'exclude'];

type RuleForm = {
  type: string;
  value: string;
  ports: string;
  note: string;
};

type RuleErrors = Partial<Record<'type' | 'value' | 'ports', string>>;

type PolicyForm = {
  approval_mode: string;
  passive_sources_enabled: string;
  allowed_packs_tools: string;
  max_rate_per_min: string;
  auto_web_research: boolean;
  cve_watch_enabled: boolean;
  default_budget_tokens: string;
};

type PolicyErrors = Partial<Record<'max_rate_per_min' | 'default_budget_tokens', string>>;

function policyToForm(policy: Policy): PolicyForm {
  return {
    approval_mode: policy.approval_mode || 'risk_based',
    passive_sources_enabled: (policy.passive_sources_enabled ?? []).join(', '),
    allowed_packs_tools: (policy.allowed_packs_tools ?? []).join(', '),
    max_rate_per_min: String(policy.max_rate_per_min ?? 0),
    auto_web_research: Boolean(policy.auto_web_research),
    cve_watch_enabled: Boolean(policy.cve_watch_enabled),
    default_budget_tokens: String(policy.default_budget_tokens ?? 0),
  };
}

function splitList(value: string): string[] {
  return value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

function parseCount(value: string): number | null {
  const trimmed = value.trim();
  if (trimmed === '') return 0;
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) return null;
  return parsed;
}

function validatePorts(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === '') return true;
  const tokens = trimmed.split(',').map((token) => token.trim());
  for (const token of tokens) {
    if (token === '') return false;
    const range = token.split('-');
    if (range.length > 2 || !range.every((part) => /^\d+$/.test(part))) return false;
    const numbers = range.map((part) => Number(part));
    if (numbers.some((port) => !Number.isInteger(port) || port < 1 || port > 65535)) return false;
    if (numbers.length === 2 && numbers[0] > numbers[1]) return false;
  }
  return true;
}

type ScopePolicyPanelProps = {
  engagementId: string;
};

export default function ScopePolicyPanel({engagementId}: ScopePolicyPanelProps) {
  const t = useTranslations('Engagements');
  const {toast} = useToast();
  const {token, ready} = useToken();
  const baseId = useId();

  const [rules, setRules] = useState<ScopeRule[]>([]);
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  const [ruleForm, setRuleForm] = useState<RuleForm>({type: 'domain', value: '', ports: '', note: ''});
  const [ruleErrors, setRuleErrors] = useState<RuleErrors>({});
  const [addingRule, setAddingRule] = useState(false);
  const [confirmingRule, setConfirmingRule] = useState<ScopeRule | null>(null);
  const [deletingRule, setDeletingRule] = useState(false);

  const [policyForm, setPolicyForm] = useState<PolicyForm>({
    approval_mode: 'risk_based',
    passive_sources_enabled: '',
    allowed_packs_tools: '',
    max_rate_per_min: '0',
    auto_web_research: false,
    cve_watch_enabled: false,
    default_budget_tokens: '0',
  });
  const [policyErrors, setPolicyErrors] = useState<PolicyErrors>({});
  const [savingPolicy, setSavingPolicy] = useState(false);

  const scopeTypeLabels: Record<string, string> = {
    domain: t('scopeTypeDomain'),
    wildcard: t('scopeTypeWildcard'),
    url: t('scopeTypeUrl'),
    ip: t('scopeTypeIp'),
    cidr: t('scopeTypeCidr'),
    port: t('scopeTypePort'),
    exclude: t('scopeTypeExclude'),
  };
  const scopeTypeText = (type: string) => scopeTypeLabels[type] ?? humanizeEnum(type);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setRules([]);
        setPolicy(null);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const [ruleList, policyData] = await Promise.all([
          listScopeRules(engagementId, {signal}),
          getPolicy(engagementId, {signal}),
        ]);
        if (signal?.aborted) return;
        setRules(ruleList);
        setPolicy(policyData);
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [ready, load, retryTick]);

  useEffect(() => {
    if (policy) setPolicyForm(policyToForm(policy));
  }, [policy]);

  async function addRule(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextErrors: RuleErrors = {};
    if (!SCOPE_RULE_TYPES.includes(ruleForm.type)) nextErrors.type = t('scopeTypeInvalid');
    const value = ruleForm.value.trim();
    if (value === '') nextErrors.value = t('scopeValueRequired');
    if (!validatePorts(ruleForm.ports)) nextErrors.ports = t('scopePortsInvalid');
    setRuleErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;

    setAddingRule(true);
    try {
      const created = await createScopeRule(engagementId, {
        type: ruleForm.type,
        value,
        ports: ruleForm.ports.trim(),
        note: ruleForm.note.trim(),
      });
      setRules((current) => [...current, created]);
      setRuleForm({type: ruleForm.type, value: '', ports: '', note: ''});
      setRuleErrors({});
      toast({title: t('scopeCreated'), tone: 'success'});
    } catch (err) {
      toast({title: t('scopeAddError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setAddingRule(false);
    }
  }

  async function confirmDeleteRule() {
    if (!confirmingRule) return;
    setDeletingRule(true);
    try {
      const ruleId = confirmingRule.id;
      await deleteScopeRule(engagementId, ruleId);
      setRules((current) => current.filter((rule) => rule.id !== ruleId));
      toast({title: t('scopeDeleted'), tone: 'success'});
      setConfirmingRule(null);
    } catch (err) {
      toast({title: t('scopeDeleteError'), description: errorMessage(err), tone: 'danger'});
      setConfirmingRule(null);
    } finally {
      setDeletingRule(false);
    }
  }

  async function savePolicy(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextErrors: PolicyErrors = {};
    const maxRate = parseCount(policyForm.max_rate_per_min);
    const budget = parseCount(policyForm.default_budget_tokens);
    if (maxRate === null) nextErrors.max_rate_per_min = t('numberInvalid');
    if (budget === null) nextErrors.default_budget_tokens = t('numberInvalid');
    setPolicyErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0 || maxRate === null || budget === null) return;

    setSavingPolicy(true);
    try {
      const saved = await updatePolicy(engagementId, {
        approval_mode: policyForm.approval_mode,
        passive_sources_enabled: splitList(policyForm.passive_sources_enabled),
        allowed_packs_tools: splitList(policyForm.allowed_packs_tools),
        max_rate_per_min: maxRate,
        auto_web_research: policyForm.auto_web_research,
        cve_watch_enabled: policyForm.cve_watch_enabled,
        default_budget_tokens: budget,
      });
      setPolicy(saved);
      setPolicyErrors({});
      toast({title: t('policySaved'), tone: 'success'});
    } catch (err) {
      toast({title: t('policySaveError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setSavingPolicy(false);
    }
  }

  if (!ready || (loading && rules.length === 0 && !policy)) {
    return (
      <div className="space-y-4" aria-busy="true">
        <p role="status" className="sr-only">
          {t('scopeLoading')}
        </p>
        <Skeleton className="h-48" />
        <Skeleton className="h-64" />
      </div>
    );
  }

  if (error && !policy) {
    return (
      <ErrorState
        title={t('scopeLoadError')}
        message={error}
        onRetry={() => setRetryTick((value) => value + 1)}
        retryLabel={t('retry')}
      />
    );
  }

  return (
    <div className="space-y-6">
      {error ? (
        <ErrorState
          title={t('scopeLoadError')}
          message={error}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t('scopeTitle')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {rules.length === 0 ? (
            <p className="text-sm text-muted">{t('scopeEmpty')}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('scopeType')}</TableHead>
                  <TableHead>{t('scopeValue')}</TableHead>
                  <TableHead>{t('scopePorts')}</TableHead>
                  <TableHead>{t('scopeNote')}</TableHead>
                  <TableHead>
                    <span className="sr-only">{t('actions')}</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rules.map((rule) => (
                  <TableRow key={rule.id}>
                    <TableCell>
                      <Badge tone="neutral">{scopeTypeText(rule.type)}</Badge>
                    </TableCell>
                    <TableCell className="break-all font-medium">{rule.value}</TableCell>
                    <TableCell className="break-all text-muted">{rule.ports || '—'}</TableCell>
                    <TableCell className="max-w-xs break-words text-muted">{rule.note || '—'}</TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-danger hover:bg-danger/10"
                        onClick={() => setConfirmingRule(rule)}
                      >
                        {t('scopeDelete')}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}

          <form onSubmit={addRule} noValidate className="space-y-3 rounded-card border border-border bg-surface-2/40 p-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-1">
                <label htmlFor={`${baseId}-rule-type`} className="text-xs font-medium text-muted">
                  {t('scopeType')}
                </label>
                <Select
                  id={`${baseId}-rule-type`}
                  value={ruleForm.type}
                  onChange={(event) => setRuleForm({...ruleForm, type: event.target.value})}
                  aria-invalid={ruleErrors.type ? true : undefined}
                  aria-describedby={ruleErrors.type ? `${baseId}-rule-type-error` : undefined}
                >
                  {SCOPE_RULE_TYPES.map((type) => (
                    <option key={type} value={type}>
                      {scopeTypeText(type)}
                    </option>
                  ))}
                </Select>
                {ruleErrors.type ? (
                  <p id={`${baseId}-rule-type-error`} className="text-xs text-danger">
                    {ruleErrors.type}
                  </p>
                ) : null}
              </div>
              <div className="space-y-1">
                <label htmlFor={`${baseId}-rule-value`} className="text-xs font-medium text-muted">
                  {t('scopeValue')}
                </label>
                <Input
                  id={`${baseId}-rule-value`}
                  value={ruleForm.value}
                  onChange={(event) => setRuleForm({...ruleForm, value: event.target.value})}
                  aria-invalid={ruleErrors.value ? true : undefined}
                  aria-describedby={ruleErrors.value ? `${baseId}-rule-value-error` : undefined}
                />
                {ruleErrors.value ? (
                  <p id={`${baseId}-rule-value-error`} className="text-xs text-danger">
                    {ruleErrors.value}
                  </p>
                ) : null}
              </div>
              <div className="space-y-1">
                <label htmlFor={`${baseId}-rule-ports`} className="text-xs font-medium text-muted">
                  {t('scopePorts')}
                </label>
                <Input
                  id={`${baseId}-rule-ports`}
                  value={ruleForm.ports}
                  onChange={(event) => setRuleForm({...ruleForm, ports: event.target.value})}
                  aria-invalid={ruleErrors.ports ? true : undefined}
                  aria-describedby={ruleErrors.ports ? `${baseId}-rule-ports-error` : undefined}
                />
                {ruleErrors.ports ? (
                  <p id={`${baseId}-rule-ports-error`} className="text-xs text-danger">
                    {ruleErrors.ports}
                  </p>
                ) : null}
              </div>
              <div className="space-y-1">
                <label htmlFor={`${baseId}-rule-note`} className="text-xs font-medium text-muted">
                  {t('scopeNote')}
                </label>
                <Input
                  id={`${baseId}-rule-note`}
                  value={ruleForm.note}
                  onChange={(event) => setRuleForm({...ruleForm, note: event.target.value})}
                />
              </div>
            </div>
            <div>
              <Button type="submit" loading={addingRule}>
                {t('scopeAdd')}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('policyTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('policyIntro')}</p>
        </CardHeader>
        <CardContent>
          <form onSubmit={savePolicy} noValidate className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor={`${baseId}-approval-mode`} className="text-xs font-medium text-muted">
                {t('approvalMode')}
              </label>
              <Select
                id={`${baseId}-approval-mode`}
                value={policyForm.approval_mode}
                onChange={(event) =>
                  setPolicyForm({...policyForm, approval_mode: event.target.value})
                }
              >
                <option value="risk_based">{t('approvalModeRiskBased')}</option>
                <option value="strict">{t('approvalModeStrict')}</option>
              </Select>
            </div>

            <div className="space-y-1">
              <label htmlFor={`${baseId}-passive-sources`} className="text-xs font-medium text-muted">
                {t('passiveSources')}
              </label>
              <Input
                id={`${baseId}-passive-sources`}
                value={policyForm.passive_sources_enabled}
                onChange={(event) =>
                  setPolicyForm({...policyForm, passive_sources_enabled: event.target.value})
                }
              />
            </div>

            <div className="space-y-1 sm:col-span-2">
              <label htmlFor={`${baseId}-allowed-tools`} className="text-xs font-medium text-muted">
                {t('allowedTools')}
              </label>
              <Textarea
                id={`${baseId}-allowed-tools`}
                className="min-h-16"
                rows={2}
                value={policyForm.allowed_packs_tools}
                onChange={(event) =>
                  setPolicyForm({...policyForm, allowed_packs_tools: event.target.value})
                }
              />
            </div>

            <div className="space-y-1">
              <label htmlFor={`${baseId}-max-rate`} className="text-xs font-medium text-muted">
                {t('maxRatePerMin')}
              </label>
              <Input
                id={`${baseId}-max-rate`}
                type="number"
                min={0}
                step={1}
                value={policyForm.max_rate_per_min}
                onChange={(event) =>
                  setPolicyForm({...policyForm, max_rate_per_min: event.target.value})
                }
                aria-invalid={policyErrors.max_rate_per_min ? true : undefined}
                aria-describedby={policyErrors.max_rate_per_min ? `${baseId}-max-rate-error` : undefined}
              />
              {policyErrors.max_rate_per_min ? (
                <p id={`${baseId}-max-rate-error`} className="text-xs text-danger">
                  {policyErrors.max_rate_per_min}
                </p>
              ) : null}
            </div>

            <div className="space-y-1">
              <label htmlFor={`${baseId}-budget`} className="text-xs font-medium text-muted">
                {t('defaultBudgetTokens')}
              </label>
              <Input
                id={`${baseId}-budget`}
                type="number"
                min={0}
                step={1}
                value={policyForm.default_budget_tokens}
                onChange={(event) =>
                  setPolicyForm({...policyForm, default_budget_tokens: event.target.value})
                }
                aria-invalid={policyErrors.default_budget_tokens ? true : undefined}
                aria-describedby={
                  policyErrors.default_budget_tokens ? `${baseId}-budget-error` : undefined
                }
              />
              {policyErrors.default_budget_tokens ? (
                <p id={`${baseId}-budget-error`} className="text-xs text-danger">
                  {policyErrors.default_budget_tokens}
                </p>
              ) : null}
            </div>

            <div className="flex flex-col gap-2 sm:col-span-2">
              <label className="flex items-center gap-2 text-sm text-text">
                <input
                  type="checkbox"
                  className="h-4 w-4 rounded border border-border accent-[var(--primary)]"
                  checked={policyForm.auto_web_research}
                  onChange={(event) =>
                    setPolicyForm({...policyForm, auto_web_research: event.target.checked})
                  }
                />
                {t('autoWebResearch')}
              </label>
              <label className="flex items-center gap-2 text-sm text-text">
                <input
                  type="checkbox"
                  className="h-4 w-4 rounded border border-border accent-[var(--primary)]"
                  checked={policyForm.cve_watch_enabled}
                  onChange={(event) =>
                    setPolicyForm({...policyForm, cve_watch_enabled: event.target.checked})
                  }
                />
                {t('cveWatchEnabled')}
              </label>
            </div>

            <div className="sm:col-span-2">
              <Button type="submit" loading={savingPolicy}>
                {t('savePolicy')}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <ConfirmDialog
        open={confirmingRule !== null}
        title={t('scopeDeleteConfirmTitle')}
        description={
          confirmingRule
            ? t('scopeDeleteConfirmDescription', {
                type: scopeTypeText(confirmingRule.type),
                value: confirmingRule.value,
              })
            : undefined
        }
        confirmLabel={t('scopeDeleteConfirmLabel')}
        cancelLabel={t('cancel')}
        loading={deletingRule}
        onConfirm={() => {
          void confirmDeleteRule();
        }}
        onCancel={() => setConfirmingRule(null)}
      />
    </div>
  );
}
