'use client';

import {useEffect, useRef, useState, type FormEvent, type ReactNode} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ConfirmDialog,
  ErrorState,
  Skeleton,
  Textarea,
  useToast,
} from '@/components/ui';
import {
  ApiError,
  compileDistill,
  getDistillDoc,
  promoteDistillDoc,
} from '@/lib/api';
import {
  formatDateTimeLocal,
  formatNumber,
  humanizeEnum,
  statusTone,
  type Tone,
} from '@/lib/format';
import {
  distillPromoteNoteError,
  distillPromoteNoteLength,
  normalizeDistillPromoteNote,
} from '@/lib/distillerPromote.mjs';
import {errorMessage} from '@/lib/run';
import {isSafeUrl} from '@/lib/safeMarkdown.mjs';
import {useToken} from '@/lib/token';
import type {
  AttackIdea,
  DistillDoc,
  DistillDocResponse,
  DistillDocStatus,
  DistillProbe,
  DistillProvenance,
  DistillReference,
  VerificationSummary,
} from '@/lib/types';
import distill from './distillHarness.module.css';

const STATUS_LABEL_KEYS: Record<string, string> = {
  pending: 'distiller.statusPending',
  running: 'distiller.statusRunning',
  ready: 'distiller.statusReady',
  needs_review: 'distiller.statusNeedsReview',
  failed: 'distiller.statusFailed',
  stale: 'distiller.statusStale',
};

const TRUST_LABEL_KEYS: Record<string, string> = {
  untrusted: 'distiller.trustUntrusted',
  derived: 'distiller.trustDerived',
  verified: 'distiller.trustVerified',
};

const RISK_LABEL_KEYS: Record<string, string> = {
  low: 'distiller.riskLow',
  medium: 'distiller.riskMedium',
  high: 'distiller.riskHigh',
};

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function parsedArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (typeof value !== 'string' || value.trim() === '') return [];
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function splitText(value: string): string[] {
  return value
    .split(/\r?\n|,\s*/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function stringList(value: unknown): string[] {
  const source = Array.isArray(value)
    ? value
    : typeof value === 'string'
      ? splitText(value)
      : parsedArray(value);
  return source.filter(
    (item): item is string => typeof item === 'string' && item.trim() !== '',
  );
}

function fieldList(record: Record<string, unknown>, key: string): string[] {
  const direct = stringList(record[key]);
  if (direct.length > 0) return direct;
  const json = stringList(record[`${key}_json`]);
  if (json.length > 0) return json;
  const text = stringList(record[`${key}_text`]);
  if (text.length > 0) return text;
  return stringList(record[`${key}_csv`]);
}

function referenceList(value: unknown): DistillReference[] {
  const source = Array.isArray(value) ? value : parsedArray(value);
  return source.filter(
    (item): item is DistillReference =>
      item !== null && typeof item === 'object' && !Array.isArray(item),
  );
}

function probeList(value: unknown): DistillProbe[] {
  const source = Array.isArray(value) ? value : parsedArray(value);
  return source.filter(
    (item): item is DistillProbe =>
      item !== null && typeof item === 'object' && !Array.isArray(item),
  );
}

function readProvenance(
  response: DistillDocResponse,
  doc: DistillDoc,
): DistillProvenance {
  const candidate = response.provenance ?? doc.provenance ?? doc.provenance_json;
  if (candidate !== null && typeof candidate === 'object' && !Array.isArray(candidate)) {
    return candidate as DistillProvenance;
  }
  if (typeof candidate === 'string' && candidate.trim() !== '') {
    try {
      return asRecord(JSON.parse(candidate)) as DistillProvenance;
    } catch {
      return {};
    }
  }
  return {};
}

function provenanceString(
  provenance: DistillProvenance,
  key: string,
  fallback?: string,
): string {
  const value = provenance[key];
  if (typeof value === 'string' && value.trim() !== '') return value;
  return fallback && fallback.trim() !== '' ? fallback : '';
}

function statusLabel(
  status: DistillDocStatus | string | undefined,
  t: (key: string) => string,
): string {
  const key = STATUS_LABEL_KEYS[status ?? ''];
  if (key) return t(key);
  return status ? humanizeEnum(status) : t('distiller.none');
}

function trustLabel(
  trust: string | undefined,
  t: (key: string) => string,
): string {
  const key = TRUST_LABEL_KEYS[trust ?? ''];
  if (key) return t(key);
  return trust ? humanizeEnum(trust) : t('distiller.none');
}

function trustTone(trust: string | undefined): Tone {
  if (trust === 'verified') return 'success';
  if (trust === 'derived') return 'warning';
  if (trust === 'untrusted') return 'danger';
  return 'neutral';
}

function trustBadgeLabel(
  trust: string | undefined,
  verifiedBy: string | undefined,
  t: (key: string) => string,
): string {
  if (trust === 'verified') {
    const by = (verifiedBy || 'operator').trim();
    if (by === 'ai_verifier') return t('distiller.trustVerifiedAI');
    if (by === 'operator') return t('distiller.trustVerifiedOperator');
  }
  return trustLabel(trust, t);
}

function verifiedByLabel(
  verifiedBy: string | undefined,
  t: (key: string) => string,
): string {
  const by = (verifiedBy || '').trim();
  if (by === 'ai_verifier') return t('distiller.verifiedByAI');
  if (by === 'operator') return t('distiller.verifiedByOperator');
  return by ? humanizeEnum(by) : t('distiller.none');
}

function independenceLabel(
  independence: string | undefined,
  t: (key: string) => string,
): string {
  switch ((independence || '').trim()) {
    case 'distinct_provider':
      return t('distiller.independenceDistinctProvider');
    case 'distinct_model':
      return t('distiller.independenceDistinctModel');
    case 'same_model_separate_call':
      return t('distiller.independenceSameModel');
    default:
      return independence ? humanizeEnum(independence) : t('distiller.none');
  }
}

function shortHash(value: unknown): string {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  if (!trimmed) return '';
  return trimmed.length <= 12 ? trimmed : `${trimmed.slice(0, 12)}...`;
}

function boundedText(value: unknown, max = 240): string {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  if (trimmed.length <= max) return trimmed;
  return `${trimmed.slice(0, max)}...`;
}

function stringField(record: Record<string, unknown>, ...parts: string[]): string {
  const value = record[parts.join('_')];
  return typeof value === 'string' ? value.trim() : '';
}

function riskLabel(
  risk: string | undefined,
  t: (key: string) => string,
): string {
  const key = RISK_LABEL_KEYS[risk ?? ''];
  if (key) return t(key);
  return risk ? humanizeEnum(risk) : t('distiller.none');
}

function isNotFound(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    (err.status === 404 || err.code === 'not_found' || err.code === 'cve_not_found')
  );
}

function SafeExternalLink({href, children}: {href?: string; children: ReactNode}) {
  if (!href) return null;
  if (!isSafeUrl(href)) {
    return <span className={distill.hash}>{children || href}</span>;
  }
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="break-all text-primary underline underline-offset-2 hover:opacity-80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      {children || href}
    </a>
  );
}

function Field({label, value}: {label: string; value?: string}) {
  if (!value) return null;
  return (
    <div className="min-w-0 space-y-1">
      <dt className={distill.microLabel}>{label}</dt>
      <dd className="whitespace-pre-wrap break-words text-sm text-text">{value}</dd>
    </div>
  );
}

function ListBlock({
  label,
  items,
  ordered = false,
}: {
  label: string;
  items: string[];
  ordered?: boolean;
}) {
  if (items.length === 0) return null;
  const List = ordered ? 'ol' : 'ul';
  return (
    <div className="space-y-1">
      <h3 className={distill.microLabel}>{label}</h3>
      <List
        className={`${ordered ? 'list-decimal' : 'list-disc'} space-y-1 pl-5 text-sm text-text`}
      >
        {items.map((item, index) => (
          <li key={`${item}-${index}`} className="break-words whitespace-pre-wrap">
            {item}
          </li>
        ))}
      </List>
    </div>
  );
}

function Chips({label, items}: {label: string; items: string[]}) {
  if (items.length === 0) return null;
  return (
    <div className="space-y-1">
      <span className={distill.microLabel}>{label}</span>
      <ul className={distill.chipList}>
        {items.map((item, index) => (
          <li key={`${item}-${index}`} className={distill.chip}>
            {item}
          </li>
        ))}
      </ul>
    </div>
  );
}

function ReferenceList({
  label,
  references,
}: {
  label: string;
  references: DistillReference[];
}) {
  if (references.length === 0) return null;
  return (
    <div className="space-y-2">
      <h3 className={distill.microLabel}>{label}</h3>
      <ul className="space-y-2">
        {references.map((reference, index) => (
          <li key={`${reference.ref_id || reference.url || 'ref'}-${index}`} className="text-xs">
            <SafeExternalLink href={reference.url}>
              {reference.title || reference.ref_id || reference.url}
            </SafeExternalLink>
            {reference.sha256 ? (
              <span className={`${distill.hash} block`}>{reference.sha256}</span>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function IdeaCard({idea, locale}: {idea: AttackIdea; locale: string}) {
  const t = useTranslations('CveLibrary');
  const record = idea as unknown as Record<string, unknown>;
  const probes = probeList(record.suggested_probes);
  if (probes.length === 0) probes.push(...probeList(record.suggested_probes_json));
  const citations = referenceList(idea.citations);
  if (citations.length === 0) citations.push(...referenceList(record.citations_json));
  const attackIds = fieldList(record, 'attack_technique_ids');
  if (attackIds.length === 0) {
    attackIds.push(...stringList(record.attack_techniques_text));
  }
  const trust = idea.trust || 'derived';
  const ideaTrustLabel =
    trust === 'verified'
      ? trustBadgeLabel(trust, idea.verified_by || 'operator', t)
      : trustLabel(trust, t);

  return (
    <li className={distill.idea}>
      <div className="space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0 space-y-1">
            <h3 className="break-words text-sm font-semibold text-text">{idea.title}</h3>
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone="neutral">{idea.pattern_type}</Badge>
              <Badge tone={trustTone(trust)}>{ideaTrustLabel}</Badge>
              <span className={distill.microLabel}>
                {t('distiller.ideaConfidence')}:{' '}
                {formatNumber(idea.confidence, locale)}
              </span>
            </div>
          </div>
          <a href="#distiller-knowledge-doc" className={distill.docLink}>
            {t('distiller.viewFullDoc')}
          </a>
        </div>

        <Field
          label={t('distiller.hypothesis')}
          value={idea.attack_hypothesis || ''}
        />
        <ListBlock
          label={t('distiller.appliesWhen')}
          items={fieldList(record, 'applies_when')}
        />
        <ListBlock
          label={t('distiller.targetClues')}
          items={fieldList(record, 'target_clues')}
        />
        <ListBlock
          label={t('distiller.sourceSignals')}
          items={fieldList(record, 'source_code_signals')}
        />
        <ListBlock
          label={t('distiller.grepHeuristics')}
          items={fieldList(record, 'grep_heuristics')}
        />

        {probes.length > 0 ? (
          <div className="space-y-2">
            <h3 className={distill.microLabel}>{t('distiller.probes')}</h3>
            <ul className={distill.probeList}>
              {probes.map((probe, index) => (
                <li key={`${probe.tool || 'probe'}-${index}`} className={distill.probe}>
                  <dl className={distill.probeGrid}>
                    <div className={distill.probeCell}>
                      <dt className={distill.microLabel}>{t('distiller.probeTool')}</dt>
                      <dd className="break-words text-text">{probe.tool || t('distiller.none')}</dd>
                    </div>
                    <div className={distill.probeCell}>
                      <dt className={distill.microLabel}>{t('distiller.probeIntent')}</dt>
                      <dd className="break-words text-text">{probe.intent || t('distiller.none')}</dd>
                    </div>
                    <div className={distill.probeCell}>
                      <dt className={distill.microLabel}>{t('distiller.probeSignal')}</dt>
                      <dd className="break-words text-text">
                        {probe.expected_signal || t('distiller.none')}
                      </dd>
                    </div>
                    <div className={distill.probeCell}>
                      <dt className={distill.microLabel}>{t('distiller.probeRisk')}</dt>
                      <dd className="break-words text-text">
                        {probe.risk ? riskLabel(probe.risk, t) : t('distiller.none')}
                      </dd>
                    </div>
                  </dl>
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        <Chips label={t('distiller.tools')} items={fieldList(record, 'tools')} />
        <Chips label={t('distiller.cwe')} items={fieldList(record, 'cwe')} />
        <Chips label={t('distiller.capec')} items={fieldList(record, 'capec')} />
        <Chips label={t('distiller.attackIds')} items={attackIds} />
        <ReferenceList label={t('distiller.citations')} references={citations} />
      </div>
    </li>
  );
}

export default function DistillerDossier({cveID}: {cveID: string}) {
  const t = useTranslations('CveLibrary');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [data, setData] = useState<DistillDocResponse | null>(null);
  const [absent, setAbsent] = useState(false);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [compiling, setCompiling] = useState(false);
  const [queuedRun, setQueuedRun] = useState('');
  const [promoteNote, setPromoteNote] = useState('');
  const [promoteError, setPromoteError] = useState('');
  const [promoteOpen, setPromoteOpen] = useState(false);
  const [promoting, setPromoting] = useState(false);
  const activeCveIDRef = useRef(cveID);
  const promoteRequestSeqRef = useRef(0);

  useEffect(() => {
    activeCveIDRef.current = cveID;
    promoteRequestSeqRef.current += 1;
    setPromoteNote('');
    setPromoteError('');
    setPromoteOpen(false);
    setPromoting(false);
    return () => {
      promoteRequestSeqRef.current += 1;
    };
  }, [cveID]);

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setLoaded(false);
    setError('');
    setAbsent(false);
    setData(null);

    void (async () => {
      try {
        const result = await getDistillDoc(cveID, {signal: controller.signal});
        if (!active || controller.signal.aborted) return;
        if (result?.doc) {
          setData(result);
          setAbsent(false);
        } else {
          setData(null);
          setAbsent(true);
        }
        setLoaded(true);
      } catch (err) {
        if (!active || controller.signal.aborted) return;
        if (isNotFound(err)) {
          setData(null);
          setAbsent(true);
        } else {
          setError(errorMessage(err));
        }
        setLoaded(true);
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
      controller.abort();
    };
  }, [cveID, ready, token, retryTick]);

  async function handleCompile() {
    setCompiling(true);
    try {
      const result = await compileDistill({
        cve_id: cveID,
        force: Boolean(data?.doc),
      });
      setQueuedRun(result.run_id);
      toast({
        title: t('distiller.compileQueued'),
        description: t('distiller.compileQueuedDescription', {runId: result.run_id}),
        tone: 'info',
      });
      setRetryTick((value) => value + 1);
    } catch (err) {
      toast({
        title: t('distiller.compileError'),
        description: errorMessage(err),
        tone: 'danger',
      });
    } finally {
      setCompiling(false);
    }
  }

  function handlePromoteSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const note = normalizeDistillPromoteNote(promoteNote);
    if (distillPromoteNoteError(note)) {
      setPromoteError(t('distiller.promoteNoteInvalid'));
      return;
    }
    setPromoteError('');
    setPromoteOpen(true);
  }

  async function handlePromoteConfirm() {
    if (promoting) return;
    const note = normalizeDistillPromoteNote(promoteNote);
    if (distillPromoteNoteError(note)) {
      setPromoteOpen(false);
      setPromoteError(t('distiller.promoteNoteInvalid'));
      return;
    }
    const requestCveID = cveID;
    const requestSeq = promoteRequestSeqRef.current + 1;
    promoteRequestSeqRef.current = requestSeq;
    const isCurrentRequest = () =>
      activeCveIDRef.current === requestCveID &&
      promoteRequestSeqRef.current === requestSeq;
    setPromoting(true);
    try {
      await promoteDistillDoc(requestCveID, {trust: 'verified', note});
      if (!isCurrentRequest()) return;
      setPromoteOpen(false);
      setPromoteNote('');
      setPromoteError('');
      setData((previous) => {
        if (!previous?.doc) return previous;
        return {
          ...previous,
          trust: 'verified',
          doc: {...previous.doc, trust: 'verified'},
          ideas: Array.isArray(previous.ideas)
            ? previous.ideas.map((idea) => ({...idea, trust: 'verified'}))
            : previous.ideas,
        };
      });
      toast({
        title: t('distiller.promoteSuccess'),
        description: t('distiller.promoteSuccessDescription'),
        tone: 'success',
      });
      setRetryTick((value) => value + 1);
    } catch (err) {
      if (!isCurrentRequest()) return;
      setPromoteOpen(false);
      setPromoteError(errorMessage(err));
      toast({
        title: t('distiller.promoteError'),
        description: errorMessage(err),
        tone: 'danger',
      });
    } finally {
      if (isCurrentRequest()) setPromoting(false);
    }
  }

  const refresh = () => setRetryTick((value) => value + 1);

  const shell = (children: ReactNode) => (
    <section className={distill.frame} data-testid="distiller-dossier">
      {children}
    </section>
  );

  if (!ready) {
    return shell(
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">
          {t('distiller.loading')}
        </p>
        <Skeleton className="h-20" />
        <Skeleton className="h-40" />
      </div>,
    );
  }

  if (!token) {
    return shell(
      <Card>
        <CardHeader>
          <CardTitle as="h3">{t('distiller.docTitle')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="font-medium text-text">{t('distiller.unavailableTitle')}</p>
          <p className="text-sm text-muted">{t('distiller.unavailableDescription')}</p>
          <div className={distill.emptyActions}>
            <Link href="/settings/cve-research" className={distill.settingsLink}>
              {t('distiller.settingsLink')}
            </Link>
          </div>
        </CardContent>
      </Card>,
    );
  }

  if (loading || !loaded) {
    return shell(
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">
          {t('distiller.loading')}
        </p>
        <Skeleton className="h-24" />
        <Skeleton className="h-48" />
      </div>,
    );
  }

  if (error) {
    return shell(
      <ErrorState
        title={t('distiller.loadErrorTitle')}
        message={error}
        onRetry={refresh}
        retryLabel={t('distiller.retry')}
      />,
    );
  }

  if (absent || !data?.doc) {
    return shell(
      <Card data-testid="distiller-absent">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle as="h3">{t('distiller.docTitle')}</CardTitle>
            <Badge tone="warning">{t('distiller.absentStatus')}</Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="font-medium text-text">{t('distiller.absentTitle')}</p>
          <p className="text-sm text-muted">{t('distiller.absentDescription')}</p>
          {queuedRun ? (
            <p role="status" className={distill.notice}>
              {t('distiller.queuedRun', {runId: queuedRun})}
            </p>
          ) : null}
          <div className={distill.emptyActions}>
            <Button
              size="sm"
              loading={compiling}
              disabled={compiling}
              onClick={() => void handleCompile()}
              data-testid="distiller-compile"
            >
              {compiling ? t('distiller.compiling') : t('distiller.compileKnowledge')}
            </Button>
            <Button variant="secondary" size="sm" onClick={refresh} disabled={loading}>
              {t('distiller.refresh')}
            </Button>
            <Link href="/settings/cve-research" className={distill.settingsLink}>
              {t('distiller.settingsLink')}
            </Link>
          </div>
          <p className={distill.notice}>{t('distiller.staleSettingsHint')}</p>
        </CardContent>
      </Card>,
    );
  }

  const doc = data.doc;
  const record = doc as unknown as Record<string, unknown>;
  const status = doc.status;
  const stale = Boolean(data.stale) || status === 'stale';
  const trust = doc.trust || data.trust || 'derived';
  const ideas = Array.isArray(data.ideas) ? data.ideas : Array.isArray(doc.ideas) ? doc.ideas : [];
  const references = referenceList(doc.references);
  if (references.length === 0) references.push(...referenceList(record.references_json));
  const citations = referenceList(data.citations);
  const provenance = readProvenance(data, doc);
  const contentHash = provenanceString(
    provenance,
    'content_hash',
    doc.content_hash,
  );
  const sourceHash = provenanceString(provenance, 'source_hash', doc.source_hash);
  const model = provenanceString(provenance, 'model', doc.model);
  const promptVersion = provenanceString(
    provenance,
    'prompt_version',
    doc.prompt_version,
  );
  const schemaVersion = provenanceString(
    provenance,
    'schema_version',
    doc.schema_version,
  );
  const provider = provenanceString(
    provenance,
    'provider_name',
    doc.provider_name,
  );
  const generatedAt = provenanceString(
    provenance,
    'generated_at',
    doc.completed_at || doc.updated_at,
  );
  const methodologyItems = fieldList(record, 'exploitation_methodology');
  const methodology =
    methodologyItems.length > 0
      ? methodologyItems
      : doc.methodology_text
        ? splitText(doc.methodology_text)
        : [];

  const notice =
    stale
      ? t('distiller.staleNotice')
      : status === 'needs_review'
        ? t('distiller.needsReviewNotice')
        : status === 'failed'
          ? t('distiller.failedNotice')
          : status === 'pending' || status === 'running'
            ? t('distiller.pendingNotice')
            : '';
  const needsCompile = stale || status === 'needs_review' || status === 'failed';
  const canPromote = status === 'ready' && trust === 'derived';
  const storedVerifiedBy = (doc.verified_by ?? data.verified_by ?? '').trim();
  const verifiedBy = storedVerifiedBy;
  const effectiveVerifiedBy =
    trust === 'verified' ? verifiedBy || 'operator' : verifiedBy;
  const verifiedAtRaw = doc.verified_at ?? data.verified_at ?? '';
  const verifiedAt =
    typeof verifiedAtRaw === 'string' &&
    verifiedAtRaw.trim() !== '' &&
    !verifiedAtRaw.startsWith('0001-01-01')
      ? verifiedAtRaw
      : '';
  const latestVerification: VerificationSummary | null =
    data.latest_verification ?? doc.latest_verification ?? null;
  const latestVerdict = (latestVerification?.verdict || '').trim().toLowerCase();
  const showDerivedAiCheck =
    trust === 'derived' &&
    (latestVerdict === 'rejected' ||
      latestVerdict === 'inconclusive' ||
      latestVerdict === 'error');
  const aiCheckVerdictLabel =
    latestVerdict === 'rejected'
      ? t('distiller.aiCheckRejected')
      : latestVerdict === 'inconclusive'
        ? t('distiller.aiCheckInconclusive')
        : latestVerdict === 'error'
          ? t('distiller.aiCheckError')
          : '';
  const aiCheckReasons = Array.isArray(latestVerification?.reason_codes)
    ? latestVerification.reason_codes
    : [];
  const aiCheckError = boundedText(latestVerification?.error);
  const verificationRecord = latestVerification
    ? (latestVerification as unknown as Record<string, unknown>)
    : {};
  const verifierProfile = stringField(
    verificationRecord,
    'verifier',
    'provider',
    'profile',
    'id',
  );

  return shell(
    <>
      <Card id="distiller-knowledge-doc" data-testid="distiller-knowledge-doc">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle as="h3">{t('distiller.docTitle')}</CardTitle>
            <span className={distill.marker}>{t('distiller.marker')}</span>
          </div>
          <p className="text-sm text-muted">{t('distiller.subtitle')}</p>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className={distill.notice}>{t('distiller.readOnlyNotice')}</p>

          <div className={distill.statusRow}>
            <Badge tone={statusTone(status)}>{statusLabel(status, t)}</Badge>
            <span className="inline-flex items-center gap-1.5">
              <span className={distill.microLabel}>
                {t('distiller.trustLabel')}
              </span>
              <Badge tone={trustTone(trust)}>
                {trustBadgeLabel(trust, effectiveVerifiedBy, t)}
              </Badge>
            </span>
            {showDerivedAiCheck ? (
              <Badge tone={latestVerdict === 'inconclusive' ? 'warning' : 'danger'}>
                {t('distiller.aiCheckLine', {verdict: aiCheckVerdictLabel})}
              </Badge>
            ) : null}
            {data.untrusted !== false ? (
              <Badge tone="warning">{t('distiller.untrustedBadge')}</Badge>
            ) : null}
            <span className={distill.microLabel}>
              {t('distiller.versionLabel')}: {formatNumber(doc.version, locale)}
            </span>
            <span className={distill.microLabel}>
              {t('distiller.confidence')}: {formatNumber(doc.confidence, locale)}
            </span>
          </div>

          {showDerivedAiCheck ? (
            <div className={distill.attention} data-testid="distiller-ai-check">
              <p>{t('distiller.aiCheckOverrideHint')}</p>
              {aiCheckReasons.length > 0 ? (
                <div className="space-y-1">
                  <span className={distill.microLabel}>
                    {t('distiller.aiCheckReasons')}
                  </span>
                  <ul className={distill.chipList}>
                    {aiCheckReasons.slice(0, 12).map((code, index) => (
                      <li key={`${code}-${index}`} className={distill.chip}>
                        {code}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {aiCheckError ? (
                <p className="break-words text-xs text-danger">
                  <span className={distill.microLabel}>
                    {t('distiller.aiCheckErrorLabel')}:
                  </span>{' '}
                  {aiCheckError}
                </p>
              ) : null}
            </div>
          ) : null}

          {queuedRun && (status === 'pending' || status === 'running' || stale) ? (
            <p role="status" className={distill.notice}>
              {t('distiller.queuedRun', {runId: queuedRun})}
            </p>
          ) : null}

          {notice ? (
            <div role="status" className={distill.attention}>
              <p>{notice}</p>
              <div className={distill.emptyActions}>
                {needsCompile ? (
                  <Button
                    size="sm"
                    loading={compiling}
                    disabled={compiling}
                    onClick={() => void handleCompile()}
                    data-testid="distiller-compile"
                  >
                    {compiling
                      ? t('distiller.compiling')
                      : t('distiller.compileKnowledge')}
                  </Button>
                ) : null}
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={refresh}
                  disabled={loading}
                >
                  {t('distiller.refresh')}
                </Button>
                <Link href="/settings/cve-research" className={distill.settingsLink}>
                  {t('distiller.settingsLink')}
                </Link>
              </div>
            </div>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <h3 className="break-words text-base font-semibold text-text">
              {doc.title || t('untitled')}
            </h3>
            {doc.vuln_class ? (
              <span className="flex flex-wrap items-center gap-1.5">
                <span className={distill.microLabel}>{t('distiller.classLabel')}</span>
                <Badge tone="neutral">{doc.vuln_class}</Badge>
              </span>
            ) : null}
          </div>

          <Chips label={t('distiller.cwe')} items={fieldList(record, 'cwe')} />
          <Chips label={t('distiller.capec')} items={fieldList(record, 'capec')} />

          <dl className={distill.sectionGrid}>
            <Field label={t('distiller.rootCause')} value={doc.root_cause} />
            <Field label={t('distiller.component')} value={doc.affected_component} />
            <Field label={t('distiller.primitive')} value={doc.attack_primitive} />
            <Field label={t('distiller.dataFlow')} value={doc.data_flow} />
          </dl>

          <ListBlock
            label={t('distiller.preconditions')}
            items={fieldList(record, 'preconditions')}
          />
          <ListBlock
            label={t('distiller.methodology')}
            items={methodology}
            ordered
          />
          <ListBlock
            label={t('distiller.constraints')}
            items={fieldList(record, 'constraints')}
          />
          <ListBlock
            label={t('distiller.failureModes')}
            items={fieldList(record, 'failure_modes')}
          />

          <dl className={distill.sectionGrid}>
            <Field label={t('distiller.detection')} value={doc.detection} />
            <Field label={t('distiller.remediation')} value={doc.remediation} />
          </dl>

          <ListBlock
            label={t('distiller.futureHypotheses')}
            items={fieldList(record, 'future_target_hypotheses')}
          />
          <ListBlock
            label={t('distiller.gaps')}
            items={fieldList(record, 'unresolved_gaps')}
          />
          <ReferenceList label={t('distiller.references')} references={references} />
          {citations.length > 0 ? (
            <ReferenceList label={t('distiller.citations')} references={citations} />
          ) : null}

          <div className="space-y-2">
            <h3 className={distill.microLabel}>{t('distiller.provenance')}</h3>
            <dl className={distill.provenanceGrid}>
              <div className={distill.provenanceCell}>
                <dt className={distill.microLabel}>{t('distiller.provider')}</dt>
                <dd className="break-words text-text">{provider || t('distiller.none')}</dd>
              </div>
              <div className={distill.provenanceCell}>
                <dt className={distill.microLabel}>{t('distiller.model')}</dt>
                <dd className="break-words text-text">{model || t('distiller.none')}</dd>
              </div>
              <div className={distill.provenanceCell}>
                <dt className={distill.microLabel}>{t('distiller.promptVersion')}</dt>
                <dd className="break-words text-text">
                  {promptVersion || t('distiller.none')}
                </dd>
              </div>
              <div className={distill.provenanceCell}>
                <dt className={distill.microLabel}>{t('distiller.schemaVersion')}</dt>
                <dd className="break-words text-text">
                  {schemaVersion || t('distiller.none')}
                </dd>
              </div>
              <div className={distill.provenanceCell}>
                <dt className={distill.microLabel}>{t('distiller.generatedAt')}</dt>
                <dd className="break-words text-text">
                  {generatedAt
                    ? formatDateTimeLocal(generatedAt, locale)
                    : t('distiller.none')}
                </dd>
              </div>
              <div className={distill.provenanceCell}>
                <dt className={distill.microLabel}>{t('distiller.contentHash')}</dt>
                <dd className={distill.hash}>{contentHash || t('distiller.none')}</dd>
              </div>
              <div className={distill.provenanceCell}>
                <dt className={distill.microLabel}>{t('distiller.sourceHash')}</dt>
                <dd className={distill.hash}>{sourceHash || t('distiller.none')}</dd>
              </div>
            </dl>
          </div>
        </CardContent>
      </Card>

      <Card data-testid="distiller-attack-ideas">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle as="h3">{t('distiller.ideasTitle')}</CardTitle>
            <Badge tone="neutral">{formatNumber(ideas.length, locale)}</Badge>
          </div>
          <p className="text-sm text-muted">{t('distiller.ideasSubtitle')}</p>
        </CardHeader>
        <CardContent>
          {ideas.length === 0 ? (
            <p className="text-sm text-muted">{t('distiller.noIdeas')}</p>
          ) : (
            <ul className={distill.ideaList}>
              {ideas.map((idea) => (
                <IdeaCard key={idea.id} idea={idea} locale={locale} />
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <details className={distill.raw} data-testid="distiller-raw">
        <summary>{t('distiller.advancedRaw')}</summary>
        <div className="space-y-2 p-3 pt-0">
          <p className={distill.notice}>{t('distiller.advancedRawHint')}</p>
          {canPromote ? (
            <div
              className="space-y-3 rounded-card border border-border p-3"
              data-testid="distiller-promote"
            >
              <div className="space-y-1">
                <h3 className="text-sm font-semibold text-text">
                  {t('distiller.promoteTitle')}
                </h3>
                <p className="text-xs text-muted">{t('distiller.promoteHint')}</p>
              </div>
              <form className="space-y-2" noValidate onSubmit={handlePromoteSubmit}>
                <label
                  htmlFor="distiller-promote-note"
                  className={distill.microLabel}
                >
                  {t('distiller.promoteNoteLabel')}
                </label>
                <Textarea
                  id="distiller-promote-note"
                  value={promoteNote}
                  onChange={(event) => {
                    setPromoteNote(event.target.value);
                    setPromoteError('');
                  }}
                  placeholder={t('distiller.promoteNotePlaceholder')}
                  required
                  aria-invalid={promoteError ? true : undefined}
                  aria-describedby={
                    promoteError
                      ? 'distiller-promote-count distiller-promote-error'
                      : 'distiller-promote-count'
                  }
                  disabled={promoting}
                />
                <p id="distiller-promote-count" className="text-xs text-muted">
                  {t('distiller.promoteNoteCount', {
                    count: distillPromoteNoteLength(promoteNote),
                  })}
                </p>
                {promoteError ? (
                  <p
                    id="distiller-promote-error"
                    role="alert"
                    className="text-sm text-danger"
                  >
                    {promoteError}
                  </p>
                ) : null}
                <Button
                  type="submit"
                  size="sm"
                  disabled={promoting}
                  data-testid="distiller-promote-open"
                >
                  {t('distiller.promoteAction')}
                </Button>
              </form>
              <ConfirmDialog
                open={promoteOpen}
                tone="primary"
                title={t('distiller.promoteConfirmTitle')}
                description={t('distiller.promoteConfirmDescription')}
                confirmLabel={t('distiller.promoteConfirmAction')}
                loading={promoting}
                onConfirm={() => void handlePromoteConfirm()}
                onCancel={() => setPromoteOpen(false)}
              />
            </div>
          ) : null}
          <pre className={distill.rawPre}>
            <code>{JSON.stringify(data, null, 2)}</code>
          </pre>
        </div>
      </details>

      <details className={distill.raw} data-testid="distiller-verification">
        <summary>{t('distiller.verificationProvenance')}</summary>
        <div className="space-y-3 p-3 pt-0">
          <p className={distill.notice}>
            {t('distiller.verificationProvenanceHint')}
          </p>
          <dl className={distill.provenanceGrid}>
            <div className={distill.provenanceCell}>
              <dt className={distill.microLabel}>{t('distiller.verifiedBy')}</dt>
              <dd className="break-words text-text">
                {trust === 'verified' || effectiveVerifiedBy
                  ? verifiedByLabel(effectiveVerifiedBy, t)
                  : t('distiller.none')}
              </dd>
            </div>
            <div className={distill.provenanceCell}>
              <dt className={distill.microLabel}>{t('distiller.verifiedAt')}</dt>
              <dd className="break-words text-text">
                {verifiedAt
                  ? formatDateTimeLocal(verifiedAt, locale)
                  : t('distiller.none')}
              </dd>
            </div>
            {latestVerification ? (
              <>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.verificationId')}
                  </dt>
                  <dd className="break-words text-text">
                    {latestVerification.id || t('distiller.none')}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.verificationVerdict')}
                  </dt>
                  <dd className="break-words text-text">
                    {latestVerification.verdict
                      ? humanizeEnum(latestVerification.verdict)
                      : t('distiller.none')}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.verificationGate')}
                  </dt>
                  <dd className="break-words text-text">
                    {latestVerification.gate_passed
                      ? t('distiller.verificationGatePassed')
                      : t('distiller.verificationGateFailed')}{' '}
                    <span className={distill.microLabel}>
                      {latestVerification.promoted
                        ? t('distiller.verificationPromoted')
                        : t('distiller.verificationNotPromoted')}
                    </span>
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.gatePolicyVersion')}
                  </dt>
                  <dd className="break-words text-text">
                    {latestVerification.gate_policy_version || t('distiller.none')}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.verifierProfile')}
                  </dt>
                  <dd className="break-words text-text">
                    {verifierProfile || t('distiller.none')}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.verifierModel')}
                  </dt>
                  <dd className="break-words text-text">
                    {latestVerification.verifier_model || t('distiller.none')}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.verifierPromptVersion')}
                  </dt>
                  <dd className="break-words text-text">
                    {latestVerification.verifier_prompt_version || t('distiller.none')}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.verifierSchemaVersion')}
                  </dt>
                  <dd className="break-words text-text">
                    {latestVerification.verifier_schema_version || t('distiller.none')}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.promptHash')}
                  </dt>
                  <dd className={distill.hash}>
                    {shortHash(
                      latestVerification.prompt_sha256 ||
                        latestVerification.prompt_hash,
                    ) || t('distiller.none')}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.evidenceManifestHash')}
                  </dt>
                  <dd className={distill.hash}>
                    {shortHash(latestVerification.evidence_manifest_hash) ||
                      t('distiller.none')}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.independence')}
                  </dt>
                  <dd className="break-words text-text">
                    {independenceLabel(latestVerification.independence, t)}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.verifierConfidence')}
                  </dt>
                  <dd className={`${distill.data} text-text`}>
                    {formatNumber(
                      latestVerification.verifier_confidence ??
                        latestVerification.confidence,
                      locale,
                    )}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.verifierScore')}
                  </dt>
                  <dd className={`${distill.data} text-text`}>
                    {formatNumber(
                      latestVerification.verifier_score ??
                        latestVerification.score,
                      locale,
                    )}
                  </dd>
                </div>
                <div className={distill.provenanceCell}>
                  <dt className={distill.microLabel}>
                    {t('distiller.claimsTotal')}
                  </dt>
                  <dd className="break-words text-text">
                    {t('distiller.claimsBreakdown', {
                      supported: latestVerification.claims_supported ?? 0,
                      unsupported: latestVerification.claims_unsupported ?? 0,
                      contradicted: latestVerification.claims_contradicted ?? 0,
                      unclear: latestVerification.claims_unclear ?? 0,
                      total: latestVerification.claims_total ?? 0,
                    })}
                  </dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className={distill.microLabel}>
                    {t('distiller.skillHashes')}
                  </dt>
                  <dd>
                    {Array.isArray(latestVerification.skill_hashes) &&
                    latestVerification.skill_hashes.length > 0 ? (
                      <ul className={`${distill.chipList} flex-col`}>
                        {latestVerification.skill_hashes.map((hash, index) => (
                          <li key={`${hash}-${index}`} className={distill.hash}>
                            {shortHash(hash)}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <span className="text-text">{t('distiller.none')}</span>
                    )}
                  </dd>
                </div>
              </>
            ) : (
              <div className="sm:col-span-2">
                <p className={distill.notice}>
                  {t('distiller.verificationNoRecord')}
                </p>
              </div>
            )}
          </dl>

          {latestVerification ? (
            <>
              <div className="space-y-1">
                <h3 className={distill.microLabel}>
                  {t('distiller.reasonCodes')}
                </h3>
                {Array.isArray(latestVerification.reason_codes) &&
                latestVerification.reason_codes.length > 0 ? (
                  <ul className={distill.chipList}>
                    {latestVerification.reason_codes.slice(0, 20).map((code, index) => (
                      <li key={`${code}-${index}`} className={distill.chip}>
                        {code}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-muted">{t('distiller.none')}</p>
                )}
              </div>
              <div className="space-y-1">
                <h3 className={distill.microLabel}>
                  {t('distiller.verificationWarnings')}
                </h3>
                {Array.isArray(latestVerification.warnings) &&
                latestVerification.warnings.length > 0 ? (
                  <ul className="space-y-1 text-xs text-text">
                    {latestVerification.warnings.slice(0, 20).map((warning, index) => (
                      <li key={`${warning.code}-${index}`} className="break-words">
                        <span className={distill.chip}>{warning.code}</span>
                        {warning.source_key ? (
                          <span className="ml-2 text-muted">
                            {t('distiller.warningSource')}: {warning.source_key}
                          </span>
                        ) : null}
                        {warning.detail ? (
                          <span className="block text-muted">
                            {boundedText(warning.detail)}
                          </span>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                ) : Array.isArray(latestVerification.warning_codes) &&
                  latestVerification.warning_codes.length > 0 ? (
                  <ul className={distill.chipList}>
                    {latestVerification.warning_codes.slice(0, 20).map((code, index) => (
                      <li key={`${code}-${index}`} className={distill.chip}>
                        {code}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-muted">
                    {t('distiller.verificationNoWarnings')}
                  </p>
                )}
              </div>
              {latestVerification.error ? (
                <p className="break-words text-xs text-danger">
                  <span className={distill.microLabel}>
                    {t('distiller.aiCheckErrorLabel')}:
                  </span>{' '}
                  {boundedText(latestVerification.error)}
                </p>
              ) : null}
              {latestVerification.promotion_error ? (
                <p className="break-words text-xs text-danger">
                  {boundedText(latestVerification.promotion_error)}
                </p>
              ) : null}
            </>
          ) : null}
        </div>
      </details>
    </>,
  );
}
