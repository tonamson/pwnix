// Pure helpers for the CVE knowledge distiller settings card. Kept in plain
// ESM so Node tests exercise validation, partial payloads, batch parsing and
// error mapping instead of only grepping JSX.

export const DISTILL_PROMPT_VERSIONS = ['distill_v1'];
export const DISTILL_MAX_BATCH_IDS = 50;

const CVE_ID_PATTERN = /^CVE-\d{4}-\d{4,}$/;

function text(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function finiteNumber(value, fallback) {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

export function normalizeCveId(value) {
  const candidate = text(value).toUpperCase();
  return CVE_ID_PATTERN.test(candidate) ? candidate : '';
}

export function parseCveIdList(input, {cap = DISTILL_MAX_BATCH_IDS} = {}) {
  const limit = Number.isInteger(cap) && cap > 0 ? cap : DISTILL_MAX_BATCH_IDS;
  const ids = [];
  const invalid = [];
  const seen = new Set();
  let duplicates = 0;
  let overflow = 0;

  for (const part of text(input).split(/[\s,;]+/)) {
    if (!part) continue;
    const normalized = normalizeCveId(part);
    if (!normalized) {
      invalid.push(part);
      continue;
    }
    if (seen.has(normalized)) {
      duplicates += 1;
      continue;
    }
    seen.add(normalized);
    if (ids.length >= limit) {
      overflow += 1;
      continue;
    }
    ids.push(normalized);
  }

  return {ids, invalid, duplicates, overflow};
}

export function distillDraftFromSettings(settings) {
  const source = settings && typeof settings === 'object' ? settings : {};
  return {
    enabled: Boolean(source.enabled),
    provider_profile_id: text(source.provider_profile_id),
    model: text(source.model),
    prompt_version: text(source.prompt_version) || DISTILL_PROMPT_VERSIONS[0],
    max_output_tokens: String(finiteNumber(source.max_output_tokens, 16384)),
    token_budget_per_run: String(finiteNumber(source.token_budget_per_run, 0)),
    max_backlog: String(finiteNumber(source.max_backlog, 50)),
    batch_size: String(finiteNumber(source.batch_size, 10)),
    max_attempts: String(finiteNumber(source.max_attempts, 3)),
  };
}

export function parseBoundedInteger(value, min, max) {
  const raw = text(value);
  if (raw === '' || !/^\d+$/.test(raw)) return null;
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) return null;
  return parsed;
}

export function validateDistillDraft(draft, modelOptions = []) {
  const source = draft && typeof draft === 'object' ? draft : {};
  const options = Array.isArray(modelOptions) ? modelOptions : [];
  const errors = {};

  if (Boolean(source.enabled)) {
    if (!text(source.provider_profile_id)) {
      errors.provider_profile_id = 'distiller.validationProvider';
    }
    if (!text(source.model)) {
      errors.model = 'distiller.validationModel';
    }
  }
  if (
    text(source.model) &&
    options.length > 0 &&
    !options.includes(text(source.model))
  ) {
    errors.model = 'distiller.validationModelChoice';
  }
  if (!DISTILL_PROMPT_VERSIONS.includes(text(source.prompt_version))) {
    errors.prompt_version = 'distiller.validationPrompt';
  }
  if (parseBoundedInteger(source.max_output_tokens, 1024, 32768) === null) {
    errors.max_output_tokens = 'distiller.validationMaxOutput';
  }
  if (parseBoundedInteger(source.token_budget_per_run, 0, Number.MAX_SAFE_INTEGER) === null) {
    errors.token_budget_per_run = 'distiller.validationTokenBudget';
  }
  if (parseBoundedInteger(source.max_backlog, 1, 500) === null) {
    errors.max_backlog = 'distiller.validationMaxBacklog';
  }
  if (parseBoundedInteger(source.batch_size, 1, 50) === null) {
    errors.batch_size = 'distiller.validationBatchSize';
  }
  if (parseBoundedInteger(source.max_attempts, 1, 5) === null) {
    errors.max_attempts = 'distiller.validationMaxAttempts';
  }
  return errors;
}

export function distillSettingsPatch(settings, draft) {
  const saved = settings && typeof settings === 'object' ? settings : {};
  const draftSource = draft && typeof draft === 'object' ? draft : {};
  const patch = {};

  const enabled = Boolean(draftSource.enabled);
  if (enabled !== Boolean(saved.enabled)) patch.enabled = enabled;

  const provider = text(draftSource.provider_profile_id);
  if (provider !== text(saved.provider_profile_id)) {
    patch.provider_profile_id = provider;
  }

  const model = text(draftSource.model);
  if (model !== text(saved.model)) patch.model = model;

  const prompt = text(draftSource.prompt_version);
  if (prompt !== (text(saved.prompt_version) || DISTILL_PROMPT_VERSIONS[0])) {
    patch.prompt_version = prompt;
  }

  const numeric = [
    ['max_output_tokens', 1024, 32768, 16384],
    ['token_budget_per_run', 0, Number.MAX_SAFE_INTEGER, 0],
    ['max_backlog', 1, 500, 50],
    ['batch_size', 1, 50, 10],
    ['max_attempts', 1, 5, 3],
  ];
  for (const [field, min, max, fallback] of numeric) {
    const parsed = parseBoundedInteger(draftSource[field], min, max);
    if (parsed === null) continue;
    if (parsed !== finiteNumber(saved[field], fallback)) {
      patch[field] = parsed;
    }
  }

  return patch;
}

export function distillCompileErrorKey(error) {
  const status = Number(error && error.status) || 0;
  const code = text(error && error.code).toLowerCase();

  if (status === 401 || code === 'unauthorized') {
    return 'distiller.compileUnauthorized';
  }
  if (status === 404 || code === 'cve_not_found' || code === 'not_found') {
    return 'distiller.compileCveNotFound';
  }
  if (code === 'input_too_large') {
    return 'distiller.compileInputTooLarge';
  }
  if (code === 'provider_invalid') {
    return 'distiller.compileProviderInvalid';
  }
  if (code === 'distiller_unavailable' || status === 503) {
    return 'distiller.compileUnavailable';
  }
  if (code === 'publish_conflict') {
    return 'distiller.compilePublishConflict';
  }
  if (
    code === 'invalid_cve_id' ||
    code === 'validation_failed' ||
    status === 400
  ) {
    return 'distiller.compileInvalidCve';
  }
  if (status === 409) return 'distiller.compileConflict';
  return 'distiller.compileFailed';
}

export function distillRunStatusKey(status) {
  switch (text(status).toLowerCase()) {
    case 'queued':
      return 'distiller.runStatusQueued';
    case 'running':
      return 'distiller.runStatusRunning';
    case 'completed':
      return 'distiller.runStatusCompleted';
    case 'failed':
      return 'distiller.runStatusFailed';
    case 'partial':
      return 'distiller.runStatusPartial';
    case 'paused':
      return 'distiller.runStatusPaused';
    default:
      return '';
  }
}

export function distillStatusCounts(status, settings) {
  const source = status && typeof status === 'object' ? status : {};
  const nested =
    source.status && typeof source.status === 'object' ? source.status : {};
  const counts =
    source.counts && typeof source.counts === 'object' ? source.counts : {};
  const fallback =
    settings &&
    settings.status &&
    typeof settings.status === 'object'
      ? settings.status
      : {};

  const pick = (key) => {
    for (const candidate of [
      nested[key],
      counts[key],
      source[key],
      fallback[key],
    ]) {
      if (typeof candidate === 'number' && Number.isFinite(candidate)) {
        return candidate;
      }
    }
    return 0;
  };

  return {
    ready: pick('ready'),
    pending: pick('pending'),
    running: pick('running'),
    needs_review: pick('needs_review'),
    failed: pick('failed'),
    stale: pick('stale'),
    queue_active: pick('queue_active'),
  };
}
