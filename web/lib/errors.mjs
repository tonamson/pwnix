// Canonical API error presentation mapping for UI surfaces.
export function classificationForStatus(status) {
  if (status === 400) return {kind: 'bad_request', action: 'none', retryable: false};
  if (status === 401) return {kind: 'unauthorized', action: 'token', retryable: false};
  if (status === 403) return {kind: 'forbidden', action: 'none', retryable: false};
  if (status === 404) return {kind: 'not_found', action: 'none', retryable: false};
  if (status === 409) return {kind: 'conflict', action: 'conflict', retryable: false};
  if (status === 429) return {kind: 'rate_limited', action: 'retry', retryable: true};
  if (status >= 500 && status < 600) return {kind: 'server', action: 'retry', retryable: true};
  if (!Number.isFinite(status) || status === 0) return {kind: 'network', action: 'retry', retryable: true};
  return {kind: 'unknown', action: 'none', retryable: false};
}

const COPY = {
  bad_request: ['errors.badRequestTitle', 'errors.badRequestBody'],
  unauthorized: ['errors.unauthorizedTitle', 'errors.unauthorizedBody'],
  forbidden: ['errors.forbiddenTitle', 'errors.forbiddenBody'],
  not_found: ['errors.notFoundTitle', 'errors.notFoundBody'],
  conflict: ['errors.conflictTitle', 'errors.conflictBody'],
  rate_limited: ['errors.rateLimitedTitle', 'errors.rateLimitedBody'],
  server: ['errors.serverTitle', 'errors.serverBody'],
  network: ['errors.networkTitle', 'errors.networkBody'],
  unknown: ['errors.unknownTitle', 'errors.unknownBody'],
};

export function errorPresentation(error, t) {
  const status = typeof error === 'object' && error !== null && Number.isFinite(Number(error.status))
    ? Number(error.status)
    : 0;
  const {kind, action, retryable} = classificationForStatus(status);
  const [titleKey, bodyKey] = COPY[kind];
  const detailRaw = typeof error === 'object' && error !== null && typeof error.message === 'string'
    ? error.message.trim()
    : '';
  const detail = detailRaw.length > 400 ? `${detailRaw.slice(0, 400)}...` : detailRaw;
  void t;
  return {
    titleKey,
    bodyKey,
    ...(detail ? {detail} : {}),
    retryable,
    action,
    status,
  };
}
