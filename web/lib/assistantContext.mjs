// Pure page-context detection for the global assistant. The context map is a
// small whitelisted string map derived from the locale-less route and a few
// query parameters; free text, tokens, cookies, emails, severity filters and
// arbitrary query keys are never forwarded.

export const ASSISTANT_CONTEXT_KEYS = [
  'page_path',
  'locale',
  'engagement_id',
  'run_id',
  'finding_id',
  'cve_id',
  'approval_id',
  'loot_id',
  'curator_run_id',
  'asset_id',
  'selected_tab',
];

const MAX_CONTEXT_BYTES = 4096;
const MAX_CONTEXT_KEYS = 20;
const MAX_PAGE_PATH_BYTES = 256;
const MAX_ID_LENGTH = 128;
const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;
const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/;
const LOCALES = new Set(['en', 'vi']);

// Route table mirrors the spec exactly. `fields` maps a context key to the
// query parameter it reads (or null when the context value is derived).
const ROUTES = {
  '/': {
    pageKey: 'dashboard',
    fields: {},
    suggestions: ['dashboardOverview', 'dashboardAttention'],
  },
  '/engagements': {
    pageKey: 'engagements',
    fields: {engagement_id: 'id'},
    suggestions: ['engagementsSummary', 'createCampaign'],
  },
  '/runs': {
    pageKey: 'runs',
    fields: {run_id: 'id', engagement_id: 'engagement_id'},
    suggestions: ['runStatus', 'runFailure'],
  },
  '/findings': {
    pageKey: 'findings',
    fields: {engagement_id: 'engagement_id', run_id: 'run_id', finding_id: 'finding_id'},
    suggestions: ['findingsSummary', 'findingDetail'],
  },
  '/reports': {
    pageKey: 'reports',
    fields: {engagement_id: 'engagement_id', run_id: 'id'},
    suggestions: ['reportsLatest', 'reportSummary'],
  },
  '/approvals': {
    pageKey: 'approvals',
    fields: {approval_id: 'id', engagement_id: 'engagement_id'},
    suggestions: ['approvalsPending', 'approvalDetail'],
  },
  '/playbooks': {
    pageKey: 'playbooks',
    fields: {},
    suggestions: ['playbooksAvailable', 'playbookSteps'],
  },
  '/cve-library': {
    pageKey: 'cveLibrary',
    fields: {cve_id: 'id'},
    suggestions: ['cveSummary', 'cveExploitability'],
  },
  '/curator': {
    pageKey: 'curator',
    fields: {curator_run_id: 'run'},
    suggestions: ['curatorStatus', 'kbCoverage'],
  },
  '/stats': {
    pageKey: 'stats',
    fields: {},
    suggestions: ['usageSummary', 'costDrivers'],
  },
  '/logs': {
    pageKey: 'logs',
    fields: {},
    suggestions: ['logsRecent', 'logsErrors'],
  },
  '/settings/tools': {
    pageKey: 'tools',
    fields: {},
    suggestions: ['toolsOverview', 'toolLookup'],
  },
  '/topology': {
    pageKey: 'topology',
    fields: {engagement_id: 'engagement_id', asset_id: 'asset_id'},
    suggestions: ['topologySummary', 'topologyAssets'],
  },
  '/policy': {
    pageKey: 'policy',
    fields: {engagement_id: 'engagement_id', selected_tab: 'tab'},
    suggestions: ['policySummary', 'policyApprovalMode'],
  },
  '/vault': {
    pageKey: 'vault',
    fields: {engagement_id: 'engagement_id', loot_id: 'loot_id'},
    suggestions: ['vaultEntries', 'lootSummary'],
  },
  '/settings/lab': {
    pageKey: 'lab',
    fields: {},
    suggestions: ['labServices', 'labSettings'],
  },
  '/settings/cloud': {
    pageKey: 'cloud',
    fields: {},
    suggestions: ['cloudSettings', 'cloudAccounts'],
  },
  '/settings/rate-limits': {
    pageKey: 'rateLimits',
    fields: {},
    suggestions: ['rateLimitSummary', 'rateLimitRules'],
  },
  '/settings/cve-research': {
    pageKey: 'cveResearch',
    fields: {},
    suggestions: ['cveResearchStatus', 'cveCuratorStatus'],
  },
  '/providers': {
    pageKey: 'providers',
    fields: {},
    suggestions: ['providersStatus', 'providerModels'],
  },
  '/settings': {
    pageKey: 'settings',
    fields: {},
    suggestions: ['settingsSummary', 'settingsHelp'],
  },
  '/settings/general': {
    pageKey: 'settings',
    fields: {},
    suggestions: ['settingsSummary', 'settingsHelp'],
  },
};

const PAGE_KEYS = new Set(
  Object.values(ROUTES)
    .map((route) => route.pageKey)
    .filter((key) => typeof key === 'string' && key !== ''),
);

function utf8Length(value) {
  try {
    return new TextEncoder().encode(value).length;
  } catch {
    return value.length;
  }
}

function truncateUTF8(value, maxBytes) {
  if (typeof value !== 'string') return '';
  if (utf8Length(value) <= maxBytes) return value;
  let end = value.length;
  while (end > 0 && utf8Length(value.slice(0, end)) > maxBytes) {
    end -= 1;
  }
  return value.slice(0, end);
}

function stripLocale(pathname) {
  let path = typeof pathname === 'string' && pathname.trim() !== '' ? pathname.trim() : '/';
  const hashIndex = path.indexOf('#');
  if (hashIndex !== -1) path = path.slice(0, hashIndex);
  const queryIndex = path.indexOf('?');
  if (queryIndex !== -1) path = path.slice(0, queryIndex);
  if (!path.startsWith('/')) path = `/${path}`;
  path = path.replace(/^\/(en|vi)(?=\/|$)/, '');
  if (path === '') path = '/';
  if (path.length > 1 && path.endsWith('/')) path = path.replace(/\/+$/, '');
  if (path === '') path = '/';
  return truncateUTF8(path, MAX_PAGE_PATH_BYTES) || '/';
}

function resolveRoute(pagePath) {
  return ROUTES[pagePath] ?? null;
}

function readParams(search) {
  if (!search) return new URLSearchParams();
  if (search instanceof URLSearchParams) return search;
  if (typeof search === 'string') {
    return new URLSearchParams(search.startsWith('?') ? search.slice(1) : search);
  }
  if (typeof search === 'object') {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(search)) {
      if (value === undefined || value === null) continue;
      params.append(key, String(value));
    }
    return params;
  }
  return new URLSearchParams();
}

function cleanIdentifier(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_ID_LENGTH) return '';
  if (!IDENTIFIER_PATTERN.test(trimmed)) return '';
  return trimmed;
}

function cleanValue(key, raw) {
  if (typeof raw !== 'string') return '';
  if (key === 'selected_tab') {
    const tab = raw.trim().toLowerCase();
    return tab === 'policy' || tab === 'approvals' ? tab : '';
  }
  if (key === 'cve_id') {
    const cve = cleanIdentifier(raw).toUpperCase();
    return CVE_PATTERN.test(cve) ? cve : '';
  }
  return cleanIdentifier(raw);
}

function capContext(context) {
  const capped = {};
  // page_path and locale are always first and never dropped.
  if (typeof context.page_path === 'string' && context.page_path !== '') {
    capped.page_path = context.page_path;
  }
  if (typeof context.locale === 'string' && context.locale !== '') {
    capped.locale = context.locale;
  }
  const optional = [];
  for (const key of ASSISTANT_CONTEXT_KEYS) {
    if (key === 'page_path' || key === 'locale') continue;
    const value = context[key];
    if (typeof value !== 'string' || value === '') continue;
    optional.push([key, value]);
  }
  for (const [key, value] of optional) {
    if (Object.keys(capped).length >= MAX_CONTEXT_KEYS) break;
    capped[key] = value;
    if (utf8Length(JSON.stringify(capped)) > MAX_CONTEXT_BYTES) {
      delete capped[key];
      break;
    }
  }
  return capped;
}

export function detectAssistantContext({pathname, search, locale} = {}) {
  const pagePath = stripLocale(pathname);
  const route = resolveRoute(pagePath);
  const resolvedLocale = LOCALES.has(locale) ? locale : 'en';
  const params = readParams(search);
  const context = {
    page_path: pagePath,
    locale: resolvedLocale,
  };

  if (route) {
    for (const [key, source] of Object.entries(route.fields)) {
      if (!source) continue;
      const value = cleanValue(key, params.get(source) ?? '');
      if (value) context[key] = value;
    }
  }

  const capped = capContext(context);
  return {
    pagePath,
    pageKey: route ? route.pageKey : '',
    context: capped,
    suggestionKeys: route ? [...route.suggestions] : [],
  };
}

export function assistantContextLabelKey(pageKey) {
  return PAGE_KEYS.has(pageKey) ? `pages.${pageKey}` : '';
}
