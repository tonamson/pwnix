// Single source of truth for status/severity/coverage/evidence labels, tones
// and sort order. Unknown values never render a raw enum: they degrade to an
// explicit "Unknown" label with an audit warning.
export const STATUS_DOMAINS = ['campaign', 'engagement', 'run', 'approval', 'coverage', 'evidence', 'severity'];

const UNKNOWN = {tone: 'neutral', order: 999, fallback: 'Unknown'};

export const STATUS_DEFINITIONS = {
  campaign: {
    draft: {tone: 'neutral', order: 10, fallback: 'Draft'},
    planned: {tone: 'info', order: 20, fallback: 'Planned'},
    iterating: {tone: 'info', order: 30, fallback: 'Iterating'},
    converged: {tone: 'success', order: 40, fallback: 'Converged'},
    reporting: {tone: 'info', order: 50, fallback: 'Reporting'},
    completed: {tone: 'success', order: 60, fallback: 'Completed'},
    paused: {tone: 'warning', order: 70, fallback: 'Paused'},
    blocked: {tone: 'danger', order: 80, fallback: 'Blocked'},
    stopped: {tone: 'neutral', order: 90, fallback: 'Stopped'},
  },
  engagement: {
    draft: {tone: 'neutral', order: 10, fallback: 'Draft'},
    active: {tone: 'success', order: 20, fallback: 'Active'},
    archived: {tone: 'neutral', order: 30, fallback: 'Archived'},
  },
  run: {
    queued: {tone: 'neutral', order: 10, fallback: 'Queued'},
    running: {tone: 'info', order: 20, fallback: 'Running'},
    pausing: {tone: 'warning', order: 30, fallback: 'Pausing'},
    paused: {tone: 'warning', order: 40, fallback: 'Paused'},
    stopping: {tone: 'warning', order: 50, fallback: 'Stopping'},
    stopped: {tone: 'neutral', order: 60, fallback: 'Stopped'},
    completed: {tone: 'success', order: 70, fallback: 'Completed'},
    failed: {tone: 'danger', order: 80, fallback: 'Failed'},
  },
  approval: {
    pending: {tone: 'warning', order: 10, fallback: 'Pending'},
    approved: {tone: 'success', order: 20, fallback: 'Approved'},
    denied: {tone: 'danger', order: 30, fallback: 'Denied'},
    expired: {tone: 'neutral', order: 40, fallback: 'Expired'},
  },
  coverage: {
    untested: {tone: 'neutral', order: 10, fallback: 'Untested'},
    in_progress: {tone: 'info', order: 20, fallback: 'In progress'},
    verified: {tone: 'success', order: 30, fallback: 'Verified'},
    not_vulnerable: {tone: 'success', order: 40, fallback: 'Not vulnerable'},
    blocked: {tone: 'danger', order: 50, fallback: 'Blocked'},
    skipped: {tone: 'neutral', order: 60, fallback: 'Skipped'},
  },
  evidence: {
    verified: {tone: 'success', order: 10, fallback: 'Verified'},
    unverified: {tone: 'warning', order: 20, fallback: 'Unverified'},
    derived: {tone: 'info', order: 30, fallback: 'Derived'},
    untrusted: {tone: 'warning', order: 40, fallback: 'Untrusted'},
    captured: {tone: 'success', order: 50, fallback: 'Captured'},
    masked: {tone: 'neutral', order: 60, fallback: 'Masked'},
    redacted: {tone: 'neutral', order: 70, fallback: 'Redacted'},
    missing: {tone: 'neutral', order: 80, fallback: 'Missing'},
  },
  severity: {
    info: {tone: 'neutral', order: 10, fallback: 'Info'},
    low: {tone: 'info', order: 20, fallback: 'Low'},
    medium: {tone: 'warning', order: 30, fallback: 'Medium'},
    high: {tone: 'danger', order: 40, fallback: 'High'},
    critical: {tone: 'critical', order: 50, fallback: 'Critical'},
  },
};

export const STATUS_TONES = ['neutral', 'info', 'success', 'warning', 'danger', 'critical'];

function translated(t, key, fallback, raw) {
  if (typeof t === 'function') {
    try {
      const value = t(key);
      if (typeof value === 'string' && value.trim() && value !== key && value !== raw) {
        return value;
      }
    } catch {
      // fall through to the built-in English label
    }
  }
  return fallback;
}

export function normalizeStatusValue(value) {
  return String(value ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_');
}

export function statusDefinition(domain) {
  return STATUS_DEFINITIONS[String(domain ?? '').trim().toLowerCase()] ?? null;
}

export function statusValues(domain) {
  const defs = statusDefinition(domain);
  return defs ? Object.keys(defs) : [];
}

export function statusLabel(domain, value, t) {
  const dom = String(domain ?? '').trim().toLowerCase();
  const normalized = normalizeStatusValue(value);
  const defs = statusDefinition(dom);
  if (defs && defs[normalized]) {
    const def = defs[normalized];
    const key = `status.${dom}.${normalized}`;
    return {
      label: translated(t, key, def.fallback, value),
      tone: def.tone,
      order: def.order,
      key,
      unknown: false,
    };
  }
  const key = 'status.unknown';
  const auditWarning = `unknown_status:${dom || 'domain'}:${String(value ?? '')}`;
  return {
    label: translated(t, key, UNKNOWN.fallback, value),
    tone: UNKNOWN.tone,
    order: UNKNOWN.order,
    key,
    unknown: true,
    auditWarning,
  };
}

export function sortByStatus(domain, values, direction = 'asc') {
  const dir = direction === 'desc' ? -1 : 1;
  return [...values].sort((a, b) => {
    const la = statusLabel(domain, a);
    const lb = statusLabel(domain, b);
    return (la.order - lb.order) * dir || String(a ?? '').localeCompare(String(b ?? ''));
  });
}

// WCAG relative luminance contrast ratio for hex tokens (used by Task 2/3
// contrast tests). Returns 0 for invalid input.
export function contrastRatio(fg, bg) {
  const parse = (hex) => {
    const raw = String(hex ?? '').trim().replace(/^#/, '');
    const expanded = raw.length === 3 ? raw.split('').map((c) => c + c).join('') : raw;
    if (!/^[0-9a-fA-F]{6}$/.test(expanded)) return null;
    const n = Number.parseInt(expanded, 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  };
  const f = parse(fg);
  const b = parse(bg);
  if (!f || !b) return 0;
  const lum = (rgb) => {
    const [r, g, bl] = rgb.map((v) => {
      const c = v / 255;
      return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  };
  const l1 = lum(f);
  const l2 = lum(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}
