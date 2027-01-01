// Presentation helpers for the Findings page. Pure and unit-tested so the
// React component stays thin. No network, no DOM.

import {SEVERITY_ORDER} from './severity.mjs';

// Map a raw 0..1 confidence score to a plain-language bucket. Returns null for
// a missing/invalid score so the UI can omit it rather than show "0".
export function confidenceBucket(value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  if (value >= 0.8) return 'high';
  if (value >= 0.5) return 'medium';
  if (value > 0) return 'low';
  return null;
}

// Build a safe external reference URL for a technical identifier, or null when
// the id doesn't match the expected shape (so the UI shows plain text, never a
// broken link). Only https links to the canonical registries are produced.
export function cweUrl(id) {
  const match = /^CWE-(\d+)$/i.exec(String(id).trim());
  return match ? `https://cwe.mitre.org/data/definitions/${match[1]}.html` : null;
}

export function cveUrl(id) {
  const value = String(id).trim().toUpperCase();
  return /^CVE-\d{4}-\d{4,}$/.test(value)
    ? `https://www.cve.org/CVERecord?id=${value}`
    : null;
}

export function attackUrl(id) {
  const value = String(id).trim().toUpperCase();
  const match = /^T(\d{4})(?:\.(\d{3}))?$/.exec(value);
  if (!match) return null;
  return match[2]
    ? `https://attack.mitre.org/techniques/T${match[1]}/${match[2]}/`
    : `https://attack.mitre.org/techniques/T${match[1]}/`;
}

// Plain-language key for an evidence trust level.
export function trustLabelKey(trust) {
  switch (String(trust)) {
    case 'verified':
      return 'trustVerified';
    case 'derived':
      return 'trustDerived';
    case 'untrusted':
      return 'trustUntrusted';
    default:
      return null;
  }
}

// Operator triage order: verified with a runnable PoC, then verified, then the
// rest; worst severity first inside each group. Rows the server marks inactive
// (fixed/absent/rejected) sink below every active one.
export function compareFindings(a, b) {
  const group = (f) => {
    if (f.active === false) return 3;
    if (f.status !== 'verified') return 2;
    return f.runnable_poc ? 0 : 1;
  };
  const severity = (f) => {
    const index = SEVERITY_ORDER.indexOf(String(f.severity ?? '').trim().toLowerCase());
    return index === -1 ? SEVERITY_ORDER.length : index;
  };
  return group(a) - group(b) || severity(a) - severity(b);
}
