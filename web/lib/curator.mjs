// Pure client-side validation for the curator model routing JSON editor.
// Mirrors the server rules so obvious mistakes are reported before PUT without
// ever sending secrets or unknown fields.

const ROLE_RE = /^[A-Za-z0-9_.-]+$/;
const ALLOWED_KEYS = new Set(['provider_profile_id', 'profile_id', 'model']);
const MAX_ENTRIES = 32;
const CONTROL_RE = /[\r\n\t\x00]/;

export function parseCuratorRoutingText(text) {
  const trimmed = typeof text === 'string' ? text.trim() : '';
  if (trimmed === '') return {ok: true, routing: {}};
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return {ok: false, routing: null};
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {ok: false, routing: null};
  }
  const entries = Object.entries(parsed);
  if (entries.length > MAX_ENTRIES) return {ok: false, routing: null};
  const out = {};
  for (const [rawRole, rawEntry] of entries) {
    const role = rawRole.trim();
    if (role === '' || role.length > 64 || !ROLE_RE.test(role)) {
      return {ok: false, routing: null};
    }
    if (Object.prototype.hasOwnProperty.call(out, role)) {
      return {ok: false, routing: null};
    }
    if (rawEntry === null || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
      return {ok: false, routing: null};
    }
    const entry = {};
    for (const [key, rawValue] of Object.entries(rawEntry)) {
      if (!ALLOWED_KEYS.has(key) || typeof rawValue !== 'string') {
        return {ok: false, routing: null};
      }
      const value = rawValue.trim();
      if (value.length > 200 || CONTROL_RE.test(value)) {
        return {ok: false, routing: null};
      }
      entry[key] = value;
    }
    const pid = entry.provider_profile_id ?? '';
    const alias = entry.profile_id ?? '';
    const model = entry.model ?? '';
    if (pid !== '' && alias !== '' && pid !== alias) {
      return {ok: false, routing: null};
    }
    if (pid === '' && alias === '' && model === '') {
      return {ok: false, routing: null};
    }
    out[role] = entry;
  }
  return {ok: true, routing: out};
}
