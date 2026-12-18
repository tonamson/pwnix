// Pure helpers shared by CloudLabClient and Node tests for the endpoint
// allowlist form. The backend distinguishes an absent provider key (official
// defaults) from a present key with an empty list (explicit deny-all), so the
// form tracks which provider keys were loaded and preserves explicit empty
// lists on save.

export const CLOUD_ALLOWLIST_PROVIDERS = ['aws', 'azure', 'gcp'];

export function splitList(value) {
  return String(value ?? '')
    .split(/[,\n]/)
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

export function allowlistFormFromSettings(allowlist) {
  const source =
    allowlist && typeof allowlist === 'object' && !Array.isArray(allowlist) ? allowlist : {};
  const hosts = {};
  const present = {};
  for (const provider of CLOUD_ALLOWLIST_PROVIDERS) {
    const hasKey = Object.prototype.hasOwnProperty.call(source, provider);
    present[provider] = hasKey;
    const entries = hasKey && Array.isArray(source[provider]) ? source[provider] : [];
    hosts[provider] = entries.join(', ');
  }
  return {hosts, present};
}

export function allowlistFromForm(hosts, present = {}) {
  const allowlist = {};
  for (const provider of CLOUD_ALLOWLIST_PROVIDERS) {
    const entries = splitList(hosts && hosts[provider]);
    if (entries.length > 0 || (present && present[provider] === true)) {
      allowlist[provider] = entries;
    }
  }
  return allowlist;
}
