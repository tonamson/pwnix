// Settings display helpers: surface the exact server value, never a client fallback.

export function serverInputValue(value) {
  if (value === null || value === undefined) return '';
  return String(value);
}

export function serverDisplayValue(value, unit = '', options = {}) {
  const {unsetKey = 'Not set', zeroMeaningKey = ''} = options || {};
  if (value === null || value === undefined || value === '') return unsetKey;
  const rendered = String(value);
  const suffix = unit ? ` ${unit}` : '';
  if (Number(value) === 0 && value !== '' && zeroMeaningKey) {
    return `${rendered}${suffix} (${zeroMeaningKey})`;
  }
  return `${rendered}${suffix}`;
}
