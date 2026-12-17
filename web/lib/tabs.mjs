// Encode an arbitrary tab value into a DOM-id-safe token. Characters outside
// [A-Za-z0-9_-] are hex-escaped so distinct values stay distinct (including
// spaces, punctuation and non-ASCII characters).
export function sanitizeTabId(value) {
  const source = value === null || value === undefined ? '' : String(value);
  let out = '';
  for (const char of source) {
    if (/^[A-Za-z0-9_-]$/.test(char)) {
      out += char;
    } else {
      const code = char.codePointAt(0);
      out += `_x${code === undefined ? 0 : code.toString(16)}_`;
    }
  }
  return out || 'tab';
}
