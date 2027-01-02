// isPrivateHost reports whether a target host is loopback or an RFC1918
// private address — i.e. a lab/internal target that should not egress through
// Tor. Accepts a bare host, host:port, or full URL.

function extractHost(input) {
  if (typeof input !== 'string') return '';
  let s = input.trim();
  if (!s) return '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      return new URL(s).hostname.replace(/^\[|\]$/g, '');
    } catch {
      // fall through to manual parsing
    }
  }
  s = s.split('/')[0];
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end > 0) return s.slice(1, end);
  }
  const colons = (s.match(/:/g) || []).length;
  if (colons === 1) {
    const [host, port] = s.split(':');
    if (/^\d+$/.test(port)) return host;
  }
  return s;
}

export function isPrivateHost(input) {
  const host = extractHost(input).toLowerCase();
  if (!host) return false;
  if (host === 'localhost' || host === '::1') return true;
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (m.slice(1).some((o) => Number(o) > 255)) return false;
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  return false;
}
