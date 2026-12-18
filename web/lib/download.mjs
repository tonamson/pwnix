// Pure download helpers shared by the browser API client and Node tests.
// Filenames from Content-Disposition headers are untrusted input: they are
// reduced to a safe basename without control characters or path separators
// before being used for a client-side download.

export function sanitizeDownloadFilename(value, fallback = 'download') {
  let name = typeof value === 'string' ? value : '';
  // Strip any path components from either POSIX or Windows-style headers.
  name = name.split(/[\\/]/).pop() || '';
  // Remove control characters, quotes and leading/trailing whitespace.
  name = name.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  name = name.replace(/^["']+|["']+$/g, '').trim();
  if (name === '' || name === '.' || name === '..') return fallback;
  if (name.length > 200) {
    const dot = name.lastIndexOf('.');
    const ext = dot > 0 && name.length - dot <= 12 ? name.slice(dot) : '';
    name = `${name.slice(0, 200 - ext.length)}${ext}`;
  }
  return name || fallback;
}

export function parseContentDispositionFilename(header) {
  if (typeof header !== 'string' || header.trim() === '') return '';
  let encoded = '';
  let plain = '';

  const star = /filename\*\s*=\s*(?:UTF-8'')?([^;]+)/i.exec(header);
  if (star) {
    const raw = star[1].trim().replace(/^["']|["']$/g, '');
    try {
      encoded = decodeURIComponent(raw);
    } catch {
      encoded = raw;
    }
  }

  const quoted = /filename\s*=\s*"((?:[^"\\]|\\.)*)"/i.exec(header);
  if (quoted) {
    plain = quoted[1].replace(/\\(.)/g, '$1');
  } else {
    const token = /filename\s*=\s*([^;]+)/i.exec(header);
    if (token) plain = token[1].trim().replace(/^["']|["']$/g, '');
  }

  return sanitizeDownloadFilename(encoded || plain, '');
}

export function triggerBlobDownload(blob, filename) {
  if (typeof window === 'undefined' || typeof document === 'undefined') return false;
  const name = sanitizeDownloadFilename(filename, 'download');
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = name;
    anchor.rel = 'noopener';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    // Defer revocation so browsers that start the download asynchronously can
    // still read the Blob URL after click() returns.
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return true;
}
