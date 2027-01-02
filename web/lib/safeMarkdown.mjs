// Pure, dependency-free markdown parser producing a small AST. It never emits
// raw HTML: unknown syntax and HTML-looking tags stay literal text nodes that
// the React renderer escapes. Links are emitted only for http(s) URLs.

const SPECIAL_CHARS = new Set(['`', '[', '!', '*', '_']);

function isWordChar(char) {
  return typeof char === 'string' && /[A-Za-z0-9]/.test(char);
}

export function isSafeUrl(raw) {
  if (typeof raw !== 'string') return false;
  const url = raw.trim();
  if (!url) return false;
  // Reject embedded whitespace/control characters (browsers strip some of
  // these, allowing javascript: obfuscation).
  if (/[\u0000-\u0020\u007f]/.test(url)) return false;
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  return Boolean(parsed.hostname);
}

function pushText(nodes, text) {
  if (!text) return;
  const last = nodes[nodes.length - 1];
  if (last && last.type === 'text') {
    last.value += text;
  } else {
    nodes.push({type: 'text', value: text});
  }
}

function findSingleDelimiter(input, start, char) {
  for (let j = start; j < input.length; j++) {
    if (input[j] !== char) continue;
    if (input[j + 1] === char) {
      // Skip a run of two delimiters; not a valid single closing marker.
      j++;
      continue;
    }
    if (char === '_' && isWordChar(input[j + 1])) continue;
    return j;
  }
  return -1;
}

function findDoubleDelimiter(input, start, char) {
  const pair = char + char;
  for (let j = start; j < input.length - 1; j++) {
    if (input[j] !== char || input[j + 1] !== char) continue;
    if (input[j + 2] === char) {
      j += 2;
      continue;
    }
    if (char === '_' && isWordChar(input[j + 2])) continue;
    return j;
  }
  return -1;
}

function parseLinkAt(input, i, allowLinks, nodes) {
  // i points at '['.
  const labelEnd = input.indexOf('](', i + 1);
  if (labelEnd === -1) return false;
  const urlEnd = input.indexOf(')', labelEnd + 2);
  if (urlEnd === -1) return false;
  const label = input.slice(i + 1, labelEnd);
  const url = input.slice(labelEnd + 2, urlEnd).trim();
  if (allowLinks && label && isSafeUrl(url)) {
    nodes.push({
      type: 'link',
      href: url,
      children: parseInlineInternal(label, false),
    });
  } else {
    // Unsupported/dangerous URLs are preserved as literal text, never a link.
    pushText(nodes, input.slice(i, urlEnd + 1));
  }
  return urlEnd + 1;
}

function parseInlineInternal(input, allowLinks) {
  const nodes = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i];

    if (ch === '\\' && i + 1 < input.length && SPECIAL_CHARS.has(input[i + 1])) {
      pushText(nodes, input[i + 1]);
      i += 2;
      continue;
    }

    if (ch === '`') {
      const end = input.indexOf('`', i + 1);
      if (end > i + 1) {
        nodes.push({type: 'inlineCode', value: input.slice(i + 1, end)});
        i = end + 1;
        continue;
      }
      pushText(nodes, '`');
      i++;
      continue;
    }

    if (ch === '!' && input[i + 1] === '[') {
      // Markdown images are not rendered; keep the whole construct as text.
      const labelEnd = input.indexOf('](', i + 2);
      const urlEnd = labelEnd === -1 ? -1 : input.indexOf(')', labelEnd + 2);
      if (labelEnd !== -1 && urlEnd !== -1) {
        pushText(nodes, input.slice(i, urlEnd + 1));
        i = urlEnd + 1;
        continue;
      }
      pushText(nodes, '!');
      i++;
      continue;
    }

    if (ch === '[') {
      const next = parseLinkAt(input, i, allowLinks, nodes);
      if (next !== false) {
        i = next;
        continue;
      }
      pushText(nodes, '[');
      i++;
      continue;
    }

    if (ch === '*') {
      if (input[i + 1] === '*') {
        const close = findDoubleDelimiter(input, i + 2, '*');
        if (close > i + 2) {
          nodes.push({
            type: 'strong',
            children: parseInlineInternal(input.slice(i + 2, close), allowLinks),
          });
          i = close + 2;
          continue;
        }
        pushText(nodes, '**');
        i += 2;
        continue;
      }
      const close = findSingleDelimiter(input, i + 1, '*');
      if (close > i + 1) {
        nodes.push({
          type: 'em',
          children: parseInlineInternal(input.slice(i + 1, close), allowLinks),
        });
        i = close + 1;
        continue;
      }
      pushText(nodes, '*');
      i++;
      continue;
    }

    if (ch === '_') {
      if (isWordChar(input[i - 1])) {
        pushText(nodes, '_');
        i++;
        continue;
      }
      if (input[i + 1] === '_') {
        const close = findDoubleDelimiter(input, i + 2, '_');
        if (close > i + 2) {
          nodes.push({
            type: 'strong',
            children: parseInlineInternal(input.slice(i + 2, close), allowLinks),
          });
          i = close + 2;
          continue;
        }
        pushText(nodes, '__');
        i += 2;
        continue;
      }
      const close = findSingleDelimiter(input, i + 1, '_');
      if (close > i + 1) {
        nodes.push({
          type: 'em',
          children: parseInlineInternal(input.slice(i + 1, close), allowLinks),
        });
        i = close + 1;
        continue;
      }
      pushText(nodes, '_');
      i++;
      continue;
    }

    // Plain text run until the next special character.
    let end = i + 1;
    while (end < input.length && !SPECIAL_CHARS.has(input[end])) end++;
    pushText(nodes, input.slice(i, end));
    i = end;
  }
  return nodes;
}

export function parseInline(source, allowLinks = true) {
  if (typeof source !== 'string' || !source) return [];
  return parseInlineInternal(source.replace(/\r\n?/g, '\n'), allowLinks);
}

function clampInt(value, min, max, fallback) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(value)));
}

// Map a markdown heading level (1-6) onto a document heading level starting
// at `base`. Deeper headings clamp to h6. With the default base of 1 this is
// the identity mapping used by earlier callers.
export function clampHeadingLevel(level, base = 1) {
  const baseLevel = clampInt(base, 1, 6, 1);
  const markdownLevel = clampInt(level, 1, 6, 1);
  return Math.min(6, baseLevel + markdownLevel - 1);
}

export function headingTagName(level, base = 1) {
  return `h${clampHeadingLevel(level, base)}`;
}

const FENCE_RE = /^\s{0,3}```(.*)$/;
const FENCE_CLOSE_RE = /^\s{0,3}```\s*$/;
const HEADING_RE = /^(#{1,6})[ \t]+(.*)$/;
const BULLET_RE = /^[ \t]*[-*+][ \t]+(.*)$/;
const ORDERED_RE = /^[ \t]*(\d{1,9})[.)][ \t]+(.*)$/;
// GFM table delimiter row: pipes, dashes, optional alignment colons only, with
// at least one dash per column. Used to confirm the line above is a table head.
const TABLE_DELIM_RE = /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$/;

// Split one table row into trimmed cell strings. A backslash-escaped pipe
// (\|) is a literal `|` inside a cell, not a column separator. Leading and
// trailing empty cells from border pipes are dropped.
function splitTableRow(line) {
  const cells = [];
  let cur = '';
  for (let k = 0; k < line.length; k++) {
    const ch = line[k];
    if (ch === '\\' && line[k + 1] === '|') {
      cur += '|';
      k++;
      continue;
    }
    if (ch === '|') {
      cells.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  cells.push(cur);
  if (cells.length > 1 && cells[0].trim() === '') cells.shift();
  if (cells.length > 1 && cells[cells.length - 1].trim() === '') cells.pop();
  return cells.map((c) => c.trim());
}

function columnAlign(cell) {
  const s = cell.trim();
  const left = s.startsWith(':');
  const right = s.endsWith(':');
  if (left && right) return 'center';
  if (right) return 'right';
  if (left) return 'left';
  return null;
}

// A table head is a line containing a pipe immediately followed by a
// delimiter row. `lines[i]` is the candidate head.
function isTableHead(lines, i) {
  return (
    typeof lines[i] === 'string' &&
    lines[i].includes('|') &&
    i + 1 < lines.length &&
    TABLE_DELIM_RE.test(lines[i + 1])
  );
}

function sanitizeLanguage(info) {
  if (!info) return null;
  const token = info.trim().split(/\s+/)[0] || '';
  const clean = token.replace(/[^A-Za-z0-9_+#.-]/g, '').slice(0, 32);
  return clean || null;
}

export function parseMarkdown(source) {
  if (typeof source !== 'string' || !source) return [];
  const lines = source.replace(/\r\n?/g, '\n').split('\n');
  const blocks = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (/^\s*$/.test(line)) {
      i++;
      continue;
    }

    const fence = FENCE_RE.exec(line);
    if (fence) {
      const language = sanitizeLanguage(fence[1]);
      const codeLines = [];
      i++;
      while (i < lines.length && !FENCE_CLOSE_RE.test(lines[i])) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++; // consume closing fence
      blocks.push({type: 'code', language, code: codeLines.join('\n')});
      continue;
    }

    const heading = HEADING_RE.exec(line);
    if (heading) {
      let content = heading[2].trim();
      content = content.replace(/[ \t]+#+[ \t]*$/, '');
      blocks.push({
        type: 'heading',
        level: heading[1].length,
        children: parseInline(content),
      });
      i++;
      continue;
    }

    const bullet = BULLET_RE.exec(line);
    if (bullet) {
      const items = [];
      while (i < lines.length) {
        const match = BULLET_RE.exec(lines[i]);
        if (!match) break;
        items.push(parseInline(match[1].trim()));
        i++;
      }
      blocks.push({type: 'list', ordered: false, start: 1, items});
      continue;
    }

    const ordered = ORDERED_RE.exec(line);
    if (ordered) {
      const rawStart = parseInt(ordered[1], 10);
      const start = Number.isFinite(rawStart) && rawStart > 0 && rawStart <= 1e9 ? rawStart : 1;
      const items = [];
      while (i < lines.length) {
        const match = ORDERED_RE.exec(lines[i]);
        if (!match) break;
        items.push(parseInline(match[2].trim()));
        i++;
      }
      blocks.push({type: 'list', ordered: true, start, items});
      continue;
    }

    if (isTableHead(lines, i)) {
      const header = splitTableRow(line);
      const align = splitTableRow(lines[i + 1]).map(columnAlign);
      i += 2;
      const rows = [];
      while (
        i < lines.length &&
        !/^\s*$/.test(lines[i]) &&
        lines[i].includes('|') &&
        !FENCE_RE.test(lines[i]) &&
        !HEADING_RE.test(lines[i])
      ) {
        const cells = splitTableRow(lines[i]);
        while (cells.length < header.length) cells.push('');
        cells.length = header.length;
        rows.push(cells.map((c) => parseInline(c)));
        i++;
      }
      while (align.length < header.length) align.push(null);
      align.length = header.length;
      blocks.push({
        type: 'table',
        header: header.map((c) => parseInline(c)),
        align,
        rows,
      });
      continue;
    }

    // Paragraph: accumulate consecutive plain lines. Any block-starting line
    // or blank line ends the paragraph.
    const paraLines = [];
    while (i < lines.length) {
      const current = lines[i];
      if (/^\s*$/.test(current)) break;
      if (FENCE_RE.test(current)) break;
      if (HEADING_RE.test(current)) break;
      if (BULLET_RE.test(current)) break;
      if (ORDERED_RE.test(current)) break;
      if (isTableHead(lines, i)) break;
      paraLines.push(current.trim());
      i++;
    }
    if (paraLines.length > 0) {
      blocks.push({type: 'paragraph', children: parseInline(paraLines.join(' '))});
    } else {
      // Defensive: never spin on an unclassified line.
      i++;
    }
  }

  return blocks;
}
