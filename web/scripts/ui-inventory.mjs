// Route/control/API/message-namespace audit inventory for the UI/UX overhaul.
// Pure Node stdlib, deterministic output; no network or browser required.
import {existsSync, readdirSync, readFileSync, statSync, mkdirSync, writeFileSync} from 'node:fs';
import {dirname, join, relative, resolve, sep} from 'node:path';
import {fileURLToPath} from 'node:url';

export const VERDICTS = [
  'BACKED',
  'BACKED-READONLY',
  'MISLEADING',
  'FAKE',
  'DEAD-END',
  'DUPLICATE',
  'MISSING-STATE',
  'EVIDENCE-MASKED',
  'PLANNED-NOT-LANDED',
  'UNVERIFIED',
];

// Actual route set reconciled against the execution HEAD (2026-12-27).
// Late-milestone pages (crypto, impact, settings/crypto, settings/skills) are
// included; plan task aliases are mapped in the audit report:
// settings/agent-skills -> settings/skills. The unwired M12 routes
// (autonomous-apt, implants) were removed from the menu/route set.
export const REQUIRED_ROUTES = [
  '/',
  '/approvals',
  '/attack-coverage',
  '/campaigns',
  '/campaigns/new',
  '/cloud',
  '/crypto',
  '/curator',
  '/cve-library',
  '/engagements',
  '/findings',
  '/impact',
  '/logs',
  '/partner',
  '/playbooks',
  '/policy',
  '/providers',
  '/reports',
  '/research',
  '/runs',
  '/sessions',
  '/settings',
  '/settings/anonymity',
  '/settings/cloud',
  '/settings/crypto',
  '/settings/cve-research',
  '/settings/general',
  '/settings/lab',
  '/settings/notifications',
  '/settings/platforms',
  '/settings/rate-limits',
  '/settings/retention',
  '/settings/skills',
  '/settings/tools',
  '/stats',
  '/system',
  '/topology',
  '/vault',
];

const SOURCE_EXT = ['.tsx', '.ts', '.jsx', '.js', '.mjs'];

function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

function routeForPage(webRoot, file) {
  const localeRoot = join(webRoot, 'app', '[locale]');
  let rel = relative(localeRoot, file).split(sep).join('/');
  rel = rel.replace(/\/page\.tsx$/, '').replace(/^page\.tsx$/, '');
  return rel ? `/${rel}` : '/';
}

function resolveImport(webRoot, fromFile, spec) {
  let base;
  if (spec.startsWith('@/')) base = join(webRoot, spec.slice(2));
  else if (spec.startsWith('.')) base = resolve(dirname(fromFile), spec);
  else return null;
  const candidates = [base, ...SOURCE_EXT.map((ext) => base + ext), ...SOURCE_EXT.map((ext) => join(base, 'index' + ext))];
  for (const candidate of candidates) {
    if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
  }
  return null;
}

function collectSources(webRoot, entry) {
  const seen = new Set();
  const out = [];
  const queue = [entry];
  while (queue.length) {
    const file = queue.shift();
    if (!file || seen.has(file)) continue;
    seen.add(file);
    if (!existsSync(file) || !statSync(file).isFile()) continue;
    const src = readFileSync(file, 'utf8');
    out.push({file, src});
    const importRe = /from\s+['"]([^'"]+)['"]/g;
    let m;
    while ((m = importRe.exec(src))) {
      const resolved = resolveImport(webRoot, file, m[1]);
      if (resolved && resolved.startsWith(webRoot) && !resolved.includes(`${sep}app${sep}[locale]${sep}`) ) {
        if (!seen.has(resolved)) queue.push(resolved);
      } else if (resolved && resolved.startsWith(webRoot)) {
        if (!seen.has(resolved) && !resolved.endsWith('/layout.tsx')) queue.push(resolved);
      }
    }
  }
  return out;
}

function extractNamespaces(src) {
  const out = new Set();
  const re = /(?:useTranslations|getTranslations|useClientTranslations)\(\s*['"]([^'"]+)['"]/g;
  let m;
  while ((m = re.exec(src))) out.add(m[1]);
  return out;
}

function extractApiPaths(src) {
  const out = new Set();
  const re = /['"`](\/api\/v1\/[A-Za-z0-9_./:{}$-]+)['"`]/g;
  let m;
  while ((m = re.exec(src))) {
    let p = m[1].replace(/\$\{[^}]*\}/g, ':id');
    if (p.endsWith('/')) p = p.slice(0, -1);
    out.add(p);
  }
  return out;
}

function attrValue(attrs, name) {
  const re = new RegExp(`${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|\\{\\s*['"\`]([^'"\`]*)['"\`]\\s*\\})`);
  const m = re.exec(attrs);
  return m ? (m[1] ?? m[2] ?? m[3] ?? '') : '';
}

function labelFor(attrs, tag, line) {
  const aria = attrValue(attrs, 'aria-label');
  if (aria) return aria.slice(0, 80);
  const title = attrValue(attrs, 'title');
  if (title) return title.slice(0, 80);
  const name = attrValue(attrs, 'name') || attrValue(attrs, 'id');
  if (name) return `${tag}#${name}`;
  const text = line.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  return (text || tag).slice(0, 80);
}

function classifyControl(tag, attrs, relFile) {
  const onEvent = /\b(on[A-Z][A-Za-z]*)\s*=/.exec(attrs)?.[1] || '';
  const handlerChecks = [
    ['onEvent', new RegExp(onEvent ? `\\b${onEvent}\\s*=` : 'a^')],
    ['href', /\bhref\s*=/],
    ['to', /\bto\s*=/],
    ['form-submit', /type\s*=\s*['"]submit['"]/],
    ['form-reset', /type\s*=\s*['"]reset['"]/],
    ['navigate', /router\.(?:push|replace)\(/],
  ];
  let handler = handlerChecks.find(([, re]) => re.test(attrs))?.[0] || '';
  let kind = 'button';
  if (tag === 'a' || tag === 'Link') kind = 'link';
  else if (tag === 'form') kind = 'form';
  else if (['input', 'select', 'textarea'].includes(tag)) kind = 'filter';
  else if (/^(Tabs|TabList|Toggle|Switch|Checkbox|ModeToggle)/.test(tag)) kind = 'tab';
  else if (/Graph|Flow|Canvas/i.test(tag)) kind = 'graph';
  const disabled = /\bdisabled\b/.test(attrs) || /disabled\s*=/.test(attrs);
  const hasReason = /(?:title|aria-describedby|aria-label)\s*=/.test(attrs);
  let verdict = 'BACKED';
  let unknown = false;
  if (!handler) {
    if (['input', 'select', 'textarea', 'Input', 'TextInput', 'Textarea', 'SearchInput', 'Select'].includes(tag)) {
      verdict = 'BACKED';
      if (!handler) handler = 'form-field';
    } else if (disabled && !hasReason) {
      verdict = 'MISSING-STATE';
    } else {
      verdict = 'UNVERIFIED';
      unknown = true;
    }
  } else if (handler === 'href' || handler === 'to' || handler === 'navigate') {
    verdict = 'BACKED-READONLY';
  }
  return {
    label: labelFor(attrs, tag, ''),
    kind,
    handler: handler === 'onEvent' ? (onEvent || 'onEvent') : (handler || 'none'),
    apiPath: '',
    verdict,
    file: relFile,
    unknown,
  };
}

function scanControls(src, relFile) {
  const controls = [];
  const unknown = [];
  const intrinsic = new Set(['button', 'a', 'form', 'input', 'select', 'textarea']);
  const components = new Set([
    'Button', 'IconButton', 'SubmitButton', 'ActionButton', 'Link', 'ModeToggle',
    'Toggle', 'Switch', 'Checkbox', 'Tabs', 'Tab', 'FilterBar', 'Select',
    'TextInput', 'Textarea', 'Input', 'SearchInput', 'Modal', 'ConfirmDialog',
    'Graph', 'FlowGraph', 'ReactFlow', 'ThemeToggle', 'LanguageToggle',
  ]);
  const isNameStart = (c) => /[A-Za-z]/.test(c);
  const isNameChar = (c) => /[A-Za-z0-9]/.test(c);
  for (let i = 0; i < src.length; i++) {
    if (src[i] !== '<') continue;
    if (src[i + 1] === '/' || src[i + 1] === '!' || src[i + 1] === '>') continue;
    let j = i + 1;
    if (!isNameStart(src[j])) continue;
    while (j < src.length && isNameChar(src[j])) j++;
    const tag = src.slice(i + 1, j);
    if (!intrinsic.has(tag) && !components.has(tag)) continue;
    const after = src[j];
    if (!(after === ' ' || after === '\n' || after === '\t' || after === '\r' || after === '/' || after === '>')) continue;
    // Scan attributes to the matching top-level '>' while tracking quotes/braces.
    let k = j;
    let brace = 0;
    let quote = '';
    for (; k < src.length; k++) {
      const ch = src[k];
      if (quote) {
        if (ch === '\\') { k++; continue; }
        if (ch === quote) quote = '';
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
      if (ch === '{') { brace++; continue; }
      if (ch === '}') { if (brace > 0) brace--; continue; }
      if (ch === '>' && brace === 0) break;
    }
    if (k >= src.length) continue;
    const attrs = src.slice(j, k);
    const lineStart = src.lastIndexOf('\n', i) + 1;
    const lineEnd = src.indexOf('\n', k);
    const line = src.slice(lineStart, lineEnd === -1 ? undefined : lineEnd);
    if (/throw new Error|must be used inside|return\s+`|type\s+[A-Za-z0-9_]+\s*=/.test(line)) continue;
    const c = classifyControl(tag, attrs, relFile);
    c.label = labelFor(attrs, tag, line);
    controls.push(c);
    if (c.unknown) unknown.push({label: c.label, kind: c.kind, file: relFile, reason: 'no recognized handler/href'});
    i = k;
  }
  return {controls, unknown};
}

function parseNavHrefs(sidebarSrc) {
  const hrefs = [];
  const re = /href:\s*['"](\/[^'"]*)['"]/g;
  let m;
  while ((m = re.exec(sidebarSrc))) hrefs.push(m[1]);
  return [...new Set(hrefs)];
}

function parseSettingsTabs(layoutSrc) {
  const tabs = [];
  const re = /href:\s*['"](\/settings\/[^'"]*)['"]/g;
  let m;
  while ((m = re.exec(layoutSrc))) tabs.push(m[1].replace('/settings/', ''));
  return [...new Set(tabs)];
}

function topNamespaces(messages) {
  // Page-level namespace keys are PascalCase or 'campaign'; ignore metadata keys.
  return Object.keys(messages).filter((k) => /^[A-Z][A-Za-z0-9]*$/.test(k) || k === 'campaign').sort();
}

export async function buildInventory({webRoot} = {}) {
  const root = resolve(webRoot ?? fileURLToPath(new URL('..', import.meta.url)));
  const localeRoot = join(root, 'app', '[locale]');
  const pageFiles = walk(localeRoot).filter((f) => f.endsWith(`${sep}page.tsx`));
  const en = JSON.parse(readFileSync(join(root, 'messages', 'en.json'), 'utf8'));
  const vi = JSON.parse(readFileSync(join(root, 'messages', 'vi.json'), 'utf8'));
  const namespaces = topNamespaces(en);
  const sidebarFile = join(root, 'components', 'Sidebar.tsx');
  const settingsLayoutFile = join(localeRoot, 'settings', 'layout.tsx');
  const sidebarSrc = existsSync(sidebarFile) ? readFileSync(sidebarFile, 'utf8') : '';
  const settingsSrc = existsSync(settingsLayoutFile) ? readFileSync(settingsLayoutFile, 'utf8') : '';
  const navHrefs = parseNavHrefs(sidebarSrc);
  const settingsTabs = parseSettingsTabs(settingsSrc);

  const auditedNamespaces = new Set();
  const globalSources = [
    ...walk(join(root, 'app')),
    ...walk(join(root, 'components')),
  ].filter((f) => SOURCE_EXT.includes(f.slice(f.lastIndexOf('.'))));
  for (const f of globalSources) {
    const src = readFileSync(f, 'utf8');
    for (const ns of extractNamespaces(src)) auditedNamespaces.add(ns);
  }

  const pages = [];
  const unknownControls = [];
  const allControls = [];
  const usedNamespaces = new Set();
  for (const file of pageFiles.sort()) {
    const route = routeForPage(root, file);
    const sources = collectSources(root, file);
    const locNamespaces = new Set();
    const apiCalls = new Set();
    const controls = [];
    for (const {file: sourceFile, src} of sources) {
      for (const ns of extractNamespaces(src)) {
        locNamespaces.add(ns);
        usedNamespaces.add(ns);
      }
      for (const p of extractApiPaths(src)) apiCalls.add(p);
      const relFile = relative(root, sourceFile).split(sep).join('/');
      const scan = scanControls(src, relFile);
      controls.push(...scan.controls);
      for (const u of scan.unknown) unknownControls.push({...u, route});
    }
    controls.sort((a, b) => `${a.file}|${a.label}|${a.handler}`.localeCompare(`${b.file}|${b.label}|${b.handler}`));
    allControls.push(...controls);
    const navGroups = navHrefs.filter((href) => href === route || (href !== '/' && route.startsWith(href + '/')) || (href === '/settings/general' && route.startsWith('/settings')));
    const pageSettingsTabs = route.startsWith('/settings/') || route === '/settings' ? settingsTabs : [];
    pages.push({
      route,
      file: relative(root, file).split(sep).join('/'),
      localeNamespaces: [...locNamespaces].sort(),
      navGroups: [...new Set(navGroups)].sort(),
      settingsTabs: pageSettingsTabs,
      controls,
      apiCalls: [...apiCalls].sort(),
      unknownControls: controls.filter((c) => c.unknown).map((c) => ({label: c.label, kind: c.kind, file: c.file})),
    });
  }
  pages.sort((a, b) => a.route.localeCompare(b.route));

  const verdicts = Object.fromEntries(VERDICTS.map((v) => [v, 0]));
  for (const c of allControls) verdicts[c.verdict] = (verdicts[c.verdict] || 0) + 1;
  const pageRoutes = new Set(pages.map((p) => p.route));
  const unresolvedNav = navHrefs.filter((h) => !pageRoutes.has(h));
  const unresolvedSettingsTabs = settingsTabs.filter((tab) => !pageRoutes.has(`/settings/${tab}`));
  const unauditedNamespaces = namespaces.filter((ns) => !auditedNamespaces.has(ns));
  const missingMessageNamespaces = usedNamespaces.size
    ? namespaces.filter((ns) => usedNamespaces.has(ns) && !(ns in vi)).sort()
    : [];

  const totals = {
    routes: pages.length,
    controls: allControls.length,
    unknownControls: unknownControls.length,
    verdicts,
    navHrefs: navHrefs.length,
    settingsTabs: settingsTabs.length,
    namespaces: namespaces.length,
    unauditedNamespaces,
    missingMessageNamespaces,
    unresolvedNav,
    unresolvedSettingsTabs,
  };
  return {generatedAt: '2026-12-27', pages, navHrefs, settingsTabs, messageNamespaces: namespaces, totals};
}

export function assertInventoryComplete(inventory, requiredRoutes = REQUIRED_ROUTES) {
  const errors = [];
  const routes = new Set(inventory.pages.map((p) => p.route));
  for (const route of requiredRoutes) {
    if (!routes.has(route)) errors.push(`missing required route ${route}`);
  }
  for (const p of inventory.pages) {
    for (const c of p.controls) {
      if (!VERDICTS.includes(c.verdict)) errors.push(`${p.route}: control ${c.label} has invalid verdict ${c.verdict}`);
      if (c.unknown) errors.push(`${p.route}: control ${c.label} (${c.handler}) has no verdict handler`);
    }
  }
  if (inventory.totals.unknownControls !== 0) errors.push(`unknownControls=${inventory.totals.unknownControls}`);
  if (inventory.totals.verdicts.UNVERIFIED !== 0) errors.push(`UNVERIFIED=${inventory.totals.verdicts.UNVERIFIED}`);
  for (const href of inventory.navHrefs) {
    if (!routes.has(href)) errors.push(`nav href ${href} does not resolve to a page`);
  }
  for (const tab of inventory.settingsTabs) {
    if (!routes.has(`/settings/${tab}`)) errors.push(`settings tab ${tab} does not resolve to a page`);
  }
  for (const ns of inventory.totals.unauditedNamespaces) errors.push(`message namespace ${ns} is unaudited`);
  for (const ns of inventory.totals.missingMessageNamespaces) errors.push(`message namespace ${ns} missing from vi.json`);
  if (errors.length) {
    throw new Error(`UI inventory incomplete:\n- ${errors.join('\n- ')}`);
  }
  return true;
}

function renderMarkdown(inventory) {
  const lines = [];
  lines.push('# UI inventory (generated)');
  lines.push('');
  lines.push(`Totals: routes=${inventory.totals.routes} controls=${inventory.totals.controls} unknownControls=${inventory.totals.unknownControls} navHrefs=${inventory.totals.navHrefs} settingsTabs=${inventory.totals.settingsTabs} namespaces=${inventory.totals.namespaces}`);
  lines.push('');
  lines.push('| Verdict | Count |');
  lines.push('|---|---|');
  for (const v of VERDICTS) lines.push(`| ${v} | ${inventory.totals.verdicts[v] || 0} |`);
  lines.push('');
  lines.push('| Route | File | Controls | API paths | Namespaces |');
  lines.push('|---|---|---|---|---|');
  for (const p of inventory.pages) {
    lines.push(`| \`${p.route}\` | \`${p.file}\` | ${p.controls.length} | ${p.apiCalls.length} | ${p.localeNamespaces.join(', ')} |`);
  }
  return lines.join('\n') + '\n';
}

async function main() {
  const args = process.argv.slice(2);
  let outDir = '';
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out') outDir = args[++i] ?? '';
  }
  const inventory = await buildInventory({webRoot: fileURLToPath(new URL('..', import.meta.url))});
  assertInventoryComplete(inventory);
  if (outDir) {
    mkdirSync(outDir, {recursive: true});
    writeFileSync(join(outDir, 'inventory.json'), JSON.stringify(inventory, null, 2) + '\n');
    writeFileSync(join(outDir, 'inventory.md'), renderMarkdown(inventory));
  }
  console.log(`ui-inventory: routes=${inventory.totals.routes} controls=${inventory.totals.controls} unknownControls=${inventory.totals.unknownControls} navHrefs=${inventory.totals.navHrefs} settingsTabs=${inventory.totals.settingsTabs} namespaces=${inventory.totals.namespaces}`);
  console.log(`ui-inventory verdicts: ${VERDICTS.map((v) => `${v}=${inventory.totals.verdicts[v] || 0}`).join(' ')}`);
  if (outDir) console.log(`ui-inventory wrote ${join(outDir, 'inventory.json')} and ${join(outDir, 'inventory.md')}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
