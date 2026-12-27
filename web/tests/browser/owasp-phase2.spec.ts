import {test, expect} from '@playwright/test';
import {createHash} from 'node:crypto';
import {existsSync, mkdirSync, readFileSync, statSync, writeFileSync} from 'node:fs';
import {join, resolve} from 'node:path';

// OWASP Top 10 Phase 2 live-stack evidence screenshots.
// Gated: requires PWNIX_OWASP_ACCEPTANCE=1 and a real stack. No mocked API
// routes, no token logging, operator secrets must never appear.
const ENABLED = process.env.PWNIX_OWASP_ACCEPTANCE === '1';
const API_URL = (process.env.PWNIX_API_URL ?? 'http://rtd:8787').replace(/\/+$/, '');
const TOKEN_FILE = (process.env.PWNIX_TOKEN_FILE ?? '/data/auth.token').trim();
const EVIDENCE_DIR = resolve(process.env.PWNIX_EVIDENCE_DIR ?? '/evidence');
const LOCALES = (process.env.PWNIX_LOCALE ?? 'en,vi')
  .split(',')
  .map((s) => s.trim())
  .filter((s) => s === 'en' || s === 'vi');

function readToken(): string {
  if (!existsSync(TOKEN_FILE)) {
    throw new Error('operator token file is missing');
  }
  const token = readFileSync(TOKEN_FILE, 'utf8').trim();
  if (!token) throw new Error('operator token file is empty');
  return token;
}

test.describe('OWASP phase 2 live evidence', () => {
  test.skip(!ENABLED, 'live acceptance stack not enabled (PWNIX_OWASP_ACCEPTANCE!=1)');

  test('captures real stack pages (EN/VI) and verifies API data', async ({page, request}) => {
    test.setTimeout(120_000);
    const token = readToken();
    const auth = {Authorization: `Bearer ${token}`};
    // Verify backend data via authenticated API responses (not mocks).
    for (const path of ['/api/v1/readyz', '/api/v1/engagements', '/api/v1/reports?source=profile&limit=1']) {
      const resp = await request.get(`${API_URL}${path}`, {headers: auth});
      expect(resp.status(), `${path} status`).toBe(200);
      const body = await resp.text();
      expect(body).not.toContain(token);
    }
    mkdirSync(EVIDENCE_DIR, {recursive: true});
    const manifest: Array<{path: string; locale: string; page: string; sha256: string; bytes: number}> = [];
    const pages = [
      {slug: 'system', path: '/system'},
      {slug: 'runs', path: '/runs'},
      {slug: 'approvals', path: '/approvals'},
      {slug: 'findings', path: '/findings'},
      {slug: 'reports', path: '/reports'},
      {slug: 'attack-coverage', path: '/attack-coverage'},
    ];
    for (const locale of LOCALES) {
      await page.addInitScript((tok: string) => {
        try {
          window.localStorage.setItem('rt_token', tok);
        } catch {
          // ignore unavailable storage
        }
      }, token);
      for (const item of pages) {
        const url = `${API_URL}/${locale}${item.path}`;
        const resp = await page.goto(url, {waitUntil: 'networkidle'});
        expect(resp?.status(), `${url} status`).toBe(200);
        const html = await page.content();
        expect(html).not.toContain(token);
        const file = join(EVIDENCE_DIR, `${locale}-${item.slug}.png`);
        await page.screenshot({path: file, fullPage: true});
        const data = readFileSync(file);
        manifest.push({
          path: file,
          locale,
          page: item.path,
          sha256: createHash('sha256').update(data).digest('hex'),
          bytes: statSync(file).size,
        });
      }
    }
    expect(manifest.length).toBeGreaterThan(0);
    for (const entry of manifest) {
      expect(entry.bytes).toBeGreaterThan(1000);
    }
    writeFileSync(join(EVIDENCE_DIR, 'screenshot-manifest.json'), JSON.stringify({api_url: API_URL, screenshots: manifest}, null, 2) + '\n');
  });
});
