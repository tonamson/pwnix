import {test, expect} from '@playwright/test';
import {existsSync, readFileSync} from 'node:fs';

const ENABLED = process.env.PWNIX_WORKERS_LIVE === '1';
const API_URL = (process.env.PWNIX_API_URL ?? 'http://rtd:8787').replace(/\/+$/, '');
const TOKEN_FILE = (process.env.PWNIX_TOKEN_FILE ?? '/data/auth.token').trim();

function readToken(): string {
  if (!existsSync(TOKEN_FILE)) throw new Error('token missing');
  return readFileSync(TOKEN_FILE, 'utf8').trim();
}

test.describe('Live worker visibility', () => {
  test.skip(!ENABLED, 'PWNIX_WORKERS_LIVE not enabled');

  test('shows live worker counts, input, output, messages and tool calls in real time', async ({page, request}) => {
    test.setTimeout(180_000);
    const token = readToken();
    const auth = {Authorization: `Bearer ${token}`};
    const engResp = await request.get(`${API_URL}/api/v1/engagements`, {headers: auth});
    expect(engResp.status()).toBe(200);
    const engBody = await engResp.json();
    const eng = (engBody.data ?? []).find((e: {name?: string}) => (e.name ?? '').includes('OWASP Phase 2'));
    expect(eng, 'acceptance lab engagement exists').toBeTruthy();
    const runsResp = await request.get(`${API_URL}/api/v1/runs?engagement_id=${eng.id}`, {headers: auth});
    expect(runsResp.status()).toBe(200);
    const runsBody = await runsResp.json();
    const run = runsBody.data?.[0];
    expect(run, 'acceptance run exists').toBeTruthy();

    const apiWorkers = await request.get(`${API_URL}/api/v1/runs/${run.id}/workers`, {headers: auth});
    expect(apiWorkers.status()).toBe(200);
    const workersBody = await apiWorkers.json();
    expect(workersBody.summary.total).toBeGreaterThan(0);
    expect(workersBody.workers.length).toBeGreaterThan(0);

    const errors: string[] = [];
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
    page.on('console', (msg) => {
      if (msg.type() === 'error' && !msg.text().includes('403 (Forbidden)')) errors.push(`console: ${msg.text()}`);
    });
    await page.addInitScript((tok: string) => {
      try {
        window.localStorage.setItem('rt_token', tok);
        window.localStorage.setItem('rt_ui_mode', 'advanced');
      } catch {}
    }, token);

    await page.goto(`${API_URL}/en/engagements?id=${eng.id}`, {waitUntil: 'networkidle'});
    const panel = page.getByTestId('run-workers');
    await expect(panel).toBeVisible({timeout: 20000});
    const summary = page.getByTestId('run-workers-summary');
    await expect(summary).toBeVisible();
    const summaryText = await summary.innerText();
    expect(summaryText).toContain('Running:');
    expect(summaryText).toContain('Total workers:');
    expect(await page.locator('[data-testid^="run-worker-"]').filter({hasNot: page.locator('[data-testid^="run-worker-messages-"]')}).count()).toBeGreaterThan(0);

    // Detailed input/output blocks and worker messages/tool calls are present.
    const inputBlocks = await page.locator('[data-testid^="run-worker-input-"]').allInnerTexts();
    const outputBlocks = await page.locator('[data-testid^="run-worker-output-"]').allInnerTexts();
    expect(inputBlocks.join('\n').length).toBeGreaterThan(20);
    expect(inputBlocks.some((t) => t.includes('instructions') || t.includes('goal'))).toBe(true);
    expect(outputBlocks.length).toBeGreaterThan(0);

    const firstSnapshot = await panel.innerText();
    await page.waitForTimeout(5000);
    const workerMessages = page.locator('[data-testid^="run-worker-messages-"]');
    let messageText = '';
    if (await workerMessages.count()) {
      messageText = await workerMessages.first().innerText();
    } else {
      const toggle = panel.getByRole('button', {name: /Show messages/i}).first();
      if (await toggle.isVisible().catch(() => false)) {
        await toggle.click();
        messageText = await panel.locator('[data-testid^="run-worker-messages-"]').first().innerText();
      }
    }
    expect(messageText.length, 'worker message text is visible').toBeGreaterThan(10);

    // Live polling refreshes the panel while the run is active.
    await expect.poll(async () => panel.innerText(), {timeout: 60000, intervals: [2000]}).not.toBe(firstSnapshot);
    const html = await page.content();
    expect(html).not.toContain(token);
    expect(html).not.toMatch(/\b(Runs|Engagements|Common)\.[A-Za-z]+\b/);
    expect(errors, errors.join('\n')).toEqual([]);
  });
});
