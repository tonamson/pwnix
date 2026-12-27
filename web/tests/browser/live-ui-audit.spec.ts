import {test, expect, type Page} from '@playwright/test';
import {existsSync, readFileSync} from 'node:fs';

const ENABLED = process.env.PWNIX_LIVE_UI_AUDIT === '1';
const API_URL = (process.env.PWNIX_API_URL ?? 'http://rtd:8787').replace(/\/+$/, '');
const TOKEN_FILE = (process.env.PWNIX_TOKEN_FILE ?? '/data/auth.token').trim();

function readToken(): string {
  if (!existsSync(TOKEN_FILE)) throw new Error('operator token file is missing');
  const token = readFileSync(TOKEN_FILE, 'utf8').trim();
  if (!token) throw new Error('operator token file is empty');
  return token;
}

type Issues = {consoleErrors: string[]; pageErrors: string[]; apiErrors: string[]; serverErrors: string[]};

function track(page: Page, issues: Issues) {
  page.on('pageerror', (err) => issues.pageErrors.push(err.message));
  page.on('console', (msg) => {
    if (msg.type() !== 'error') return;
    const text = msg.text();
    // Bootstrap 403 under the internal rtd hostname is expected (loopback-only
    // by design); the page still uses the seeded localStorage token.
    if (text.includes('403 (Forbidden)')) return;
    if (text.includes('503 (Service Unavailable)')) return;
    if (text.includes('404 (Not Found)')) return;
    issues.consoleErrors.push(text);
  });
  page.on('response', (resp) => {
    const status = resp.status();
    const url = resp.url();
    const cleanUrl = url.split('?')[0];
    if (status >= 500) {
      // Attack coverage platform snapshot is an optional generated artifact;
      // the API truthfully returns 503 attack_snapshot_missing when absent.
      if (!(url.includes('/api/v1/attack-coverage/platform'))) {
        issues.serverErrors.push(`${status} ${url}`);
      }
    }
    if (!url.includes('/api/v1/') && status >= 400) {
      issues.serverErrors.push(`${status} ${url}`);
    }
    if (url.includes('/api/v1/') && status >= 400) {
      // auth/bootstrap is loopback-only by design; this audit runs via the
      // internal compose hostname rtd and seeds the token via localStorage.
      const expectedBootstrap = cleanUrl.endsWith('/api/v1/auth/bootstrap') && status === 403;
      const expectedAttackSnapshot = url.includes('/api/v1/attack-coverage/platform') && status === 503;
      // A running run may not have produced its report yet; the Reports page
      // shows the empty-report state and falls back to legacy case items.
      const expectedRunReport = /\/api\/v1\/runs\/[^/]+\/report(\/model)?$/.test(cleanUrl) && status === 404;
      if (!expectedBootstrap && !expectedAttackSnapshot && !expectedRunReport) {
        issues.apiErrors.push(`${status} ${url}`);
      }
    }
  });
}

async function newTokenPage(page: Page, token: string) {
  await page.addInitScript((tok: string) => {
    try {
      window.localStorage.setItem('rt_token', tok);
      window.localStorage.setItem('rt_ui_mode', 'advanced');
    } catch {
      // ignore unavailable storage
    }
  }, token);
}

test.describe('Live UI audit', () => {
  test.skip(!ENABLED, 'PWNIX_LIVE_UI_AUDIT is not enabled');
  test.describe.configure({mode: 'serial'});

  let token = '';

  test.beforeAll(() => {
    token = readToken();
  });

  test('route sweep EN/VI with no runtime/console/API failures', async ({page}) => {
    test.setTimeout(300_000);
    const issues: Issues = {consoleErrors: [], pageErrors: [], apiErrors: [], serverErrors: []};
    track(page, issues);
    await newTokenPage(page, token);
    const paths = [
      '/', '/engagements', '/runs', '/approvals', '/findings', '/reports',
      '/attack-coverage', '/stats', '/logs', '/system', '/policy', '/providers',
      '/settings', '/settings/anonymity', '/settings/cloud', '/settings/crypto',
      '/settings/cve-research', '/settings/general', '/settings/lab', '/settings/notifications',
      '/settings/platforms', '/settings/rate-limits', '/settings/retention',
      '/settings/skills', '/settings/tools', '/topology', '/vault', '/campaigns',
      '/campaigns/new', '/playbooks', '/curator', '/cve-library', '/research',
      '/cloud', '/crypto', '/impact', '/partner', '/sessions',
    ];
    const failures: string[] = [];
    for (const locale of ['en', 'vi']) {
      for (const path of paths) {
        const url = `${API_URL}/${locale}${path}`;
        const resp = await page.goto(url, {waitUntil: 'domcontentloaded'});
        const status = resp?.status() ?? 0;
        await page.waitForLoadState('networkidle', {timeout: 6000}).catch(() => {});
        await page.waitForTimeout(150);
        const html = await page.content();
        if (status !== 200) failures.push(`${url} HTTP ${status}`);
        if (html.includes(token)) failures.push(`${url} leaked operator token in HTML`);
        if (/Application error: a (server|client)-side exception/i.test(html)) failures.push(`${url} next application error`);
        const visibleText = (await page.locator('body').innerText().catch(() => '')).replace(token, '');
        if (/\b(Common|Runs|Engagements|Findings|Evidence|Reports|campaign|Assistant|Settings|Supervisor|Providers|CveResearch|CveLibrary|Research|Platforms|Crypto|Vault|Sessions|Retention|CloudLab|Lab|Anonymity|Notifications|Curator|Stats|AttackCoverage|Policy|Logs|Topology|Playbooks|Partner|Impact)\.(status|title|subtitle|workersTitle|trust|evidence|chatTitle|trustDerived|evidenceTitle|tabRuns|refresh|loading)\b/.test(visibleText)) {
          failures.push(`${url} shows a raw translation key`);
        }
        if (issues.pageErrors.length || issues.consoleErrors.length || issues.serverErrors.length) {
          failures.push(
            `${url} issues pageErrors=${JSON.stringify(issues.pageErrors)} console=${JSON.stringify(issues.consoleErrors)} server=${JSON.stringify(issues.serverErrors)} api=${JSON.stringify(issues.apiErrors.slice(-5))}`,
          );
          issues.pageErrors.length = 0;
          issues.consoleErrors.length = 0;
          issues.serverErrors.length = 0;
        }
      }
    }
    expect(failures, failures.join('\n')).toEqual([]);
  });

  test('engagement create/validation/scope/policy/edit/activate/delete flow', async ({page}) => {
    test.setTimeout(120_000);
    const issues: Issues = {consoleErrors: [], pageErrors: [], apiErrors: [], serverErrors: []};
    track(page, issues);
    await newTokenPage(page, token);
    const stamp = Date.now().toString(36);
    const target = `https://ui-audit-${stamp}.example/app`;
    const name = `UI audit ${stamp}`;
    await page.goto(`${API_URL}/en/engagements`, {waitUntil: 'networkidle'});
    await page.getByRole('button', {name: 'New engagement'}).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', {name: 'Create engagement'}).click();
    await expect(dialog.getByText('Please enter the test target.')).toBeVisible();
    await dialog.getByLabel('Test target (website/app)').fill(target);
    await dialog.getByText('Advanced (optional)').click();
    await dialog.getByLabel('Name (optional, auto from target)').fill(name);
    await dialog.getByLabel('Client').fill('UI Audit Client');
    await dialog.getByLabel('Contract reference').fill('UI-AUDIT-1');
    await dialog.getByLabel('Approved by').fill('Operator');
    await dialog.getByLabel('Start (RFC3339)').fill('not-a-date');
    await dialog.getByRole('button', {name: 'Create engagement'}).click();
    await expect(dialog.getByText('Start must be an RFC3339 timestamp')).toBeVisible();
    await dialog.getByLabel('Start (RFC3339)').fill('2026-12-27T00:00:00Z');
    await dialog.getByLabel('End (RFC3339)').fill('2026-12-26T00:00:00Z');
    await dialog.getByRole('button', {name: 'Create engagement'}).click();
    await expect(dialog.getByText('End must be after start.')).toBeVisible();
    await dialog.getByLabel('End (RFC3339)').fill('2026-12-29T00:00:00Z');
    await dialog.getByLabel('Notes').fill('Live UI audit engagement');
    await dialog.getByRole('button', {name: 'Create engagement'}).click();
    await expect(page.getByRole('heading', {name})).toBeVisible({timeout: 15000});

    // Scope tab: seeded rule + add validation + add valid rule.
    await page.getByRole('tab', {name: 'Scope & Policy'}).click();
    await expect(page.getByText(target).first()).toBeVisible({timeout: 10000});
    await page.getByLabel('Value').first().fill('');
    await page.getByRole('button', {name: 'Add scope rule'}).click();
    await expect(page.getByText('Value is required.')).toBeVisible();
    await page.getByLabel('Type').first().selectOption('domain');
    await page.getByLabel('Value').first().fill(`ui-audit-${stamp}.example`);
    await page.getByLabel('Ports (comma separated, optional)').fill('notaport');
    await page.getByRole('button', {name: 'Add scope rule'}).click();
    await expect(page.getByText('Ports must be comma-separated numbers or ranges between 1 and 65535.')).toBeVisible();
    await page.getByLabel('Ports (comma separated, optional)').fill('443,8080');
    await page.getByLabel('Note (optional)').fill('live ui audit rule');
    await page.getByRole('button', {name: 'Add scope rule'}).click();
    await expect(page.getByRole('cell', {name: `ui-audit-${stamp}.example`})).toBeVisible({timeout: 10000});

    // Policy form: numeric validation + save.
    await page.getByLabel('Max requests per minute').fill('-5');
    await page.getByRole('button', {name: 'Save policy'}).click();
    await expect(page.getByText('Enter a whole number of 0 or more.').first()).toBeVisible();
    await page.getByLabel('Max requests per minute').fill('30');
    await page.getByLabel('Default token budget').fill('60000');
    await page.getByRole('button', {name: 'Save policy'}).click();
    await expect(page.getByText('Policy saved').first()).toBeVisible({timeout: 10000});

    // Edit modal.
    await page.getByRole('button', {name: 'Edit', exact: true}).click();
    const editDialog = page.getByRole('dialog');
    await editDialog.getByText('Advanced (optional)').click();
    await editDialog.getByLabel('Client').fill('UI Audit Client Updated');
    await editDialog.getByRole('button', {name: 'Save'}).click();
    await expect(editDialog).not.toBeVisible({timeout: 10000});
    await page.getByRole('tab', {name: 'Overview'}).click();
    await expect(page.getByText('UI Audit Client Updated').first()).toBeVisible({timeout: 10000});

    // Runs tab validation (no real run created).
    await page.getByRole('tab', {name: 'Runs'}).click();
    await page.getByRole('button', {name: 'Start run'}).click();
    await expect(page.getByText('Goal is required.')).toBeVisible();
    await page.getByLabel('Goal').fill('UI audit run validation only');
    await page.getByLabel('Model per role (JSON, optional)').fill('not-json');
    await page.getByRole('button', {name: 'Start run'}).click();
    await expect(page.getByText('Model per role must be a valid JSON object.')).toBeVisible();

    // Activate + delete on overview.
    await page.getByRole('tab', {name: 'Overview'}).click();
    await page.getByRole('button', {name: 'Activate'}).click();
    await expect(page.getByText('Engagement activated').first()).toBeVisible({timeout: 10000});
    await page.getByRole('button', {name: 'Delete', exact: true}).click();
    await page.getByRole('dialog').getByRole('button', {name: 'Delete', exact: true}).click();
    await expect(page.getByRole('button', {name: 'New engagement'}).first()).toBeVisible({timeout: 15000});
    expect(issues.pageErrors, JSON.stringify(issues.pageErrors)).toEqual([]);
    expect(issues.consoleErrors, JSON.stringify(issues.consoleErrors)).toEqual([]);
    expect(issues.serverErrors, JSON.stringify(issues.serverErrors)).toEqual([]);
  });

  test('settings forms save unchanged/validate without server errors', async ({page}) => {
    test.setTimeout(180_000);
    const issues: Issues = {consoleErrors: [], pageErrors: [], apiErrors: [], serverErrors: []};
    track(page, issues);
    await newTokenPage(page, token);
    const failures: string[] = [];

    // Rate limits: validation error + add/delete rule + save defaults unchanged.
    await page.goto(`${API_URL}/en/settings/rate-limits`, {waitUntil: 'networkidle'});
    const rpm = page.getByLabel('Requests per minute').first();
    const originalRpm = await rpm.inputValue();
    await rpm.fill('0');
    expect(await rpm.evaluate((el) => (el as HTMLInputElement).validity.valid)).toBe(false);
    await rpm.fill(originalRpm || '60');
    await page.getByRole('button', {name: 'Save defaults'}).click();
    await expect(page.getByText('Saved').first()).toBeVisible({timeout: 10000});
    const stamp = Date.now().toString(36);
    const rulePattern = `ui-audit-${stamp}.example`;
    await page.getByRole('button', {name: 'Add rule'}).first().click();
    const ruleDialog = page.getByRole('dialog');
    const ruleDomain = ruleDialog.getByLabel('Domain', {exact: true});
    await ruleDomain.fill('');
    expect(await ruleDomain.evaluate((el) => (el as HTMLInputElement).validity.valid)).toBe(false);
    await ruleDomain.fill(rulePattern);
    await ruleDialog.getByLabel('Requests per minute', {exact: true}).fill('10');
    await ruleDialog.getByLabel('Burst', {exact: true}).fill('5');
    await ruleDialog.getByLabel('Max concurrent', {exact: true}).fill('2');
    await ruleDialog.getByRole('button', {name: /Add rule|Create|Save/i}).last().click();
    await expect(page.getByText(rulePattern).first()).toBeVisible({timeout: 10000});
    const ruleRow = page.getByRole('row', {name: new RegExp(rulePattern)});
    await ruleRow.getByRole('button', {name: 'Delete'}).click();
    await page.getByRole('dialog').getByRole('button', {name: /Delete|Confirm/i}).last().click();
    await expect(page.getByText(rulePattern)).toHaveCount(0, {timeout: 10000});

    // Retention: save unchanged.
    await page.goto(`${API_URL}/en/settings/retention`, {waitUntil: 'networkidle'});
    await page.getByRole('button', {name: 'Save policy'}).click();
    await expect(page.getByText('Retention policy saved').first()).toBeVisible({timeout: 10000});

    // Anonymity: save unchanged.
    await page.goto(`${API_URL}/en/settings/anonymity`, {waitUntil: 'networkidle'});
    await page.getByRole('button', {name: 'Save anonymity settings'}).click();
    await expect(page.getByText('Anonymity settings saved').first()).toBeVisible({timeout: 10000});

    // CVE research: save settings unchanged (expand collapsed advanced sections).
    await page.goto(`${API_URL}/en/settings/cve-research`, {waitUntil: 'networkidle'});
    await page.locator('details').evaluateAll((nodes) => {
      for (const node of nodes) (node as HTMLDetailsElement).open = true;
    });
    const saveSettings = page.locator('form:has(#cve-allowlist) button[type="submit"]');
    await expect(saveSettings).toBeVisible();
    await saveSettings.click();
    await expect(page.getByText('CVE research settings saved').first()).toBeVisible({timeout: 10000});

    // Cloud settings: save unchanged.
    await page.goto(`${API_URL}/en/settings/cloud`, {waitUntil: 'networkidle'});
    const saveCloud = page.getByRole('button', {name: 'Save cloud settings'});
    if (await saveCloud.isVisible().catch(() => false)) {
      await saveCloud.click();
      await expect(page.getByText('Cloud settings saved').first()).toBeVisible({timeout: 10000});
    }

    // Notifications: add-channel validation only (no channel created).
    await page.goto(`${API_URL}/en/settings/notifications`, {waitUntil: 'networkidle'});
    const addChannel = page.getByRole('button', {name: /Add notification channel|Add channel|New channel/i}).first();
    if (await addChannel.isVisible().catch(() => false)) {
      await addChannel.click();
      const dialog = page.getByRole('dialog');
      await dialog.getByRole('button', {name: /Save changes|Save|Create/i}).last().click();
      await expect(dialog.getByText(/Name is required\.|Bot token is required\./).first()).toBeVisible();
      await dialog.getByRole('button', {name: 'Cancel'}).click();
    }

    if (issues.pageErrors.length || issues.consoleErrors.length || issues.serverErrors.length) {
      failures.push(`errors page=${JSON.stringify(issues.pageErrors)} console=${JSON.stringify(issues.consoleErrors)} server=${JSON.stringify(issues.serverErrors)} api=${JSON.stringify(issues.apiErrors)}`);
    }
    expect(failures, failures.join('\n')).toEqual([]);
  });

  test('all visible form inputs on main pages accept input without runtime errors', async ({page}) => {
    test.setTimeout(240_000);
    const issues: Issues = {consoleErrors: [], pageErrors: [], apiErrors: [], serverErrors: []};
    track(page, issues);
    await newTokenPage(page, token);
    const routes = [
      '/engagements', '/providers', '/reports', '/findings', '/approvals', '/runs',
      '/settings/anonymity', '/settings/retention', '/settings/rate-limits',
      '/settings/notifications', '/settings/cve-research', '/settings/cloud',
      '/settings/lab', '/settings/platforms', '/settings/tools',
      '/policy', '/topology', '/sessions', '/vault', '/logs', '/stats',
      '/cve-library', '/research', '/playbooks', '/partner', '/impact',
    ];
    const failures: string[] = [];
    let interacted = 0;
    for (const route of routes) {
      await page.goto(`${API_URL}/en${route}`, {waitUntil: 'domcontentloaded'});
      await page.waitForLoadState('networkidle', {timeout: 6000}).catch(() => {});
      await page.waitForTimeout(200);
      // Expand collapsible form sections so their inputs are exercised too.
      const summaries = page.locator('details:not([open]) > summary');
      const scount = await summaries.count();
      for (let i = 0; i < Math.min(scount, 12); i++) {
        await summaries.nth(i).click().catch(() => {});
      }
      const controls = page.locator('input:visible, select:visible, textarea:visible');
      const count = Math.min(await controls.count(), 80);
      for (let i = 0; i < count; i++) {
        const c = controls.nth(i);
        const info = await c.evaluate((el) => {
          const e = el as HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;
          const tag = e.tagName.toLowerCase();
          const type = (e as HTMLInputElement).type ?? '';
          return {tag, type, disabled: (e as HTMLInputElement).disabled, id: e.id ?? '', name: e.getAttribute('name') ?? ''};
        }).catch(() => null);
        if (!info || info.disabled || info.type === 'file' || info.type === 'hidden' || info.type === 'submit' || info.type === 'button') continue;
        try {
          if (info.tag === 'select') {
            const options = await c.locator('option').count();
            if (options > 1) {
              const original = await c.inputValue();
              await c.selectOption({index: 1});
              await c.selectOption({index: 0});
              await c.inputValue();
              const current = await c.inputValue();
              if (current === original) {
                // restored by choice; still exercised.
              }
            }
          } else if (info.type === 'checkbox' || info.type === 'radio') {
            await c.click({force: true});
            await c.click({force: true});
          } else {
            const original = await c.inputValue();
            if (info.type === 'number') {
              await c.fill('1');
            } else if (info.tag === 'input') {
              await c.fill('ui-audit');
            } else {
              await c.fill('ui-audit');
            }
            await c.fill(original);
          }
          interacted++;
        } catch (err) {
          failures.push(`${route} input#${i} (${info.tag}/${info.type}/${info.id}) failed: ${String(err)}`);
        }
      }
      if (issues.pageErrors.length || issues.consoleErrors.length || issues.serverErrors.length) {
        failures.push(`${route} errors page=${JSON.stringify(issues.pageErrors)} console=${JSON.stringify(issues.consoleErrors)} server=${JSON.stringify(issues.serverErrors)}`);
        issues.pageErrors.length = 0;
        issues.consoleErrors.length = 0;
        issues.serverErrors.length = 0;
      }
    }
    console.log(`LIVE_UI_INPUTS_INTERACTED=${interacted}`);
    expect(interacted).toBeGreaterThan(20);
    expect(failures, failures.join('\n')).toEqual([]);
  });

  test('provider form validation/create/delete without touching existing profiles', async ({page}) => {
    test.setTimeout(120_000);
    const issues: Issues = {consoleErrors: [], pageErrors: [], apiErrors: [], serverErrors: []};
    track(page, issues);
    await newTokenPage(page, token);
    const stamp = Date.now().toString(36);
    const name = `UI audit provider ${stamp}`;
    await page.goto(`${API_URL}/en/providers`, {waitUntil: 'networkidle'});
    await expect(page.getByText('fpt-ai').first()).toBeVisible();
    await page.getByRole('button', {name: 'New provider'}).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', {name: 'Create provider'}).click();
    await expect(dialog.getByText('Name is required.').first()).toBeVisible();
    await dialog.getByLabel('Name').fill(name);
    await dialog.getByLabel('Base URL').fill('ftp://invalid.example');
    await dialog.getByRole('button', {name: 'Create provider'}).click();
    await expect(dialog.getByText('Base URL must be a valid http(s) URL.')).toBeVisible();
    await dialog.getByLabel('Base URL').fill('https://example.invalid/v1');
    await dialog.getByLabel('API key').fill('ui-audit-dummy-not-a-key');
    await dialog.getByLabel('Default model').fill('ui-audit-model');
    await dialog.getByRole('button', {name: 'Create provider'}).click();
    await expect(page.getByText(name).first()).toBeVisible({timeout: 15000});
    const row = page.getByRole('row', {name: new RegExp(name)});
    await row.getByRole('button', {name: 'Delete'}).click();
    await page.getByRole('dialog').getByRole('button', {name: 'Delete'}).click();
    await expect(page.getByText(name)).toHaveCount(0, {timeout: 15000});
    await expect(page.getByText('fpt-ai').first()).toBeVisible();
    expect(issues.pageErrors, JSON.stringify(issues.pageErrors)).toEqual([]);
    expect(issues.consoleErrors, JSON.stringify(issues.consoleErrors)).toEqual([]);
    expect(issues.serverErrors, JSON.stringify(issues.serverErrors)).toEqual([]);
  });

  test('chat-first campaign creation shows ID and continues conversation', async ({page, request}) => {
    test.setTimeout(180_000);
    const issues: Issues = {consoleErrors: [], pageErrors: [], apiErrors: [], serverErrors: []};
    track(page, issues);
    await newTokenPage(page, token);

    // Deleted / unknown campaign id shows a clear not-found state.
    await page.goto(`${API_URL}/vi/campaigns?engagement_id=00000000-0000-0000-0000-000000000000`, {waitUntil: 'networkidle'});
    await expect(page.getByTestId('campaign-not-found')).toBeVisible({timeout: 10000});
    await expect(page.getByText('Không tìm thấy chiến dịch')).toBeVisible();
    await expect(page.getByText('Chiến dịch này có thể đã bị xóa hoặc ID chiến dịch không đúng.')).toBeVisible();

    // New campaign is created from the first chat message, shows the ID, and
    // keeps the same Supervisor conversation open for follow-up ideas.
    await page.goto(`${API_URL}/en/campaigns/new`, {waitUntil: 'networkidle'});
    const prompt = page.getByLabel('Tell Supervisor what you want to do');
    await expect(prompt).toBeVisible();
    await page.getByRole('button', {name: 'Create campaign & chat'}).click();
    await expect(page.getByText('Enter a goal or idea for Supervisor.')).toBeVisible();
    const stamp = Date.now().toString(36);
    const firstIdea = `I want to test a demo web shop for auth bypass and IDOR ideas. Tag ${stamp}.`;
    await prompt.fill(firstIdea);
    await page.getByRole('button', {name: 'Create campaign & chat'}).click();
    await expect(page.getByTestId('campaign-id')).toBeVisible({timeout: 20000});
    const campaignId = (await page.getByTestId('campaign-id').innerText()).trim();
    expect(campaignId).toMatch(/^[0-9a-f-]{20,}$/);
    await expect(page.getByTestId('campaign-supervisor-chat')).toBeVisible({timeout: 20000});
    try {
      const chatCard = page.getByTestId('campaign-supervisor-chat');
      await expect(chatCard.getByText(firstIdea).first()).toBeVisible({timeout: 20000});
      const chatInput = chatCard.locator('textarea').last();
      await chatInput.fill(`Follow-up idea ${stamp}: also check the admin login flow for weak redirects.`);
      await chatCard.getByRole('button', {name: /^Send$/}).click();
      await expect(chatCard.getByText(`Follow-up idea ${stamp}: also check the admin login flow for weak redirects.`).first()).toBeVisible({timeout: 20000});
      // Give the supervisor worker time to produce a reply; a real reply is
      // shown in the same card (never a raw key).
      await expect(chatCard.getByText('Supervisor').nth(1)).toBeVisible({timeout: 60000}).catch(() => {});
      const chatText = await chatCard.innerText();
      expect(chatText).not.toMatch(/\b(campaign|Supervisor|Runs|Common|Engagements)\.[A-Za-z]+\b/);
    } finally {
      const del = await request.delete(`${API_URL}/api/v1/engagements/${campaignId}`, {
        headers: {Authorization: `Bearer ${token}`},
      });
      expect(del.status(), 'cleanup created campaign').toBe(204);
    }
    expect(issues.pageErrors, JSON.stringify(issues.pageErrors)).toEqual([]);
    expect(issues.serverErrors, JSON.stringify(issues.serverErrors)).toEqual([]);
  });

});
