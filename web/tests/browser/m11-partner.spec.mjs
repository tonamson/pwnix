import {test, expect} from '@playwright/test';
import {existsSync} from 'node:fs';
import {join, resolve} from 'node:path';

// Static-export browser checks for M11 Partner + Settings → Anonymity.
// Truthful skip when the static export / verified browser environment is absent.
const OUT = resolve(process.cwd(), 'out');
const READY = existsSync(join(OUT, 'en', 'partner.html')) && existsSync(join(OUT, 'en', 'settings', 'anonymity.html'));
test.skip(!READY && !process.env.PWNIX_WEB_BROWSER_SMOKE, 'M11 partner static export/browser smoke not configured');

test('partner dashboard and settings anonymity render', async ({page}) => {
  await page.goto('/en/partner');
  await expect(page.getByTestId('partner-page')).toBeVisible();
  await expect(page.getByRole('heading', {level: 1})).toBeVisible();
  await page.goto('/en/settings/anonymity');
  await expect(page.getByTestId('anonymity-settings')).toBeVisible();
  await expect(page.getByText(/Tor status/i)).toBeVisible();
});
