import {test, expect} from '@playwright/test';

// Env-gated browser spec for Settings -> Platforms M10 assigned-target panel.
test.describe('M10 platform settings', () => {
  test.skip(!process.env.PWNIX_E2E_BASE_URL, 'PWNIX_E2E_BASE_URL not set (truthful skip: no live stack/browser binaries)');
  for (const locale of ['en', 'vi']) {
    test(`renders assigned target panel (${locale})`, async ({page}) => {
      const errors = [];
      page.on('console', (msg) => { if (msg.type() === 'error') errors.push(msg.text()); });
      await page.goto(`${process.env.PWNIX_E2E_BASE_URL}/${locale}/settings/platforms`);
      await expect(page.getByText('assigned_sandbox')).toBeVisible();
      expect(errors).toEqual([]);
    });
  }
});
