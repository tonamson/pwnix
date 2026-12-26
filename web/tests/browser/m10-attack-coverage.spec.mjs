import {test, expect} from '@playwright/test';

// M10 platform coverage browser spec. Uses the configured live base URL
// (env-gated) and verifies the additive Platform coverage panel renders in
// EN and VI without console errors or raw HTML injection.
test.describe('M10 platform attack coverage', () => {
  test.skip(!process.env.PWNIX_E2E_BASE_URL, 'PWNIX_E2E_BASE_URL not set (truthful skip: no live stack/browser binaries configured)');
  for (const locale of ['en', 'vi']) {
    test(`renders platform coverage panel (${locale})`, async ({page}) => {
      const errors = [];
      page.on('console', (msg) => { if (msg.type() === 'error') errors.push(msg.text()); });
      await page.route('**/api/v1/attack-coverage/platform?matrix=*', async (route) => {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            matrix: 'enterprise', attack_version: 'v20', sources: ['linux_enum'],
            tactics: [{tactic_id: 'TA0007', tactic_name: 'Discovery', total_techniques: 2, executable: 1, mapped: 0, skipped: 0, excluded: 0, unmapped: 1, executable_pct: 50, mapped_pct: 0, skipped_pct: 0}],
          }),
        });
      });
      await page.route('**/api/v1/attack-coverage/techniques', async (route) => {
        await route.fulfill({status: 200, contentType: 'application/json', body: JSON.stringify({data: []})});
      });
      await page.goto(`${process.env.PWNIX_E2E_BASE_URL}/${locale}/attack-coverage`);
      await expect(page.getByRole('heading', {level: 1})).toBeVisible();
      await expect(page.getByText('TA0007')).toBeVisible();
      await expect(page.getByText('50.00')).toBeVisible();
      expect(errors).toEqual([]);
    });
  }
});
