import {test, expect} from '@playwright/test';

// Browser verification placeholder for the M9 attack-coverage page: navigates
// to the static route when a live stack is available and checks the heading.
test.describe('M9 attack coverage', () => {
  test.skip(!process.env.PWNIX_E2E_BASE_URL, 'PWNIX_E2E_BASE_URL not set');
  test('renders attack coverage heading', async ({page}) => {
    await page.goto(`${process.env.PWNIX_E2E_BASE_URL}/attack-coverage`);
    await expect(page.getByRole('heading', {level: 1})).toBeVisible();
  });
});
