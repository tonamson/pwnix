import {defineConfig} from '@playwright/test';

// Browser specs share the static-export-out test server pattern: each spec
// serves `web/out` itself and mocks API routes with page.route(). No webServer
// is required. `testMatch` is restricted so node:test files under tests/*.test.mjs
// are never picked up when Playwright is invoked without an explicit path.
export default defineConfig({
  testDir: '.',
  testMatch: ['e2e/**/*.spec.ts', 'tests/browser/**/*.spec.mjs', 'tests/browser/**/*.spec.ts'],
  fullyParallel: false,
  workers: 1,
  timeout: 45_000,
  expect: {timeout: 10_000},
  reporter: [['list']],
  use: {
    headless: true,
    actionTimeout: 10_000,
    navigationTimeout: 20_000,
    trace: 'off',
  },
});
