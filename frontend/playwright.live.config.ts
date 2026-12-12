import { defineConfig, devices } from '@playwright/test'

// Live click-through against a running install (the sandbox VM, never CI): e2e/live/ only.
// Base URL and credentials come from the environment only: CS_LIVE_URL, CS_LIVE_USER, CS_LIVE_PASSWORD.
// No trace and no stored session, so no credential lands in an artefact; a screenshot only when a step fails.
export default defineConfig({
  testDir: './e2e/live',
  outputDir: 'test-results/live',
  workers: 1,
  retries: 0,
  forbidOnly: true,
  timeout: 300_000,
  reporter: 'list',
  use: {
    ...devices['Desktop Chrome'],
    baseURL: process.env.CS_LIVE_URL,
    ignoreHTTPSErrors: process.env.CS_LIVE_IGNORE_TLS === '1',
    trace: 'off',
    video: 'off',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'live' }],
})
