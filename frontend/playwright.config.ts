import { existsSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { defineConfig, devices } from '@playwright/test'

// Five server instances (tests/e2e/server.py): fresh on PORT (setup wizard), seeded on PORT + 1,
// totp on PORT + 2 (its own admin, so enrolling a factor cannot revoke the seeded one), a
// second fresh instance on PORT + 3 for the visual spec's wizard steps, and a second seeded
// instance on PORT + 4 that only the visual spec uses.
// CS_E2E_BASE_URL points every project at an existing instance instead (VM mode).
//
// Parallelism: every project talks to its own server instance(s), so two projects may run at once
// (workers: 2). A project whose specs share their instance's *mutable* state keeps one worker (chromium,
// wizard, totp); the visual project only reads its seeded instance (page.route pins every answer) and is
// split across three files, so it may use two. The long visual project then runs beside chromium, and
// its files beside each other, instead of after them.
const PORT = Number(process.env.CS_E2E_PORT ?? '8801')
const vm = process.env.CS_E2E_BASE_URL
const url = (p: number) => vm ?? `http://127.0.0.1:${p}`
if (!vm) process.env.CS_E2E_STATE_DIR ??= mkdtempSync(join(tmpdir(), 'cs-e2e-')) // read by the server and the fixtures
const grepInvert = vm ? /@fake-only/ : undefined
// CI's e2e job builds the SPA in place before `npm run e2e` (shared ci.yml, spa-build-in-place), so only
// a local run (or a CI run without a build) builds here.
const build = process.env.CI && existsSync('dist/index.html') ? '' : 'npm run build && '

export default defineConfig({
  testDir: './e2e',
  workers: 2,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  grepInvert,
  use: {
    trace: 'retain-on-failure',
    ignoreHTTPSErrors: process.env.CS_E2E_IGNORE_TLS === '1',
    launchOptions: { args: process.env.CI ? ['--no-sandbox', '--disable-dev-shm-usage'] : [] },
  },
  projects: [
    { name: 'wizard', testMatch: 'setup-wizard.spec.ts', workers: 1, use: { ...devices['Desktop Chrome'], baseURL: url(PORT) } },
    { name: 'login', testMatch: 'auth.setup.ts', workers: 1, use: { ...devices['Desktop Chrome'], baseURL: url(PORT + 1) } },
    {
      name: 'chromium',
      testIgnore: ['setup-wizard.spec.ts', 'auth.setup.ts', 'totp.spec.ts', 'visual*.spec.ts', 'docs-screenshots.spec.ts', '**/live/**'], // e2e/live/: playwright.live.config.ts
      dependencies: ['login'],
      workers: 1,
      use: { ...devices['Desktop Chrome'], baseURL: url(PORT + 1), storageState: 'e2e/.auth/admin.json' },
    },
    // the third child; @fake-only, so VM mode's grepInvert drops it (a factor is never enrolled there).
    // It logs in and out repeatedly and re-renders the login form between steps, so it runs once the parallel
    // pair is done: on a busy runner its login fills raced the re-render (element detached from the DOM) when it
    // shared the box with visual + chromium.
    { name: 'totp', testMatch: 'totp.spec.ts', dependencies: ['chromium', 'visual'], workers: 1, use: { ...devices['Desktop Chrome'], baseURL: url(PORT + 2) } },
    // every route on the visual spec's own seeded instance (PORT + 4), the wizard on PORT + 3 (the spec
    // opens that context itself). @fake-only. auth.setup.ts keys the password file and storage state on the
    // project name. VM mode drops the visual specs, so it keeps them on the one shared login there.
    ...(vm ? [] : [{ name: 'visual-login', testMatch: 'auth.setup.ts', workers: 1, use: { ...devices['Desktop Chrome'], baseURL: url(PORT + 4) } }]),
    {
      // Three files (visual.spec.ts routes, visual-states.spec.ts, visual-setup.spec.ts) split the ~190 s
      // serial project into units a second worker can take; the pod has 4 CPUs and used about one. The files
      // only read the seeded instance (page.route pins every answer) and the wizard's admin creation is on
      // its own PORT + 3 server, so a second worker is safe. src/nav.visual.test.ts still reads the full
      // ROUTES table from visual.spec.ts.
      name: 'visual',
      testMatch: 'visual*.spec.ts',
      dependencies: [vm ? 'login' : 'visual-login'],
      workers: 2,
      use: { ...devices['Desktop Chrome'], baseURL: url(PORT + 4), storageState: vm ? 'e2e/.auth/admin.json' : 'e2e/.auth/visual.json' },
    },
    // The docs screenshots (docs/assets/screenshots): only when asked for, never in CI or the default run. They
    // read the visual instance (PORT + 4) with every list pinned by page.route, and write PNGs into docs/.
    ...(process.env.CS_DOCS_SHOTS === '1' && !vm
      ? [{
          name: 'docs-shots',
          testMatch: 'docs-screenshots.spec.ts',
          dependencies: ['visual-login'],
          workers: 1,
          use: { ...devices['Desktop Chrome'], baseURL: url(PORT + 4), storageState: 'e2e/.auth/visual.json', viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1, reducedMotion: 'reduce' as const },
        }]
      : []),
  ],
  webServer: vm
    ? undefined
    : {
        command: `${build}python ../tests/e2e/server.py`,
        // The totp child starts last, once the other four are healthy, so its health is the signal that all are up.
        url: `http://127.0.0.1:${PORT + 2}/api/health`,
        timeout: 180_000,
        reuseExistingServer: !process.env.CI,
      },
})
