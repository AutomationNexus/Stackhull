import { expect, test, type BrowserContext, type Page, type Request } from '@playwright/test'

/*
 * Live click-through: every route and the app-detail tabs of three representative apps on a real
 * install, read-only. It targets the post-redesign shell and the UI.md selector contract (the sidebar's
 * Main navigation, the topbar's Recent events, the page's own level-1 heading inside the main landmark). Never collected by CI (the default playwright.config.ts ignores e2e/live/):
 *
 *   CS_LIVE_URL=https://cs.example.com CS_LIVE_USER=<user> CS_LIVE_PASSWORD=<password> \
 *     npx playwright test --config playwright.live.config.ts
 *
 * Optional: CS_LIVE_VPN_APP (a VPN-routed app, default qbittorrent), CS_LIVE_AUTH_APP (an `auth: app` app,
 * default seerr), CS_LIVE_CUSTOM_APP (default: the first installed custom app), CS_LIVE_IGNORE_TLS=1, and
 * CS_LIVE_REQUIRE_SHELL=1 to require the 7th tab (Shell exists only while the shell is enabled in Settings > Auth).
 *
 * It opens pages and tabs only. It never clicks a button that acts (Connect, Reveal, Copy, Rotate, Re-harvest,
 * Restart, Save, Sync, Test, Update, Remove, ...), and the session stays in memory: nothing is stored on disk.
 * Every page and tab must load without a console error, a `securitypolicyviolation` event or an unexpected
 * 4xx/5xx response. Selectors are roles and accessible names only.
 */

const USER = process.env.CS_LIVE_USER ?? ''
const PASSWORD = process.env.CS_LIVE_PASSWORD ?? ''
const TABS = ['Overview', 'Settings', 'Connections', 'Credentials', 'Logs', 'Actions'] // plus Shell when enabled
const REQUIRE_SHELL = process.env.CS_LIVE_REQUIRE_SHELL === '1'
const SETTLE_MS = 1000 // late effects and renders after the last request finished
// The 4xx answers the panel expects and renders as a state (each is a documented "nothing yet" answer).
const EXPECTED_4XX = new Set([
  '404 GET /api/migrate/dry-run/latest', // no v1 dry-run report yet (pages/system/Migration.tsx)
])

// Not serial: a failing test restarts the worker and logs in again, so the remaining pages are still visited.

let context: BrowserContext
let page: Page
let where = 'login'
let loggedIn = false
let problems: string[] = []
const inflight = new Set<Request>()

/** The problems seen since the last call; each step asserts its own list is empty. */
function take(): string[] {
  const seen = problems
  problems = []
  return seen
}

function watch(p: Page) {
  p.on('console', (m) => {
    // a failed response is reported by the response listener below, with its method and path
    if (m.type() === 'error' && !/the server responded with a status of \d+/.test(m.text())) {
      problems.push(`console error on ${where}: ${m.text()}`)
    }
  })
  p.on('pageerror', (e) => problems.push(`uncaught error on ${where}: ${e.message}`))
  p.on('response', (r) => {
    inflight.delete(r.request()) // answered; a body nobody reads never fires requestfinished
    if (r.status() < 400) return
    const path = new URL(r.url()).pathname
    if (!loggedIn && r.status() === 401 && path === '/api/auth/session') return // the anonymous check before login
    const seen = `${r.status()} ${r.request().method()} ${path}`
    if (!EXPECTED_4XX.has(seen)) problems.push(`${seen} on ${where}`)
  })
  p.on('request', (r) => inflight.add(r))
  p.on('requestfinished', (r) => inflight.delete(r))
  p.on('requestfailed', (r) => inflight.delete(r))
}

/** Wait until every request except the long-lived streams (log and job EventSources, the shell socket) is done. */
async function quiet() {
  const pending = () => [...inflight].filter((r) => !['eventsource', 'websocket'].includes(r.resourceType()))
  try {
    await expect.poll(() => pending().length, { timeout: 30_000, intervals: [250] }).toBe(0)
  } catch {
    // report what hangs and go on: one stuck request must not hide the rest of the pages
    for (const r of pending()) {
      problems.push(`no answer after 30 s on ${where}: ${r.method()} ${new URL(r.url()).pathname}`)
      inflight.delete(r)
    }
  }
  await page.waitForTimeout(SETTLE_MS)
}

/** The page's own level-1 heading (PageHeader), inside the main landmark; the topbar crumbs are not headings. */
function heading(name?: string) {
  return page.getByRole('main').getByRole('heading', { level: 1, ...(name ? { name, exact: true } : {}) })
}

function clean(step: string) {
  expect.soft(take(), `${step}: console errors, CSP violations or unexpected 4xx/5xx`).toEqual([])
}

test.beforeAll(async ({ browser }, info) => {
  const { baseURL, ignoreHTTPSErrors } = info.project.use
  if (!baseURL || !USER || !PASSWORD) throw new Error('set CS_LIVE_URL, CS_LIVE_USER and CS_LIVE_PASSWORD')
  context = await browser.newContext({ baseURL, ignoreHTTPSErrors })
  await context.exposeFunction('__wp44CspViolation', (directive: string, blocked: string) => {
    problems.push(`CSP violation on ${where}: ${directive} blocked ${blocked || '(inline)'}`)
  })
  await context.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      const report = (window as unknown as { __wp44CspViolation?: (d: string, b: string) => void }).__wp44CspViolation
      void report?.(e.violatedDirective, e.blockedURI)
    })
  })
  page = await context.newPage()
  watch(page)
  await page.goto('/login')
  await page.getByLabel('Username').fill(USER)
  await page.getByLabel('Password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('button', { name: 'Log out' })).toBeVisible()
  loggedIn = true
})

test.afterAll(async () => {
  if (!context) return
  where = 'logout'
  if (loggedIn) {
    // end the session on the server too; the last page may sit outside the shell (no sidebar)
    await page.goto('/').catch(() => undefined)
    await page.getByRole('button', { name: 'Log out' }).click({ timeout: 15_000 }).catch(() => undefined)
  }
  await context.close()
})

test('login lands on the dashboard', async () => {
  where = '/'
  await expect(heading('Dashboard')).toBeVisible()
  await quiet()
  clean('login and dashboard')
})

test('every route in the main navigation', async () => {
  const nav = page.getByRole('navigation', { name: 'StackHull main' })
  const links = nav.getByRole('link')
  const routes: { name: string; href: string }[] = []
  for (const link of await links.all()) {
    // the aria-label is the link's name even when the collapsed rail clips the visible label
    routes.push({ name: (await link.getAttribute('aria-label')) ?? '', href: (await link.getAttribute('href')) ?? '' })
  }
  expect(routes.length, 'the main navigation lists the pages').toBeGreaterThan(5)
  for (const r of routes) {
    await test.step(`${r.name} (${r.href})`, async () => {
      where = r.href
      // By href, not by name: the "Needs attention" link's name carries the live count, which can change
      // between reading it above and clicking here.
      await nav.locator(`a[href="${r.href}"]`).click()
      await expect(page).toHaveURL((u) => u.pathname === r.href)
      await expect(heading()).toBeVisible()
      await quiet()
      clean(r.href)
    })
  }
})

test('the topbar: recent events and the jobs link', async () => {
  await test.step('Recent events opens and closes', async () => {
    where = '/ recent events'
    await page.goto('/')
    await expect(heading('Dashboard')).toBeVisible()
    const toggle = page.getByRole('button', { name: 'Recent events' })
    await toggle.click()
    await expect(page.getByRole('group', { name: 'Recent events' })).toBeVisible()
    await quiet()
    await page.keyboard.press('Escape')
    await expect(toggle).toHaveAttribute('aria-expanded', 'false')
    clean(where)
  })
  await test.step('the jobs link opens Jobs', async () => {
    where = '/jobs (jobs link)'
    await page.getByRole('link', { name: /^Jobs: / }).click()
    await expect(page).toHaveURL((u) => u.pathname === '/jobs')
    await expect(heading('Jobs')).toBeVisible()
    await quiet()
    clean(where)
  })
})

test('routes outside the navigation', async () => {
  await test.step('/store/custom/new', async () => {
    where = '/store/custom/new'
    await page.goto('/store/custom/new')
    await expect(heading('Custom app')).toBeVisible()
    await quiet()
    clean(where)
  })
  await test.step('/setup after setup returns to the dashboard', async () => {
    where = '/setup'
    await page.goto('/setup')
    await expect(page).toHaveURL((u) => u.pathname === '/')
    await expect(heading('Dashboard')).toBeVisible()
    await quiet()
    clean(where)
  })
  await test.step('an unknown path', async () => {
    where = '/no-such-page'
    await page.goto('/no-such-page')
    await expect(heading('Page not found')).toBeVisible()
    await quiet()
    clean(where)
  })
})

interface AppRow {
  id: string
  installed: boolean
  source: string
}

/** The installed apps, fetched by the page itself so the request carries the browser's own session cookie. */
async function installedApps(): Promise<AppRow[]> {
  const { status, apps } = await page.evaluate(async () => {
    const res = await fetch('/api/apps', { credentials: 'same-origin' })
    return { status: res.status, apps: res.ok ? ((await res.json()) as { apps: AppRow[] }).apps : [] }
  })
  expect(status, 'GET /api/apps').toBe(200)
  return apps.filter((a) => a.installed)
}

const REPRESENTATIVE: { kind: string; env: string; fallback: (apps: AppRow[]) => string | undefined }[] = [
  { kind: 'VPN-routed', env: 'CS_LIVE_VPN_APP', fallback: () => 'qbittorrent' },
  { kind: 'auth-app', env: 'CS_LIVE_AUTH_APP', fallback: () => 'seerr' },
  { kind: 'custom', env: 'CS_LIVE_CUSTOM_APP', fallback: (apps) => apps.find((a) => a.source === 'custom')?.id },
]

for (const rep of REPRESENTATIVE) {
  test(`app detail tabs (${rep.kind})`, async () => {
    const apps = await installedApps()
    const id = process.env[rep.env] || rep.fallback(apps)
    expect(id, `an installed ${rep.kind} app (set ${rep.env})`).toBeTruthy()
    expect(apps.map((a) => a.id), `${id} is installed`).toContain(id)
    where = `/apps/${id}`
    await page.goto(`/apps/${id}`)
    await expect(heading()).toBeVisible()
    const tablist = page.getByRole('tablist', { name: 'App sections' })
    await expect(tablist).toBeVisible()
    await quiet()
    clean(where)
    const tabs = (await tablist.getByRole('tab').allInnerTexts()).map((t) => t.trim())
    const want = REQUIRE_SHELL ? [...TABS, 'Shell'] : TABS
    expect.soft(tabs, `${id}: the app-detail tabs`).toEqual(expect.arrayContaining(want))
    if (!tabs.includes('Shell')) {
      test.info().annotations.push({ type: 'note', description: `${id}: no Shell tab (shell_enabled is off)` })
    }
    for (const name of tabs) {
      await test.step(`${id}: ${name}`, async () => {
        where = `/apps/${id} ${name} tab`
        const tab = tablist.getByRole('tab', { name, exact: true })
        await tab.click()
        await expect(tab).toHaveAttribute('aria-selected', 'true')
        await expect(page.getByRole('tabpanel', { name })).toBeVisible()
        await quiet()
        clean(where)
      })
    }
    if (rep.kind === 'custom') {
      await test.step(`${id}: the custom definition form`, async () => {
        where = `/store/custom/${id}`
        await page.goto(`/store/custom/${id}`)
        await expect(heading(`Edit ${id}`)).toBeVisible()
        await quiet()
        clean(where)
      })
    }
  })
}
