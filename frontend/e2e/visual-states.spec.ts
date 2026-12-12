import type { Page } from '@playwright/test'
import { expect, test } from './fixtures'
import { THEMES, WIDTHS, axe, cases, expectNoFailures, hoverContrast, invariants, setTheme, settle } from './visual-helpers'

// The states the ROUTES table in visual.spec.ts does not open by itself: pinned list answers, dialogs,
// grandfathered ports, a job view, and the two longest cases (the app tabs and the attention panel).
// Same checks per case as every other visual case (see visual-helpers.ts).

const APP = 'sonarr' // a seeded app with links, credentials and settings
const TABS = ['Overview', 'Actions', 'Connections', 'Credentials', 'Logs', 'Settings', 'Shell']

test.use({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })

// the untested tier on the Updates page. The fake backend seeds no update rows, so this case pins the list to
// exercise the "not yet validated" badge and line, the above-ceiling note and the known-break hint under axe at all
// three widths in both themes.
const updateRow = (over: Record<string, unknown> = {}) => ({
  app: 'sonarr', container: 'main', image: 'registry.example.com/sonarr', tag: 'latest',
  current_digest: 'sha256:aaaaaaaaaaaaffff', available_digest: null,
  checked_at: '2026-12-01T03:00:00Z', last_result: 'available', auto_update_app: true, auto_update_effective: true,
  follows_release: false, quarantined_until: null, held_digest: null,
  current_tag: '4.0.1', available_tag: null, available_version: null, bump: null,
  blocked_reason: null, skipped_tag: null, held_tag: null, tags_checked_at: null, tags_error: null, notice: null,
  ceiling: '4.0', ceiling_exempt: null, above_ceiling: false,
  untested_tag: '4.1.0', untested_version: '4.1.0', untested_bump: 'major', untested_since: '2026-11-01T00:00:00Z',
  release_notes_url: null, notes_source: null, risk: null, ...over,
})

test('@fake-only visual: the untested update offer', async ({ page }, info) => {
  test.setTimeout(120_000)
  await page.route('**/api/updates', (route) => route.fulfill({ json: [
    updateRow(), // only an untested offer, and a major one
    updateRow({ app: 'radarr', current_tag: '4.1.5', above_ceiling: true, untested_tag: '4.2.0', untested_version: '4.2.0', untested_bump: 'minor' }),
    updateRow({ app: 'lidarr', available_tag: '4.0.2', available_version: '4.0.2', bump: 'patch', untested_bump: 'minor' }),
    updateRow({ app: 'whisparr', available_tag: null, untested_tag: null, untested_version: null, untested_bump: null, blocked_reason: 'needs a reviewed migration' }),
  ] }))
  await page.goto('/settings/updates')
  await settle(page)
  await expect(page.getByText('not yet validated').first()).toBeVisible()
  await expect(page.getByText(/has validated up to 4\.0/)).toBeVisible()
  await expect(page.getByText(/raises the tested version/).first()).toBeVisible()
  const failures: string[] = []
  for (const theme of THEMES) {
    await setTheme(page, theme)
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 })
      await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))
      const tag = `settings-updates-untested ${width}px ${theme}`
      failures.push(...(await invariants(page, width)).map((f) => `${tag}: ${f}`))
      failures.push(...(await axe(page)).map((f) => `${tag}: ${f}`))
      if (width === 1440) failures.push(...(await hoverContrast(page)).map((f) => `${tag}: ${f}`))
      await info.attach(`settings-updates-untested-${width}-${theme}.png`, { body: await page.screenshot({ fullPage: true }), contentType: 'image/png' })
    }
  }
  expect(failures).toEqual([])
})

// the network map's retry dialog, the page's one mutation. It is opened and closed with Escape, never
// confirmed: the seeded map has a failed app, and the fake Docker daemon must not run the migration.
test('@fake-only visual: the network map retry dialog', async ({ page }, info) => {
  test.setTimeout(120_000) // six axe scans per case at all three widths
  await page.goto('/network/map')
  await settle(page)
  const dialog = page.getByRole('dialog', { name: 'Retry the network migration?' })
  const open = async () => {
    await page.getByRole('button', { name: 'Retry' }).click()
    await expect(dialog).toBeVisible()
  }
  const failures = await cases(page, info, 'network-map-retry', open)
  await expect(dialog).toBeHidden()
  expectNoFailures(failures)
})

// the stack states the routes above do not open by themselves: the dashboard's "By stack" view and the
// Store's "Install stack" dialog (a native modal over the page).
test('@fake-only visual: dashboard by stack', async ({ page }, info) => {
  test.setTimeout(120_000) // six axe scans per case at all three widths
  await page.goto('/')
  await settle(page)
  await page.getByRole('button', { name: 'By stack' }).click()
  await expect(page.getByRole('list', { name: 'Stacks' })).toBeVisible()
  expectNoFailures(await cases(page, info, 'dashboard-by-stack'))
})

// the seeded daemon always has an urgent row, so the quiet panel and its loading
// state never render in the cases above. Here the answer is held back, then released as a quiet host that has notes
// (the longest quiet head: the line plus the "N notes" link). The panel, and the block under it, must not move
// between loading and loaded at any width; the quiet head must not clip its text or fail axe either.
test('@fake-only visual: the attention panel holds its height from loading to a quiet answer', async ({ page }, info) => {
  test.setTimeout(120_000) // three widths, six axe scans plus the light quiet scan
  const note = (n: number) => ({
    id: `net.segment:${n}`, kind: 'net.segment', severity: 'info', title: `Note ${n}`, detail: 'For your information.',
    app_id: null, since: null, action: null,
  })
  const quiet = { generated_at: new Date().toISOString(), counts: { critical: 0, warning: 0, info: 3 }, items: [note(1), note(2), note(3)] }
  let gate: Promise<void> = Promise.resolve()
  await page.route('**/api/system/attention', async (route) => {
    await gate
    await route.fulfill({ json: quiet })
  })
  const panel = page.locator('.attention-panel')
  const measure = () => panel.evaluate((el) => ({
    height: el.getBoundingClientRect().height,
    below: el.nextElementSibling?.getBoundingClientRect().top ?? -1,
  }))
  const failures: string[] = []
  for (const width of WIDTHS) {
    await page.setViewportSize({ width, height: 900 })
    let release = () => {}
    gate = new Promise<void>((resolve) => { release = resolve })
    await page.goto('/')
    await expect(panel).toHaveAttribute('data-state', 'loading')
    const before = await measure()
    release()
    await expect(panel).toHaveAttribute('data-state', 'quiet')
    await expect(panel.getByRole('link', { name: '3 notes' })).toBeVisible()
    const after = await measure()
    const tag = `attention panel ${width}px`
    if (before.height !== after.height) failures.push(`${tag}: panel height ${before.height} loading -> ${after.height} quiet`)
    if (before.below !== after.below) failures.push(`${tag}: the block under the panel moved ${before.below} -> ${after.below}`)
    failures.push(...(await invariants(page, width)).map((f) => `${tag} quiet: ${f}`))
    await info.attach(`attention-quiet-${width}.png`, { body: await page.screenshot({ fullPage: true }), contentType: 'image/png' })
    failures.push(...(await axe(page)).map((f) => `${tag} quiet: ${f}`))
  }
  await page.setViewportSize({ width: 1440, height: 900 })
  await setTheme(page, 'light')
  failures.push(...(await axe(page)).map((f) => `attention panel light quiet: ${f}`))
  expectNoFailures(failures)
})

// The longest rail badge. The seeded count is 2, one digit; here the answer has 120 urgent items, so the
// badge reads "99+" on the 56 px rail. It must stay inside the rail (nothing clipped), and axe must pass with it,
// in both themes, at 1024 px.
test('@fake-only visual: the rail badge with a count of 99+', async ({ page }, info) => {
  test.setTimeout(120_000) // two axe scans at 1024 plus the invariants
  const items = Array.from({ length: 120 }, (_, i) => ({
    id: `job.failed:${i}`, kind: 'job.failed', severity: 'warning', title: `Item ${i + 1}`, detail: 'Needs a look.',
    app_id: null, since: null, action: null,
  }))
  const doc = { generated_at: new Date().toISOString(), counts: { critical: 0, warning: 120, info: 0 }, items }
  await page.route('**/api/system/attention', (route) => route.fulfill({ json: doc }))
  await page.setViewportSize({ width: 1024, height: 900 })
  await page.goto('/')
  await settle(page)
  const badge = page.locator('.sidenav .nav-badge')
  await expect(badge).toHaveText('99+')
  await expect(page.getByRole('link', { name: 'Needs attention, 99+ need attention' })).toBeVisible()
  const failures: string[] = []
  for (const theme of THEMES) {
    await setTheme(page, theme)
    const [pill, rail] = await Promise.all([badge.boundingBox(), page.locator('.sidenav').boundingBox()])
    if (!pill || !rail) throw new Error('the rail badge or the rail has no box')
    if (pill.x < rail.x || pill.x + pill.width > rail.x + rail.width) {
      failures.push(`${theme}: the badge (${pill.x}..${pill.x + pill.width}) leaves the rail (${rail.x}..${rail.x + rail.width})`)
    }
    failures.push(...(await invariants(page, 1024)).map((f) => `99+ ${theme}: ${f}`))
    failures.push(...(await axe(page)).map((f) => `99+ ${theme}: ${f}`))
    await info.attach(`rail-badge-99-${theme}.png`, { body: await page.locator('.sidenav').screenshot(), contentType: 'image/png' })
  }
  expectNoFailures(failures)
})

test('@fake-only visual: store install stack dialog', async ({ page }, info) => {
  test.setTimeout(120_000) // six axe scans per case at all three widths
  await page.goto('/store')
  await settle(page)
  const dialog = page.getByRole('dialog', { name: 'Install Arr automation' })
  const open = async () => {
    await page.getByRole('button', { name: 'Install stack… Arr automation' }).click()
    await expect(dialog).toBeVisible()
  }
  const failures = await cases(page, info, 'store-install-stack', open)
  await expect(dialog).toBeHidden()
  expectNoFailures(failures)
})

// the Store's install dialog (a native modal) on an app with its own login, with Advanced open, so the
// transitional "Securing… then switches to its own login" note and the Login switch are on screen under axe.
test('@fake-only visual: store install dialog, an app with its own login', async ({ page }, info) => {
  test.setTimeout(120_000) // six axe scans per case at all three widths
  // The select in Advanced is one of the first Tab stops, and its focus ring is a box-shadow that eases in: with the
  // transition off, the ring check reads the settled ring. (Observed: the `test.use({ reducedMotion })` above does not
  // reach the page, `prefers-reduced-motion` stays false; the wizard case sets it on its own context.)
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await page.goto('/store')
  await settle(page)
  const dialog = page.getByRole('dialog', { name: 'Install summary' })
  const open = async () => {
    await page.getByRole('button', { name: /^Install radarr$/i }).click()
    await expect(dialog).toBeVisible()
    await expect(dialog.getByText('Securing… then switches to its own login')).toBeVisible()
    await dialog.getByText('Advanced').click()
    await expect(dialog.getByLabel('Require StackHull login')).toBeChecked()
  }
  const failures = await cases(page, info, 'store-install-own-login', open)
  await expect(dialog).toBeHidden()
  expectNoFailures(failures)
})

test(`@fake-only visual: app detail tabs (${APP})`, async ({ page }, info) => {
  test.setTimeout(300_000) // seven tabs, six axe scans each at all three widths
  await page.goto(`/apps/${APP}`)
  const failures: string[] = []
  for (const tab of TABS) {
    await page.getByRole('tab', { name: tab }).click()
    await settle(page)
    // the Address control must be on screen, or this case's axe run would pass without it.
    if (tab === 'Settings') await expect(page.getByRole('group', { name: 'Address' })).toBeVisible()
    failures.push(...await cases(page, info, `app-${tab.toLowerCase()}`))
    await setTheme(page, 'dark')
  }
  expectNoFailures(failures)
})

// The app-settings route for a grandfathered internal app, so the legacy notice, the
// published/would_close port lists, the LAN-refused notice and the forward notice are on screen under axe in both
// themes, with no clipped text or horizontal scroll at 1024/390. The exposure answer is pinned so the state is
// deterministic (the fake backend has no legacy app, and seeding one would touch its Python); every other read is its own.
const PORT_FORWARDED = { container: 'main', container_port: 42069, proto: 'udp', host_port: 42069 }
const PORT_WEB = { container: 'main', container_port: 8989, proto: 'tcp', host_port: 8989 }
const exposureOption = (exposure: string, over: Record<string, unknown>) => ({
  exposure, current: false, auth_mode: 'sso', signin: 'cs', risks: [], messages: {}, url: null, lan_port: null,
  refusal: null, refusal_code: null, published: [], would_close: [], ...over,
})
const LEGACY_EXPOSURE = {
  app: APP, exposure: 'internal', auth_mode: 'sso', domain: true, publish_legacy: true,
  legacy_ports: [{ ...PORT_FORWARDED, families: ['v4', 'v6'], forward: 'required' }],
  options: [
    exposureOption('internal', { current: true, signin: 'none', published: [PORT_FORWARDED] }),
    exposureOption('lan', {
      auth_mode: 'app', signin: 'own', lan_port: 8989, published: [PORT_WEB],
      risks: ['first_visitor_admin'], messages: { first_visitor_admin: "On a LAN port, Sonarr's own login is not set up yet, so whoever opens it first takes control." },
    }),
    exposureOption('domain', { url: 'https://sonarr.example.com', would_close: [{ ...PORT_FORWARDED, forward: 'required' }] }),
  ],
}
// the same app when the server refuses LAN: the notice disables the move with the server's sentence and points at Domain
const LEGACY_REFUSED = {
  ...LEGACY_EXPOSURE,
  options: LEGACY_EXPOSURE.options.map((o) => o.exposure !== 'lan' ? o : exposureOption('lan', {
    auth_mode: 'app', signin: 'own', lan_port: 8989, risks: [],
    refusal: 'Sonarr has no login of its own, and a LAN port skips the StackHull sign-in', refusal_code: 'lan_no_login',
  })),
}
// a LAN app whose Internal option would close a port that needs a router forward: the note sits under the radio, and
// moves into the confirm box beside its checkbox once Internal is chosen
const FORWARD_EXPOSURE = {
  app: APP, exposure: 'lan', auth_mode: 'app', domain: true, publish_legacy: false, legacy_ports: [],
  options: [
    exposureOption('internal', {
      signin: 'none', risks: ['internal_ports_closed'],
      messages: { internal_ports_closed: 'Sonarr would stop publishing host ports 42069/udp on internal, where it is reachable only inside its stack. A router forward is needed for 42069/udp, so it cannot work while internal: choose lan or domain instead.' },
      would_close: [{ ...PORT_FORWARDED, forward: 'required' }, PORT_WEB],
    }),
    exposureOption('lan', { current: true, auth_mode: 'app', signin: 'own', lan_port: 8989, published: [PORT_FORWARDED, PORT_WEB] }),
    exposureOption('domain', { url: 'https://sonarr.example.com' }),
  ],
}

/** Open the app's Settings tab with the exposure answer pinned to `exposure`. */
async function openSettings(page: Page, exposure: unknown) {
  await page.route(`**/api/apps/${APP}/exposure`, (route) => route.fulfill({ json: exposure }))
  await page.goto(`/apps/${APP}`)
  await page.getByRole('tab', { name: 'Settings' }).click()
  await settle(page)
  await expect(page.getByRole('group', { name: 'Address' })).toBeVisible()
}

test('@fake-only visual: app settings with a grandfathered app and the port lists', async ({ page }, info) => {
  test.setTimeout(120_000)
  await openSettings(page, LEGACY_EXPOSURE)
  const notice = page.getByRole('region', { name: 'Legacy host ports' })
  await expect(notice).toBeVisible()
  await expect(notice).toContainText('main 42069/udp on host 42069')
  await expect(notice.getByRole('checkbox', { name: /I understand the risk/ })).toBeVisible() // the LAN risk box with its text
  await expect(page.getByText('Publishes:').first()).toBeVisible()
  await expect(page.getByText('Stops publishing:').first()).toBeVisible()
  expectNoFailures(await cases(page, info, 'app-settings-legacy'))
})

test('@fake-only visual: app settings with a grandfathered app and LAN refused', async ({ page }, info) => {
  test.setTimeout(120_000)
  await openSettings(page, LEGACY_REFUSED)
  const notice = page.getByRole('region', { name: 'Legacy host ports' })
  await expect(notice).toContainText('a LAN port skips the StackHull sign-in')
  await expect(notice.getByRole('button', { name: 'Move to LAN' })).toBeDisabled()
  expectNoFailures(await cases(page, info, 'app-settings-legacy-refused'))
})

test('@fake-only visual: app settings with a forward-required port, before and after choosing Internal', async ({ page }, info) => {
  test.setTimeout(120_000)
  await openSettings(page, FORWARD_EXPOSURE)
  const note = page.getByRole('note').filter({ hasText: 'cannot work while internal' })
  await expect(note).toBeVisible()
  const failures = await cases(page, info, 'app-settings-forward-note')
  await page.getByRole('radio', { name: 'Internal' }).check()
  await expect(note).toBeHidden() // said once: it moved into the confirm box beside the acknowledgement
  const box = page.locator('.confirm-box').filter({ hasText: 'cannot work while internal' })
  await expect(box.getByRole('checkbox', { name: /I understand the risk/ })).toBeVisible()
  failures.push(...await cases(page, info, 'app-settings-forward-box'))
  expectNoFailures(failures)
})

// the installed list's "Legacy ports" badge. The list answer is the fake backend's own with one app marked
// grandfathered, so the badge sits in a real tile under axe in both themes.
test('@fake-only visual: the installed list marks an app with legacy ports', async ({ page }, info) => {
  test.setTimeout(120_000)
  await page.route((url) => url.pathname === '/api/apps' && url.searchParams.get('installed') === 'true', async (route) => {
    const response = await route.fetch()
    const list = await response.json() as { apps: { id: string; publish_legacy?: boolean }[] }
    await route.fulfill({ response, json: { ...list, apps: list.apps.map((a) => (a.id === APP ? { ...a, publish_legacy: true } : a)) } })
  })
  await page.goto('/apps')
  await settle(page)
  await expect(page.getByRole('note', { name: 'Legacy ports open: Sonarr' })).toBeVisible()
  expectNoFailures(await cases(page, info, 'apps-legacy-badge'))
})

// a job view is the second host of the one log pane; axe and the width invariants must
// cover it in both themes too. A restart is the cheapest job the fake backend runs against the seeded app.
test('@fake-only visual: app job log', async ({ page }, info) => {
  test.setTimeout(120_000)
  await page.goto(`/apps/${APP}`)
  await page.getByRole('tab', { name: 'Actions' }).click()
  await page.getByRole('button', { name: 'Restart', exact: true }).click()
  const log = page.getByRole('log', { name: /^Log of job \d+$/ })
  await expect(log).toBeVisible()
  await expect(page.getByRole('button', { name: 'Download' })).toBeVisible()
  expectNoFailures(await cases(page, info, 'app-job-log'))
})

// the Jobs center. The list is one of the routes above; a job's own page (its facts, the back link that keeps
// the list's filters, and the replayed log) is opened from a seeded install job and checked in both themes too.
test('@fake-only visual: a job page replays the log of a seeded install', async ({ page }, info) => {
  test.setTimeout(120_000)
  const filters = 'kind=app.install&app_id=sonarr'
  await page.goto(`/jobs?${filters}`)
  await settle(page)
  await page.getByRole('link', { name: /^Job \d+$/ }).first().click()
  await expect(page.getByRole('heading', { name: /^Job \d+$/ })).toBeVisible()
  await expect(page.getByRole('link', { name: /Back to jobs/ })).toHaveAttribute('href', `/jobs?${filters}`)
  const log = page.getByRole('log', { name: /^Log of job \d+$/ })
  await expect(log).toBeVisible()
  await expect(log.locator('.log-row').first()).toBeVisible()
  await settle(page)
  expectNoFailures(await cases(page, info, 'job-detail'))
})
