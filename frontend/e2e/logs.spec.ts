import { expect, openApp, test } from './fixtures'

const vmMode = !!process.env.CS_E2E_BASE_URL // a real qBittorrent logs no heartbeat and may stay quiet

test('qbittorrent logs stream; leaving the tab stops the stream', async ({ page }) => {
  let streams = 0
  page.on('request', (r) => {
    if (r.url().includes('/logs')) streams += 1
  })
  await openApp(page, 'qbittorrent', 'Logs')
  const log = page.getByLabel(/^Log of /).first()
  if (vmMode) {
    await expect(log).toHaveText(/\S/) // the stream delivered the container's real log
  } else {
    await expect(log).toContainText('heartbeat')
    const first = (await log.textContent())?.length ?? 0
    await expect.poll(async () => (await log.textContent())?.length ?? 0).toBeGreaterThan(first) // lines keep arriving
  }

  await page.getByRole('tab', { name: 'Overview' }).click()
  await expect(log).toBeHidden()
  const before = streams
  await page.waitForTimeout(2500)
  expect(streams).toBe(before) // no reconnect after leaving the tab
})

test('@fake-only the seeded password is redacted in the log', async ({ page }) => {
  await openApp(page, 'qbittorrent', 'Logs')
  const log = page.getByLabel(/^Log of /).first()
  await expect(log).toContainText('password')
  await expect(log).toContainText('****')
})

// the one pane — ANSI colour, search with a count, follow via Jump to latest, and a real download
// through the daemon's CSP (Playwright sees the browser accept it; a data: or fetch path would not).
test('@fake-only log pane: ANSI colour, search, follow and download', async ({ page }) => {
  await openApp(page, 'qbittorrent', 'Logs')
  const log = page.getByLabel(/^Log of /).first()
  await expect(log).toContainText('heartbeat')

  await expect(log.locator('.ansi-fg-2').first()).toBeVisible() // the fake feed's green line

  const search = page.getByLabel('Search')
  await search.fill('heartbeat')
  await expect(page.getByRole('status').filter({ hasText: / of \d+/ })).toContainText(/1 of \d+/)
  await expect(log.locator('mark').first()).toBeVisible()

  // The feed publishes a burst at start, so the pane overflows: scrolling up turns follow off.
  await log.evaluate((el) => { el.scrollTop = 0; el.dispatchEvent(new Event('scroll')) })
  const jump = page.getByRole('button', { name: 'Jump to latest' })
  await expect(jump).toBeVisible()
  await jump.click()
  await expect(jump).toBeHidden()

  await search.fill('')
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Download' }).click(),
  ])
  expect(download.suggestedFilename()).toMatch(/^qbittorrent-.+-\d{8}T\d{6}Z\.log$/)
})

// the /logs page. The seeded daemon fakes its journal (tests/e2e/server.py fake_journal): six fixed lines,
// the oldest two hours back, priorities 6/4/3, and one holding qbittorrent's password. Redaction, `since` and
// `grep` are the real server pipeline.
test('@fake-only /logs streams the daemon journal with a time prefix, a severity tint and the secret redacted', async ({ page }) => {
  await page.goto('/logs')
  await expect(page.getByRole('heading', { level: 1, name: 'Logs' })).toBeVisible()
  const log = page.getByRole('log', { name: 'Log of daemon' })
  await expect(log).toContainText('stackhull daemon started')
  await expect(log.locator('time.log-ts').first()).toHaveText(/^\d{2}:\d{2}:\d{2}$/)
  const failure = log.locator('.log-row', { hasText: 'could not reach the registry' })
  await expect(failure).toHaveClass(/log-p3/)
  await expect(failure.locator('time')).toHaveAttribute('title', 'err') // the level is named, not only coloured
  await expect(log.locator('.log-row', { hasText: 'backup schedule is late' })).toHaveClass(/log-p4/)
  await expect(log.locator('.log-row', { hasText: 'update check finished' })).not.toHaveClass(/log-p[0-4]/)
  await expect(log).toContainText('****') // qbittorrent's password, masked server-side
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Download' }).click(),
  ])
  expect(download.suggestedFilename()).toMatch(/^daemon-\d{8}T\d{6}Z\.log$/)
})

test('@fake-only /logs: Since and the server filter each open a fresh stream with the new address', async ({ page }) => {
  const streams: string[] = []
  page.on('request', (r) => {
    if (r.url().includes('/api/system/logs') && !r.url().includes('tail=0')) streams.push(new URL(r.url()).search)
  })
  await page.goto('/logs')
  const log = page.getByRole('log', { name: 'Log of daemon' })
  await expect(log).toContainText('nightly cleanup finished') // two hours back, inside the default window
  expect(streams.at(-1)).toBe('?source=daemon&tail=200&follow=true')

  await page.getByRole('combobox', { name: 'Since' }).selectOption('3600')
  await expect(log).not.toContainText('nightly cleanup finished')
  await expect(log).toContainText('stackhull daemon started')
  expect(streams.at(-1)).toBe('?source=daemon&tail=200&follow=true&since=3600')

  const filter = page.getByRole('textbox', { name: 'Server filter' })
  await filter.fill('registry')
  await filter.press('Enter')
  await expect(log).toContainText('could not reach the registry')
  await expect(log).not.toContainText('stackhull daemon started')
  expect(streams.at(-1)).toBe('?source=daemon&tail=200&follow=true&since=3600&grep=registry')

  await filter.fill('')
  await filter.press('Enter')
  await expect(log).toContainText('stackhull daemon started')
  expect(streams.at(-1)).toBe('?source=daemon&tail=200&follow=true&since=3600')
})

test('@fake-only /logs: the App source streams a container and Pause holds new lines', async ({ page }) => {
  await page.goto('/logs')
  await page.getByRole('button', { name: 'App', exact: true }).click()
  await page.getByRole('combobox', { name: 'App', exact: true }).selectOption('qbittorrent')
  const log = page.getByRole('log', { name: 'Log of main' })
  await expect(log).toContainText('heartbeat')

  await page.getByRole('button', { name: 'Pause' }).click()
  const held = (await log.textContent())?.length ?? 0
  await page.waitForTimeout(2500) // the feed adds a line a second
  expect((await log.textContent())?.length ?? 0).toBe(held)
  await page.getByRole('button', { name: 'Resume' }).click()
  await expect.poll(async () => (await log.textContent())?.length ?? 0).toBeGreaterThan(held)
})
