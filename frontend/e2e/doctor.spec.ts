import { expect, test } from './fixtures'

// Doctor runs the real check registry against the seeded host (tests/e2e/server.py's E2EHost), which
// has no timedatectl, so `os.time_sync` is a deterministic warning with a hint. @fake-only: the host probe and the
// daemon are the fake backend's, not a real Linux host's.
test('@fake-only Doctor runs every check, shows a warning hint, and runs again', async ({ page }) => {
  await page.goto('/system/doctor')
  await expect(page.getByRole('heading', { name: 'Doctor' })).toBeVisible()

  const summary = page.getByText(/^\d+ checks: \d+ ok, \d+ warn, \d+ fail$/)
  await expect(summary).toBeVisible()
  const count = Number((await summary.innerText()).match(/^(\d+) checks/)?.[1])
  expect(count).toBeGreaterThan(0)

  // The checks are grouped by id prefix, one table per group.
  await expect(page.getByRole('region', { name: 'OS' })).toBeVisible()

  const warn = page.getByRole('row').filter({ hasText: 'os.time_sync' })
  await expect(warn).toContainText('warn')
  await expect(warn).toContainText('time synchronisation state unknown')
  await expect(warn).toContainText('install systemd-timesyncd or chrony and check `timedatectl`')

  const [again] = await Promise.all([
    page.waitForResponse((r) => r.url().endsWith('/api/system/doctor') && r.request().method() === 'POST'),
    page.getByRole('button', { name: 'Run again' }).click(),
  ])
  expect(again.ok()).toBeTruthy()
  await expect(summary).toBeVisible()
  // Doctor has no filter or detail view to exercise; its groups are the whole page.
})
