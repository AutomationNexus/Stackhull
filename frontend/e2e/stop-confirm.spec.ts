import { expect, openApp, test } from './fixtures'

/*
 * Read-only: Stop and Restart now show the dependents dialog before a job is queued. The seeded
 * e2e instance installs qbittorrent (and sonarr, whose link makes it a consumer), so GET
 * /api/apps/qbittorrent/dependents answers linked_by: ["sonarr"]. This spec opens the dialog, checks the wording
 * and cancels: it never confirms, so nothing is stopped and no job is queued.
 */
test('Stop asks first and names the linked app that loses it, then Cancel posts nothing', async ({ page }) => {
  const stops: string[] = []
  page.on('request', (r) => {
    if (r.method() === 'POST' && /\/api\/apps\/qbittorrent\/stop$/.test(new URL(r.url()).pathname)) stops.push(r.url())
  })
  await openApp(page, 'qbittorrent', 'Actions')
  await page.getByRole('button', { name: 'Stop', exact: true }).click()

  const dialog = page.getByRole('dialog', { name: /^Stop / })
  await expect(dialog).toBeVisible()
  await expect(dialog.getByText('Linked apps that lose it: sonarr')).toBeVisible()

  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(dialog).toBeHidden()
  await page.waitForTimeout(500) // give a stray request time to show up
  expect(stops).toEqual([])
})
