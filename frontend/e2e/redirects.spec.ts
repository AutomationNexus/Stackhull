import { expect, test } from './fixtures'

// every renamed route still lands on its new address, keeping the query string and the hash, so a
// bookmarked filter or anchor points at the same view. The unit test (src/redirects.test.tsx) pins the router
// behaviour; these run against the real app and the seeded backend.
const RENAMES: readonly [string, string, string][] = [
  ['/activity?action=app.stop#today', '/audit?action=app.stop#today', 'Audit log'],
  ['/system/connections', '/links', 'App links'],
  ['/system/migration?step=2', '/system/v1-import?step=2', 'v1 import'],
]

for (const [from, to, heading] of RENAMES) {
  test(`${from} redirects to ${to}`, async ({ page }) => {
    await page.goto(from)
    await expect(page).toHaveURL(new RegExp(`${to.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`))
    await expect(page.getByRole('heading', { name: heading })).toBeVisible()
  })
}
