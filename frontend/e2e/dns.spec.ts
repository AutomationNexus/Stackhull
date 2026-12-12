import { expect, test } from './fixtures'

// the seeded server has the DNS plan of its example.com domain in memory but no Cloudflare token
// (tests/e2e/server.py `seed_ops_rows`). The page must show that plan, say the token is not stored, and never
// print a token value. @fake-only: the plan is a fixture a real host only has after a Cloudflare run.
test('@fake-only DNS shows the seeded plan and no provider token', async ({ page }) => {
  await page.goto('/settings/dns')
  await expect(page.getByRole('heading', { name: 'DNS' })).toBeVisible()

  const mode = page.getByRole('region', { name: 'Mode and run' })
  await expect(mode).toContainText('DNS is off: StackHull makes no Cloudflare call.')
  await expect(mode).toContainText('Last run: ok 2026-12-04 10:00 UTC')
  await expect(mode.getByText('not stored')).toBeVisible()
  await expect(mode.getByRole('button', { name: 'Run now' })).toBeDisabled()

  // exact: the page also has the wrappers "DNS records" and "DNS manual records" as regions (a
  // substring match on "Records" would hit all three panels).
  const plan = page.getByRole('region', { name: 'Records', exact: true })
  const table = plan.getByRole('table', { name: 'DNS records' })
  await expect(table).toBeVisible()
  await expect(table).toContainText('example.com')
  await expect(table).toContainText('203.0.113.10')
  await expect(table).toContainText('will create')
  await expect(table).toContainText('StackHull')
  await expect(plan).toContainText("The last run's plan, 2026-12-04 10:00 UTC.")
  // DNS off means a fresh preview would make a Cloudflare call, so the control is present but disabled.
  await expect(plan.getByRole('button', { name: 'Preview fresh plan' })).toBeDisabled()

  // No token was ever stored, so the page has no password field and no token-like value in its text. Assert
  // against the body as rendered: stripping hex runs first could hide a real secret in the same form.
  await expect(page.locator('input[type="password"]')).toHaveCount(0)
  const text = await page.locator('body').innerText()
  expect(text).not.toMatch(/Bearer\s|api[_-]?token\s*[:=]\s*\S/i)
})
