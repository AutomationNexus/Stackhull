import { confirmReauth, reauthIfAsked, expect, freshSession, test } from './fixtures'

const WARNING = /reachable from the internet behind its own login only/

// WP-261i: the seeded sonarr has its own login, so it starts with the CS sign-in off (and its S23 warning). This turns
// the CS sign-in on, then off again (the warning is acknowledged in the dialog, and the request re-authenticates).
test('@fake-only sonarr login: StackHull sign-in on, then off (risk warning, re-auth)', async ({ browser, baseURL }) => {
  const page = await freshSession(browser, baseURL) // empty re-auth window, so the dialog really opens
  await page.goto('/apps/sonarr')
  await page.getByRole('tab', { name: 'Settings' }).click()
  await expect(page.getByLabel('Require Stackhull login')).not.toBeChecked()
  await expect(page.getByRole('status').filter({ hasText: WARNING })).toBeVisible()

  await page.getByLabel('Require Stackhull login').click()
  await reauthIfAsked(page)
  await expect(page.getByLabel('Require Stackhull login')).toBeChecked()
  await expect(page.getByText(WARNING)).toHaveCount(0)

  await page.goto('/audit')
  await expect(page.getByRole('cell', { name: 'app.auth_mode' }).first()).toBeVisible()
  await page.waitForTimeout(3500) // let the 3 s re-auth window lapse, so the switch off really asks again

  await page.goto('/apps/sonarr')
  await page.getByRole('tab', { name: 'Settings' }).click()
  await page.getByLabel('Require Stackhull login').click()
  await expect(page.getByRole('alert').filter({ hasText: WARNING })).toBeVisible()
  await page.getByRole('button', { name: 'Turn off Stackhull login' }).click()
  await confirmReauth(page)
  await expect(page.getByLabel('Require Stackhull login')).not.toBeChecked()
  await expect(page.getByRole('status').filter({ hasText: WARNING })).toBeVisible()
  await page.context().close()
})
