import { ADMIN_USER, adminPassword, confirmReauth, expect, openApp, reauthIfAsked, test } from './fixtures'

const vmMode = !!process.env.CS_E2E_BASE_URL // the VM's re-auth window is the default 300 s, so no dialog is due

test.use({ storageState: { cookies: [], origins: [] } }) // this spec signs in itself

test('log out, one wrong password, log in, reveal a secret behind re-auth', async ({ page }) => {
  await page.goto('/login')
  await page.getByLabel('Username').fill(ADMIN_USER)
  await page.getByLabel('Password').fill(adminPassword())
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(page.getByLabel('Username')).toBeVisible()

  // one attempt only: the limiter allows few failures per IP
  await page.getByLabel('Username').fill(ADMIN_USER)
  await page.getByLabel('Password').fill('not-the-password')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('alert')).toBeVisible()

  await page.getByLabel('Password').fill(adminPassword())
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('button', { name: 'Log out' })).toBeVisible()

  if (!vmMode) await page.waitForTimeout(3500) // the login stamped a 3 s re-auth window; let it lapse
  await page.clock.install()
  await openApp(page, 'qbittorrent', 'Credentials')
  await page.getByRole('button', { name: 'Reveal' }).first().click()
  // the original request is retried after the password is confirmed; in VM mode the 300 s window is still open
  if (vmMode) await reauthIfAsked(page)
  else await confirmReauth(page)
  const shown = page.getByLabel(/^Revealed /)
  await expect(shown).toBeVisible()
  await expect(shown).not.toHaveValue('')
  await page.clock.fastForward(31_000) // hidden again after 30 s
  await expect(shown).toBeHidden()
})
