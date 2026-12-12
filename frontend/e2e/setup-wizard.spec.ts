import { expect, stateFile, tempRoot, test } from './fixtures'

test('@fake-only the first-run wizard, token to dashboard', async ({ page }) => {
  const password = `Wz-${Date.now()}-${Math.random().toString(36).slice(2)}-pw`
  await page.goto('/')
  await expect(page).toHaveURL(/\/setup/)

  await page.getByLabel('Setup token').fill(stateFile('fresh', 'e2e-setup-token'))
  await page.getByRole('button', { name: 'Continue' }).click()

  await page.getByLabel('Username').fill('wizard-admin')
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByLabel('Confirm password').fill(password)
  await page.getByRole('button', { name: 'Create administrator' }).click()

  // the informational step between the account and storage: it never blocks, so Continue is all it takes
  await expect(page.getByRole('heading', { level: 2, name: 'This machine' })).toBeVisible()
  // StorageStep prefills the default roots from the preflight it runs on mount. A fill racing that answer can
  // land between fill's select-all and its insert, gluing the default onto the temp path
  // (`/srv/stackhull/config/tmp/...`, seen on CI), so wait for the prefill before typing over it.
  const mountCheck = page.waitForResponse((r) => r.url().endsWith('/api/system/setup/preflight'))
  await page.getByRole('button', { name: 'Continue' }).click()
  await mountCheck
  await expect(page.getByLabel('Config root')).not.toHaveValue('')

  await page.getByLabel('Config root').fill(tempRoot('wizard-roots/config'))
  await page.getByLabel('Data root').fill(tempRoot('wizard-roots/data'))
  await expect(page.getByLabel('Config root')).toHaveValue(tempRoot('wizard-roots/config'))
  await expect(page.getByLabel('Data root')).toHaveValue(tempRoot('wizard-roots/data'))
  await page.getByRole('button', { name: 'Check' }).click()
  await expect(page.getByText('hardlink', { exact: false }).first()).toBeVisible()
  await page.getByRole('button', { name: 'Continue' }).click()

  await page.getByLabel('Off', { exact: true }).check()
  await page.getByRole('button', { name: 'Check' }).click()
  await expect(page.getByRole('list', { name: 'Network checks' })).toBeVisible()
  await page.getByRole('button', { name: 'Continue' }).click() // queues system.setup, then advances on success

  await page.getByLabel('No domain for now (LAN only)').check()
  await page.getByRole('button', { name: 'Continue' }).click()

  // the update default: Safe auto is the shipped choice, which is what this run keeps
  await expect(page.getByRole('heading', { level: 2, name: 'Updates' })).toBeVisible()
  await expect(page.getByRole('radio', { name: /Safe auto/ })).toBeChecked()
  await page.getByRole('button', { name: 'Continue' }).click()

  // "No domain for now": an app that needs a domain is not ticked, is disabled, and says why with a way back to
  // the Domain step; the others say where they will live. An app with no login of its own can no longer take a
  // LAN port, so Heimdall needs a domain too and the no-login warning is never offered
  for (const name of ['Stalwart', 'Vaultwarden', 'Heimdall']) {
    const box = page.getByRole('checkbox', { name, exact: true })
    await expect(box).toBeDisabled()
    await expect(box).not.toBeChecked()
    await expect(box).toHaveAccessibleDescription('Needs a domain')
    await expect(page.getByRole('button', { name: `Set a domain for ${name}` })).toBeVisible()
  }
  await expect(page.getByText('LAN', { exact: true }).first()).toBeVisible() // the Arr apps fall back to a LAN port
  await expect(page.getByText(/has no login of its own, and a LAN port skips the StackHull sign-in/)).toHaveCount(0)
  await expect(page.getByText('Securing… then switches to its own login').first()).toBeVisible() // sonarr: login policy
  await expect(page.locator('.app-where').filter({ hasText: /^Domain$/ })).toHaveCount(0) // no app will live on a domain that is not there

  // the link goes back to the Domain step; Continue walks forward through Updates (the choice kept) to the same Apps step
  await page.getByRole('button', { name: 'Set a domain for Stalwart' }).click()
  await page.getByLabel('No domain for now (LAN only)').check()
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByRole('radio', { name: /Safe auto/ })).toBeChecked()
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByRole('checkbox', { name: 'Stalwart', exact: true })).toBeDisabled()

  // apps: none. The step starts with each stack's core apps ticked, and the fake Docker has no live services for them
  // to answer their post-install hooks; this test is about the wizard, so it unticks them (the checklist is tested in vitest)
  const ticked = page.getByRole('checkbox', { checked: true })
  await expect(ticked.first()).toBeVisible() // the checklist has loaded once the core apps show ticked
  while ((await ticked.count()) > 0) await ticked.first().uncheck()
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByRole('region', { name: 'Review' })).toBeVisible()
  await page.getByRole('button', { name: 'Install' }).click()

  await expect(page.getByRole('status').filter({ hasText: 'Setup is complete.' })).toBeVisible({ timeout: 60_000 })
  await page.getByRole('button', { name: 'Go to dashboard' }).click()
  await expect(page.getByRole('button', { name: 'Log out' })).toBeVisible()
})
