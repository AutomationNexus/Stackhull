import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, tempRoot, test } from './fixtures'
import { VISUAL_URL, cases, expectNoFailures, setTheme } from './visual-helpers'

// The two cases that run outside the shell, on their own browser contexts: the login page (no session) and the
// setup wizard end to end. Both are here rather than in visual.spec.ts because neither uses the shell's page
// fixture, and the wizard creates the administrator, so it must not share a worker with the seeded instances.

test('@fake-only visual: login', async ({ browser, baseURL }, info) => {
  test.setTimeout(120_000) // six axe scans at all three widths
  const context = await browser.newContext({ baseURL, storageState: { cookies: [], origins: [] }, viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })
  const page = await context.newPage()
  await page.goto('/login')
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible()
  expectNoFailures(await cases(page, info, 'login'))
  await context.close()
})

test('@fake-only visual: the setup wizard, every step', async ({ browser }, info) => {
  test.setTimeout(480_000) // ten steps, six axe scans each at all three widths
  const token = readFileSync(join(process.env.CS_E2E_STATE_DIR ?? '', 'visual', 'e2e-setup-token'), 'utf8').trim()
  const password = `Vz-${Date.now()}-${Math.random().toString(36).slice(2)}-pw`
  const context = await browser.newContext({ baseURL: VISUAL_URL, storageState: { cookies: [], origins: [] }, viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })
  const page = await context.newPage()
  const failures: string[] = []
  const shoot = async (step: string) => {
    failures.push(...await cases(page, info, `wizard-${step}`))
    await setTheme(page, 'dark')
    await page.setViewportSize({ width: 1440, height: 900 })
  }
  await page.goto('/setup')

  await expect(page.getByLabel('Setup token')).toBeVisible()
  await shoot('1-token')
  await page.getByLabel('Setup token').fill(token)
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByLabel('Confirm password')).toBeVisible()
  await shoot('2-admin')
  await page.getByLabel('Username').fill('visual-admin')
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByLabel('Confirm password').fill(password)
  await page.getByRole('button', { name: 'Create administrator' }).click()

  // the informational "This machine" step sits between the account and storage
  await expect(page.getByRole('heading', { level: 2, name: 'This machine' })).toBeVisible()
  await expect(page.locator('dl[aria-label="This machine"]')).toBeVisible()
  await shoot('3-hardware')

  // StorageStep runs its own default (`/srv`) preflight on mount. Waiting for that answer before filling the
  // temp roots and pressing Check keeps the two checks from overlapping; otherwise the slower default answer
  // can land last, replace the temp-root checks with failing `/srv` ones, and disable Continue (the CI flake).
  const mountCheck = page.waitForResponse((r) => r.url().endsWith('/api/system/setup/preflight'))
  await page.getByRole('button', { name: 'Continue' }).click()

  await mountCheck
  await page.getByLabel('Config root').fill(tempRoot('visual-roots/config'))
  await page.getByLabel('Data root').fill(tempRoot('visual-roots/data'))
  await page.getByRole('button', { name: 'Check' }).click()
  await expect(page.getByText('hardlink', { exact: false }).first()).toBeVisible()
  await shoot('4-storage')
  await page.getByRole('button', { name: 'Continue' }).click()

  await page.getByLabel('Off', { exact: true }).check()
  await page.getByRole('button', { name: 'Check' }).click()
  await expect(page.getByRole('list', { name: 'Network checks' })).toBeVisible()
  await shoot('5-network')
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByLabel('No domain for now (LAN only)')).toBeVisible({ timeout: 60_000 })
  await shoot('6-domain')
  await page.getByLabel('No domain for now (LAN only)').check()
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByRole('heading', { level: 2, name: 'Updates' })).toBeVisible()
  await shoot('7-updates')
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByRole('heading', { level: 2, name: 'Apps' })).toBeVisible()
  await shoot('8-apps')
  // the core apps start ticked (shot above); install none of them, the fake Docker has no live services for their hooks
  const ticked = page.getByRole('checkbox', { checked: true })
  while ((await ticked.count()) > 0) await ticked.first().uncheck()
  await page.getByRole('button', { name: 'Continue' }).click()

  await expect(page.getByRole('region', { name: 'Review' })).toBeVisible()
  await shoot('9-review')
  await page.getByRole('button', { name: 'Install' }).click()

  await expect(page.getByRole('button', { name: 'Go to dashboard' })).toBeVisible({ timeout: 60_000 })
  await shoot('10-install')
  await context.close()
  expectNoFailures(failures)
})
