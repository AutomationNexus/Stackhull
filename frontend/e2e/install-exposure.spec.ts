import { expect, test } from './fixtures'

// On the seeded instance, which has a domain: the Store says where each app will live, and an app installs on the
// domain by default. An app with no login of its own can no longer take a LAN port (so the no-login warning is
// never offered), and one with its own login starts behind the CS sign-in and says it switches once CS confirms it.
// Nothing is installed.
const NO_LOGIN = /has no login of its own, and a LAN port skips the StackHull sign-in: anyone on your network can open it/

test('@fake-only the stack dialog says where each app will live', async ({ page }) => {
  await page.goto('/store')
  await page.getByRole('button', { name: 'Install stack… Arr automation' }).click()
  const dialog = page.getByRole('dialog', { name: 'Install Arr automation' })
  const where = dialog.locator('.app-where')
  await expect(where.first()).toBeVisible()
  // a member with its own login starts behind the CS sign-in ("Securing…"), so a LAN label is fine here too
  for (const text of await where.allTextContents()) expect(text).toMatch(/^(Domain|LAN|Internal)$/)
  await expect(dialog.getByText('Needs a domain')).toHaveCount(0) // this host has a domain
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(dialog).toBeHidden()
})

test('@fake-only the install dialog offers no LAN port for an app with no login and keeps it behind the CS sign-in', async ({ page }) => {
  const listed = page.waitForResponse((r) => r.url().includes('/api/apps?installed=false') && r.ok())
  await page.goto('/store')
  const { apps } = (await (await listed).json()) as { apps: { id: string }[] }
  test.skip(!apps.some((a) => a.id === 'maintainerr'), 'maintainerr is already installed on this instance')

  await page.getByRole('button', { name: /^Install maintainerr$/i }).click()
  const dialog = page.getByRole('dialog', { name: 'Install summary' })
  await expect(dialog.getByRole('button', { name: 'Confirm install' })).toBeEnabled()
  await expect(dialog.getByText('Mode: sso')).toBeVisible() // no login note: there is no own login to move to
  await expect(dialog.getByText(NO_LOGIN)).toHaveCount(0)
  await dialog.getByText('Advanced').click()
  const exposure = dialog.getByLabel('Exposure')
  await expect(exposure).toHaveValue('domain')
  await expect(exposure.locator('option')).toHaveCount(2) // internal and domain, never a LAN port
  await expect(exposure.locator('option[value="lan"]')).toHaveCount(0)
  await expect(dialog.getByText(NO_LOGIN)).toHaveCount(0)
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(dialog).toBeHidden()
})

// The install flow renders the new internal_ports_closed code through the same shared risk lines
// the Address panel uses. The server's sentence is shown as it is (never the raw code).
test('@fake-only the install dialog renders the internal_ports_closed risk through the shared lines', async ({ page }) => {
  await page.route('**/api/apps/radarr/install/preview', async (route) => {
    const resp = await route.fetch()
    const json = await resp.json() as { exposure: Record<string, unknown> }
    json.exposure.mode = 'lan'
    json.exposure.url = 'http://cs.example.com:7878'
    json.exposure.lan_risk_messages = {
      internal_ports_closed: 'Radarr would stop publishing host ports 7878/tcp on internal, where it is reachable only inside its stack.',
    }
    await route.fulfill({ response: resp, json })
  })
  const listed = page.waitForResponse((r) => r.url().includes('/api/apps?installed=false') && r.ok())
  await page.goto('/store')
  const { apps } = (await (await listed).json()) as { apps: { id: string }[] }
  test.skip(!apps.some((a) => a.id === 'radarr'), 'radarr is already installed on this instance')
  await page.getByRole('button', { name: /^Install radarr$/i }).click()
  const dialog = page.getByRole('dialog', { name: 'Install summary' })
  await expect(dialog.getByText(/would stop publishing host ports 7878\/tcp on internal/)).toBeVisible()
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(dialog).toBeHidden()
})

test('@fake-only the install dialog starts an own-login app behind the CS sign-in and switches it once verified', async ({ page }) => {
  const listed = page.waitForResponse((r) => r.url().includes('/api/apps?installed=false') && r.ok())
  await page.goto('/store')
  const { apps } = (await (await listed).json()) as { apps: { id: string }[] }
  test.skip(!apps.some((a) => a.id === 'radarr'), 'radarr is already installed on this instance')

  await page.getByRole('button', { name: /^Install radarr$/i }).click()
  const dialog = page.getByRole('dialog', { name: 'Install summary' })
  await expect(dialog.getByText('Securing… then switches to its own login')).toBeVisible()
  await dialog.getByText('Advanced').click()
  await expect(dialog.getByLabel('Require StackHull login')).toBeChecked() // the transitional SSO mode
  await expect(dialog.getByText(/own login is not checked until it is running/)).toBeVisible()
  const exposure = dialog.getByLabel('Exposure')
  await exposure.selectOption('lan') // its own login is behind the LAN port, so there is no no-login warning
  await expect(dialog.getByText(NO_LOGIN)).toHaveCount(0)
  await expect(dialog.getByRole('button', { name: 'Confirm install' })).toBeEnabled()
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(dialog).toBeHidden()
})
