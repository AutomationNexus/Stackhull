import { expect, reauthIfAsked, test } from './fixtures'

// @fake-only: it stores a shared tunnel and a fake key, which must never touch a real host's tunnel.
// No app joins: a join recreates cs-vpn and restarts members, which the other specs' seeded apps must not see.
test('@fake-only the shared VPN: not set up, then a WireGuard tunnel saved with a write-only key', async ({ page }) => {
  await page.goto('/settings/vpn')
  await expect(page.getByRole('heading', { name: 'Shared VPN' })).toBeVisible()
  await expect(page.getByText('not running')).toBeVisible()
  await expect(page.getByText('No app is on the shared VPN yet.')).toBeVisible()
  await expect(page.getByRole('list', { name: 'Not set up yet' })).toBeVisible()

  await page.getByLabel('Provider', { exact: true }).fill('mullvad') // a substring match also hit "Ask the VPN provider to forward a port"
  await page.getByLabel('Type').selectOption('wireguard')
  await page.getByLabel('WireGuard addresses').fill('10.64.0.2/32')
  const key = page.getByLabel(/WireGuard private key/)
  await expect(key).toHaveAttribute('placeholder', 'not set')
  await key.fill('k-fake-e2e-private')
  await page.getByRole('button', { name: 'Save tunnel' }).click()
  await reauthIfAsked(page) // a tunnel credential is a sensitive write

  await expect(page.getByRole('status').filter({ hasText: 'Saved:' })).toBeVisible()
  await expect(page.getByRole('list', { name: 'Not set up yet' })).toBeHidden()
  await expect(page.getByLabel(/WireGuard private key/)).toHaveAttribute('placeholder', 'set; leave empty to keep')
  await expect(page.getByLabel(/WireGuard private key/)).toHaveValue('')
})
