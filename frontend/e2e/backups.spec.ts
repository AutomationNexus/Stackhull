import { expect, test } from './fixtures'

// The seeded server holds one set made before encryption was on (tests/e2e/server.py); the panel must
// badge it from the API's `encrypted: false`, not from the policy or the host's key.
// @fake-only: the row is the fake backend's PLAIN_SET seed, which a real host never has, so VM mode
// (CS_E2E_BASE_URL, a real-host run) leaves this test out instead of failing it on a missing row.
test('@fake-only a set made before encryption carries the unencrypted badge', async ({ page }) => {
  await page.goto('/settings/backups')
  await expect(page.getByRole('heading', { name: 'Backup sets' })).toBeVisible()
  const plain = page.getByRole('row').filter({ hasText: '20260101T030000Z-b0b0' })
  await expect(plain).toBeVisible()
  await expect(plain.getByText('unencrypted')).toBeVisible()
})
