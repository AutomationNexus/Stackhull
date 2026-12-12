import { expect, test } from './fixtures'

// the seeded server holds one active certificate for media.example.com (tests/e2e/server.py
// `seed_ops_rows`). @fake-only: that row and the settings form are the fake backend's, so a real host would
// need a real issuance before the list has anything.
test('@fake-only Domain & certs refuses a bad hostname and lists the seeded certificate', async ({ page }) => {
  await page.goto('/settings/domain')
  await expect(page.getByRole('heading', { name: 'Domain & certs' })).toBeVisible()

  const form = page.getByRole('region', { name: 'Domain and default certificate' })
  const host = form.getByLabel('Panel host')
  await host.fill('bad_host')
  await form.getByRole('button', { name: 'Save', exact: true }).click()
  // The server's validation wording is shown in the form; nothing is saved.
  await expect(form.getByRole('alert')).toContainText(/validation failed|invalid edge settings/)
  await expect(page.getByText('Saved.')).toHaveCount(0)

  // A valid hostname (the seeded one) saves and reports success.
  await host.fill('cs')
  await form.getByRole('button', { name: 'Save', exact: true }).click()
  await expect(page.getByRole('status')).toHaveText('Saved.')

  const list = page.getByRole('list', { name: 'Certificates' })
  await expect(list).toContainText('media')
  await expect(list).toContainText('active')
  await expect(list).toContainText('expires 2030-01-02')
  await expect(list).toContainText('days left')
  await expect(list).toContainText('media.example.com')
})
