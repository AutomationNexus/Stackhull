import { randomBytes } from 'node:crypto'
import { expect, reauthIfAsked, test } from './fixtures'

test('a privileged custom app needs its risk confirmed, saves, then is deleted', async ({ page }) => {
  // a slug of its own per run, so a host that already has a custom app (custom-whoami on a
  // sandbox) or a leftover from an aborted run never answers "already exists"; 18 of the 25 allowed characters.
  const slug = `e2e-guard-${randomBytes(4).toString('hex')}`
  const id = `custom-${slug}`
  await page.goto('/store/custom/new')
  await page.getByLabel('Slug').fill(slug)
  await page.getByRole('textbox', { name: 'Image' }).fill('e2e/whoami')
  await page.getByLabel('Tag').fill('1')
  await page.getByLabel('Privileged').check()
  await page.getByRole('button', { name: 'Save' }).click()
  await reauthIfAsked(page) // saving a definition is a sensitive action

  const dialog = page.getByRole('dialog', { name: 'Confirm guardrails' })
  await expect(dialog.getByRole('note')).not.toBeEmpty() // the risk text
  const confirm = dialog.getByRole('button', { name: 'Confirm and save' })
  await expect(confirm).toBeDisabled()
  await dialog.getByRole('checkbox', { name: 'privileged' }).check()
  await expect(confirm).toBeEnabled()
  await confirm.click()
  await reauthIfAsked(page)
  await expect(page.getByText('Saved.')).toBeVisible()

  // only this run's own app: any other custom app on the host keeps its Delete button untouched
  await page.goto('/store')
  const del = page.getByRole('button', { name: `Delete ${id}`, exact: true })
  await expect(del).toBeVisible()
  await del.click()
  await page.getByRole('dialog', { name: 'Delete custom app' }).getByRole('button', { name: 'Confirm delete' }).click()
  await reauthIfAsked(page)
  await expect(del).toHaveCount(0)
})
