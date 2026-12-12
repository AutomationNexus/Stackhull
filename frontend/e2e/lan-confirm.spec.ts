import AxeBuilder from '@axe-core/playwright'
import type { Page } from '@playwright/test'
import { expect, test } from './fixtures'

// a new LAN subnet that holds the CS network answers 409 until the same body is re-sent acknowledged. The
// 409 is the backend's rule; this spec drives only the panel it opens, so `PUT /api/vpn` is answered by the test
// (nothing is stored, the seeded server's tunnel is untouched, no real host sees a write). Same axe tags, widths and
// reduced motion as visual.spec.ts.

const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']
const WIDTHS = [1440, 1024, 390] as const
const SUBNET = '10.0.0.0/8' // an example range, not a real network

test.use({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })

/** The theme switch in the shell: click it until the root attribute shows the wanted theme. */
async function setTheme(page: Page, theme: 'dark' | 'light') {
  const current = () => page.evaluate(() => document.documentElement.dataset.theme ?? 'dark')
  if ((await current()) !== theme) await page.getByRole('button', { name: 'Switch theme' }).click()
  await expect.poll(current).toBe(theme)
}

async function axe(page: Page): Promise<string[]> {
  const { violations, passes } = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()
  if (!passes.length) return ['axe ran no rule at all'] // a run that checked nothing is not a pass
  return violations.flatMap((v) => v.nodes.map((n) => `axe ${v.id} (${v.impact}): ${n.target.join(' ')}`))
}

test('a LAN subnet that holds the CS network asks first, is axe-clean in both themes at three widths, and Confirm saves it', async ({ page }) => {
  const sent: Record<string, unknown>[] = []
  await page.route('**/api/vpn', async (route) => {
    const request = route.request()
    if (request.method() !== 'PUT') return route.fallback() // the GET the page reads goes to the real server
    sent.push(request.postDataJSON() as Record<string, unknown>)
    if (sent.length === 1) {
      return route.fulfill({
        status: 409, contentType: 'application/json',
        body: JSON.stringify({
          code: 'guardrail_confirmation_required', message: 'a LAN subnet contains the CS network: confirm it',
          detail: { lan_subnets: ['vpn.lan_subnets[0]'] },
        }),
      })
    }
    return route.fulfill({
      status: 200, contentType: 'application/json',
      body: JSON.stringify({ options: {}, problems: [], members: [], deployed: [], running: false, pending_redeploy: false, changed: ['vpn.lan_subnets'] }),
    })
  })

  await page.goto('/settings/vpn')
  await expect(page.getByRole('heading', { name: 'Shared VPN' })).toBeVisible()
  await page.getByLabel('LAN subnets').fill(SUBNET)
  await page.getByRole('button', { name: 'Save tunnel' }).click()

  const dialog = page.getByRole('alertdialog', { name: 'Confirm the LAN subnets?' })
  await expect(dialog).toBeVisible()
  await expect(dialog).toContainText(SUBNET)
  await expect(dialog).toContainText('Traffic to this subnet skips the VPN')
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused() // a stray Enter cannot confirm it unread
  await expect(page.getByRole('button', { name: 'Save tunnel' })).toBeDisabled()
  expect(sent).toHaveLength(1)

  const failures: string[] = []
  for (const theme of ['dark', 'light'] as const) {
    await setTheme(page, theme)
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 })
      await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))
      await expect(dialog).toBeVisible() // neither the theme switch nor a narrower page closes the open confirm
      failures.push(...(await axe(page)).map((f) => `${theme} ${width}px: ${f}`))
    }
    await page.setViewportSize({ width: 1440, height: 900 }) // the theme switch sits in the shell at full width
  }
  expect(failures, 'axe with the LAN confirm open').toEqual([])

  await dialog.getByRole('button', { name: 'Confirm and save' }).click()
  await expect(dialog).toBeHidden()
  await expect(page.getByRole('status').filter({ hasText: 'Saved: vpn.lan_subnets.' })).toBeVisible()
  expect(sent).toHaveLength(2)
  expect(sent[1]).toEqual({ ...sent[0], acknowledge: ['vpn.lan_subnets'] })
})
