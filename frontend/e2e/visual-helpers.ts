import AxeBuilder from '@axe-core/playwright'
import type { Page, TestInfo } from '@playwright/test'
import { expect } from './fixtures'

// the whole panel at three widths in both themes, against the fake backend only (@fake-only).
// Per case: a full-page screenshot attached to the HTML report (no pixel assertion, no baseline), no
// horizontal scroll at 390 px, no clipped text, a visible focus ring on the first five Tab stops. Per route,
// theme and width: axe-core WCAG 2.1 AA with zero violations and no rule disabled (the design-system contract
// requires all three widths, not only 1440).
// The spec is split across visual.spec.ts (the ROUTES table), visual-states.spec.ts (the states the routes
// do not reach) and visual-setup.spec.ts (login and wizard), so the Playwright project can run the files on
// two workers in the same pod; helpers here are shared by all three and must stay side-effect free.

export const WIDTHS = [1440, 1024, 390] as const
export const THEMES = ['dark', 'light'] as const
export type Theme = (typeof THEMES)[number]
export const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']
export const VISUAL_URL = `http://127.0.0.1:${Number(process.env.CS_E2E_PORT ?? '8801') + 3}` // server.py's visual instance

/** Wait until the route has rendered its heading and every loading state has resolved. */
export async function settle(page: Page) {
  await expect.poll(() => page.evaluate(() => {
    if (!document.getElementsByTagName('h1').length) return 'no h1'
    return document.body.innerHTML.includes('aria-busy="true"') || document.body.innerHTML.includes('class="skeleton')
      ? 'busy' : 'ready'
  }), { timeout: 15_000 }).toBe('ready')
}

/**
 * Routes whose content arrives after the heading, on a stream `settle()` cannot see. Each step waits until that content
 * is on screen, so the invariants and axe scan a populated page and not the empty one the first paint shows.
 */
export const STREAMED: Record<string, (page: Page) => Promise<void>> = {
  // the daemon journal is an EventSource; the fake's first line is in tests/e2e/server.py (fake_journal).
  logs: async (page) => {
    await expect(page.getByRole('log', { name: 'Log of daemon' })).toContainText('stackhull daemon started', { timeout: 15_000 })
  },
}

/** The theme switch where the shell shows it; outside the shell (login, wizard, not found) the root attribute. */
export async function setTheme(page: Page, theme: Theme) {
  const current = () => page.evaluate(() => document.documentElement.dataset.theme ?? 'dark')
  if ((await current()) === theme) return
  const toggle = page.getByRole('button', { name: 'Switch theme' })
  if (await toggle.count()) await toggle.click()
  else await page.evaluate((t) => { document.documentElement.dataset.theme = t }, theme)
  await expect.poll(current).toBe(theme)
}

/** The layout invariants of one case; returns the failures as readable lines. */
export async function invariants(page: Page, width: number): Promise<string[]> {
  const out: string[] = []
  const scroll = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth])
  if (width === 390 && scroll[0] > scroll[1]) out.push(`horizontal scroll: scrollWidth ${scroll[0]} > clientWidth ${scroll[1]}`)

  out.push(...await page.evaluate(() => {
    const bad: string[] = []
    const describe = (el: Element) =>
      `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}${el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/).join('.') : ''}`
    const hiddenByAncestor = (el: Element) => {
      for (let p: Element | null = el; p; p = p.parentElement) {
        if (p.getAttribute('aria-hidden') === 'true' || p.classList.contains('xterm')) return true
      }
      return false
    }
    for (const el of Array.from(document.body.getElementsByTagName('*'))) {
      const cs = getComputedStyle(el)
      const hx = cs.overflowX === 'hidden' || cs.overflowX === 'clip'
      const hy = cs.overflowY === 'hidden' || cs.overflowY === 'clip'
      if (!hx && !hy) continue
      const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim()
      if (!text) continue
      const r = el.getBoundingClientRect()
      if (r.width <= 1 || r.height <= 1 || cs.visibility === 'hidden' || hiddenByAncestor(el)) continue // visually hidden
      const over = (hx && el.scrollWidth > el.clientWidth + 1) || (hy && el.scrollHeight > el.clientHeight + 1)
      if (!over) continue
      const named = `${el.getAttribute('title') ?? ''} ${el.getAttribute('aria-label') ?? ''}`
      if (cs.textOverflow === 'ellipsis' && named.includes(text)) continue // an ellipsis with its full text in the name
      bad.push(`clipped text: ${describe(el)} "${text.slice(0, 60)}"`)
    }
    return bad
  }))

  // The first five Tab stops from the top of the document, each with a visible ring.
  await page.evaluate(() => {
    const start = document.createElement('span')
    start.id = 'focus-start'
    start.tabIndex = -1
    document.body.prepend(start)
    start.focus()
  })
  for (let i = 0; i < 5; i++) {
    await page.keyboard.press('Tab')
    const ring = await page.evaluate(() => {
      const el = document.activeElement
      if (!el || el === document.body || el.id === 'focus-start') return null
      const cs = getComputedStyle(el)
      // The focus box-shadow token, resolved the way the browser serialises it (the build may minify the colour).
      const probe = document.createElement('i')
      probe.style.boxShadow = '0 0 0 3px var(--accent-tint)'
      document.body.append(probe)
      const token = getComputedStyle(probe).boxShadow
      probe.remove()
      const outline = cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0
      const shadow = cs.boxShadow !== 'none' && cs.boxShadow.includes(token)
      const label = `${el.tagName.toLowerCase()} "${(el.getAttribute('aria-label') ?? el.textContent ?? '').trim().slice(0, 40)}"`
      return { ok: outline || shadow, label: `${label} (outline ${cs.outlineStyle} ${cs.outlineWidth}; shadow ${cs.boxShadow}; token ${token})` }
    })
    if (ring === null) break // fewer than five stops on this page
    if (!ring.ok) out.push(`no visible focus ring on Tab stop ${i + 1}: ${ring.label}`)
  }
  await page.evaluate(() => {
    document.getElementById('focus-start')?.remove()
    ;(document.activeElement as HTMLElement | null)?.blur()
  })
  return out
}

export async function axe(page: Page): Promise<string[]> {
  const { violations, passes } = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze()
  if (!passes.length) return ['axe ran no rule at all'] // a run that checked nothing is not a pass
  return violations.flatMap((v) => v.nodes.map((n) => `axe ${v.id} (${n.impact}): ${n.target.join(' ')} — ${n.failureSummary?.split('\n').slice(1).join(' ')}`))
}

/**
 * Any failure at any width or theme fails the case. The one known-issue escape hatch (a non-focusable
 * `.table-wrap`) was closed product-side (`tabIndex={0}` and a name on the wrapper), so there is
 * no fixme or annotation path left: the whole suite proves zero axe violations with no known issues.
 */
export function expectNoFailures(failures: string[]) {
  expect(failures).toEqual([])
}

/**
 * Every case of the current screen: both themes × three widths, axe at every width in each theme (the
 * org design-system contract). `open` shows a modal
 * dialog after each theme switch (the switch is behind a modal, so it is closed with Escape before the next one).
 */
export async function hoverContrast(page: Page): Promise<string[]> {
  const target = page.locator('button[type="submit"]:visible, .btn-primary:visible').first()
  if ((await target.count()) === 0) return []
  const box = await target.boundingBox()
  if (!box) return []
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2)
  const res = await target.evaluate((el) => {
    const parse = (s: string) => {
      const n = (s.match(/-?[\d.]+/g) ?? []).map(Number)
      return s.startsWith('color(') ? n.slice(0, 3).map((v) => v * 255) : n // color(srgb r g b) is 0-1
    }
    const cs = getComputedStyle(el)
    const [r, g, b, a = 1] = parse(cs.backgroundColor)
    const [tr, tg, tb] = parse(cs.color)
    if ([r, g, b].some((v) => v === undefined) || a < 0.9) return null // not an opaque fill: nowhere to measure against
    const lum = (x: number, y: number, z: number) => {
      const f = (c: number) => { c /= 255; return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4 }
      return 0.2126 * f(x) + 0.7152 * f(y) + 0.0722 * f(z)
    }
    const [hi, lo] = [lum(r, g, b), lum(tr, tg, tb)].sort((x, y) => y - x)
    return { ratio: (hi + 0.05) / (lo + 0.05), bg: cs.backgroundColor, fg: cs.color }
  })
  await page.mouse.move(0, 0)
  if (res === null || res.ratio >= 4.5) return []
  return [`hover contrast ${res.ratio.toFixed(2)}:1 (fg ${res.fg} on ${res.bg}) — primary control below AA 4.5:1 on hover`]
}

export async function cases(page: Page, info: TestInfo, name: string, open?: () => Promise<void>) {
  const failures: string[] = []
  for (const theme of THEMES) {
    await setTheme(page, theme)
    await open?.()
    // Park the pointer on the page origin: a click leaves the mouse over the element it hit, so
    // without this the scans sample whatever control happens to sit under that point (a :hover
    // state that changes between steps), making the result depend on the previous action.
    await page.mouse.move(0, 0)
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 })
      await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))
      const tag = `${name} ${width}px ${theme}`
      failures.push(...(await invariants(page, width)).map((f) => `${tag}: ${f}`))
      await info.attach(`${name}-${width}-${theme}.png`, { body: await page.screenshot({ fullPage: true }), contentType: 'image/png' })
      // No width or route skip: the contract is zero violations at 1440, 1024 and 390 in both themes.
      failures.push(...(await axe(page)).map((f) => `${tag}: ${f}`))
      if (width === 1440) failures.push(...(await hoverContrast(page)).map((f) => `${tag}: ${f}`))
    }
    if (open) await page.keyboard.press('Escape')
    // Leave the page at the desktop size the spec set up, so a later interaction (a tab, a radio) runs on the
    // desktop layout it was written for.
    await page.setViewportSize({ width: 1440, height: 900 })
  }
  return failures
}
