// @vitest-environment node
/* The log pane's row rules must reach rows inside `.log-block`
   (the wrap/stderr direct-child selectors silently stopped matching), and every `.ansi-fg-*` class must
   stay at or above 4.5:1 against --bg-log in both themes. Reads the real shipped CSS, so a token or
   selector change that breaks either fails here without a browser. */
import { readFileSync } from 'node:fs'
import { expect, test } from 'vitest'

const read = (name: string) => readFileSync(new URL(name, import.meta.url), 'utf8').replace(/\r\n/g, '\n')
const components = read('./components.css')
const tokens = read('./tokens.shared.css')

test('log rows keep wrapping and the stderr colour inside a block, and wrap-off still wins', () => {
  // Rows live inside `.log-block`; direct-child-only selectors no longer see them.
  expect(components).toMatch(/\.logview \.log-row\s*\{[^}]*white-space:\s*pre-wrap/)
  expect(components).toMatch(/\.logview \.log-row\s*\{[^}]*overflow-wrap:\s*anywhere/)
  expect(components).toMatch(/\.logview \.log-row\[data-stream="stderr"\]\s*\{[^}]*var\(--status-warn-text\)/)
  expect(components).toMatch(/\.logview\.log-nowrap \.log-row\s*\{[^}]*white-space:\s*pre\b/)
  expect(components).not.toMatch(/\.logview \.log-row\s*\{[^}]*white-space:\s*inherit/)
})

function themeVars(css: string): Map<string, string> {
  const vars = new Map<string, string>()
  for (const m of css.matchAll(/--([\w-]+)\s*:\s*([^;]+);/g)) vars.set(m[1], m[2].trim())
  return vars
}

const themeBlock = (start: string, end?: string) => {
  const from = tokens.indexOf(start)
  expect(from).toBeGreaterThanOrEqual(0)
  return tokens.slice(from, end ? tokens.indexOf(end, from) : undefined)
}
const dark = themeVars(themeBlock(':root, [data-theme="dark"]', '[data-theme="light"]'))
const light = themeVars(themeBlock('[data-theme="light"]'))

function resolve(name: string, vars: Map<string, string>): string {
  const raw = vars.get(name.replace(/^--/, ''))
  if (!raw) throw new Error(`no ${name}`)
  const alias = raw.match(/^var\((--[\w-]+)\)$/)
  return alias ? resolve(alias[1], vars) : raw
}

function rgb(hex: string): [number, number, number] {
  const m = hex.match(/^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i)
  if (!m) throw new Error(`not a hex colour: ${hex}`)
  return [1, 2, 3].map((i) => parseInt(m[i], 16)) as [number, number, number]
}

function contrast(fg: string, bg: string): number {
  const lum = ([r, g, b]: [number, number, number]) => {
    const f = (c: number) => { c /= 255; return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4 }
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)
  }
  const [hi, lo] = [lum(rgb(fg)), lum(rgb(bg))].sort((a, b) => b - a)
  return (hi + 0.05) / (lo + 0.05)
}

const ansiPairs = [...components.matchAll(/\.ansi-fg-(\d+)\s*\{\s*color:\s*var\((--[\w-]+)\);/g)]
  .map((m) => [Number(m[1]), m[2]] as const)

test('all 16 ANSI foreground classes map to a token', () => {
  expect(ansiPairs.map(([n]) => n)).toEqual(Array.from({ length: 16 }, (_, i) => i))
})

test('every ANSI foreground class clears 4.5:1 on --bg-log in both themes', () => {
  expect(ansiPairs).toHaveLength(16)
  for (const [theme, vars] of [['dark', dark], ['light', light]] as const) {
    const bg = resolve('--bg-log', vars)
    for (const [n, token] of ansiPairs) {
      const ratio = contrast(resolve(token, vars), bg)
      expect(ratio, `ansi-fg-${n} (${token}) on ${bg} in ${theme}`).toBeGreaterThanOrEqual(4.5)
    }
  }
})

// the daemon journal's time prefix and severity tint use tokens too; each must clear 4.5:1 on --bg-log.
test('the journal time prefix and severity tints clear 4.5:1 on --bg-log in both themes', () => {
  const rule = (selector: RegExp) => {
    const m = components.match(selector)
    expect(m, String(selector)).not.toBeNull()
    return m![1]
  }
  const tokens4 = [
    rule(/\.logview \.log-ts\s*\{[^}]*color:\s*var\((--[\w-]+)\)/),
    rule(/\.logview \.log-row:is\(\.log-p0, \.log-p1, \.log-p2, \.log-p3\)\s*\{\s*color:\s*var\((--[\w-]+)\)/),
    rule(/\.logview \.log-row\.log-p4\s*\{\s*color:\s*var\((--[\w-]+)\)/),
  ]
  for (const [theme, vars] of [['dark', dark], ['light', light]] as const) {
    const bg = resolve('--bg-log', vars)
    for (const token of tokens4) {
      expect(contrast(resolve(token, vars), bg), `${token} on ${bg} in ${theme}`).toBeGreaterThanOrEqual(4.5)
    }
  }
})
