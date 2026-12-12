// the build check (scripts/check-chunks.mjs). The script's logic runs against a fixture dist/ written
// to a temp directory. The real build is checked by `npm run build` itself, which ends with the script (so the shared
// CI "Build SPA" step, the e2e build and the wheel's build hook all enforce it); no test reads the real dist/, so a
// dist/ left over from another branch cannot turn `npm test` red.
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, test } from 'vitest'

const frontend = join(import.meta.dirname, '..')
const script = join(frontend, 'scripts', 'check-chunks.mjs')

const run = (...args: string[]) => {
  const r = spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' })
  return { code: r.status, out: `${r.stdout}${r.stderr}` }
}

const made: string[] = []
afterEach(() => {
  for (const d of made.splice(0)) rmSync(d, { recursive: true, force: true })
})

/** A dist/ with an entry chunk, an optional preloaded chunk and a Shell chunk; `files` maps name to contents. */
function fixture(files: Record<string, string>, html: string) {
  const dist = mkdtempSync(join(tmpdir(), 'cs-chunks-'))
  made.push(dist)
  mkdirSync(join(dist, 'assets'))
  writeFileSync(join(dist, 'index.html'), html)
  for (const [name, body] of Object.entries(files)) writeFileSync(join(dist, 'assets', name), body)
  return dist
}

const page = (entry: string, preload = '') =>
  `<!doctype html><html><head><script type="module" crossorigin src="/assets/${entry}"></script>${preload}` +
  '<link rel="stylesheet" crossorigin href="/assets/index-x.css"></head><body><div id="root"></div></body></html>'

const GOOD = { 'index-AAA.js': 'export const app = 1', 'Shell-BBB.js': 'class T{}; const c = "xterm-screen"' }

describe('check:chunks on a fixture dist', () => {
  test('passes when xterm is in a chunk of its own and the first load is small', () => {
    const r = run('--dist', fixture(GOOD, page('index-AAA.js')))
    expect(r.code).toBe(0)
    expect(r.out).toContain('xterm is in: Shell-BBB.js')
    expect(r.out).toContain('check-chunks: OK (first-load budget 336000 B)')
  })

  test('prints the budget actually in effect when one is given', () => {
    const r = run('--dist', fixture(GOOD, page('index-AAA.js')), '--max-first-load-bytes', '5000')
    expect(r.code).toBe(0)
    expect(r.out).toContain('check-chunks: OK (first-load budget 5000 B)')
  })

  test('fails when the entry chunk contains xterm', () => {
    const r = run('--dist', fixture({ ...GOOD, 'index-AAA.js': 'import "xterm"; const t = "xterm-helper"' }, page('index-AAA.js')))
    expect(r.code).toBe(1)
    expect(r.out).toContain('the entry chunk assets/index-AAA.js contains xterm')
  })

  test('fails when a chunk the entry preloads contains xterm', () => {
    const preload = '<link rel="modulepreload" crossorigin href="/assets/Shell-BBB.js">'
    const r = run('--dist', fixture(GOOD, page('index-AAA.js', preload)))
    expect(r.code).toBe(1)
    expect(r.out).toContain('the entry chunk assets/Shell-BBB.js contains xterm')
  })

  test('fails when no chunk contains xterm at all', () => {
    const r = run('--dist', fixture({ 'index-AAA.js': 'a', 'Shell-BBB.js': 'b' }, page('index-AAA.js')))
    expect(r.code).toBe(1)
    expect(r.out).toContain('no JS chunk contains xterm')
  })

  test('fails when xterm is in more than one chunk', () => {
    const r = run('--dist', fixture({ ...GOOD, 'Terminal-DDD.js': 'const dup = "xterm-viewport"' }, page('index-AAA.js')))
    expect(r.code).toBe(1)
    expect(r.out).toContain('xterm is in 2 chunks (Shell-BBB.js, Terminal-DDD.js)')
  })

  test.each([['abc'], [''], ['-5'], ['Infinity']])('rejects the budget "%s" instead of treating it as a number', (bad) => {
    const r = run('--dist', fixture(GOOD, page('index-AAA.js')), '--max-first-load-bytes', bad)
    expect(r.code).toBe(1)
    expect(r.out).toContain('--max-first-load-bytes needs a non-negative number of bytes')
    expect(r.out).not.toContain('check-chunks: OK')
  })

  test('rejects --max-first-load-bytes with no value', () => {
    const r = run('--dist', fixture(GOOD, page('index-AAA.js')), '--max-first-load-bytes')
    expect(r.code).toBe(1)
    expect(r.out).toContain('--max-first-load-bytes needs a non-negative number of bytes')
  })

  test('fails when the first load is over the budget, counting the preloaded chunks', () => {
    const files = { ...GOOD, 'index-AAA.js': 'a'.repeat(600), 'Button-CCC.js': 'b'.repeat(600) }
    const preload = '<link rel="modulepreload" crossorigin href="/assets/Button-CCC.js">'
    const dist = fixture(files, page('index-AAA.js', preload))
    expect(run('--dist', dist, '--max-first-load-bytes', '1300').code).toBe(0)
    const r = run('--dist', dist, '--max-first-load-bytes', '1000')
    expect(r.code).toBe(1)
    expect(r.out).toContain('the first-load JS is 1200 B, over the 1000 B budget')
  })

  test('fails, and says to build, when there is no dist', () => {
    const r = run('--dist', join(tmpdir(), 'cs-chunks-no-such-dir'))
    expect(r.code).toBe(1)
    expect(r.out).toContain('run `npm run build` first')
  })
})
