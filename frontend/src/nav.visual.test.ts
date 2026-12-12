/* the visual gate cannot silently miss a nav route. `e2e/visual.spec.ts` keeps its own ROUTES table
   (a Playwright spec cannot import `nav.ts`, which pulls in the icon components), so this guard reads that file
   as text and fails, naming the path, when a NAV path is not a route there. It also re-runs the backfill
   inventory from the spec: every module the inventory lists has a co-located test unless it sits on
   EXEMPT with a reason. */
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { expect, test } from 'vitest'
import { NAV } from './nav'

const HERE = dirname(fileURLToPath(import.meta.url))
const FRONTEND = join(HERE, '..')
const VISUAL_SPEC = join(FRONTEND, 'e2e', 'visual.spec.ts')

/** The paths of the spec's own `const ROUTES: [string, string][] = [...]` table, in table order. */
function routePaths(): string[] {
  const text = readFileSync(VISUAL_SPEC, 'utf8')
  const table = /const ROUTES: \[string, string\]\[\] = \[([\s\S]*?)\n\]/.exec(text)
  if (!table) throw new Error('e2e/visual.spec.ts no longer has a `const ROUTES: [string, string][]` table')
  return table[1].split('\n').flatMap((line) => {
    const row = /^\s*\[\s*'([^']*)'\s*,\s*'([^']*)'\s*\]/.exec(line)
    return row ? [row[2]] : []
  })
}

test('every NAV path is a route in the visual spec', () => {
  const paths = routePaths()
  // A table that parsed to (nearly) nothing must not pass: the guard has to see the routes it checks.
  expect(paths.length).toBeGreaterThan(20)
  const missing = NAV.map((n) => n.path).filter((p) => !paths.includes(p))
  expect(missing, `e2e/visual.spec.ts ROUTES is missing: ${missing.join(', ')}`).toEqual([])
})

test('the routes that are deliberately not in the nav are in the table too', () => {
  const paths = routePaths()
  for (const p of ['/store/custom/new', '/no-such-page']) expect(paths, p).toContain(p)
})

/**
 * Modules the inventory is allowed to print, with the reason each one is not worth a unit test. A reason is
 * required: a test that could exist but does not is not exempt, it is missing.
 */
const EXEMPT: readonly { file: string; reason: string }[] = [
  { file: 'src/components/ui/icons/index.tsx', reason: 'a static table of icon re-exports; nothing to exercise' },
  { file: 'src/pages/dashboard/query.ts', reason: 'a type alias only: it compiles away and has no runtime' },
  { file: 'src/pages/dashboard/stateTone.ts', reason: 'a static tone lookup consumed by tested views' },
]

const isTest = (f: string) => /\.test\.(ts|tsx)$/.test(f)

/** Every `.ts`/`.tsx` file below `dir`, at any depth (`git ls-files`'s `*` matches `/`). */
function walk(dir: string, match: RegExp): string[] {
  const out: string[] = []
  for (const entry of readdirSync(join(FRONTEND, dir), { withFileTypes: true })) {
    const path = `${dir}/${entry.name}`
    if (entry.isDirectory()) out.push(...walk(path, match))
    else if (match.test(entry.name) && !isTest(entry.name) && entry.name !== 'types.ts' && !entry.name.startsWith('schema')) out.push(path)
  }
  return out
}

/** The same module set the inventory command emits (`git ls-files` globs minus tests/types/schema). */
function inventory(): string[] {
  const out = [
    ...walk('src/hooks', /\.(ts|tsx)$/),
    ...walk('src/api', /\.(ts|tsx)$/),
    // `src/pages/*.tsx` reaches any depth; `src/pages/*/*.ts` needs a directory before the file.
    ...walk('src/pages', /\.tsx$/),
    ...walk('src/pages', /\.ts$/).filter((f) => f.split('/').length > 3),
    ...walk('src/components', /\.tsx$/),
  ]
  return out.filter((f) => !existsSync(join(FRONTEND, f.replace(/\.(ts|tsx)$/, '.test.ts')))
    && !existsSync(join(FRONTEND, f.replace(/\.(ts|tsx)$/, '.test.tsx'))))
}

test('the inventory leaves only EXEMPT modules', () => {
  const exempt = new Set(EXEMPT.map((e) => e.file))
  for (const e of EXEMPT) expect(existsSync(join(FRONTEND, e.file)), `EXEMPT names a missing file: ${e.file}`).toBe(true)
  expect(inventory().filter((f) => !exempt.has(f))).toEqual([])
})
