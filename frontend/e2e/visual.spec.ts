import { test } from './fixtures'
import { STREAMED, cases, expectNoFailures, settle } from './visual-helpers'

// every route in the panel at three widths in both themes, against the fake backend only (@fake-only).
// The states the routes do not reach live in visual-states.spec.ts, login and wizard in visual-setup.spec.ts;
// the shared helpers (and what each case checks) are in visual-helpers.ts.
// This file keeps the whole ROUTES table: `src/nav.visual.test.ts` reads it from here as text and fails when a
// nav path is missing, so splitting the table across files would blind that guard.

const ROUTES: [string, string][] = [
  ['dashboard', '/'],
  ['attention', '/attention'], // the seeded critical and warning rows (tests/e2e/server.py)
  ['store', '/store'],
  ['apps', '/apps'],
  ['custom-app-form', '/store/custom/new'],
  ['settings-storage', '/settings/storage'],
  ['settings-network', '/settings/network'],
  ['network-map', '/network/map'], // the seeded map (finished phase, stack networks, one moved app, one failed)
  ['settings-vpn', '/settings/vpn'],
  ['settings-domain', '/settings/domain'],
  ['settings-dns', '/settings/dns'], // the one nav route the table above had missed
  ['settings-external-routes', '/settings/external-routes'],
  ['settings-notifications', '/settings/notifications'],
  ['settings-auth', '/settings/auth'],
  ['settings-updates', '/settings/updates'],
  ['settings-backups', '/settings/backups'],
  ['settings-registries', '/settings/registries'],
  ['settings-app-packs', '/settings/app-packs'], // Phase 2: the empty state (the fake backend seeds no packs)
  ['app-links', '/links'],
  ['system-stats', '/system/stats'],
  ['system-cleanup', '/system/cleanup'],
  ['system-doctor', '/system/doctor'],
  ['system-self-update', '/system/self-update'],
  ['system-v1-import', '/system/v1-import'],
  ['audit', '/audit'],
  ['jobs', '/jobs'],
  ['logs', '/logs'], // the daemon journal's fake lines (tests/e2e/server.py fake_journal)
  ['not-found', '/no-such-page'],
]

test.use({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })

for (const [name, path] of ROUTES) {
  test(`@fake-only visual: ${name}`, async ({ page }, info) => {
    test.setTimeout(180_000) // axe runs at all three widths now: six scans per route, two themes
    await page.goto(path)
    await settle(page)
    await STREAMED[name]?.(page)
    expectNoFailures(await cases(page, info, name))
  })
}
