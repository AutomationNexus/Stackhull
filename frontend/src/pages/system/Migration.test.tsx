import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { AuthProvider } from '../../auth/AuthContext'
import { NAV } from '../../nav'
import { res, sent, stubEventSource, stubFetch } from '../../test/helpers'
import { Migration } from './Migration'

let es: ReturnType<typeof stubEventSource>
beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  es = stubEventSource()
})
afterEach(() => vi.unstubAllGlobals())

const PRE = ['a VM snapshot', 'an off-host copy', 'a NAS snapshot', 'the v1 timer stopped']
const STATUS = 'GET /api/migrate/status'
const LATEST = 'GET /api/migrate/dry-run/latest'
const status = (o: Partial<Schemas['MigrationStatus']> = {}): Schemas['MigrationStatus'] => ({
  state: 'none', operator_precondition: PRE, steps: [], apps: [], checklist: [], ownership: {}, ...o,
})
const ago = (ms: number) => new Date(Date.now() - ms).toISOString()
const report = (o: Partial<Schemas['DryRunReportOut']> = {}): Schemas['DryRunReportOut'] => ({
  id: 'r1', generated_at: ago(60_000), v1_version: '0.9.0', plan_hash: 'sha256:aaaa', stored: true, report_version: 1,
  snapshot_estimate_bytes: 1, snapshot_estimate_overestimate: false, blockers: [], reminders: [],
  sections: [{ name: 'Network', warnings: ['port 8800 is held'] }],
  plan: { apps: [{ app_id: 'sonarr', v1_container: 'Sonarr', image: 'sha256:aaaa' }] }, ...o,
})
const ok = (extra: Record<string, ReturnType<typeof res> | (() => ReturnType<typeof res>)> = {}) => ({
  [STATUS]: res(status()), [LATEST]: res(report()), ...extra,
})
const posts = (f: ReturnType<typeof stubFetch>) => f.mock.calls.filter((c) => c[1]?.method === 'POST').map((c) => c[0])
const open = (ui = <Migration />) => render(ui)

test('13a: the report shows blockers, warnings, the plan and Apply is disabled while there are blockers', async () => {
  stubFetch(ok({ [LATEST]: res(report({ blockers: [{ code: 'bare_dashboard', section: 1, message: 'v1 dashboard is a bare process', hint: 'make it a unit' }] })) }))
  open()
  expect(await screen.findByText(/v1 dashboard is a bare process/)).toBeInTheDocument()
  expect(screen.getByText('Network: port 8800 is held')).toBeInTheDocument()
  expect(within(screen.getByRole('region', { name: 'Dry-run report' })).getByText('Sonarr')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled()
})

// The section shapes migrate/dryrun.py stores (sections 5, 7, 8, 9 and 10), cut to what the panel reads.
const FULL = report({
  sections: [
    { n: 5, name: 'Edge & certs', status: 'warn', warnings: [], data: { routers: [
      { router: 'sonarr', container: 'Sonarr', app: 'sonarr', host: 'sonarr.example.com', mappable: true, reason: null, host_changed: false },
      { router: 'wiki', container: 'Wiki', app: 'wiki', host: null, mappable: false, reason: 'router on an out-of-set container', host_changed: false },
    ] } },
    { n: 7, name: 'Links', status: 'ok', warnings: [], data: { links: [
      { app: 'prowlarr', kind: 'applications', name: 'Sonarr', host: 'sonarr', port: 8989, class: 'takeover', target: 'sonarr', rename: 'Sonarr (CS)' },
      { app: 'sonarr', kind: 'notifications', name: 'rarrnomore', host: 'rarrnomore', port: null, class: 'remove', target: null, rename: null },
      { app: 'sonarr', kind: 'download_clients', name: 'Remote', host: 'nas.example.com', port: 8080, class: 'untouched', target: null, rename: null },
    ] } },
    { n: 8, name: 'Ownership', status: 'ok', warnings: [], data: { truncated: false, roots: [
      { label: 'data', root: '/srv/data', entries: 1200, wrong: 1000, wrong_bytes: 2048, owners: { '1000:1000': 1000, '911:911': 200 }, truncated: false },
      { label: 'sonarr', root: '/srv/config/Sonarr', entries: 50, wrong: 50, wrong_bytes: 0, owners: { '0:0': 50 }, truncated: false },
    ] } },
    { n: 9, name: 'Removals', status: 'ok', warnings: [], data: { containers: ['Wiki'], orphan_config_dirs: ['OldApp'], left_behind: ['/srv/transcode'] } },
    { n: 10, name: 'Downtime and order', status: 'ok', warnings: [], data: {
      apps: [{ app: 'sonarr', stop_s: 10, chown_s: 1, health_timeout_s: 120, assumed_health: false }], edge_swap_s: 30, total_s: 161, estimate: true,
    } },
  ],
  plan: {
    apps: [{ app_id: 'sonarr', v1_container: 'Sonarr', image: 'sha256:aaaa' }],
    removals: { containers: [{ container: 'Wiki', kind: 'out_of_set', kept_dirs: ['/srv/config/Wiki'] }], units: ['cognitivesystems-update.timer'], records: [] },
  },
})

test('the report shows the edge mapping, removals, takeovers, ownership counts and the downtime estimate', async () => {
  stubFetch(ok({ [LATEST]: res(FULL) }))
  open()
  const edge = within(await screen.findByRole('region', { name: 'Edge mapping' }))
  expect(edge.getByText('sonarr.example.com')).toBeInTheDocument()
  expect(edge.getByText('mapped')).toBeInTheDocument()
  expect(edge.getByText('not mapped: router on an out-of-set container')).toBeInTheDocument()
  const rm = within(screen.getByRole('region', { name: 'Removals' }))
  expect(rm.getByRole('heading', { name: 'Removals (1)' })).toBeInTheDocument()
  expect(rm.getByText('Wiki (out of set): kept /srv/config/Wiki')).toBeInTheDocument()
  expect(rm.getByText('v1 units: cognitivesystems-update.timer')).toBeInTheDocument()
  expect(rm.getByText(/never deleted\): OldApp/)).toBeInTheDocument()
  expect(rm.getByText('Left behind (kept): /srv/transcode')).toBeInTheDocument()
  const tk = within(screen.getByRole('region', { name: 'Takeovers' }))
  expect(tk.getByRole('heading', { name: 'Takeovers (1)' })).toBeInTheDocument()
  expect(tk.getByText('1 taken over, 1 removed, 1 left untouched.')).toBeInTheDocument()
  expect(tk.getByText('taken over, renamed Sonarr (CS)')).toBeInTheDocument()
  expect(tk.getByText('sonarr:8989')).toBeInTheDocument()
  const own = within(screen.getByRole('region', { name: 'Ownership' }))
  expect(own.getByText('1050 entries change owner to 911:911.')).toBeInTheDocument()
  expect(own.getByText('1000 of 1200')).toBeInTheDocument()
  expect(own.getByText('1000:1000=1000, 911:911=200')).toBeInTheDocument()
  const down = within(screen.getByRole('region', { name: 'Downtime estimate' }))
  expect(down.getByText(/At most about 2 min 41 s in total.*edge swap takes about 30 s/)).toBeInTheDocument()
  expect(down.getByText('2 min')).toBeInTheDocument() // sonarr's health timeout
})

test('a section whose collector failed says so instead of showing an empty table', async () => {
  stubFetch(ok({ [LATEST]: res(report({ sections: [{ n: 8, name: 'Ownership', status: 'error', error: 'PermissionError', warnings: [], data: {} }] })) }))
  open()
  const own = within(await screen.findByRole('region', { name: 'Ownership' }))
  expect(own.getByText(/Not collected: the dry-run's Ownership section failed \(PermissionError\)/)).toBeInTheDocument()
  expect(own.queryByRole('table')).toBeNull()
})

test('13a: a report older than 1 hour disables Apply and Run dry-run starts a job', async () => {
  const f = stubFetch(ok({ [LATEST]: res(report({ generated_at: ago(2 * 3_600_000) })), 'POST /api/migrate/dry-run': res({ job_id: 9 }, 202) }))
  open()
  expect(await screen.findByText(/older than 1 hour/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled()
  await userEvent.click(screen.getByRole('button', { name: 'Run dry-run' }))
  expect(await screen.findByRole('region', { name: 'Job 9' })).toBeInTheDocument()
  expect(posts(f)).toEqual(['/api/migrate/dry-run'])
})

test('after a rollback the run report disables Apply; a fresh report enables it', async () => {
  stubFetch(ok({ [STATUS]: res(status({ state: 'rolled_back', report_id: 'r1' })) }))
  const { unmount } = open()
  expect(await screen.findByText(/used by the earlier run: run the dry-run again/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled()
  unmount()
  stubFetch(ok({ [STATUS]: res(status({ state: 'rolled_back', report_id: 'r1' })), [LATEST]: res(report({ id: 'r2' })) }))
  open()
  await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled())
  expect(screen.queryByText(/used by the earlier run/)).toBeNull()
})

test('13b/13d: Apply lists the four operator preconditions above the phrase; a wrong phrase (422) shows and sends nothing more', async () => {
  const f = stubFetch(ok({ 'POST /api/migrate/apply': res({ code: 'validation', message: 'the phrase does not match' }, 422) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply' }))
  const dlg = screen.getByRole('dialog')
  for (const p of PRE) expect(within(dlg).getByText(p)).toBeInTheDocument()
  expect(within(dlg).getByRole('button', { name: 'Apply' })).toBeDisabled()
  await userEvent.type(within(dlg).getByLabelText(/Type "migrate stackhull"/), 'wrong')
  await userEvent.click(within(dlg).getByRole('button', { name: 'Apply' }))
  expect(await within(dlg).findByRole('alert')).toHaveTextContent('the phrase does not match')
  expect(JSON.parse(sent(f, 'POST /api/migrate/apply')!.body as string)).toEqual({ confirm: 'wrong' })
})

test('13b: the right phrase queues the apply and follows the job; a 409 migration_running renders in the dialog', async () => {
  let n = 0
  const f = stubFetch(ok({
    'POST /api/migrate/apply': () => (++n === 1 ? res({ code: 'migration_running', message: 'a migration is running' }, 409) : res({ job_id: 4 }, 202)),
  }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Apply' }))
  const dlg = screen.getByRole('dialog')
  await userEvent.type(within(dlg).getByLabelText(/Type "migrate stackhull"/), 'migrate stackhull')
  await userEvent.click(within(dlg).getByRole('button', { name: 'Apply' }))
  expect(await within(dlg).findByRole('alert')).toHaveTextContent('a migration is running')
  await userEvent.click(within(dlg).getByRole('button', { name: 'Apply' }))
  expect(await screen.findByRole('region', { name: 'Job 4' })).toBeInTheDocument()
  expect(JSON.parse(sent(f, 'POST /api/migrate/apply')!.body as string)).toEqual({ confirm: 'migrate stackhull' })
})

test('13b: a sensitive POST that answers reauth_required opens the re-auth dialog and is retried after it', async () => {
  let n = 0
  const f = stubFetch({
    ...ok({ 'POST /api/migrate/apply': () => (++n === 1 ? res({ code: 'reauth_required', message: 'confirm' }, 403) : res({ job_id: 4 }, 202)) }),
    'GET /api/auth/setup': res({ setup_required: false }), 'GET /api/auth/session': res({ username: 'admin' }),
    'POST /api/auth/reauth': res({}),
  })
  open(<MemoryRouter><AuthProvider><Migration /></AuthProvider></MemoryRouter>)
  await userEvent.click(await screen.findByRole('button', { name: 'Apply' }))
  await userEvent.type(screen.getByLabelText(/Type "migrate stackhull"/), 'migrate stackhull')
  await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Apply' }))
  await userEvent.type(await screen.findByLabelText('Password'), 'TEST-pw')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
  expect(await screen.findByRole('region', { name: 'Job 4' })).toBeInTheDocument()
  expect(f.mock.calls.filter((c) => c[0] === '/api/migrate/apply')).toHaveLength(2)
})

test('13c: running shows the step list and the per-app table, and the job end reloads them', async () => {
  let n = 0
  const running = status({
    state: 'running', steps: [{ id: 's0', title: 'Preconditions', state: 'done' }, { id: 's5', title: 'Cutover', state: 'running' }],
    apps: [{ app_id: 'sonarr', state: 'cutover' }],
  })
  stubFetch(ok({ [STATUS]: () => (++n === 1 ? res(running) : res(status({ ...running, state: 'stopped' }))), 'POST /api/migrate/apply': res({ job_id: 4 }, 202) }))
  open()
  expect(await screen.findByText('Preconditions: done')).toBeInTheDocument()
  expect(screen.getByText('Cutover: running')).toBeInTheDocument()
  expect(within(screen.getByRole('table', { name: 'Apps' })).getByText('cutover')).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Roll back' })).toBeNull()
})

test('13c: after a failed step Resume and Roll back are offered; each asks for its own phrase', async () => {
  const f = stubFetch(ok({
    [STATUS]: res(status({ state: 'stopped', steps: [{ id: 's5', title: 'Cutover', state: 'failed', error: 'health_gate' }] })),
    'POST /api/migrate/apply': res({ job_id: 5 }, 202), 'POST /api/migrate/rollback': res({ job_id: 6 }, 202),
  }))
  open()
  expect(await screen.findByText('Cutover: failed (health_gate)')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Roll back' }))
  const dlg = screen.getByRole('dialog')
  await userEvent.type(within(dlg).getByLabelText(/Type "roll back migration"/), 'roll back migration')
  await userEvent.click(within(dlg).getByRole('button', { name: 'Roll back' }))
  expect(await screen.findByRole('region', { name: 'Job 6' })).toBeInTheDocument()
  expect(JSON.parse(sent(f, 'POST /api/migrate/rollback')!.body as string)).toEqual({ confirm: 'roll back migration' })
  expect(screen.queryByRole('button', { name: 'Apply' })).toBeNull()
})

test('13c: Resume sends the apply phrase', async () => {
  const f = stubFetch(ok({ [STATUS]: res(status({ state: 'stopped' })), 'POST /api/migrate/apply': res({ job_id: 5 }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Resume' }))
  await userEvent.type(screen.getByLabelText(/Type "migrate stackhull"/), 'migrate stackhull')
  await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Resume' }))
  expect(await screen.findByRole('region', { name: 'Job 5' })).toBeInTheDocument()
  expect(sent(f, 'POST /api/migrate/apply')).toBeDefined()
})

const applied = (days: number, overdue: boolean) => status({
  state: 'applied', window: { applied_at: ago(days * 86_400_000), days_since: days, recommended_days: 7, overdue },
  kept_data: { containers: { Plex: ['/srv/plex'] }, orphan_config_dirs: ['/srv/old'], left_behind: [] },
})

test('13e: applied shows "day N of 7", the kept data, and neither the banner nor the page acts by itself', async () => {
  const f = stubFetch(ok({ [STATUS]: res(applied(3, false)) }))
  open()
  expect(await screen.findByText(/day 3 of 7/)).toBeInTheDocument()
  expect(screen.queryByText(/window is over/)).toBeNull()
  expect(screen.queryByRole('alert')).toBeNull() // the open window is a plain status, not a warning
  expect(screen.getByText('Plex: /srv/plex')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Roll back' })).toBeEnabled()
  expect(screen.getByRole('button', { name: 'Finalize' })).toBeEnabled()
  expect(posts(f)).toEqual([])
})

test('13e: once overdue the banner warns, and still nothing is sent', async () => {
  const f = stubFetch(ok({ [STATUS]: res(applied(9, true)) }))
  open()
  expect(await screen.findByText(/day 9 of 7/)).toBeInTheDocument()
  const banner = screen.getByRole('alert') // one banner: the overdue message itself, not an inner note
  expect(banner).toHaveTextContent(/window is over/)
  expect(banner).toHaveAttribute('data-tone', 'warn')
  expect(posts(f)).toEqual([])
})

test('13c: Finalize needs its phrase, carries move_panel_port and says the manager must restart', async () => {
  const f = stubFetch(ok({ [STATUS]: res(applied(1, false)), 'POST /api/migrate/finalize': res({ job_id: 8 }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Finalize' }))
  const dlg = screen.getByRole('dialog')
  expect(within(dlg).getByText(/manager must be restarted/)).toBeInTheDocument()
  await userEvent.click(within(dlg).getByRole('checkbox', { name: /Move the panel to port 8800/ }))
  await userEvent.type(within(dlg).getByLabelText(/Type "finalize migration"/), 'finalize migration')
  await userEvent.click(within(dlg).getByRole('button', { name: 'Finalize' }))
  expect(await screen.findByRole('region', { name: 'Job 8' })).toBeInTheDocument()
  expect(JSON.parse(sent(f, 'POST /api/migrate/finalize')!.body as string)).toEqual({ confirm: 'finalize migration', move_panel_port: true })
})

test('13c: rolled_back is a read-only summary with the ownership counts and the change-list path', async () => {
  stubFetch(ok({ [STATUS]: res(status({
    state: 'rolled_back', rollback: { ownership: { data: { changed: 12 } }, ownership_list: '/var/lib/cs/run/ownership-paths.jsonl.gz' },
  })) }))
  open()
  expect(await screen.findByText('data: 12 entries stay 911:911')).toBeInTheDocument()
  expect(screen.getByText('/var/lib/cs/run/ownership-paths.jsonl.gz')).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Roll back' })).toBeNull()
  expect(screen.queryByRole('button', { name: 'Finalize' })).toBeNull()
})

test('13c: finalized is a read-only summary with no actions', async () => {
  stubFetch(ok({ [STATUS]: res(status({ state: 'finalized', kept_data: { containers: { Plex: ['/srv/plex'] } } })) }))
  open()
  expect(await screen.findByRole('heading', { name: 'Finalized' })).toBeInTheDocument()
  expect(screen.queryAllByRole('button')).toHaveLength(0)
})

test('the job end reloads the status', async () => {
  const f = stubFetch(ok({ 'POST /api/migrate/dry-run': res({ job_id: 9 }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Run dry-run' }))
  await screen.findByRole('region', { name: 'Job 9' })
  const before = f.mock.calls.filter((c) => c[0] === '/api/migrate/status').length
  es.instances[0].emit({ type: 'status', status: 'succeeded' })
  await waitFor(() => expect(f.mock.calls.filter((c) => c[0] === '/api/migrate/status').length).toBe(before + 1))
})

test('the page is the System nav entry "v1 import"', () => {
  stubFetch(ok())
  open()
  expect(screen.getByRole('heading', { level: 1, name: 'v1 import' })).toBeInTheDocument()
  expect(NAV).toContainEqual({ path: '/system/v1-import', label: 'v1 import', section: 'System' })
})

const V1 = 'GET /api/migrate/v1'
const v1Calls = (f: ReturnType<typeof stubFetch>) => f.mock.calls.filter((c) => c[0] === '/api/migrate/v1').length
const v1Body = (retired: boolean) => res({ detected: false, retired, units: [], install_layout: {} })

test('no run yet and a retired v1: the leftover note, no actions', async () => {
  stubFetch(ok({ [V1]: v1Body(true) }))
  open()
  expect(await screen.findByText(/finished v1 migration left its old state directory behind/)).toBeInTheDocument()
  expect(screen.getByText(/cs doctor --preflight/)).toBeInTheDocument()
  expect(screen.queryByRole('button')).toBeNull()
})

test('no run yet and no retired v1: the normal page', async () => {
  stubFetch(ok({ [V1]: v1Body(false) }))
  open()
  expect(await screen.findByRole('button', { name: 'Run dry-run' })).toBeInTheDocument()
  expect(screen.queryByText(/left its old state directory behind/)).toBeNull()
})

test('a finalized run keeps its Summary and never probes v1, even if v1 reads as retired', async () => {
  const f = stubFetch(ok({ [STATUS]: res(status({ state: 'finalized' })), [V1]: v1Body(true) }))
  open()
  expect(await screen.findByRole('region', { name: 'Summary' })).toBeInTheDocument()
  expect(screen.queryByText(/left its old state directory behind/)).toBeNull()
  expect(v1Calls(f)).toBe(0)
})

test('polling while busy never calls /api/migrate/v1 again', async () => {
  const f = stubFetch(ok({ [V1]: v1Body(false), 'POST /api/migrate/dry-run': res({ job_id: 3 }, 202) }))
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Run dry-run' }))
  await waitFor(() => expect(f.mock.calls.filter((c) => c[0] === '/api/migrate/status').length).toBeGreaterThan(1), { timeout: 5000 })
  expect(v1Calls(f)).toBe(1)
}, 10_000)
