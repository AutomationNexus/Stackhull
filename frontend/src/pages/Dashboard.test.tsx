/* The dashboard as an operations overview (WP-56). Every route the page reads is stubbed, so each test
   states its own fixture data; the polling hook has its own suite (`hooks/useHostStats.test.ts`). */
import { fireEvent, screen, within } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { attentionDoc, attentionItem, manyItems, QUIET_ATTENTION } from '../test/attention'
import { res, sent, stubFetch } from '../test/helpers'
import { renderAt } from '../test/render'
import { member, stack } from '../test/stacks'
import { Dashboard } from './Dashboard'

type Routes = Parameters<typeof stubFetch>[0]

const INFO = {
  apps_installed: 4,
  jobs_interrupted: 2,
  jobs_running: 1,
  listeners: { bridge: '172.29.0.1', bridge_up: true, loopback: '127.0.0.1' },
  network: { exists: true, name: 'stackhull' },
  state_dir: '/var/lib/cs',
  version: '1.0.0',
}

const SESSION = { reauth_valid_until: null, totp_enabled: true, username: 'admin' }
const SAVED = { encrypt: true, key_id: 'k1', recovery_key_saved: true }

const stats = (containers: unknown[] = []) => ({
  age_seconds: 2,
  containers,
  host: {
    available: true,
    cpu_count: 4,
    cpu_percent: 12.5,
    disks: [{ name: '/srv', path: '/srv', total: 1000, used: 400, free: 600, percent: 40 }],
    load: { one: 0.1, five: 0.2, fifteen: 0.3 },
    memory: { available: 1, percent: 33.3, total: 34359738368, used: 11434920928 },
    uptime_seconds: 3600,
  },
})

const app = (id: string, name: string, state: string, extra: Record<string, unknown> = {}) => ({
  id, name, group: 'media', installed: true, state, has_icon: false, source: 'bundled',
  update_available: false, ...extra,
})

const cert = (days: number) => ({
  challenge: null, days_left: days, issuer: null, last_error: null, name: 'default',
  names: ['a.example.com'], not_after: null, serial: null, staging: false, status: 'active', version: 1,
})

const backup = (id: string, started: string, over: Record<string, unknown> = {}) => ({
  apps: ['sonarr'], encrypted: true, finished_at: started, id, key_id: null, path: `/backups/${id}`,
  pinned: false, retention_class: 'daily', size: 4096, started_at: started, status: 'ok', ...over,
})

/** Every route the page reads, answering the quietest possible answer unless a test overrides it. */
function routes(over: Routes = {}): Routes {
  return {
    'GET /api/apps?installed=true': res({ apps: [] }),
    'GET /api/updates': res([]),
    'GET /api/certs': res([]),
    'GET /api/system/schedules': res([]),
    'GET /api/backups': res([]),
    'GET /api/activity?limit=10': res({ items: [] }),
    'GET /api/system/info': res(INFO),
    'GET /api/system/stats': res(stats()),
    'GET /api/system/attention': res(QUIET_ATTENTION),
    'GET /api/auth/session': res(SESSION),
    'GET /api/backups/encryption': res(SAVED),
    ...over,
  }
}

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  localStorage.clear()
})

test('the counters read the fixture data and each labeled tile links to its page', async () => {
  stubFetch(routes({
    'GET /api/apps?installed=true': res({
      apps: [
        app('a', 'Alpha', 'running', { url: 'https://a.example.com' }),
        app('b', 'Beta', 'running', { lan_port: 8080 }),
        app('c', 'Gamma', 'stopped'),
        app('d', 'Delta', 'partial'),
      ],
    }),
    'GET /api/updates': res([
      { app: 'a', profile: 'safe', available_digest: 'sha256:new', current_digest: 'sha256:old', held_digest: null },
      { app: 'b', profile: 'safe', available_digest: 'sha256:h', current_digest: 'sha256:old', held_digest: 'sha256:h' },
      { app: 'c', profile: 'safe', available_digest: null, current_digest: 'sha256:old', held_digest: null },
      { app: 'd', profile: 'manual', available_tag: 'v2', available_digest: null, held_digest: null, held_tag: null },
    ]),
    'GET /api/certs': res([cert(20)]),
  }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByText('2 running')).toBeInTheDocument()
  expect(screen.getByText('1 stopped · 1 unhealthy')).toBeInTheDocument()
  // one newer digest counts; a rolled-back digest (b) and a manual-profile offer (d) do not
  expect(screen.getByText('1 available')).toBeInTheDocument()
  expect(screen.getByText('4 apps checked')).toBeInTheDocument()
  expect(screen.getByText('20 days left')).toBeInTheDocument()
  expect(screen.getByText('1 running')).toBeInTheDocument()
  expect(screen.getByText('2 interrupted')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Apps' })).toHaveAttribute('href', '/apps')
  expect(screen.getByRole('link', { name: 'Updates' })).toHaveAttribute('href', '/settings/updates')
  expect(screen.getByRole('link', { name: 'Certificate' })).toHaveAttribute('href', '/settings/domain')
  expect(screen.getByRole('link', { name: 'Jobs' })).toHaveAttribute('href', '/jobs')
})

test('the host metres and system facts come from the stats poll and system info', async () => {
  stubFetch(routes())
  renderAt(<Dashboard />, '/')
  expect(await screen.findByRole('meter', { name: 'CPU use' })).toHaveAttribute('aria-valuenow', '12.5')
  expect(screen.getByRole('meter', { name: 'Memory use' })).toHaveAttribute('aria-valuenow', '33.3')
  expect(screen.getByRole('meter', { name: 'Disk /srv' })).toHaveAttribute('aria-valuenow', '40')
  expect(await screen.findByText('1.0.0')).toBeInTheDocument()
  expect(screen.getByText('/var/lib/cs')).toBeInTheDocument()
  expect(screen.getByText('127.0.0.1, 172.29.0.1')).toBeInTheDocument()
})

test('per-app CPU and memory are summed from the same container rows', async () => {
  stubFetch(routes({
    'GET /api/apps?installed=true': res({ apps: [app('a', 'Alpha', 'running')] }),
    'GET /api/system/stats': res(stats([
      { app: 'a', name: 'cs-alpha', cpu_percent: 1.5, memory_used: 100 },
      { app: 'a', name: 'cs-alpha-side', cpu_percent: 2.5, memory_used: 200 },
      { app: 'zzz', name: 'other', cpu_percent: 9, memory_used: 900 },
    ])),
  }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByText('CPU 4.0% · Memory 300 B')).toBeInTheDocument()
})

test('open links come from url or lan_port; none without either', async () => {
  stubFetch(routes({
    'GET /api/apps?installed=true': res({
      apps: [
        app('a', 'Alpha', 'running', { url: 'https://a.example.com' }),
        app('b', 'Beta', 'running', { lan_port: 8080 }),
        app('c', 'Gamma', 'stopped'),
      ],
    }),
  }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByRole('link', { name: 'Open Alpha' })).toHaveAttribute('href', 'https://a.example.com/')
  expect(screen.getByRole('link', { name: 'Open Beta' })).toHaveAttribute(
    'href', `${window.location.protocol}//${window.location.hostname}:8080/`)
  expect(screen.queryByRole('link', { name: 'Open Gamma' })).toBeNull()
  expect(screen.getByRole('link', { name: 'Gamma' })).toHaveAttribute('href', '/apps/c')
  expect(screen.getByText('stopped')).toBeInTheDocument()
})

test('the grid keeps the app icon, or a letter without one', async () => {
  stubFetch(routes({
    'GET /api/apps?installed=true': res({
      apps: [app('a', 'Alpha', 'running', { has_icon: true }), app('b', 'Beta', 'running')],
    }),
  }))
  const { container } = renderAt(<Dashboard />, '/')
  await screen.findByRole('link', { name: 'Alpha' })
  expect(container.querySelectorAll('.tile img')).toHaveLength(1)
  expect(container.querySelector('.tile img')).toHaveAttribute('src', '/api/apps/a/icon')
  expect(screen.getByText('B')).toBeInTheDocument()
})

test('an empty install points at the store', async () => {
  stubFetch(routes())
  renderAt(<Dashboard />, '/')
  expect(await screen.findByRole('link', { name: 'Open the store' })).toHaveAttribute('href', '/store')
})

test('an unreachable Docker is a warning, never zero apps', async () => {
  stubFetch(routes({
    'GET /api/apps?installed=true': res({ code: 'docker_unreachable', message: 'Docker is not reachable' }, 500),
  }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByText('Docker is not reachable')).toBeInTheDocument()
  expect(screen.getByText('state unavailable')).toBeInTheDocument()
  expect(screen.queryByText('0 running')).toBeNull()
})

test('the grid / table choice is remembered and survives a throwing localStorage', async () => {
  stubFetch(routes({ 'GET /api/apps?installed=true': res({ apps: [app('a', 'Alpha', 'running')] }) }))
  const first = renderAt(<Dashboard />, '/')
  await screen.findByRole('link', { name: 'Alpha' })
  expect(screen.queryByRole('table', { name: 'Installed apps' })).toBeNull()
  fireEvent.click(screen.getByRole('button', { name: 'Table' }))
  expect(screen.getByRole('table', { name: 'Installed apps' })).toBeInTheDocument()
  first.unmount()

  // a remount on the same origin reads the remembered choice
  renderAt(<Dashboard />, '/')
  expect(await screen.findByRole('table', { name: 'Installed apps' })).toBeInTheDocument()

  // a browser that refuses storage must not break the toggle
  vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
    throw new Error('blocked')
  })
  fireEvent.click(screen.getByRole('button', { name: 'Grid' }))
  expect(screen.queryByRole('table', { name: 'Installed apps' })).toBeNull()
  fireEvent.click(screen.getByRole('button', { name: 'Table' }))
  expect(screen.getByRole('table', { name: 'Installed apps' })).toBeInTheDocument()
})

const STACKS = res({ stacks: [
  stack('media', 'Media servers', 2, [
    member('plex', { name: 'Plex', installed: true, state: 'running' }),
    member('jellyfin', { name: 'Jellyfin', installed: true, state: 'stopped' }),
    member('emby', { name: 'Emby' }),
  ]),
  stack('mail', 'Mail', 5, [member('stalwart', { name: 'Stalwart' })]), // nothing installed: not listed
  stack('manage', 'Management', 9, [member('heimdall', { name: 'Heimdall', installed: true, state: 'running' })]),
] })

test('"By stack" lists the stacks that have an installed app, with their dots and roll-up, and is remembered', async () => {
  const f = stubFetch(routes({
    'GET /api/apps?installed=true': res({ apps: [app('plex', 'Plex', 'running')] }),
    'GET /api/stacks': STACKS,
  }))
  const first = renderAt(<Dashboard />, '/')
  await screen.findByRole('link', { name: 'Plex' })
  expect(f.mock.calls.some((c) => c[0] === '/api/stacks')).toBe(false) // only while the view is chosen
  expect(screen.getByRole('button', { name: 'By stack' })).toHaveAttribute('aria-pressed', 'false')

  fireEvent.click(screen.getByRole('button', { name: 'By stack' }))
  const list = await screen.findByRole('list', { name: 'Stacks' })
  expect(screen.getByRole('button', { name: 'By stack' })).toHaveAttribute('aria-pressed', 'true')
  expect(screen.queryByRole('list', { name: 'Installed apps' })).toBeNull()
  const rows = within(list).getAllByRole('listitem')
  expect(rows.map((r) => within(r).getByRole('link').textContent)).toEqual(['Media servers', 'Management']) // Mail has nothing installed
  expect(within(rows[0]).getByRole('link')).toHaveAttribute('href', '/apps')
  expect(within(rows[0]).getByRole('img', { name: 'Plex running' })).toBeInTheDocument()
  expect(within(rows[0]).getByRole('img', { name: 'Jellyfin stopped' })).toBeInTheDocument()
  expect(within(rows[0]).queryByRole('img', { name: /Emby/ })).toBeNull() // not installed: no dot
  expect(rows[0]).toHaveTextContent('2 of 3 installed · 1 running · 1 needs attention · links 0 ok / 0 warn / 0 fail')
  first.unmount()

  renderAt(<Dashboard />, '/') // a remount on the same origin reads the remembered choice
  expect(await screen.findByRole('list', { name: 'Stacks' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'By stack' })).toHaveAttribute('aria-pressed', 'true')
  fireEvent.click(screen.getByRole('button', { name: 'Grid' }))
  expect(screen.queryByRole('list', { name: 'Stacks' })).toBeNull()
  expect(screen.getByRole('link', { name: 'Plex' })).toBeInTheDocument()
})

test('"By stack" says so when /api/stacks fails or no stack has an installed app', async () => {
  localStorage.setItem('cs.dashboard.apps-view', 'stack')
  stubFetch(routes({ 'GET /api/apps?installed=true': res({ apps: [app('x', 'Xapp', 'running')] }) }))
  const first = renderAt(<Dashboard />, '/')
  expect(await screen.findByRole('alert')).toHaveTextContent('nope') // the unanswered /api/stacks is a 404
  expect(screen.queryByRole('list', { name: 'Stacks' })).toBeNull()
  first.unmount()

  stubFetch(routes({
    'GET /api/apps?installed=true': res({ apps: [app('x', 'Xapp', 'running')] }),
    'GET /api/stacks': res({ stacks: [stack('mail', 'Mail', 5, [member('stalwart')])] }),
  }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByText(/No installed app belongs to a stack yet/)).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Open the store' })).toHaveAttribute('href', '/store')
})

test('a quick action queues its job and says which', async () => {
  const f = stubFetch(routes({
    'GET /api/apps?installed=true': res({ apps: [app('a', 'Alpha', 'running')] }),
    'GET /api/apps/a/dependents': res({ app: 'a', required_by: [], linked_by: [], confirm_required: false }),
    'POST /api/apps/a/restart': res({ job_id: 9 }),
  }))
  renderAt(<Dashboard />, '/')
  fireEvent.click(await screen.findByRole('button', { name: 'Restart Alpha' }))
  expect(await screen.findByText('Restart of Alpha queued (job 9).')).toBeInTheDocument()
  expect(sent(f, 'POST /api/apps/a/restart')).toBeTruthy()
  expect(screen.getByRole('button', { name: 'Stop Alpha' })).toBeInTheDocument()
})

test('the backups panel shows the newest set with its flag and the next run', async () => {
  stubFetch(routes({
    'GET /api/backups': res([
      backup('20260102T030000Z-c0c0', '2026-01-02T03:00:00Z', { encrypted: false }),
      backup('20260101T030000Z-b0b0', '2026-01-01T03:00:00Z'),
    ]),
    'GET /api/system/schedules': res([
      {
        name: 'backups.run', enabled: true, live: true, last_job: null, next_run: '2026-01-03T03:30:00Z',
        trigger: { kind: 'daily', at: '03:30', jitter: 0 },
      },
      {
        name: 'updates.check', enabled: true, live: true, last_job: null, next_run: null,
        trigger: { kind: 'interval', seconds: 21600, jitter: 0 },
      },
    ]),
  }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByText('20260102T030000Z-c0c0')).toBeInTheDocument()
  expect(screen.getByText('unencrypted')).toBeInTheDocument()
  expect(screen.getByText('Next run 2026-01-03 03:30 UTC.')).toBeInTheDocument()
  const table = screen.getByRole('table', { name: 'Scheduled tasks' })
  expect(within(table).getByText('daily at 03:30')).toBeInTheDocument()
  expect(within(table).getByText('every 6 h')).toBeInTheDocument()
  expect(within(table).getByText('never')).toBeInTheDocument()
})

test('recent activity shows the last ten rows and links to its page', async () => {
  const items = Array.from({ length: 12 }, (_, i) => ({
    action: `app.action.${12 - i}`,
    actor: 'operator',
    detail: {},
    id: 12 - i,
    target: null,
    ts: `2026-01-01T00:${String(12 - i).padStart(2, '0')}:00Z`,
  }))
  stubFetch(routes({ 'GET /api/activity?limit=10': res({ items }) }))
  renderAt(<Dashboard />, '/')
  const table = await screen.findByRole('table', { name: 'Recent activity' })
  expect(within(table).getAllByRole('row')).toHaveLength(11) // the header and ten rows
  expect(within(table).getByText('app.action.12')).toBeInTheDocument()
  expect(within(table).queryByText('app.action.2')).toBeNull()
  expect(screen.getByRole('link', { name: 'Open audit log' })).toHaveAttribute('href', '/audit')
})

test('the checklist hides a done item and vanishes when both are done', async () => {
  // 2FA is on: only the recovery-key item would show, and the base fixture has the key saved
  stubFetch(routes())
  renderAt(<Dashboard />, '/')
  expect(await screen.findByText('No backup set yet.')).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'Setup checklist' })).toBeNull()
})

test('the checklist shows only the undone item', async () => {
  stubFetch(routes({ 'GET /api/auth/session': res({ ...SESSION, totp_enabled: false }) }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByRole('heading', { name: 'Setup checklist' })).toBeInTheDocument()
  expect(screen.getByText(/Turn on two-factor sign-in/)).toBeInTheDocument()
  expect(screen.queryByText(/Save your backup recovery key/)).toBeNull()
  expect(screen.getByRole('link', { name: 'Open Auth' })).toHaveAttribute('href', '/settings/auth')
})

test('an unsaved recovery key is offered in the checklist', async () => {
  stubFetch(routes({
    'GET /api/backups/encryption': res({ encrypt: true, key_id: 'k1', recovery_key_saved: false }),
  }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByRole('region', { name: 'Save your recovery key' })).toBeInTheDocument()
  expect(screen.getByText(/Save your backup recovery key/)).toBeInTheDocument()
  expect(screen.queryByText(/Turn on two-factor sign-in/)).toBeNull()
  const checklist = screen.getByRole('region', { name: 'Setup checklist' })
  expect(within(checklist).getByRole('link', { name: 'Open Backups' })).toHaveAttribute('href', '/settings/backups')
})

test('a 500 carrying an error id shows it beside the message', async () => {
  stubFetch(routes({
    'GET /api/certs': res({ code: 'internal', message: 'boom', detail: { error_id: 'abcdef123456' } }, 500),
  }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByText('boom (Error id: abcdef123456)')).toBeInTheDocument()
})

test('a 400 without an error id shows the message alone', async () => {
  stubFetch(routes({ 'GET /api/certs': res({ code: 'invalid', message: 'bad request' }, 400) }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByText('bad request')).toBeInTheDocument()
  expect(screen.queryByText(/Error id/)).not.toBeInTheDocument()
})

test('a url that is not http or https gets no open link', async () => {
  stubFetch(routes({
    'GET /api/apps?installed=true': res({
      apps: [
        app('a', 'Alpha', 'running', { url: 'javascript:alert(1)' }),
        app('b', 'Beta', 'running', { url: 'data:text/html,x' }),
        app('c', 'Gamma', 'running', { url: 'JaVaScRiPt:alert(1)', lan_port: 8080 }),
      ],
    }),
  }))
  renderAt(<Dashboard />, '/')
  expect(await screen.findByRole('link', { name: 'Open Gamma' })).toHaveAttribute(
    'href', `${window.location.protocol}//${window.location.hostname}:8080/`) // only its own lan_port form
  expect(screen.queryByRole('link', { name: 'Open Alpha' })).toBeNull()
  expect(screen.queryByRole('link', { name: 'Open Beta' })).toBeNull()
  for (const a of screen.getAllByRole('link')) expect(a.getAttribute('href')).not.toMatch(/^(javascript|data):/i)
})

// Test 12 (WP-333)
test('the Needs attention panel is the first block after the heading, before the counters', async () => {
  stubFetch(routes({
    'GET /api/system/attention': res(attentionDoc([
      attentionItem({ id: 'disk', kind: 'disk.low', severity: 'critical', title: 'Data disk is almost full' }),
    ])),
  }))
  renderAt(<Dashboard />, '/')
  const panel = await screen.findByRole('region', { name: 'Needs attention' })
  expect(await within(panel).findByText('Data disk is almost full')).toBeInTheDocument()
  const blocks = [...(panel.parentElement as HTMLElement).children]
  expect(blocks[0]).toBe(screen.getByRole('heading', { level: 1, name: 'Dashboard' }).closest('header'))
  expect(blocks[1]).toBe(panel)
  expect(blocks[2]).toHaveClass('counters')
})

test('a quiet host keeps the panel as one line and the rest of the page unchanged', async () => {
  stubFetch(routes())
  renderAt(<Dashboard />, '/')
  const panel = await screen.findByRole('region', { name: 'Needs attention' })
  expect(await within(panel).findByText('Nothing needs attention')).toBeInTheDocument()
  expect(await screen.findByRole('meter', { name: 'CPU use' })).toBeInTheDocument()
})

test('the dashboard reads attention through the shell provider and asks for it once', async () => {
  const f = stubFetch(routes({ 'GET /api/system/attention': res(attentionDoc(manyItems(1))) }))
  renderAt(<Dashboard />, '/')
  await screen.findByText('warning item 1')
  expect(f.mock.calls.filter((c) => c[0] === '/api/system/attention')).toHaveLength(1)
})
