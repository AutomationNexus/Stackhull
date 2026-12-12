import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { res, sent, stubEventSource, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { member, stack } from '../../test/stacks'
import { AppDetail } from './AppDetail'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  stubEventSource()
})
afterEach(() => vi.unstubAllGlobals())

const body = {
  id: 'heimdall', name: 'Heimdall', group: 'manage', requires: [], installed: true, has_icon: true,
  manifest_version: 1, last_job: null,
  deployment: { rev: 1, status: 'active', images: {}, created_at: null },
  containers: [{ name: 'heimdall', state: 'running', health: 'healthy', started_at: null }],
}
const detail = res(body)
const none = res({ app: 'heimdall', items: [] })
const at = () => renderAt(<AppDetail />, '/apps/heimdall', '/apps/:id')

test('shows the header icon, the tab frame, status and containers', async () => {
  stubFetch({ 'GET /api/apps/heimdall': detail, 'GET /api/apps/heimdall/checklist': none })
  const { container } = at()
  expect(await screen.findByRole('heading', { name: 'Heimdall' })).toBeInTheDocument()
  expect(container.querySelector('h1 img')).toHaveAttribute('src', '/api/apps/heimdall/icon')
  expect(screen.getAllByRole('tab').map((t) => t.textContent)).toEqual(
    ['Overview', 'Settings', 'Connections', 'Credentials', 'Logs', 'Actions'])
  expect(screen.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true')
  expect(screen.getByText('active')).toBeInTheDocument()
  expect(screen.getByText('heimdall: running (healthy)')).toBeInTheDocument()
})

test('the summary and the Overview name the stack by its title', async () => {
  stubFetch({
    'GET /api/apps/heimdall': detail, 'GET /api/apps/heimdall/checklist': none,
    'GET /api/stacks': res({ stacks: [stack('manage', 'Management', 9, [member('heimdall', { installed: true })])] }),
  })
  at()
  await screen.findByRole('heading', { name: 'Heimdall' })
  const facts = within(screen.getByLabelText('Facts'))
  await waitFor(() => expect(facts.getByText('Management')).toBeInTheDocument())
  expect(facts.getByText('Stack')).toBeInTheDocument()
  expect(facts.queryByText('Group')).toBeNull()
  expect(screen.getAllByText('Management')).toHaveLength(2) // the page summary and the Overview fact
})

test('the stack falls back to the id when /api/stacks fails, and builtin shows Built in', async () => {
  stubFetch({ 'GET /api/apps/heimdall': detail, 'GET /api/apps/heimdall/checklist': none })
  const first = at()
  expect(await screen.findAllByText('manage')).toHaveLength(2)
  first.unmount()
  stubFetch({ 'GET /api/apps/heimdall': res({ ...body, group: 'builtin' }), 'GET /api/apps/heimdall/checklist': none })
  at()
  expect(await screen.findAllByText('Built in')).toHaveLength(2)
})

test('the Connections and Credentials tabs load their own data', async () => {
  stubFetch({
    'GET /api/apps/heimdall': detail, 'GET /api/apps/heimdall/checklist': none,
    'GET /api/apps/heimdall/links': res([]),
    'GET /api/apps/heimdall/credentials': res({ app: 'heimdall', credentials: [] }),
  })
  at()
  await userEvent.click(await screen.findByRole('tab', { name: 'Connections' }))
  expect(await screen.findByText('This app has no connections.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('tab', { name: 'Credentials' }))
  expect(await screen.findByText('This app has no managed secrets.')).toBeInTheDocument()
})

test('an unknown app shows the server message', async () => {
  stubFetch({ 'GET /api/apps/heimdall': res({ code: 'not_found', message: 'unknown app' }, 404) })
  at()
  expect(await screen.findByRole('alert')).toHaveTextContent('unknown app')
})

test('Restart from Actions starts a job and disables the buttons until it ends', async () => {
  const es = stubEventSource()
  const f = stubFetch({
    'GET /api/apps/heimdall': detail,
    'GET /api/apps/heimdall/checklist': none,
    'GET /api/apps/heimdall/dependents': res({ app: 'heimdall', required_by: [], linked_by: [], confirm_required: false }),
    'POST /api/apps/heimdall/restart': res({ job_id: 4 }, 202),
  })
  at()
  await userEvent.click(await screen.findByRole('tab', { name: 'Actions' }))
  await userEvent.click(screen.getByRole('button', { name: 'Restart' }))
  expect(await screen.findByRole('region', { name: 'Job 4' })).toBeInTheDocument()
  expect(sent(f, 'POST /api/apps/heimdall/restart')?.headers['X-CSRF-Token']).toBe('tok')
  expect(screen.getByRole('button', { name: 'Restart' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Remove' })).toBeDisabled()
  es.instances[0].emit({ type: 'status', status: 'succeeded' })
  expect(await screen.findByText('Finished successfully.')).toBeInTheDocument()
  await waitFor(() => expect(screen.getByRole('button', { name: 'Restart' })).toBeEnabled())
})

test('Actions are disabled while the app already has a running job, and re-enable when it ends', async () => {
  const es = stubEventSource()
  stubFetch({
    'GET /api/apps/heimdall': res({ ...body, last_job: { id: 2, kind: 'app.update', status: 'running', finished_at: null } }),
    'GET /api/apps/heimdall/checklist': none,
  })
  at()
  await userEvent.click(await screen.findByRole('tab', { name: 'Actions' }))
  expect(screen.getByRole('button', { name: 'Start' })).toBeDisabled()
  expect(screen.getByRole('status')).toHaveTextContent('A job is running for this app.')
  expect(await screen.findByRole('region', { name: 'Job 2' })).toBeInTheDocument()
  es.instances[0].emit({ type: 'status', status: 'succeeded' })
  await waitFor(() => expect(screen.getByRole('button', { name: 'Start' })).toBeEnabled())
})

// Audit WP-324 #1: AppDetail tells the Settings tab when the job it follows has ended, so the legacy-ports notice the
// close-ports job clears server-side goes away without a manual reload.
test('the Settings tab re-reads the exposure when the followed job ends', async () => {
  const es = stubEventSource()
  let closed = false
  const legacy = { app: 'heimdall', exposure: 'internal', auth_mode: 'sso', domain: true, publish_legacy: true,
    legacy_ports: [{ container: 'main', container_port: 80, proto: 'tcp', host_port: 8080, families: ['v4'] }],
    options: [{ exposure: 'internal', current: true, auth_mode: 'sso', signin: 'none', risks: [], messages: {}, url: null, lan_port: null, refusal: null, refusal_code: null }] }
  stubFetch({
    'GET /api/apps/heimdall': res({ ...body, capabilities: [], last_job: { id: 2, kind: 'app.ports.close', status: 'running', finished_at: null } }),
    'GET /api/apps/heimdall/checklist': none,
    'POST /api/apps/heimdall/install/preview': res({
      app: 'heimdall', installed: true, missing_requires: [], order: ['heimdall'], requires: [], will_connect_to: [], one_shot: [],
      capabilities: [], storage: {}, exposure: { mode: 'internal', allowed: ['internal'], url: null },
      auth: { mode: 'sso', allowed: ['sso'], bypass_paths: [] } }),
    'GET /api/apps/heimdall/options': res({ app: 'heimdall', options: {}, gpu_modes: {} }),
    'GET /api/apps/heimdall/options/network': res({}),
    'GET /api/updates': res([]),
    'GET /api/apps/heimdall/exposure': () => res(closed ? { ...legacy, publish_legacy: false, legacy_ports: [] } : legacy),
  })
  at()
  await userEvent.click(await screen.findByRole('tab', { name: 'Settings' }))
  expect(await screen.findByRole('region', { name: 'Legacy host ports' })).toBeInTheDocument()
  expect(await screen.findByRole('region', { name: 'Job 2' })).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Close ports' })).toBeDisabled() // the job is still running
  closed = true
  es.instances[0].emit({ type: 'status', status: 'succeeded' })
  await waitFor(() => expect(screen.queryByRole('region', { name: 'Legacy host ports' })).toBeNull())
})

test('Remove previews, then starts a job only on confirm', async () => {
  const f = stubFetch({
    'GET /api/apps/heimdall': detail,
    'GET /api/apps/heimdall/checklist': none,
    'POST /api/apps/heimdall/remove/preview': res({
      app: 'heimdall', lines: ['Stops and removes the containers'], required_by: [], links: [], releases: {},
      keeps: 'config and data stay',
    }),
    'POST /api/apps/heimdall/remove': res({ job_id: 5 }, 202),
  })
  at()
  await userEvent.click(await screen.findByRole('tab', { name: 'Actions' }))
  await userEvent.click(screen.getByRole('button', { name: 'Remove' }))
  expect(await screen.findByText('Config and data stay.')).toBeInTheDocument()
  expect(sent(f, 'POST /api/apps/heimdall/remove')).toBeUndefined()
  await userEvent.click(screen.getByRole('button', { name: 'Confirm remove' }))
  expect(await screen.findByRole('region', { name: 'Job 5' })).toBeInTheDocument()
  expect(screen.queryByRole('dialog', { name: 'Remove summary' })).toBeNull()
})

test('a not-installed app offers no actions', async () => {
  stubFetch({ 'GET /api/apps/heimdall': res({ ...body, installed: false, deployment: null, containers: [] }) })
  at()
  await userEvent.click(await screen.findByRole('tab', { name: 'Actions' }))
  expect(screen.queryByRole('button', { name: 'Restart' })).toBeNull()
})

test('a stale VPN namespace shows a notice with a restart that starts a job', async () => {
  stubFetch({
    'GET /api/apps/heimdall': res({ ...body, vpn_namespace_stale: true }),
    'GET /api/apps/heimdall/checklist': none,
    'GET /api/apps/heimdall/dependents': res({ app: 'heimdall', required_by: [], linked_by: [], confirm_required: false }),
    'POST /api/apps/heimdall/restart': res({ job_id: 6 }, 202),
  })
  at()
  expect(await screen.findByText(/VPN container was recreated/)).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Restart' }))
  expect(await screen.findByRole('region', { name: 'Job 6' })).toBeInTheDocument()
})

const authSettings = (shell_enabled: boolean) => res({
  values: { session_ttl: 1, session_idle: 1, reauth_window: 300, shell_enabled }, read_only: [], read_only_reasons: {},
})

test('the Shell tab is absent while the toggle is off and present while it is on', async () => {
  stubFetch({ 'GET /api/apps/heimdall': detail, 'GET /api/apps/heimdall/checklist': none, 'GET /api/settings/auth': authSettings(false) })
  const off = at()
  expect(await screen.findByRole('heading', { name: 'Heimdall' })).toBeInTheDocument()
  await new Promise((r) => setTimeout(r, 50))
  expect(screen.queryByRole('tab', { name: 'Shell' })).not.toBeInTheDocument()
  off.unmount()
  stubFetch({ 'GET /api/apps/heimdall': detail, 'GET /api/apps/heimdall/checklist': none, 'GET /api/settings/auth': authSettings(true) })
  at()
  expect(await screen.findByRole('tab', { name: 'Shell' })).toBeInTheDocument()
})

const store = (can: string[]) => ({
  id: 'rustdesk', name: 'rustdesk', group: 'remote', installed: false, state: 'absent', has_icon: false,
  switch: { group: 'remote-desktop', title: 't', exclusive: true, members: [], installed_member: null, parked_by: null, can_switch_from: can },
})

const deskGroup = (over: Record<string, unknown> = {}) => ({
  group: 'remote-desktop', title: 'remote-desktop server', exclusive: true, name: 'desk', fqdn: 'desk.example.com',
  members: ['heimdall', 'rustdesk'], installed: ['heimdall'], installed_member: 'heimdall', parked: [], active_switch: null,
  aliases: [], ...over,
})

test('an installed switch-group member offers Switch to the other member', async () => {
  stubFetch({
    'GET /api/apps/heimdall': detail, 'GET /api/apps/heimdall/checklist': none,
    'GET /api/switch-groups': res({ groups: [deskGroup()] }), 'GET /api/switches': res({ switches: [] }),
    'GET /api/apps?installed=false': res({ apps: [store(['heimdall'])] }),
  })
  at()
  expect(await screen.findByRole('button', { name: 'Switch to rustdesk' })).toBeInTheDocument()
  expect(screen.getByText('desk.example.com')).toBeInTheDocument()
})

test('Switch targets that cannot be switched from this app are not offered', async () => {
  stubFetch({
    'GET /api/apps/heimdall': detail, 'GET /api/apps/heimdall/checklist': none,
    'GET /api/switch-groups': res({ groups: [deskGroup()] }), 'GET /api/switches': res({ switches: [] }),
    'GET /api/apps?installed=false': res({ apps: [store([])] }),
  })
  at()
  await screen.findByText('desk.example.com')
  expect(screen.queryByRole('button', { name: 'Switch to rustdesk' })).toBeNull()
})

test('the new app shows the parked banner and its aliases', async () => {
  stubFetch({
    'GET /api/apps/heimdall': detail, 'GET /api/apps/heimdall/checklist': none,
    'GET /api/switch-groups': res({ groups: [deskGroup({ installed: ['heimdall'], aliases: [
      { label: 'betterdesk', name: 'betterdesk.example.com', from_app: 'betterdesk', switch_id: 4, created_at: 'x' }] })] }),
    'GET /api/switches': res({ switches: [{
      id: 4, group: 'remote-desktop', from_app: 'betterdesk', to_app: 'heimdall', state: 'parked', window_end: '2026-12-01T02:00:00Z',
      window_expired: false, restored: null, rollback_error: null, rollback_warnings: [], retained_path: null }] }),
  })
  at()
  expect(await screen.findByText(/betterdesk is parked until 2026-12-01/)).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Remove betterdesk' })).toBeInTheDocument()
})
