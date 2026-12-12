import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../../api/client'
import { res, sent, stubFetch } from '../../../test/helpers'
import { Overview } from './Overview'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
})
afterEach(() => vi.unstubAllGlobals())

const app = {
  id: 'plex', name: 'Plex', group: 'media', requires: [], installed: true, has_icon: false, capabilities: [], manifest_version: 1, last_job: null,
  deployment: { rev: 1, status: 'active', images: {}, created_at: null }, containers: [], binds: [], addresses: [], vpn_namespace_stale: false, vpn_applied: true,
} as Schemas['AppDetail']
const item = (done: boolean) => ({ id: 'plex-signin', title: 'Sign in to Plex', url: 'https://example.com/web', done })

test('shows the checklist and records a tick', async () => {
  const f = stubFetch({
    'GET /api/apps/plex/checklist': res({ app: 'plex', items: [item(false)] }),
    'PUT /api/apps/plex/checklist/plex-signin': res({ app: 'plex', items: [item(true)] }),
  })
  render(<Overview app={app} />)
  const box = await screen.findByRole('checkbox', { name: 'Sign in to Plex' })
  expect(box).not.toBeChecked()
  expect(screen.getByRole('link', { name: 'Open' })).toHaveAttribute('href', 'https://example.com/web')
  await userEvent.click(box)
  expect(await screen.findByRole('checkbox', { name: 'Sign in to Plex', checked: true })).toBeInTheDocument()
  const init = sent(f, 'PUT /api/apps/plex/checklist/plex-signin')
  expect(JSON.parse(init?.body as string)).toEqual({ done: true })
  expect(init?.headers['X-CSRF-Token']).toBe('tok')
})

test('a failed tick shows the message and a non-web link is not rendered', async () => {
  stubFetch({
    'GET /api/apps/plex/checklist': res({ app: 'plex', items: [{ ...item(false), url: 'javascript:alert(1)' }] }),
    'PUT /api/apps/plex/checklist/plex-signin': res({ code: 'conflict', message: 'plex is not installed' }, 409),
  })
  render(<Overview app={app} />)
  await userEvent.click(await screen.findByRole('checkbox'))
  expect(await screen.findByRole('alert')).toHaveTextContent('plex is not installed')
  expect(screen.queryByRole('link')).toBeNull()
})

test('shows no checklist section when there are no steps', async () => {
  stubFetch({ 'GET /api/apps/plex/checklist': res({ app: 'plex', items: [] }) })
  render(<Overview app={app} />)
  expect(await screen.findByText('active')).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'Checklist' })).toBeNull()
})

const running = {
  ...app,
  containers: [
    { name: 'cs-plex', state: 'running', health: 'healthy', started_at: null },
    { name: 'cs-plex-sidecar', state: 'running', health: null, started_at: null },
  ],
} as Schemas['AppDetail']
const row = (name: string, cpu: number | null) => ({
  name, app: 'plex', cpu_percent: cpu, memory_used: 314572800, memory_limit: 2147483648, memory_percent: 14.6,
  net_rx_bytes: 0, net_tx_bytes: 0, block_read_bytes: 0, block_write_bytes: 0,
})

test('a CPU and a memory meter per container from the stats route', async () => {
  stubFetch({
    'GET /api/apps/plex/checklist': res({ app: 'plex', items: [] }),
    'GET /api/apps/plex/stats': res({ age_seconds: 3, containers: [row('cs-plex', 12.5), row('cs-plex-sidecar', 1)] }),
  })
  render(<Overview app={running} />)
  const cpu = await screen.findByRole('meter', { name: 'CPU of cs-plex' })
  expect(cpu).toHaveAttribute('aria-valuenow', '12.5')
  expect(screen.getByRole('meter', { name: 'Memory of cs-plex' })).toBeInTheDocument()
  expect(screen.getByRole('meter', { name: 'CPU of cs-plex-sidecar' })).toBeInTheDocument()
  expect(screen.getByRole('meter', { name: 'Memory of cs-plex-sidecar' })).toBeInTheDocument()
  expect(screen.getByText('sampled 3 s ago')).toBeInTheDocument()
  expect(screen.getByRole('list', { name: 'Containers' })).toHaveTextContent('cs-plex: running (healthy)')
})

test('not sampled yet (age_seconds null) shows a skeleton, not zeros', async () => {
  const f = stubFetch({
    'GET /api/apps/plex/checklist': res({ app: 'plex', items: [] }),
    'GET /api/apps/plex/stats': res({ age_seconds: null, containers: [] }),
  })
  const { container } = render(<Overview app={running} />)
  await vi.waitFor(() => expect(sent(f, 'GET /api/apps/plex/stats')).toBeDefined())
  await screen.findByRole('list', { name: 'Containers' })
  expect(container.querySelectorAll('.app-figures[aria-busy="true"]')).toHaveLength(2)
  expect(screen.queryByRole('meter')).toBeNull()
  expect(screen.queryByText(/0\.0%/)).toBeNull()
})

test('an unreachable stats route shows a warning instead of figures', async () => {
  stubFetch({
    'GET /api/apps/plex/checklist': res({ app: 'plex', items: [] }),
    'GET /api/apps/plex/stats': res({ code: 'internal', message: 'docker is unreachable' }, 503),
  })
  render(<Overview app={running} />)
  expect(await screen.findByText('Live figures unavailable')).toBeInTheDocument()
  expect(screen.getByText(/docker is unreachable/)).toBeInTheDocument()
  expect(screen.queryByRole('meter')).toBeNull()
  expect(document.querySelector('[aria-busy="true"]')).toBeNull()
})

test('an app without containers asks for no stats', async () => {
  const f = stubFetch({ 'GET /api/apps/plex/checklist': res({ app: 'plex', items: [] }) })
  render(<Overview app={app} />)
  expect(await screen.findByText('No containers.')).toBeInTheDocument()
  expect(f.mock.calls.some((c) => String(c[0]).endsWith('/stats'))).toBe(false)
})

test('a VPN app whose container is not in a tunnel shows a red badge', async () => {
  stubFetch({ 'GET /api/apps/plex/checklist': res({ app: 'plex', items: [] }) })
  const { rerender } = render(<Overview app={app} />)
  expect(await screen.findByText('active')).toBeInTheDocument()
  expect(screen.queryByText('VPN not applied')).toBeNull()
  rerender(<Overview app={{ ...app, vpn_applied: false }} />)
  expect(screen.getByText('VPN not applied')).toBeInTheDocument()
})

test('the Group fact is the Stack fact: the title the page passes, else the group id, Built in or Custom', async () => {
  stubFetch({ 'GET /api/apps/plex/checklist': res({ app: 'plex', items: [] }) })
  const { rerender } = render(<Overview app={app} stack="Media servers" />)
  expect(await screen.findByText('Stack')).toBeInTheDocument()
  expect(screen.queryByText('Group')).toBeNull()
  expect(screen.getByText('Media servers')).toBeInTheDocument()
  rerender(<Overview app={app} />)
  expect(screen.getByText('media')).toBeInTheDocument()
  rerender(<Overview app={{ ...app, group: 'builtin' }} />)
  expect(screen.getByText('Built in')).toBeInTheDocument()
  rerender(<Overview app={{ ...app, group: 'custom' }} />)
  expect(screen.getByText('Custom')).toBeInTheDocument()
})

test('a checklist url that is not http or https gets no Open link', async () => {
  stubFetch({
    'GET /api/apps/plex/checklist': res({
      app: 'plex',
      items: [{ ...item(false), url: 'javascript:alert(1)' }, { ...item(false), id: 'b', title: 'Second', url: 'HTTPS://Example.com/b' }],
    }),
  })
  render(<Overview app={app} />)
  await screen.findByRole('checkbox', { name: 'Sign in to Plex' })
  const links = screen.getAllByRole('link', { name: 'Open' })
  expect(links).toHaveLength(1)
  expect(links[0]).toHaveAttribute('href', 'https://example.com/b')
})

const stale = { ...app, vpn_namespace_stale: true } as Schemas['AppDetail']
const checklist = res({ app: 'plex', items: [] })

test('the stale-VPN Restart posts directly when nothing depends on the app', async () => {
  const onJob = vi.fn()
  const f = stubFetch({
    'GET /api/apps/plex/checklist': checklist,
    'GET /api/apps/plex/dependents': res({ app: 'plex', required_by: [], linked_by: [], confirm_required: false }),
    'POST /api/apps/plex/restart': res({ job_id: 6 }, 202),
  })
  render(<Overview app={stale} onJob={onJob} />)
  await userEvent.click(await screen.findByRole('button', { name: 'Restart' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(6))
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(sent(f, 'POST /api/apps/plex/restart')).toBeTruthy()
})

test('the stale-VPN Restart asks first when the app has dependents', async () => {
  const onJob = vi.fn()
  const f = stubFetch({
    'GET /api/apps/plex/checklist': checklist,
    'GET /api/apps/plex/dependents': res({ app: 'plex', required_by: ['overseerr'], linked_by: [], confirm_required: true }),
    'POST /api/apps/plex/restart?confirm=true': res({ job_id: 7 }, 202),
  })
  render(<Overview app={stale} onJob={onJob} />)
  await userEvent.click(await screen.findByRole('button', { name: 'Restart' }))
  const dialog = await screen.findByRole('dialog', { name: 'Restart Plex' })
  expect(screen.getByText('Needed by: overseerr')).toBeInTheDocument()
  expect(sent(f, 'POST /api/apps/plex/restart?confirm=true')).toBeUndefined()
  await userEvent.click(within(dialog).getByRole('button', { name: 'Restart Plex' }))
  await waitFor(() => expect(onJob).toHaveBeenCalledWith(7))
  expect(sent(f, 'POST /api/apps/plex/restart?confirm=true')).toBeTruthy()
})
