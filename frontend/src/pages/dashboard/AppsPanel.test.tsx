import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { res, sent, stubFetch } from '../../test/helpers'
import type { HostStatsState } from '../../hooks/useHostStats'
import { AppsPanel } from './AppsPanel'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  localStorage.clear()
})
afterEach(() => vi.unstubAllGlobals())

const tile = (over: Partial<Schemas['AppSummary']> = {}): Schemas['AppSummary'] => ({
  id: 'alpha', name: 'Alpha', group: 'media', installed: true, state: 'running', has_icon: false,
  source: 'bundled', update_available: false, update_manual_only: false, unhealthy: false,
  domain_risk_messages: {}, lan_risk_messages: {}, lan_risks: [], needs_domain: false,
  publish_legacy: false, // a required field of the summary now
  capabilities: [], install_note: null, // Phase 5: required summary fields too
  ...over,
})
const stats: HostStatsState = { history: { cpu: [], memory: [], disks: {} } }
const apps = (rows: Schemas['AppSummary'][]) => ({ data: { apps: rows }, reload: vi.fn() })
const panel = (rows: Schemas['AppSummary'][]) =>
  render(<MemoryRouter><AppsPanel apps={apps(rows)} stats={stats} /></MemoryRouter>)

const dependents = (over: Record<string, unknown> = {}) => ({
  app: 'alpha', required_by: ['overseerr'], linked_by: [], confirm_required: true, ...over,
})

test('Stop opens the dialog with the dependents, and only Confirm posts with ?confirm=true', async () => {
  const f = stubFetch({
    'GET /api/apps/alpha/dependents': res(dependents()),
    'POST /api/apps/alpha/stop?confirm=true': res({ job_id: 11 }, 202),
  })
  panel([tile()])
  await userEvent.click(screen.getByRole('button', { name: 'Stop Alpha' }))
  const dialog = await screen.findByRole('dialog', { name: 'Stop Alpha' })
  expect(screen.getByText('Needed by: overseerr')).toBeInTheDocument()
  expect(sent(f, 'POST /api/apps/alpha/stop?confirm=true')).toBeUndefined()

  await userEvent.click(within(dialog).getByRole('button', { name: 'Stop Alpha' }))
  expect(await screen.findByText('Stop of Alpha queued (job 11).')).toBeInTheDocument()
  expect(sent(f, 'POST /api/apps/alpha/stop?confirm=true')).toBeTruthy()
})

test('Cancel on the Stop dialog posts nothing', async () => {
  const f = stubFetch({ 'GET /api/apps/alpha/dependents': res(dependents()) })
  panel([tile()])
  await userEvent.click(screen.getByRole('button', { name: 'Stop Alpha' }))
  await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }))
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(f.mock.calls.some(([path]) => String(path).includes('/stop'))).toBe(false)
})

test('Restart with no dependents posts directly, without ?confirm', async () => {
  const f = stubFetch({
    'GET /api/apps/alpha/dependents': res(dependents({ required_by: [], confirm_required: false })),
    'POST /api/apps/alpha/restart': res({ job_id: 12 }, 202),
  })
  panel([tile()])
  await userEvent.click(screen.getByRole('button', { name: 'Restart Alpha' }))
  expect(await screen.findByText('Restart of Alpha queued (job 12).')).toBeInTheDocument()
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(sent(f, 'POST /api/apps/alpha/restart')).toBeTruthy()
})

test('Restart with dependents asks first and sends ?confirm=true only after Confirm', async () => {
  const f = stubFetch({
    'GET /api/apps/alpha/dependents': res(dependents()),
    'POST /api/apps/alpha/restart?confirm=true': res({ job_id: 13 }, 202),
  })
  panel([tile()])
  await userEvent.click(screen.getByRole('button', { name: 'Restart Alpha' }))
  const dialog = await screen.findByRole('dialog', { name: 'Restart Alpha' })
  expect(sent(f, 'POST /api/apps/alpha/restart?confirm=true')).toBeUndefined()
  await userEvent.click(within(dialog).getByRole('button', { name: 'Restart Alpha' }))
  expect(await screen.findByText('Restart of Alpha queued (job 13).')).toBeInTheDocument()
  expect(sent(f, 'POST /api/apps/alpha/restart?confirm=true')).toBeTruthy()
})

test('a failed dependents fetch shows the message and queues nothing', async () => {
  const f = stubFetch({
    'GET /api/apps/alpha/dependents': res({ code: 'internal', message: 'registry unreachable' }, 503),
  })
  panel([tile()])
  await userEvent.click(screen.getByRole('button', { name: 'Restart Alpha' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('registry unreachable')
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(f.mock.calls.some(([path]) => String(path).includes('/restart'))).toBe(false)
})

test('a later Start clears the previous verb failure', async () => {
  stubFetch({
    'GET /api/apps/alpha/dependents': res({ code: 'internal', message: 'registry unreachable' }, 503),
    'POST /api/apps/alpha/start': res({ job_id: 14 }, 202),
  })
  panel([tile({ state: 'stopped' })])
  await userEvent.click(screen.getByRole('button', { name: 'Restart Alpha' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('registry unreachable')
  await userEvent.click(screen.getByRole('button', { name: 'Start Alpha' }))
  expect(await screen.findByText('Start of Alpha queued (job 14).')).toBeInTheDocument()
  expect(screen.queryByRole('alert')).toBeNull()
})

test('an absent app reads as missing, not the raw state word', () => {
  panel([tile({ state: 'absent' })])
  expect(screen.getByText('missing')).toBeInTheDocument()
  expect(screen.queryByText('absent')).toBeNull()
})
