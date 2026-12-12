import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { FakeEventSource, res, stubEventSource, stubFetch } from '../../test/helpers'
import { Connections } from './Connections'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
  stubEventSource()
})
afterEach(() => vi.unstubAllGlobals())

const link = (id: number, consumer: string, provider: string, status: string, mode = 'auto', lastError: string | null = null): Schemas['LinkOut'] => ({
  id, consumer, provider, capability: 'indexer', mode, status, last_sync: null, last_error: lastError, last_writes: 0, hint: null, managed: [],
})
const DEFERRED = 'deferred: the consumer runs its v1 image until its upgrade (MIGRATION section 9)'
const show = () => render(<MemoryRouter><Connections /></MemoryRouter>)

test('the matrix puts consumers down and providers across with status and mode', async () => {
  stubFetch({ 'GET /api/links': res([link(1, 'sonarr', 'prowlarr', 'ok'), link(2, 'radarr', 'prowlarr', 'error', 'manual')]) })
  show()
  expect(screen.getByRole('heading', { level: 1, name: 'App links' })).toBeInTheDocument()
  const radarr = within((await screen.findByRole('link', { name: 'radarr' })).closest('tr')!)
  expect(radarr.getByText('error')).toBeInTheDocument()
  expect(radarr.getByText(/manual/)).toBeInTheDocument()
  expect(screen.getByRole('columnheader', { name: 'prowlarr' })).toBeInTheDocument()
})

test('Sync all posts an empty body, shows the job and is disabled until it ends', async () => {
  const f = stubFetch({ 'GET /api/links': res([link(1, 'sonarr', 'prowlarr', 'ok')]), 'POST /api/links/sync-all': res({ job_id: 5 }, 202) })
  show()
  await userEvent.click(await screen.findByRole('button', { name: 'Sync all' }))
  expect(await screen.findByRole('region', { name: 'Job 5' })).toBeInTheDocument()
  expect(JSON.parse(f.mock.calls.find((c) => c[0] === '/api/links/sync-all')![1]!.body as string)).toEqual({})
  expect(screen.getByRole('button', { name: 'Sync all' })).toBeDisabled()
  expect(FakeEventSource.instances.length).toBeGreaterThan(0)
})

test('an empty matrix says so and a failed sync re-enables the button', async () => {
  stubFetch({ 'GET /api/links': res([]), 'POST /api/links/sync-all': res({ code: 'conflict', message: 'busy' }, 409) })
  show()
  expect(await screen.findByText('No app is connected to another yet.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Sync all' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('busy')
  expect(screen.getByRole('button', { name: 'Sync all' })).toBeEnabled()
})

test('each cell carries a status dot toned by the status, beside the status word', async () => {
  stubFetch({ 'GET /api/links': res([link(1, 'sonarr', 'prowlarr', 'ok'), link(2, 'radarr', 'prowlarr', 'error', 'manual')]) })
  show()
  const radarr = (await screen.findByRole('link', { name: 'radarr' })).closest('tr')!
  const sonarr = screen.getByRole('link', { name: 'sonarr' }).closest('tr')!
  expect(radarr.querySelector('.dot')).toHaveAttribute('data-tone', 'fail')
  expect(sonarr.querySelector('.dot')).toHaveAttribute('data-tone', 'ok')
  expect(within(sonarr).getByText('ok')).toBeInTheDocument()
})

test('a link deferred to the first update reads "deferred", not "pending"; a plain pending link stays pending', async () => {
  stubFetch({ 'GET /api/links': res([link(1, 'maintainerr', 'sonarr', 'pending', 'auto', DEFERRED), link(2, 'radarr', 'prowlarr', 'pending')]) })
  show()
  const m = within((await screen.findByRole('link', { name: 'maintainerr' })).closest('tr')!)
  expect(m.getByText('deferred')).toBeInTheDocument()
  expect(m.queryByText('pending')).toBeNull()
  expect(m.getByTitle("Deferred until the app's first update")).toBeInTheDocument()
  const r = within(screen.getByRole('link', { name: 'radarr' }).closest('tr')!)
  expect(r.getByText('pending')).toBeInTheDocument()
})
