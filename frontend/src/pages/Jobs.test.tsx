import { act, fireEvent, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Link } from 'react-router'
import { afterEach, expect, test, vi } from 'vitest'
import { REFRESH_MS } from '../api/useJobList'
import { res, stubFetch } from '../test/helpers'
import { renderAt, Where } from '../test/render'
import { Jobs } from './Jobs'

const VISIBILITY = Object.getOwnPropertyDescriptor(document, 'visibilityState')
afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
  if (VISIBILITY) Object.defineProperty(document, 'visibilityState', VISIBILITY)
  else Reflect.deleteProperty(document, 'visibilityState')
})

const row = (id: number, over: Record<string, unknown> = {}) => ({
  id, kind: 'app.install', app_id: 'sonarr', status: 'succeeded', actor: 'operator', progress: null, error: null,
  created_at: '2026-12-04T10:00:00Z', started_at: '2026-12-04T10:00:01Z', finished_at: '2026-12-04T10:01:05Z', ...over,
})
/** `n` jobs, newest first, from `top` down. */
const page = (top: number, n: number) => Array.from({ length: n }, (_, i) => row(top - i))
const list = (jobs: unknown[]) => res({ jobs })
const at = (q = '') => renderAt(<><Jobs /><Where /></>, `/jobs${q}`, '/jobs')
const inTable = () => within(screen.getByRole('table'))
const bodyRows = () => screen.getAllByRole('row').slice(1)
const asked = (f: ReturnType<typeof stubFetch>, path: string) => f.mock.calls.filter((c) => c[0] === path).length
const ids = () => screen.getAllByRole('link', { name: /^Job \d+$/ }).map((a) => Number(a.textContent))
/** `from` down to `to`, newest first. */
const range = (from: number, to: number) => Array.from({ length: from - to + 1 }, (_, i) => from - i)

const fakeTimers = () => vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

test('lists the jobs newest first with every column', async () => {
  stubFetch({
    'GET /api/jobs?limit=50': list([
      row(12, { kind: 'app.update', status: 'failed', actor: 'scheduler', error: 'pull access denied for example.com/img' }),
      row(11, { status: 'running', finished_at: null }),
      row(10, { app_id: null, status: 'queued', started_at: null, finished_at: null }),
    ]),
  })
  at()
  expect(await screen.findByRole('link', { name: 'Job 12' })).toHaveAttribute('href', '/jobs/12')
  expect(screen.getAllByRole('columnheader').map((h) => h.textContent))
    .toEqual(['Id', 'Kind', 'App', 'Status', 'Actor', 'Started', 'Duration', 'Error'])
  const rows = bodyRows()
  expect(rows.map((r) => within(r).getByRole('link').textContent)).toEqual(['12', '11', '10'])
  const failed = within(rows[0])
  expect(failed.getByText('app.update')).toBeInTheDocument()
  expect(failed.getByText('sonarr')).toBeInTheDocument()
  expect(failed.getByText('failed')).toBeInTheDocument()
  expect(failed.getByText('scheduler')).toBeInTheDocument()
  expect(failed.getByText('2026-12-04 10:00 UTC')).toBeInTheDocument()
  expect(failed.getByText('1 min 4 s')).toBeInTheDocument()
  // The error is cut to one line in the cell and whole in its tooltip.
  expect(failed.getByText(/pull access denied/)).toHaveAttribute('title', 'pull access denied for example.com/img')
  expect(within(rows[1]).getByText('—')).toBeInTheDocument() // running: no duration yet
  expect(within(rows[2]).getAllByText('—')).toHaveLength(2) // queued: not started, no duration
  expect(screen.getByText('3 jobs')).toBeInTheDocument()
})

test('says so when nothing matches, and shows a failed first request without an empty-state claim', async () => {
  stubFetch({ 'GET /api/jobs?limit=50': list([]) })
  const { unmount } = at()
  expect(await screen.findByText('No jobs match')).toBeInTheDocument()
  unmount()
  vi.unstubAllGlobals()
  stubFetch({ 'GET /api/jobs?limit=50': res({ code: 'internal', message: 'jobs are unavailable' }, 500) })
  at()
  expect(await screen.findByRole('alert')).toHaveTextContent('jobs are unavailable')
  expect(screen.queryByText('No jobs match')).not.toBeInTheDocument()
})

test('reads its filters from the address, sends them to the API and writes new ones back to the address', async () => {
  const f = stubFetch({
    'GET /api/jobs?status=failed&kind=app.install&limit=50': list([row(7, { status: 'failed' })]),
    'GET /api/jobs?status=failed&kind=app.install&actor=scheduler&app_id=sonarr&limit=50': list([row(9, { status: 'failed', actor: 'scheduler' })]),
  })
  at('?status=failed&kind=app.install')
  expect(await screen.findByRole('link', { name: 'Job 7' })).toBeInTheDocument()
  expect(screen.getByLabelText('Status')).toHaveValue('failed')
  expect(screen.getByLabelText('Kind')).toHaveValue('app.install')
  // The id link carries the filters, so the detail page can link back to this view.
  expect(screen.getByRole('link', { name: 'Job 7' })).toHaveAttribute('href', '/jobs/7?status=failed&kind=app.install')

  await userEvent.selectOptions(screen.getByLabelText('Actor'), 'scheduler')
  await userEvent.type(screen.getByLabelText('App'), 'sonarr')
  await userEvent.click(screen.getByRole('button', { name: 'Apply' }))
  expect(await screen.findByRole('link', { name: 'Job 9' })).toBeInTheDocument()
  expect(screen.queryByRole('link', { name: 'Job 7' })).not.toBeInTheDocument() // a filter change resets the list
  expect(screen.getByTestId('where')).toHaveTextContent('/jobs?status=failed&kind=app.install&actor=scheduler&app_id=sonarr')
  expect(asked(f, '/api/jobs?status=failed&kind=app.install&actor=scheduler&app_id=sonarr&limit=50')).toBe(1)
})

test('an address with an unknown status or actor asks for the plain list', async () => {
  const f = stubFetch({ 'GET /api/jobs?limit=50': list([row(1)]) })
  at('?status=bogus&actor=root')
  expect(await screen.findByRole('link', { name: 'Job 1' })).toBeInTheDocument()
  expect(asked(f, '/api/jobs?limit=50')).toBe(1)
})

test('Load more asks for before=<smallest id>, appends without a duplicate and goes away on a short page', async () => {
  const f = stubFetch({
    'GET /api/jobs?limit=50': list(page(100, 50)),
    // The server may answer with a row the list already holds; it is not shown twice.
    'GET /api/jobs?limit=50&before=51': list([row(51), row(50), row(49)]),
  })
  at()
  expect(await screen.findByRole('link', { name: 'Job 100' })).toBeInTheDocument()
  expect(bodyRows()).toHaveLength(50)
  expect(screen.getByText('50+ jobs')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Load more' }))
  expect(await screen.findByRole('link', { name: 'Job 49' })).toBeInTheDocument()
  expect(bodyRows()).toHaveLength(52)
  expect(screen.getAllByRole('link', { name: 'Job 51' })).toHaveLength(1)
  expect(asked(f, '/api/jobs?limit=50&before=51')).toBe(1)
  expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument() // a short page was the last
  expect(screen.getByText('52 jobs')).toBeInTheDocument()
})

test('a failed Load more keeps the rows, shows the error and can be tried again', async () => {
  let tries = 0
  stubFetch({
    'GET /api/jobs?limit=50': list(page(100, 50)),
    'GET /api/jobs?limit=50&before=51': () => {
      tries += 1
      return tries === 1 ? res({ code: 'internal', message: 'the list is busy' }, 500) : list([row(50)])
    },
  })
  at()
  await userEvent.click(await screen.findByRole('button', { name: 'Load more' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('the list is busy')
  expect(bodyRows()).toHaveLength(50) // nothing was dropped
  expect(screen.getByRole('button', { name: 'Load more' })).toBeEnabled()
  await userEvent.click(screen.getByRole('button', { name: 'Load more' }))
  expect(await screen.findByRole('link', { name: 'Job 50' })).toBeInTheDocument()
  expect(bodyRows()).toHaveLength(51)
  expect(screen.queryByRole('alert')).not.toBeInTheDocument()
})

test('while a shown job is queued or running the head refreshes every 10 s, merged by id, and stops when none is', async () => {
  fakeTimers()
  const bodies = [
    [row(3, { status: 'running', finished_at: null }), row(2), row(1)],
    [row(4, { status: 'queued', started_at: null, finished_at: null }), row(3, { status: 'running', finished_at: null }), row(2), row(1)],
    page(4, 4),
  ]
  let n = 0
  const f = stubFetch({ 'GET /api/jobs?limit=50': () => list(bodies[Math.min(n++, bodies.length - 1)]) })
  at()
  await tick(0)
  expect(screen.getByRole('link', { name: 'Job 3' })).toBeInTheDocument()
  expect(asked(f, '/api/jobs?limit=50')).toBe(1)
  await tick(REFRESH_MS - 1)
  expect(asked(f, '/api/jobs?limit=50')).toBe(1)
  await tick(1)
  expect(asked(f, '/api/jobs?limit=50')).toBe(2)
  expect(screen.getAllByRole('link', { name: /^Job \d+$/ }).map((a) => a.textContent)).toEqual(['4', '3', '2', '1']) // no duplicate of 3
  expect(inTable().getByText('queued')).toBeInTheDocument()
  await tick(REFRESH_MS)
  expect(asked(f, '/api/jobs?limit=50')).toBe(3)
  expect(inTable().queryByText('queued')).not.toBeInTheDocument()
  expect(inTable().queryByText('running')).not.toBeInTheDocument()
  await tick(REFRESH_MS * 6)
  expect(asked(f, '/api/jobs?limit=50')).toBe(3) // everything is terminal: nothing left to watch
})

test('a list of finished jobs is never refreshed', async () => {
  fakeTimers()
  const f = stubFetch({ 'GET /api/jobs?limit=50': list([row(2), row(1, { status: 'failed' })]) })
  at()
  await tick(0)
  await tick(REFRESH_MS * 6)
  expect(asked(f, '/api/jobs?limit=50')).toBe(1)
})

test('the refresh pauses while the tab is hidden', async () => {
  fakeTimers()
  const f = stubFetch({ 'GET /api/jobs?limit=50': list([row(1, { status: 'running', finished_at: null })]) })
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' })
  at()
  await tick(0)
  await tick(REFRESH_MS * 3)
  expect(asked(f, '/api/jobs?limit=50')).toBe(1)
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' })
  await tick(REFRESH_MS)
  expect(asked(f, '/api/jobs?limit=50')).toBe(2)
})

test('the refresh asks for every row held, so a loaded second page does not go stale', async () => {
  fakeTimers()
  const first = [row(100, { status: 'running', finished_at: null }), ...page(99, 49)]
  const f = stubFetch({
    'GET /api/jobs?limit=50': list(first),
    'GET /api/jobs?limit=50&before=51': list([row(50)]),
    'GET /api/jobs?limit=51': list(page(100, 51)),
  })
  at()
  await tick(0)
  fireEvent.click(screen.getByRole('button', { name: 'Load more' }))
  await tick(0)
  expect(bodyRows()).toHaveLength(51)
  await tick(REFRESH_MS)
  expect(asked(f, '/api/jobs?limit=51')).toBe(1)
  expect(bodyRows()).toHaveLength(51)
  expect(inTable().queryByText('running')).not.toBeInTheDocument() // job 100 ended
})

// Audit B1: a full refresh page that starts above every held row means more than a page of jobs arrived since the
// last read. Keeping the held tail would leave the ids between them out for good, because Load more asks for
// `before=<smallest held id>`.
test('a refresh whose full page starts above every held row replaces the list: no id between is lost and Load more continues from its oldest row', async () => {
  fakeTimers()
  let n = 0
  const f = stubFetch({
    'GET /api/jobs?limit=50': () => list(n++ === 0 ? [row(100, { status: 'running', finished_at: null }), ...page(99, 49)] : page(160, 50)),
    'GET /api/jobs?limit=50&before=111': list(page(110, 50)),
  })
  at()
  await tick(0)
  expect(ids()).toEqual(range(100, 51))
  await tick(REFRESH_MS)
  expect(ids()).toEqual(range(160, 111))
  expect(screen.getByText('50+ jobs')).toBeInTheDocument() // an older page exists, so Load more stays
  fireEvent.click(screen.getByRole('button', { name: 'Load more' }))
  await tick(0)
  expect(asked(f, '/api/jobs?limit=50&before=111')).toBe(1)
  expect(ids()).toEqual(range(160, 61)) // 110..101 are there
})

test('a Load more answer that arrives after a refresh replaced the list is dropped, so it cannot leave a gap', async () => {
  fakeTimers()
  let n = 0
  let release: () => void = () => undefined
  const gate = new Promise<void>((r) => { release = r })
  const f = stubFetch({
    'GET /api/jobs?limit=50': () => list(n++ === 0 ? [row(100, { status: 'running', finished_at: null }), ...page(99, 49)] : page(160, 50)),
    'GET /api/jobs?limit=50&before=51': list(page(50, 50)),
  })
  const inner = f.getMockImplementation()!
  f.mockImplementation(async (path, init) => {
    if (path.endsWith('before=51')) await gate
    return inner(path, init)
  })
  at()
  await tick(0)
  fireEvent.click(screen.getByRole('button', { name: 'Load more' }))
  await tick(REFRESH_MS) // the head refresh answers first and replaces the list
  expect(ids()).toEqual(range(160, 111))
  release()
  await tick(0)
  expect(asked(f, '/api/jobs?limit=50&before=51')).toBe(1)
  expect(ids()).toEqual(range(160, 111)) // the late page 50..1 would sit below a hole
})

// the draft was set once, so a change of the address from outside the form left it stale.
test('the filter form follows the address: a link to /jobs resets it and Apply does not bring the old filters back', async () => {
  stubFetch({
    'GET /api/jobs?status=failed&kind=app.install&limit=50': list([row(7, { status: 'failed' })]),
    'GET /api/jobs?limit=50': list([row(1)]),
    'GET /api/jobs?app_id=radarr&limit=50': list([row(2)]),
  })
  renderAt(<><Jobs /><Where /><Link to="/jobs">All jobs</Link></>, '/jobs?status=failed&kind=app.install', '/jobs')
  expect(await screen.findByRole('link', { name: 'Job 7' })).toBeInTheDocument()
  expect(screen.getByLabelText('Status')).toHaveValue('failed')
  await userEvent.click(screen.getByRole('link', { name: 'All jobs' }))
  expect(await screen.findByRole('link', { name: 'Job 1' })).toBeInTheDocument()
  expect(screen.getByLabelText('Status')).toHaveValue('')
  expect(screen.getByLabelText('Kind')).toHaveValue('')
  await userEvent.type(screen.getByLabelText('App'), 'radarr')
  await userEvent.click(screen.getByRole('button', { name: 'Apply' }))
  expect(await screen.findByRole('link', { name: 'Job 2' })).toBeInTheDocument()
  expect(screen.getByTestId('where').textContent).toBe('/jobs?app_id=radarr')
  expect(screen.getByRole('button', { name: 'Apply' })).toHaveFocus() // the form was not rebuilt under the keyboard
})
