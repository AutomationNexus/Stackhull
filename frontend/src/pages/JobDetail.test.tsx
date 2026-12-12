import { cleanup, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { res, stubEventSource, stubFetch, stubFrames } from '../test/helpers'
import { renderAt, Where } from '../test/render'
import { JobDetail } from './JobDetail'

let ES: ReturnType<typeof stubEventSource>
let frames: ReturnType<typeof stubFrames>
beforeEach(() => {
  ES = stubEventSource()
  frames = stubFrames()
})
// Unmount first: hooks run in reverse order, so without this the stubs are gone before Testing Library's own cleanup
// unmounts a page whose log stream effect is still pending (`EventSource is not defined`).
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const job = (over: Record<string, unknown> = {}) => ({
  id: 12, kind: 'app.install', app_id: 'sonarr', status: 'running', actor: 'operator', progress: null, error: null,
  created_at: '2026-12-04T10:00:00Z', started_at: '2026-12-04T10:00:01Z', finished_at: null, ...over,
})
const at = (route = '/jobs/12') => renderAt(<><JobDetail /><Where /></>, route, '/jobs/:id')
// JobDetail mounts the log only after the job read resolves, so its stream is opened by an effect a tick after
// `findByLabelText` returns: wait for it before touching it (a late effect would also fire after the stub is gone).
const streamOpened = () => vi.waitFor(() => { expect(ES.instances).toHaveLength(1) })
const asked = (f: ReturnType<typeof stubFetch>, key: string) => {
  const [method, path] = key.split(' ')
  return f.mock.calls.filter((c) => c[0] === path && (c[1]?.method ?? 'GET') === method).length
}

test('shows the facts and replays the log of the job', async () => {
  stubFetch({ 'GET /api/jobs/12': res(job({ status: 'failed', error: 'image pull failed', finished_at: '2026-12-04T10:03:00Z' })) })
  at()
  const facts = within(await screen.findByLabelText('Job details'))
  expect(facts.getByText('app.install')).toBeInTheDocument()
  expect(facts.getByText('failed')).toBeInTheDocument()
  expect(facts.getByText('operator')).toBeInTheDocument()
  expect(facts.getByRole('link', { name: 'sonarr' })).toHaveAttribute('href', '/apps/sonarr')
  expect(facts.getByText('image pull failed')).toBeInTheDocument()
  expect(facts.getByText('2026-12-04 10:03 UTC')).toBeInTheDocument()
  expect(screen.getByRole('heading', { name: 'Job 12' })).toBeInTheDocument()

  await streamOpened()
  expect(ES.instances[0].url).toBe('/api/jobs/12/events')
  ES.instances[0].emit({ type: 'log', line: 'pulling image' })
  ES.instances[0].emit({ type: 'log', line: 'unpacking' })
  frames.run()
  const log = screen.getByRole('log', { name: 'Log of job 12' })
  expect(log.querySelectorAll('.log-row')).toHaveLength(2)
  expect(log.textContent).toContain('pulling image')
  expect(screen.queryByRole('button', { name: 'Cancel job' })).not.toBeInTheDocument() // it already ended
})

test('links back to the list with the same filters', async () => {
  stubFetch({ 'GET /api/jobs/12': res(job({ status: 'succeeded' })) })
  at('/jobs/12?status=failed&kind=app.install&junk=1')
  await screen.findByLabelText('Job details')
  expect(screen.getByRole('link', { name: /Back to jobs/ })).toHaveAttribute('href', '/jobs?status=failed&kind=app.install')
})

test('links back to the plain list when there are no filters', async () => {
  stubFetch({ 'GET /api/jobs/12': res(job({ status: 'succeeded' })) })
  at()
  await screen.findByLabelText('Job details')
  expect(screen.getByRole('link', { name: /Back to jobs/ })).toHaveAttribute('href', '/jobs')
})

test('an unknown job is a 404 empty state, not a broken page', async () => {
  const f = stubFetch({ 'GET /api/jobs/99': res({ code: 'not_found', message: 'job not found' }, 404) })
  at('/jobs/99?status=failed')
  expect(await screen.findByText('Job not found')).toBeInTheDocument()
  expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Cancel job' })).not.toBeInTheDocument()
  expect(ES.instances).toHaveLength(0) // no log to follow
  expect(asked(f, 'GET /api/jobs/99')).toBe(1)
  expect(screen.getByRole('link', { name: /Back to jobs/ })).toHaveAttribute('href', '/jobs?status=failed')
})

test('an id that is not a whole number asks nothing', () => {
  const f = stubFetch({})
  at('/jobs/abc')
  expect(screen.getByText('Job not found')).toBeInTheDocument()
  expect(f.mock.calls.filter((c) => String(c[0]).startsWith('/api/jobs'))).toHaveLength(0)
  expect(ES.instances).toHaveLength(0)
})

test('a failed read keeps the job on screen and says why', async () => {
  let n = 0
  stubFetch({
    'GET /api/jobs/12': () => {
      n += 1
      return n === 1 ? res(job()) : res({ code: 'internal', message: 'the daemon is restarting' }, 500)
    },
  })
  at()
  await screen.findByLabelText('Job details')
  await streamOpened()
  ES.instances[0].emit({ type: 'status', status: 'succeeded' }) // the stream ends: the page re-reads the job
  expect(await screen.findByRole('alert')).toHaveTextContent('the daemon is restarting')
  expect(screen.getByLabelText('Job details')).toBeInTheDocument()
})

test('Cancel asks first, posts once, disables the confirm button while it runs and refreshes the job', async () => {
  let status = 'running'
  let release: () => void = () => undefined
  const gate = new Promise<void>((r) => { release = r })
  const f = stubFetch({
    'GET /api/jobs/12': () => res(job({ status })),
    'POST /api/jobs/12/cancel': () => { status = 'cancelled'; return res(job({ status })) },
  })
  const inner = f.getMockImplementation()!
  f.mockImplementation(async (path, init) => {
    if (path.endsWith('/cancel')) await gate
    return inner(path, init)
  })
  at()
  await userEvent.click(await screen.findByRole('button', { name: 'Cancel job' }))
  expect(screen.getByRole('heading', { name: 'Cancel job 12?' })).toBeInTheDocument()
  expect(asked(f, 'POST /api/jobs/12/cancel')).toBe(0) // asking is not cancelling

  const confirm = screen.getByRole('button', { name: 'Confirm cancel' })
  await userEvent.dblClick(confirm)
  expect(await screen.findByRole('button', { name: 'Confirm cancel' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Confirm cancel' })).toHaveAttribute('aria-busy', 'true')
  expect(screen.getByRole('button', { name: 'Cancel job' })).toBeDisabled()
  expect(asked(f, 'POST /api/jobs/12/cancel')).toBe(1)

  release()
  await vi.waitFor(() => { expect(screen.queryByRole('button', { name: 'Confirm cancel' })).not.toBeInTheDocument() })
  expect(asked(f, 'POST /api/jobs/12/cancel')).toBe(1) // once
  await vi.waitFor(() => { expect(within(screen.getByLabelText('Job details')).getByText('cancelled')).toBeInTheDocument() })
  expect(asked(f, 'GET /api/jobs/12')).toBeGreaterThanOrEqual(2) // the job was read again
  expect(screen.queryByRole('button', { name: 'Cancel job' })).not.toBeInTheDocument() // nothing left to cancel
  expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  expect(screen.getByTestId('where')).toHaveTextContent('/jobs/12')
})

test('Keep job closes the question without cancelling', async () => {
  const f = stubFetch({ 'GET /api/jobs/12': res(job({ status: 'queued', started_at: null })) })
  at()
  await userEvent.click(await screen.findByRole('button', { name: 'Cancel job' }))
  await userEvent.click(screen.getByRole('button', { name: 'Keep job' }))
  expect(screen.queryByRole('button', { name: 'Confirm cancel' })).not.toBeInTheDocument()
  expect(asked(f, 'POST /api/jobs/12/cancel')).toBe(0)
})

test('a job that ended first is a warning, not an error: the 409 is shown, the page stays and the job is refreshed', async () => {
  let status = 'running'
  const f = stubFetch({
    'GET /api/jobs/12': () => res(job({ status })),
    'POST /api/jobs/12/cancel': () => {
      status = 'succeeded'
      return res({ code: 'not_cancellable', message: 'job cannot be cancelled', detail: { status: 'succeeded' } }, 409)
    },
  })
  at()
  await userEvent.click(await screen.findByRole('button', { name: 'Cancel job' }))
  await userEvent.click(screen.getByRole('button', { name: 'Confirm cancel' }))
  const warn = await screen.findByText('This job can no longer be cancelled (status: succeeded).')
  expect(warn).toHaveAttribute('data-tone', 'warn')
  expect(screen.queryByRole('alert')).not.toBeInTheDocument() // not a failure banner
  expect(screen.queryByRole('button', { name: 'Confirm cancel' })).not.toBeInTheDocument() // the question closed
  expect(screen.getByRole('heading', { name: 'Job 12' })).toBeInTheDocument() // still on the page
  await vi.waitFor(() => { expect(within(screen.getByLabelText('Job details')).getByText('succeeded')).toBeInTheDocument() })
  expect(asked(f, 'GET /api/jobs/12')).toBeGreaterThanOrEqual(2)
  expect(asked(f, 'POST /api/jobs/12/cancel')).toBe(1)
})

test('any other cancel failure is an error banner with the API text', async () => {
  stubFetch({
    'GET /api/jobs/12': res(job()),
    'POST /api/jobs/12/cancel': res({ code: 'internal', message: 'the runner did not answer' }, 500),
  })
  at()
  await userEvent.click(await screen.findByRole('button', { name: 'Cancel job' }))
  await userEvent.click(screen.getByRole('button', { name: 'Confirm cancel' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('the runner did not answer')
  expect(screen.queryByText(/no longer be cancelled/)).not.toBeInTheDocument()
})

// a 16-digit id can pass the digit check and still not be a safe integer, so it would be asked for as a
// different number.
test.each(['9007199254740993', '123456789012345678901'])('the id %s is not a safe integer and asks nothing', (id) => {
  const f = stubFetch({})
  at(`/jobs/${id}`)
  expect(screen.getByText('Job not found')).toBeInTheDocument()
  expect(f.mock.calls.filter((c) => String(c[0]).startsWith('/api/jobs'))).toHaveLength(0)
  expect(ES.instances).toHaveLength(0)
})

test('Retry asks first, posts once and opens the new job with the same filters', async () => {
  const next = job({ id: 40, status: 'queued', started_at: null, finished_at: null, error: null })
  const f = stubFetch({
    'GET /api/jobs/12': res(job({ status: 'failed', error: 'pull failed', finished_at: '2026-12-04T10:03:00Z' })),
    'GET /api/jobs/40': res(next),
    'POST /api/jobs/12/retry': res(next, 202),
  })
  at('/jobs/12?status=failed')
  await userEvent.click(await screen.findByRole('button', { name: 'Retry job' }))
  expect(screen.getByRole('heading', { name: 'Retry app.install?' })).toBeInTheDocument()
  expect(asked(f, 'POST /api/jobs/12/retry')).toBe(0) // asking is not retrying
  await userEvent.click(screen.getByRole('button', { name: 'Confirm retry' }))
  await vi.waitFor(() => { expect(asked(f, 'POST /api/jobs/12/retry')).toBe(1) })
  expect(asked(f, 'POST /api/jobs/12/retry')).toBe(1) // once
  await vi.waitFor(() => { expect(screen.getByRole('heading', { name: 'Job 40' })).toBeInTheDocument() })
  expect(screen.getByTestId('where')).toHaveTextContent('/jobs/40?status=failed')
  expect(screen.getByRole('link', { name: /Back to jobs/ })).toHaveAttribute('href', '/jobs?status=failed')
})

test('a refused retry is a warning that names the reason and keeps the page', async () => {
  const f = stubFetch({
    'GET /api/jobs/12': res(job({ status: 'failed', error: 'boom' })),
    'POST /api/jobs/12/retry': res({ code: 'not_retriable', message: 'a migrate.apply job cannot be retried' }, 409),
  })
  at()
  await userEvent.click(await screen.findByRole('button', { name: 'Retry job' }))
  await userEvent.click(screen.getByRole('button', { name: 'Confirm retry' }))
  const warn = await screen.findByText('This job cannot be retried: a migrate.apply job cannot be retried')
  expect(warn).toHaveAttribute('data-tone', 'warn')
  expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Confirm retry' })).not.toBeInTheDocument() // the question closed
  expect(screen.getByRole('heading', { name: 'Job 12' })).toBeInTheDocument()
  expect(asked(f, 'POST /api/jobs/12/retry')).toBe(1)
})

test('a succeeded job offers no Retry', async () => {
  stubFetch({ 'GET /api/jobs/12': res(job({ status: 'succeeded', finished_at: '2026-12-04T10:03:00Z' })) })
  at()
  await screen.findByLabelText('Job details')
  expect(screen.queryByRole('button', { name: 'Retry job' })).not.toBeInTheDocument()
})
