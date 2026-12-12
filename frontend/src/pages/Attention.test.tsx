/* The /attention page: the same list as the dashboard panel, grouped by severity, read from the one
   shell-wide answer. It sends no request of its own, so each test states the shared answer. */
import { act, fireEvent, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { attentionDoc, attentionItem, manyItems, QUIET_ATTENTION } from '../test/attention'
import { res, stubFetch } from '../test/helpers'
import { renderAt } from '../test/render'
import { Attention } from './Attention'

const URL = 'GET /api/system/attention'
const PATH = '/api/system/attention'
const FAILURE = { code: 'internal', message: 'The attention check failed', detail: { error_id: 'abcdef123456' } }
const NOW = '2026-01-01T15:00:00Z' // three hours after the fixtures' generated_at

/** Let the fetch, json and state updates of one request settle inside act. */
async function flush() {
  await act(async () => {
    for (let i = 0; i < 8; i++) await Promise.resolve()
  })
}

async function mount() {
  renderAt(<Attention />, '/attention')
  await flush()
}

const attentionCalls = (f: { mock: { calls: unknown[][] } }) => f.mock.calls.filter((c) => c[0] === PATH).length

const MIXED = attentionDoc([
  attentionItem({ id: 'c1', kind: 'disk.low', severity: 'critical', title: 'Data disk is almost full' }),
  attentionItem({ id: 'w1', severity: 'warning', title: 'Backups need attention' }),
  attentionItem({ id: 'w2', severity: 'warning', title: 'app.install failed' }),
  attentionItem({ id: 'i1', kind: 'net.segment', severity: 'info', title: 'A network segment is idle' }),
])

beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime(new Date(NOW))
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

// Test 9
test('groups the items Critical, Warning, Info, each under its own heading with its count', async () => {
  stubFetch({ [URL]: res(MIXED) })
  await mount()
  expect(screen.getByRole('heading', { level: 1, name: 'Needs attention' })).toBeInTheDocument()
  expect(screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent)).toEqual([
    'Critical (1)', 'Warning (2)', 'Info (1)',
  ])
  const critical = screen.getByRole('region', { name: 'Critical (1)' })
  expect(within(critical).getByText('Data disk is almost full')).toBeInTheDocument()
  const warning = screen.getByRole('region', { name: 'Warning (2)' })
  expect(within(warning).getAllByRole('listitem')).toHaveLength(2)
  expect(within(screen.getByRole('region', { name: 'Info (1)' })).getByText('A network segment is idle')).toBeInTheDocument()
})

test('an empty group is omitted', async () => {
  stubFetch({ [URL]: res(attentionDoc(manyItems(2))) })
  await mount()
  expect(screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent)).toEqual(['Warning (2)'])
  expect(screen.queryByRole('region', { name: /Critical/ })).toBeNull()
  expect(screen.queryByRole('region', { name: /Info/ })).toBeNull()
})

test('the header sums the counts and says when the host was last checked', async () => {
  stubFetch({ [URL]: res(MIXED) })
  await mount()
  expect(screen.getByText('1 critical, 2 warnings, 1 info. Checked 3 h ago.')).toBeInTheDocument()
})

test('a quiet host shows the empty state and no groups', async () => {
  stubFetch({ [URL]: res(QUIET_ATTENTION) })
  await mount()
  expect(screen.getByRole('heading', { name: 'Nothing needs attention.' })).toBeInTheDocument()
  expect(screen.getByText('Nothing needs attention. Checked 3 h ago.')).toBeInTheDocument() // one period, not two
  expect(screen.queryAllByRole('heading', { level: 2 })).toHaveLength(0)
  expect(screen.queryByRole('list')).toBeNull()
})

test('while loading the page says so and shows neither groups nor the empty state', async () => {
  vi.stubGlobal('fetch', vi.fn(() => new Promise(() => undefined)))
  await mount()
  expect(screen.getByRole('region', { name: 'Checking the host' })).toHaveAttribute('aria-busy', 'true')
  expect(screen.queryByRole('heading', { name: 'Nothing needs attention.' })).toBeNull()
  expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled()
})

test('Refresh reloads the shared answer and is disabled while that request is open', async () => {
  let n = 0
  const f = vi.fn(async (path: string) => {
    if (path !== PATH) return res({ code: 'not_found', message: 'nope' }, 404)
    return n++ === 0 ? res(MIXED) : new Promise<never>(() => undefined)
  })
  vi.stubGlobal('fetch', f)
  await mount()
  const refresh = screen.getByRole('button', { name: 'Refresh' })
  expect(refresh).toBeEnabled()
  expect(attentionCalls(f)).toBe(1)

  fireEvent.click(refresh)
  await flush()
  expect(attentionCalls(f)).toBe(2)
  expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled()
  expect(screen.getByText('Data disk is almost full')).toBeInTheDocument() // the list stays while it reloads
})

test('a failed refresh keeps the groups and warns above them, with the error id', async () => {
  let n = 0
  stubFetch({ [URL]: () => (n++ === 0 ? res(MIXED) : res(FAILURE, 500)) })
  await mount()
  fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
  await flush()
  expect(screen.getByRole('status')).toHaveTextContent('Could not refresh: The attention check failed (Error id: abcdef123456)')
  expect(screen.getAllByRole('heading', { level: 2 })).toHaveLength(3)
  expect(screen.getByText('Data disk is almost full')).toBeInTheDocument()
})

// a failed refresh after an EMPTY answer is a failed refresh, not a failed first load.
test('a failed refresh after an empty answer keeps the empty state and warns, it is not a first-load failure', async () => {
  let n = 0
  stubFetch({ [URL]: () => (n++ === 0 ? res(QUIET_ATTENTION) : res(FAILURE, 500)) })
  await mount()
  fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
  await flush()
  expect(screen.getByRole('status')).toHaveTextContent('Could not refresh: The attention check failed (Error id: abcdef123456)')
  expect(screen.queryByRole('alert')).toBeNull() // no fail-tone first-load banner
  expect(screen.getByRole('heading', { name: 'Nothing needs attention.' })).toBeInTheDocument()
  expect(screen.getByText(/^Nothing needs attention\. Checked/)).toBeInTheDocument() // the header keeps the last answer
})

// the retry of a failed first load is a request in flight like any other.
test('Refresh after a first-load failure is disabled while the retry is open, then the answer lands', async () => {
  let n = 0
  let release: (() => void) | undefined
  const f = vi.fn(async (path: string) => {
    if (path !== PATH) return res({ code: 'not_found', message: 'nope' }, 404)
    if (n++ === 0) return res(FAILURE, 500)
    await new Promise<void>((resolve) => { release = resolve })
    return res(MIXED)
  })
  vi.stubGlobal('fetch', f)
  await mount()
  expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled()

  fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
  await flush()
  expect(attentionCalls(f)).toBe(2)
  expect(screen.getByRole('button', { name: 'Refresh' })).toBeDisabled()

  await act(async () => { release?.() })
  await flush()
  expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled()
  expect(screen.getAllByRole('heading', { level: 2 })).toHaveLength(3)
})

test('a first-load failure shows the message, never "nothing needs attention", and Refresh tries again', async () => {
  let n = 0
  const f = stubFetch({ [URL]: () => (n++ === 0 ? res(FAILURE, 500) : res(MIXED)) })
  await mount()
  expect(screen.getByRole('alert')).toHaveTextContent('The attention check failed (Error id: abcdef123456)')
  expect(screen.queryByRole('heading', { name: 'Nothing needs attention.' })).toBeNull()
  expect(screen.queryAllByRole('heading', { level: 2 })).toHaveLength(0)

  fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
  await flush()
  expect(attentionCalls(f)).toBe(2)
  expect(screen.queryByRole('alert')).toBeNull()
  expect(screen.getAllByRole('heading', { level: 2 })).toHaveLength(3)
})

test('a row action is a router link, a hostile one is not a link at all', async () => {
  stubFetch({
    [URL]: res(attentionDoc([
      attentionItem({ id: 'a', title: 'Fine', action: { label: 'Open jobs', to: '/jobs?status=failed' } }),
      attentionItem({ id: 'b', title: 'Hostile', action: { label: 'Open', to: 'https://evil.example.com/' } }),
    ])),
  })
  await mount()
  expect(screen.getByRole('link', { name: 'Open jobs' })).toHaveAttribute('href', '/jobs?status=failed')
  expect(screen.queryByRole('link', { name: 'Open' })).toBeNull()
  expect(screen.getByText('Hostile')).toBeInTheDocument()
})
