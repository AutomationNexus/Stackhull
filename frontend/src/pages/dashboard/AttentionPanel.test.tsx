/* The dashboard's "Needs attention" block. The provider owns the request, so every test states its
   own `/api/system/attention` answer and drives the clock itself. */
import { act, fireEvent, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { attentionDoc, attentionItem, manyItems, QUIET_ATTENTION } from '../../test/attention'
import { res, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { AttentionPanel } from './AttentionPanel'

const URL = 'GET /api/system/attention'
const FAILURE = { code: 'internal', message: 'The attention check failed', detail: { error_id: 'abcdef123456' } }

/** Let the fetch, json and state updates of one request settle inside act. */
async function flush() {
  await act(async () => {
    for (let i = 0; i < 8; i++) await Promise.resolve()
  })
}

async function mount() {
  renderAt(<AttentionPanel />, '/')
  await flush()
  return screen.getByRole('region', { name: 'Needs attention' })
}

beforeEach(() => vi.useFakeTimers())
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

// Test 1
test('with nothing urgent the panel collapses to one quiet line and no list', async () => {
  stubFetch({ [URL]: res(QUIET_ATTENTION) })
  const region = await mount()
  expect(within(region).getByText('Nothing needs attention')).toBeInTheDocument()
  expect(within(region).queryByRole('list')).toBeNull()
  expect(within(region).queryByRole('link')).toBeNull()
  expect(region).toHaveAttribute('data-state', 'quiet')
  expect(region).not.toHaveAttribute('aria-busy')
})

test('info items alone keep the quiet line and add a notes link to the page', async () => {
  stubFetch({ [URL]: res(attentionDoc(manyItems(2, 'info'))) })
  const region = await mount()
  expect(within(region).getByText('Nothing needs attention')).toBeInTheDocument()
  expect(within(region).getByRole('link', { name: '2 notes' })).toHaveAttribute('href', '/attention')
  expect(within(region).queryByRole('list')).toBeNull()
})

test('a single note reads as one note', async () => {
  stubFetch({ [URL]: res(attentionDoc(manyItems(1, 'info'))) })
  const region = await mount()
  expect(within(region).getByRole('link', { name: '1 note' })).toHaveAttribute('href', '/attention')
})

// Test 2
test('while loading the region is busy, with no spinner, skeleton or quiet line yet', async () => {
  vi.stubGlobal('fetch', vi.fn(() => new Promise(() => undefined)))
  const region = await mount()
  expect(region).toHaveAttribute('aria-busy', 'true')
  expect(region).toHaveAttribute('data-state', 'loading')
  expect(region).toHaveClass('attention-panel') // the class that reserves the collapsed height
  expect(region.querySelector('.skeleton')).toBeNull()
  expect(within(region).queryByRole('progressbar')).toBeNull()
  expect(within(region).queryByText('Nothing needs attention')).toBeNull()
  expect(within(region).queryByRole('list')).toBeNull()
})

test('urgent items replace the quiet line, critical first, and clear the busy flag', async () => {
  stubFetch({
    [URL]: res(attentionDoc([
      attentionItem({ id: 'c', severity: 'critical', title: 'Data disk is almost full' }),
      attentionItem({ id: 'w', severity: 'warning', title: 'Backups need attention' }),
      attentionItem({ id: 'i', severity: 'info', title: 'App updates available' }),
    ])),
  })
  const region = await mount()
  const rows = within(region).getAllByRole('listitem')
  expect(rows.map((r) => r.textContent)).toEqual([
    expect.stringContaining('Data disk is almost full'), expect.stringContaining('Backups need attention'),
  ])
  expect(within(region).queryByText('Nothing needs attention')).toBeNull()
  expect(within(region).queryByText('App updates available')).toBeNull() // info stays on the page
  expect(region).toHaveAttribute('data-state', 'urgent')
  expect(region).not.toHaveAttribute('aria-busy')
})

// Test 3
test('a failed refresh keeps the old items and warns beside them, with the error id', async () => {
  let n = 0
  stubFetch({ [URL]: () => (n++ === 0 ? res(attentionDoc(manyItems(2))) : res(FAILURE, 500)) })
  const region = await mount()
  expect(within(region).getAllByRole('listitem')).toHaveLength(2)

  act(() => { fireEvent.focus(window) }) // coming back to the tab reloads once after a short debounce
  await act(async () => { vi.advanceTimersByTime(1000) })
  await flush()

  expect(within(region).getAllByRole('listitem')).toHaveLength(2) // never blanked
  expect(within(region).getByRole('status')).toHaveTextContent(
    'Could not refresh: The attention check failed (Error id: abcdef123456)')
  expect(within(region).queryByRole('button', { name: 'Retry' })).toBeNull()
})

test('the warning goes away when a later refresh succeeds', async () => {
  let n = 0
  stubFetch({ [URL]: () => (n++ === 1 ? res(FAILURE, 500) : res(attentionDoc(manyItems(2)))) })
  const region = await mount()
  for (let i = 0; i < 2; i++) {
    act(() => { fireEvent.focus(window) })
    await act(async () => { vi.advanceTimersByTime(1000) })
    await flush()
  }
  expect(within(region).queryByRole('status')).toBeNull()
  expect(within(region).getAllByRole('listitem')).toHaveLength(2)
})

test('a first-load failure shows the message and a Retry button, and never claims all is well', async () => {
  let n = 0
  const f = stubFetch({ [URL]: () => (n++ === 0 ? res(FAILURE, 500) : res(attentionDoc(manyItems(1)))) })
  const region = await mount()
  expect(within(region).getByRole('alert')).toHaveTextContent('The attention check failed (Error id: abcdef123456)')
  expect(within(region).queryByText('Nothing needs attention')).toBeNull()
  expect(region).toHaveAttribute('data-state', 'error')

  fireEvent.click(within(region).getByRole('button', { name: 'Retry' }))
  await flush()
  expect(f.mock.calls.filter((c) => c[0] === '/api/system/attention')).toHaveLength(2)
  expect(within(region).getAllByRole('listitem')).toHaveLength(1)
  expect(within(region).queryByRole('alert')).toBeNull()
})

// a failed refresh after an EMPTY answer is a failed refresh, not a failed first load.
test('a failed refresh after a quiet answer keeps the quiet line and warns beside it, with no Retry', async () => {
  let n = 0
  stubFetch({ [URL]: () => (n++ === 0 ? res(attentionDoc(manyItems(2, 'info'))) : res(FAILURE, 500)) })
  const region = await mount()
  expect(region).toHaveAttribute('data-state', 'quiet')

  act(() => { fireEvent.focus(window) })
  await act(async () => { vi.advanceTimersByTime(1000) })
  await flush()

  expect(region).toHaveAttribute('data-state', 'quiet')
  expect(within(region).getByText('Nothing needs attention')).toBeInTheDocument()
  expect(within(region).getByRole('link', { name: '2 notes' })).toBeInTheDocument()
  expect(within(region).getByRole('status')).toHaveTextContent(
    'Could not refresh: The attention check failed (Error id: abcdef123456)')
  expect(within(region).queryByRole('alert')).toBeNull()
  expect(within(region).queryByRole('button', { name: 'Retry' })).toBeNull()
})

// the retry of a failed first load is a request in flight like any other.
test('Retry is disabled while the retry request is open, and the answer replaces the error', async () => {
  let n = 0
  let release: (() => void) | undefined
  const f = vi.fn(async (path: string) => {
    if (path !== '/api/system/attention') return res({ code: 'not_found', message: 'nope' }, 404) // the shell's own reads
    if (n++ === 0) return res(FAILURE, 500)
    await new Promise<void>((resolve) => { release = resolve })
    return res(attentionDoc(manyItems(1)))
  })
  vi.stubGlobal('fetch', f)
  const region = await mount()
  expect(within(region).getByRole('button', { name: 'Retry' })).toBeEnabled()

  fireEvent.click(within(region).getByRole('button', { name: 'Retry' }))
  await flush()
  expect(n).toBe(2)
  const retry = within(region).getByRole('button', { name: 'Retry' })
  expect(retry).toBeDisabled()
  expect(retry).toHaveAttribute('aria-busy', 'true')

  await act(async () => { release?.() })
  await flush()
  expect(within(region).getAllByRole('listitem')).toHaveLength(1)
  expect(within(region).queryByRole('button', { name: 'Retry' })).toBeNull()
})

// Test 4
test('more than six urgent items show six rows and a link to all of them', async () => {
  stubFetch({ [URL]: res(attentionDoc(manyItems(9))) })
  const region = await mount()
  expect(within(region).getAllByRole('listitem')).toHaveLength(6)
  expect(within(region).getByText('warning item 6')).toBeInTheDocument()
  expect(within(region).queryByText('warning item 7')).toBeNull()
  expect(within(region).getByRole('link', { name: 'Show all (9)' })).toHaveAttribute('href', '/attention')
})

test('the show-all count is the whole list, urgent and info together', async () => {
  stubFetch({ [URL]: res(attentionDoc([...manyItems(7), ...manyItems(2, 'info')])) })
  const region = await mount()
  expect(within(region).getAllByRole('listitem')).toHaveLength(6)
  expect(within(region).getByRole('link', { name: 'Show all (9)' })).toHaveAttribute('href', '/attention')
})

test('six urgent items fit the panel and need no show-all link', async () => {
  stubFetch({ [URL]: res(attentionDoc(manyItems(6))) })
  const region = await mount()
  expect(within(region).getAllByRole('listitem')).toHaveLength(6)
  expect(within(region).queryByRole('link', { name: /Show all/ })).toBeNull()
})

test('urgent items with notes behind them link to the notes', async () => {
  stubFetch({ [URL]: res(attentionDoc([...manyItems(2), ...manyItems(3, 'info')])) })
  const region = await mount()
  expect(within(region).getAllByRole('listitem')).toHaveLength(2)
  expect(within(region).getByRole('link', { name: '3 notes' })).toHaveAttribute('href', '/attention')
})
