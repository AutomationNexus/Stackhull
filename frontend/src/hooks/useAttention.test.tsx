/* The one shell-wide attention reader: a single poller, derived counts, and the rules that keep it
   quiet (hidden tab, request in flight, unmounted). The pages that read it have their own suites. */
import { act, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { attentionDoc, attentionItem, manyItems, QUIET_ATTENTION } from '../test/attention'
import { res, stubFetch } from '../test/helpers'
import { ATTENTION_INTERVAL_MS, AttentionProvider, useAttention } from './useAttention'

const URL = 'GET /api/system/attention'
const PATH = '/api/system/attention'
const VISIBILITY = Object.getOwnPropertyDescriptor(document, 'visibilityState')

/** Let the fetch, json and state updates of one request settle inside act. */
async function flush() {
  await act(async () => {
    for (let i = 0; i < 8; i++) await Promise.resolve()
  })
}

const calls = (f: { mock: { calls: unknown[][] } }) => f.mock.calls.filter((c) => c[0] === PATH).length

/** Shows what the hook returns, so a test can read the state off the page. */
function Probe() {
  const a = useAttention()
  return (
    <p data-testid="probe" data-loading={a.loading} data-refreshing={a.refreshing} data-badge={a.badge}
      data-urgent={a.urgent.map((i) => i.id).join(',')} data-error={a.error ?? ''}>
      {a.items.length}
      <button type="button" onClick={a.reload}>Reload</button>
    </p>
  )
}

const mount = () => render(<AttentionProvider><Probe /></AttentionProvider>)
const probe = () => screen.getByTestId('probe')

beforeEach(() => vi.useFakeTimers())
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  if (VISIBILITY) Object.defineProperty(document, 'visibilityState', VISIBILITY)
  else Reflect.deleteProperty(document, 'visibilityState')
})

function setHidden(hidden: boolean) {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (hidden ? 'hidden' : 'visible') })
}

// Test 11
test('one request on mount, then exactly one per 30 s tick', async () => {
  const f = stubFetch({ [URL]: res(QUIET_ATTENTION) })
  mount()
  await flush()
  expect(calls(f)).toBe(1)

  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS - 1) })
  await flush()
  expect(calls(f)).toBe(1)

  await act(async () => { vi.advanceTimersByTime(1) })
  await flush()
  expect(calls(f)).toBe(2)

  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS) })
  await flush()
  expect(calls(f)).toBe(3)
})

test('the interval is 30 seconds', () => {
  expect(ATTENTION_INTERVAL_MS).toBe(30_000)
})

test('a hidden tab skips the tick and the next visible tick asks again', async () => {
  const f = stubFetch({ [URL]: res(QUIET_ATTENTION) })
  mount()
  await flush()
  setHidden(true)
  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS * 3) })
  await flush()
  expect(calls(f)).toBe(1)

  setHidden(false)
  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS) })
  await flush()
  expect(calls(f)).toBe(2)
})

test('a tick never starts a second request while one is in flight', async () => {
  let release: (() => void) | undefined
  let n = 0
  // The second request waits for the test to let it go.
  const f = vi.fn(async (path: string) => {
    n += 1
    if (n === 2) await new Promise<void>((resolve) => { release = resolve })
    return path === PATH ? res(QUIET_ATTENTION) : res({}, 404)
  })
  vi.stubGlobal('fetch', f)
  mount()
  await flush()
  expect(calls(f)).toBe(1)
  expect(probe()).toHaveAttribute('data-loading', 'false')

  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS) })
  await flush()
  expect(calls(f)).toBe(2)
  expect(probe()).toHaveAttribute('data-refreshing', 'true')

  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS * 4) }) // the slow request is still open
  expect(calls(f)).toBe(2)

  await act(async () => { release?.() })
  await flush()
  expect(probe()).toHaveAttribute('data-refreshing', 'false')
  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS) })
  await flush()
  expect(calls(f)).toBe(3) // the clock restarts from the end of the request
})

test('unmounting stops the poller', async () => {
  const f = stubFetch({ [URL]: res(QUIET_ATTENTION) })
  const view = mount()
  await flush()
  view.unmount()
  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS * 5) })
  await flush()
  expect(calls(f)).toBe(1)
  expect(vi.getTimerCount()).toBe(0)
})

test('coming back to the window gives one debounced refresh, not one per event', async () => {
  const f = stubFetch({ [URL]: res(QUIET_ATTENTION) })
  mount()
  await flush()
  act(() => {
    fireEvent.focus(window)
    fireEvent.focus(window)
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await act(async () => { vi.advanceTimersByTime(999) })
  expect(calls(f)).toBe(1)
  await act(async () => { vi.advanceTimersByTime(1) })
  await flush()
  expect(calls(f)).toBe(2)
})

test('the badge is critical plus warning, and urgent leaves the info items out', async () => {
  stubFetch({
    [URL]: res(attentionDoc([
      attentionItem({ id: 'i1', severity: 'info' }), attentionItem({ id: 'c1', severity: 'critical' }),
      attentionItem({ id: 'w1', severity: 'warning' }), attentionItem({ id: 'w2', severity: 'warning' }),
      attentionItem({ id: 'i2', severity: 'info' }),
    ])),
  })
  mount()
  await flush()
  expect(probe()).toHaveAttribute('data-badge', '3')
  expect(probe()).toHaveAttribute('data-urgent', 'c1,w1,w2')
  expect(probe()).toHaveTextContent('5')
})

test('loading, then a first-load failure with no badge, then recovery on the next tick', async () => {
  let n = 0
  stubFetch({
    [URL]: () => (n++ === 0
      ? res({ code: 'internal', message: 'Boom', detail: { error_id: 'abcdef123456' } }, 500)
      : res(attentionDoc(manyItems(2)))),
  })
  mount()
  expect(probe()).toHaveAttribute('data-loading', 'true')
  await flush()
  expect(probe()).toHaveAttribute('data-loading', 'false')
  expect(probe()).toHaveAttribute('data-error', 'Boom (Error id: abcdef123456)')
  expect(probe()).toHaveAttribute('data-badge', '0')

  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS) })
  await flush()
  expect(probe()).toHaveAttribute('data-error', '')
  expect(probe()).toHaveAttribute('data-badge', '2')
})

// with no answer on screen the retry of a failed first load is still a request in flight.
test('a retry after a failed first load is busy, so no tick starts a second request behind it', async () => {
  let release: (() => void) | undefined
  let n = 0
  const f = vi.fn(async (path: string) => {
    n += 1
    if (n === 1) return res({ code: 'internal', message: 'Boom' }, 500)
    await new Promise<void>((resolve) => { release = resolve }) // the retry waits for the test to let it go
    return path === PATH ? res(attentionDoc(manyItems(2))) : res({}, 404)
  })
  vi.stubGlobal('fetch', f)
  mount()
  await flush()
  expect(probe()).toHaveAttribute('data-error', 'Boom')
  expect(probe()).toHaveAttribute('data-refreshing', 'false')

  fireEvent.click(screen.getByRole('button', { name: 'Reload' }))
  await flush()
  expect(calls(f)).toBe(2)
  expect(probe()).toHaveAttribute('data-refreshing', 'true') // the failure is still on screen, the retry is open
  expect(probe()).toHaveAttribute('data-loading', 'false')

  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS * 4) }) // the tick is disarmed while it is open
  expect(calls(f)).toBe(2)

  await act(async () => { release?.() })
  await flush()
  expect(probe()).toHaveAttribute('data-refreshing', 'false')
  expect(probe()).toHaveAttribute('data-error', '')
  expect(probe()).toHaveAttribute('data-badge', '2')
  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS) })
  await flush()
  expect(calls(f)).toBe(3) // armed again once the request has ended
})

test('a failed refresh keeps the previous items', async () => {
  let n = 0
  stubFetch({ [URL]: () => (n++ === 0 ? res(attentionDoc(manyItems(2))) : res({ code: 'internal', message: 'Boom' }, 500)) })
  mount()
  await flush()
  await act(async () => { vi.advanceTimersByTime(ATTENTION_INTERVAL_MS) })
  await flush()
  expect(probe()).toHaveTextContent('2')
  expect(probe()).toHaveAttribute('data-badge', '2')
  expect(probe()).toHaveAttribute('data-error', 'Boom')
})

test('no request leaves a tree without the provider, and the hook refuses to run there', () => {
  const f = stubFetch({ [URL]: res(QUIET_ATTENTION) })
  const quiet = vi.spyOn(console, 'error').mockImplementation(() => undefined) // React logs the thrown render
  expect(() => render(<Probe />)).toThrow('useAttention must be used inside <AttentionProvider>')
  quiet.mockRestore()
  expect(calls(f)).toBe(0)
})
