/* the data layer's promises. Stale data survives a failed reload, a path change
   drops it, a superseded request is aborted (and its late answer ignored), identical in-flight GETs share
   one `fetch`, and the opt-in focus refresh is debounced. Every stub answer is local; nothing is stored. */
import { act, render, renderHook, waitFor } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../test/helpers'
import { useApi } from './useApi'

const VISIBILITY = Object.getOwnPropertyDescriptor(document, 'visibilityState')

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  if (VISIBILITY) Object.defineProperty(document, 'visibilityState', VISIBILITY)
})

type Reply = ReturnType<typeof res>

function deferred() {
  let settle!: (r: Reply) => void
  const promise = new Promise<Reply>((resolve) => {
    settle = resolve
  })
  return { promise, settle }
}

/** Flush the fetch → json → setState chain inside act (no timers involved). */
async function flush() {
  await act(async () => {
    await Promise.resolve()
    await Promise.resolve()
    await Promise.resolve()
  })
}

// `refreshing` needs an answer on screen; `fetching` is any request in flight, so the retry of a
// failed first load (no data yet) is visible to its caller.
test('fetching covers the retry after a failed first load, where refreshing stays false', async () => {
  const retry = deferred()
  let n = 0
  vi.stubGlobal('fetch', vi.fn(async () => (++n === 1 ? res({ code: 'internal', message: 'boom' }, 500) : retry.promise)))
  const { result } = renderHook(() => useApi<{ v: number }>('/api/w333-retry'))
  await waitFor(() => expect(result.current.error).toBe('boom'))
  expect(result.current.fetching).toBe(false)

  act(() => result.current.reload())
  await waitFor(() => expect(result.current.fetching).toBe(true))
  expect(result.current.refreshing).toBe(false) // no answer on screen
  expect(result.current.loading).toBe(false) // the failure is still being reported

  await act(async () => { retry.settle(res({ v: 2 })) })
  await waitFor(() => expect(result.current.data).toEqual({ v: 2 }))
  expect(result.current.fetching).toBe(false)
})

test('a failed reload keeps the last good data beside the error', async () => {
  let n = 0
  stubFetch({
    'GET /api/w328-stale': () => (++n === 1 ? res({ v: 1 }) : res({ code: 'internal', message: 'boom' }, 500)),
  })
  const { result } = renderHook(() => useApi<{ v: number }>('/api/w328-stale'))
  await waitFor(() => expect(result.current.data).toEqual({ v: 1 }))
  expect(result.current.loading).toBe(false)

  act(() => result.current.reload())
  await waitFor(() => expect(result.current.error).toBe('boom'))
  expect(result.current.data).toEqual({ v: 1 }) // the same resource: the old answer stays usable
  expect(result.current.refreshing).toBe(false)
})

test('a path change drops the old data (a different resource) and loads again', async () => {
  const slow = deferred()
  const f = vi.fn(async (path: string) => (path === '/api/w328-a' ? res({ v: 'a' }) : slow.promise))
  vi.stubGlobal('fetch', f)
  const { result, rerender } = renderHook(({ path }) => useApi<{ v: string }>(path), {
    initialProps: { path: '/api/w328-a' },
  })
  await waitFor(() => expect(result.current.data).toEqual({ v: 'a' }))

  rerender({ path: '/api/w328-b' })
  expect(result.current.data).toBeUndefined()
  expect(result.current.loading).toBe(true)

  await act(async () => slow.settle(res({ v: 'b' })))
  await flush()
  expect(result.current.data).toEqual({ v: 'b' })
})

test('a superseded request is aborted and its late answer is never stored', async () => {
  const first = deferred()
  const signals: (AbortSignal | null | undefined)[] = []
  vi.stubGlobal('fetch', vi.fn(async (path: string, init: RequestInit = {}) => {
    signals.push(init.signal)
    return path === '/api/w328-first' ? first.promise : res({ v: 'second' })
  }))
  const { result, rerender } = renderHook(({ path }) => useApi<{ v: string }>(path), {
    initialProps: { path: '/api/w328-first' },
  })
  expect(signals[0]?.aborted).toBe(false)

  rerender({ path: '/api/w328-second' })
  expect(signals[0]?.aborted).toBe(true)
  await waitFor(() => expect(result.current.data).toEqual({ v: 'second' }))

  // the aborted request answers late: it must not overwrite the new resource
  await act(async () => first.settle(res({ v: 'stale' })))
  await flush()
  expect(result.current.data).toEqual({ v: 'second' })
  expect(result.current.error).toBeUndefined()
})

test('unmounting aborts the request it was waiting on', async () => {
  const never = deferred()
  const signals: (AbortSignal | null | undefined)[] = []
  vi.stubGlobal('fetch', vi.fn(async (_path: string, init: RequestInit = {}) => {
    signals.push(init.signal)
    return never.promise
  }))
  const { unmount } = renderHook(() => useApi('/api/w328-unmount'))
  expect(signals[0]?.aborted).toBe(false)
  unmount()
  expect(signals[0]?.aborted).toBe(true)
})

test('two consumers of one path share one in-flight fetch; the last one out aborts it', async () => {
  const never = deferred()
  const signals: (AbortSignal | null | undefined)[] = []
  const f = vi.fn(async (_path: string, init: RequestInit = {}) => {
    signals.push(init.signal)
    return never.promise
  })
  vi.stubGlobal('fetch', f)
  const One = () => {
    useApi('/api/w328-shared')
    return null
  }
  const Two = () => {
    useApi('/api/w328-shared')
    return null
  }
  const one = render(<One />)
  const two = render(<Two />)
  expect(f).toHaveBeenCalledTimes(1)

  one.unmount() // one subscriber left: the shared request keeps running
  expect(signals[0]?.aborted).toBe(false)
  two.unmount() // the last one out aborts it
  expect(signals[0]?.aborted).toBe(true)
})

test('focusRefresh debounces window focus and tab visibility into one reload; it is off by default', async () => {
  vi.useFakeTimers()
  const f = stubFetch({ 'GET /api/w328-focus': res({ ok: 1 }) })
  renderHook(() => useApi('/api/w328-focus', { focusRefresh: 100 }))
  await flush()
  expect(f).toHaveBeenCalledTimes(1)

  act(() => {
    window.dispatchEvent(new Event('focus'))
    window.dispatchEvent(new Event('focus'))
  })
  act(() => {
    vi.advanceTimersByTime(99)
  })
  expect(f).toHaveBeenCalledTimes(1) // still inside the debounce window

  act(() => {
    vi.advanceTimersByTime(1)
  })
  await flush()
  expect(f).toHaveBeenCalledTimes(2)
})

test('focus refresh is off by default', async () => {
  vi.useFakeTimers()
  const f = stubFetch({ 'GET /api/w328-nofocus': res({ ok: 1 }) })
  renderHook(() => useApi('/api/w328-nofocus'))
  await flush()
  act(() => {
    window.dispatchEvent(new Event('focus'))
    vi.advanceTimersByTime(10_000)
  })
  await flush()
  expect(f).toHaveBeenCalledTimes(1)
})

test('a hidden tab never schedules a focus refresh', async () => {
  vi.useFakeTimers()
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' })
  const f = stubFetch({ 'GET /api/w328-hidden': res({ ok: 1 }) })
  renderHook(() => useApi('/api/w328-hidden', { focusRefresh: true }))
  await flush()
  act(() => {
    window.dispatchEvent(new Event('focus'))
    vi.advanceTimersByTime(5000)
  })
  await flush()
  expect(f).toHaveBeenCalledTimes(1)
})
