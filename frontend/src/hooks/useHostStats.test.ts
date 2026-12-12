/* Tests for `hooks/useHostStats`. Deterministic time: the 10 s interval is driven by fake
   timers and every answer is a stub. `src/hooks/useHostStats.test.ts` is named by the WP's acceptance
   command, so this file holds no JSX (`createElement` builds the probe). */
import { createElement } from 'react'
import { act, render } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { HISTORY_POINTS, HOST_STATS_INTERVAL_MS, grow, useHostStats, type HostHistory } from './useHostStats'
import { res, stubFetch } from '../test/helpers'

const stats = (cpu: number) => ({
  age_seconds: 2,
  containers: [],
  host: {
    available: true,
    cpu_count: 4,
    cpu_percent: cpu,
    disks: [{ name: '/srv', path: '/srv', total: 100, used: 40, free: 60, percent: 40 }],
    load: { one: 0.1, five: 0.2, fifteen: 0.3 },
    memory: { available: 1, percent: 33, total: 100, used: 33 },
    uptime_seconds: 3600,
  },
})

function Probe() {
  const s = useHostStats()
  return createElement('p', null, `${s.data?.host.cpu_percent ?? 'none'}|${s.error ?? ''}|${s.history.cpu.length}`)
}

/** Flush the promise chain a poll goes through (fetch, json, setState) inside act. */
async function flush() {
  await act(async () => {
    await Promise.resolve()
    await Promise.resolve()
    await Promise.resolve()
  })
}

function visibility(state: 'visible' | 'hidden') {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state })
}

beforeEach(() => vi.useFakeTimers())
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  visibility('visible')
})

describe('useHostStats', () => {
  test('polls once on mount and then every ten seconds, keeping one history point per answer', async () => {
    let n = 0
    const f = stubFetch({ 'GET /api/system/stats': () => res(stats(++n)) })
    const { container } = render(createElement(Probe))
    await flush()
    expect(f).toHaveBeenCalledTimes(1)
    expect(container.textContent).toBe('1||1')

    await act(async () => {
      vi.advanceTimersByTime(HOST_STATS_INTERVAL_MS)
    })
    await flush()
    expect(f).toHaveBeenCalledTimes(2)
    expect(container.textContent).toBe('2||2')
  })

  test('stays quiet while the tab is hidden and refetches when it comes back', async () => {
    visibility('hidden')
    const f = stubFetch({ 'GET /api/system/stats': res(stats(1)) })
    render(createElement(Probe))
    await flush()
    expect(f).not.toHaveBeenCalled()

    await act(async () => {
      vi.advanceTimersByTime(30_000)
    })
    expect(f).not.toHaveBeenCalled()

    visibility('visible')
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'))
    })
    await flush()
    expect(f).toHaveBeenCalledTimes(1)
  })

  test('never runs two requests at once', async () => {
    let release = () => {}
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    const f = vi.fn(async () => {
      await gate
      return res(stats(2))
    })
    vi.stubGlobal('fetch', f)
    render(createElement(Probe))
    await flush()
    expect(f).toHaveBeenCalledTimes(1)

    // the first answer is still in flight: three intervals must not pile on more calls
    await act(async () => {
      vi.advanceTimersByTime(3 * HOST_STATS_INTERVAL_MS)
    })
    await flush()
    expect(f).toHaveBeenCalledTimes(1)

    await act(async () => {
      release()
    })
    await flush()
    await act(async () => {
      vi.advanceTimersByTime(HOST_STATS_INTERVAL_MS)
    })
    await flush()
    expect(f).toHaveBeenCalledTimes(2)
  })

  test('stops polling on unmount', async () => {
    const f = stubFetch({ 'GET /api/system/stats': res(stats(1)) })
    const { unmount } = render(createElement(Probe))
    await flush()
    expect(f).toHaveBeenCalledTimes(1)

    unmount()
    await act(async () => {
      vi.advanceTimersByTime(3 * HOST_STATS_INTERVAL_MS)
    })
    await flush()
    expect(f).toHaveBeenCalledTimes(1)
  })

  test('a failed poll is an error beside the last good answer, and the history keeps its points', async () => {
    let n = 0
    stubFetch({
      'GET /api/system/stats': () => (++n === 1 ? res(stats(1)) : res({ code: 'internal', message: 'boom' }, 500)),
    })
    const { container } = render(createElement(Probe))
    await flush()
    expect(container.textContent).toBe('1||1')

    await act(async () => {
      vi.advanceTimersByTime(HOST_STATS_INTERVAL_MS)
    })
    await flush()
    expect(container.textContent).toBe('1|boom|1')
  })
})

// the history cap moved here from the dashboard helpers test, so it sits with the hook that owns it.
describe('grow', () => {
  test('keeps the newest HISTORY_POINTS samples for the host and each disk', () => {
    const sample = (cpu: number) => ({
      age_seconds: 1,
      containers: [],
      host: {
        available: true, cpu_count: 1, cpu_percent: cpu,
        disks: [{ name: '/srv', path: '/srv', total: 100, used: cpu, free: 100 - cpu, percent: cpu }],
        load: null, memory: { available: 1, percent: cpu, total: 100, used: cpu }, uptime_seconds: 1,
      },
    })
    let history: HostHistory = { cpu: [], memory: [], disks: {} }
    for (let i = 1; i <= HISTORY_POINTS + 5; i += 1) history = grow(history, sample(i) as Parameters<typeof grow>[1])
    expect(history.cpu).toHaveLength(HISTORY_POINTS)
    expect(history.cpu[HISTORY_POINTS - 1]).toBe(HISTORY_POINTS + 5)
    expect(history.memory).toHaveLength(HISTORY_POINTS)
    expect(history.disks['/srv']).toHaveLength(HISTORY_POINTS)
  })
})
