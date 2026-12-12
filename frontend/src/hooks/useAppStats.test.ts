/* Tests for `hooks/useAppStats`. Deterministic time: the 10 s interval is driven by fake timers
   and every answer is a stub. The WP's acceptance command names this `.ts` file, so it holds no JSX
   (`createElement` builds the probe). */
import { createElement } from 'react'
import { act, render } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { APP_STATS_INTERVAL_MS, useAppStats } from './useAppStats'
import { res, stubFetch } from '../test/helpers'

const stats = (cpu: number) => ({
  age_seconds: 2,
  containers: [{
    name: 'cs-plex', app: 'plex', cpu_percent: cpu, memory_used: 1024, memory_limit: 4096, memory_percent: 25,
    net_rx_bytes: 0, net_tx_bytes: 0, block_read_bytes: 0, block_write_bytes: 0,
  }],
})

function Probe({ id = 'plex', enabled = true }: { id?: string; enabled?: boolean }) {
  const s = useAppStats(id, enabled)
  return createElement('p', null, `${s.data?.containers[0]?.cpu_percent ?? 'none'}|${s.error ?? ''}`)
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

const tick = (ms = APP_STATS_INTERVAL_MS) => act(async () => { vi.advanceTimersByTime(ms) })

beforeEach(() => vi.useFakeTimers())
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  visibility('visible')
})

describe('useAppStats', () => {
  test('one stats request on mount and then exactly one per interval, for this app only', async () => {
    let n = 0
    const f = stubFetch({ 'GET /api/apps/plex/stats': () => res(stats(++n)) })
    const { container } = render(createElement(Probe))
    await flush()
    expect(f).toHaveBeenCalledTimes(1)
    expect(container.textContent).toBe('1|')

    await tick()
    await flush()
    expect(f).toHaveBeenCalledTimes(2)
    expect(container.textContent).toBe('2|')

    await tick(APP_STATS_INTERVAL_MS - 1)
    await flush()
    expect(f).toHaveBeenCalledTimes(2) // not before the interval is up
    expect(f.mock.calls.every((c) => c[0] === '/api/apps/plex/stats')).toBe(true)
  })

  test('no request while the tab is hidden; coming back fetches at once', async () => {
    visibility('hidden')
    const f = stubFetch({ 'GET /api/apps/plex/stats': res(stats(1)) })
    render(createElement(Probe))
    await flush()
    await tick(5 * APP_STATS_INTERVAL_MS)
    await flush()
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
    await tick(3 * APP_STATS_INTERVAL_MS)
    await flush()
    expect(f).toHaveBeenCalledTimes(1)

    await act(async () => {
      release()
    })
    await flush()
    await tick()
    await flush()
    expect(f).toHaveBeenCalledTimes(2)
  })

  test('disabled polls nothing, and unmounting stops the interval', async () => {
    const f = stubFetch({ 'GET /api/apps/plex/stats': res(stats(1)) })
    const off = render(createElement(Probe, { enabled: false }))
    await flush()
    await tick(3 * APP_STATS_INTERVAL_MS)
    expect(f).not.toHaveBeenCalled()
    off.unmount()

    const { unmount } = render(createElement(Probe))
    await flush()
    expect(f).toHaveBeenCalledTimes(1)
    unmount()
    await tick(3 * APP_STATS_INTERVAL_MS)
    await flush()
    expect(f).toHaveBeenCalledTimes(1)
  })

  test('a failed poll keeps the last good answer beside the server message', async () => {
    let n = 0
    stubFetch({
      'GET /api/apps/plex/stats': () => (++n === 1 ? res(stats(1)) : res({ code: 'internal', message: 'boom' }, 500)),
    })
    const { container } = render(createElement(Probe))
    await flush()
    expect(container.textContent).toBe('1|')
    await tick()
    await flush()
    expect(container.textContent).toBe('1|boom')
  })

  test("switching apps never shows the previous app's figures", async () => {
    stubFetch({ 'GET /api/apps/plex/stats': res(stats(7)), 'GET /api/apps/sonarr/stats': res(stats(3)) })
    const { container, rerender } = render(createElement(Probe, { id: 'plex' }))
    await flush()
    expect(container.textContent).toBe('7|')
    rerender(createElement(Probe, { id: 'sonarr' }))
    expect(container.textContent).toBe('none|')
    await flush()
    expect(container.textContent).toBe('3|')
  })
})
