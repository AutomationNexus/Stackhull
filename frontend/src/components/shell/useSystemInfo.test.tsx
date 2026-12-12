/* Tests for `hooks/useSystemInfo`, now one provider for the shell. They live in the shell
   suite because the shell is the hook's first consumer and the WP's acceptance command covers
   `src/components/shell`. Deterministic time: the 10 s interval is driven by fake timers, and every fetch
   answer is a stub. The Topbar and the Dashboard are rendered together to prove the poll is not doubled. */
import { act, render } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { AuthContext, type AuthStatus } from '../../auth/context'
import { AttentionProvider } from '../../hooks/useAttention'
import { SYSTEM_INFO_INTERVAL_MS, SystemInfoProvider, useSystemInfo } from '../../hooks/useSystemInfo'
import { Dashboard } from '../../pages/Dashboard'
import { auth } from '../../test/render'
import { res, stubFetch } from '../../test/helpers'
import { Topbar } from './Topbar'
import type { ThemeControl } from './useTheme'

const info = (version: string) => ({
  apps_installed: 1, jobs_interrupted: 0, jobs_running: 0,
  listeners: {}, network: {}, state_dir: '/var/lib/cs', version,
})

const theme: ThemeControl = { theme: 'dark', setTheme: vi.fn(), toggle: vi.fn() }

function Mounted({ status = 'authed', children }: { status?: AuthStatus; children: ReactNode }) {
  return (
    <AuthContext.Provider value={auth({ status })}>
      <SystemInfoProvider>{children}</SystemInfoProvider>
    </AuthContext.Provider>
  )
}

function Probe() {
  const s = useSystemInfo()
  return <p>{`${s.data?.version ?? 'none'}|${s.error ?? ''}`}</p>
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

const VISIBILITY = Object.getOwnPropertyDescriptor(document, 'visibilityState')

beforeEach(() => vi.useFakeTimers())
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.clearAllMocks()
  if (VISIBILITY) Object.defineProperty(document, 'visibilityState', VISIBILITY)
})

describe('useSystemInfo', () => {
  test('polls once on mount and then every ten seconds', async () => {
    let n = 0
    const f = stubFetch({ 'GET /api/system/info': () => res(info(`1.0.${++n}`)) })
    const { container } = render(<Mounted><Probe /></Mounted>)
    await flush()
    expect(f).toHaveBeenCalledTimes(1)
    expect(container.textContent).toBe('1.0.1|')

    await act(async () => {
      vi.advanceTimersByTime(SYSTEM_INFO_INTERVAL_MS)
    })
    await flush()
    expect(f).toHaveBeenCalledTimes(2)
    expect(container.textContent).toBe('1.0.2|')
  })

  test('stays quiet while the tab is hidden and refetches when it comes back', async () => {
    visibility('hidden')
    const f = stubFetch({ 'GET /api/system/info': res(info('1.0.0')) })
    render(<Mounted><Probe /></Mounted>)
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
      return res(info('2.0.0'))
    })
    vi.stubGlobal('fetch', f)
    render(<Mounted><Probe /></Mounted>)
    await flush()
    expect(f).toHaveBeenCalledTimes(1)

    // the first answer is still in flight: three intervals must not pile on more calls
    await act(async () => {
      vi.advanceTimersByTime(3 * SYSTEM_INFO_INTERVAL_MS)
    })
    await flush()
    expect(f).toHaveBeenCalledTimes(1)

    await act(async () => {
      release()
    })
    await flush()
    await act(async () => {
      vi.advanceTimersByTime(SYSTEM_INFO_INTERVAL_MS)
    })
    await flush()
    expect(f).toHaveBeenCalledTimes(2)
  })

  test('stops polling on unmount', async () => {
    const f = stubFetch({ 'GET /api/system/info': res(info('1.0.0')) })
    const { unmount } = render(<Mounted><Probe /></Mounted>)
    await flush()
    expect(f).toHaveBeenCalledTimes(1)

    unmount()
    await act(async () => {
      vi.advanceTimersByTime(3 * SYSTEM_INFO_INTERVAL_MS)
    })
    await flush()
    expect(f).toHaveBeenCalledTimes(1)
  })

  test('a failed poll is an error beside the last good answer, never a crash', async () => {
    let n = 0
    stubFetch({
      'GET /api/system/info': () => (++n === 1 ? res(info('1.0.0')) : res({ code: 'internal', message: 'boom' }, 500)),
    })
    const { container } = render(<Mounted><Probe /></Mounted>)
    await flush()
    expect(container.textContent).toBe('1.0.0|')

    await act(async () => {
      vi.advanceTimersByTime(SYSTEM_INFO_INTERVAL_MS)
    })
    await flush()
    expect(container.textContent).toBe('1.0.0|boom')
  })

  test('the Topbar and the Dashboard share one poll: one request per ten seconds', async () => {
    const f = stubFetch({
      'GET /api/system/info': res(info('1.0.0')),
      'GET /api/apps?installed=true': res({ apps: [] }),
      'GET /api/updates': res([]),
      'GET /api/certs': res([]),
      'GET /api/system/schedules': res([]),
      'GET /api/backups': res([]),
      'GET /api/activity?limit=10': res({ items: [] }),
      'GET /api/system/stats': res({
        age_seconds: 1,
        containers: [],
        host: {
          available: true, cpu_count: 4, cpu_percent: 1,
          disks: [], load: { one: 0, five: 0, fifteen: 0 },
          memory: { available: 1, percent: 1, total: 2, used: 1 }, uptime_seconds: 1,
        },
      }),
      'GET /api/system/forwards': res({ forwards: [] }),
      'GET /api/auth/session': res({ reauth_valid_until: null, totp_enabled: true, username: 'admin' }),
      'GET /api/backups/encryption': res({ encrypt: false, key_id: null, recovery_key_saved: false }),
    })
    const calls = () => f.mock.calls.filter((c) => c[0] === '/api/system/info').length
    render(
      <Mounted>
        <AttentionProvider>
          <MemoryRouter>
            <Topbar username="admin" onLogout={vi.fn()} theme={theme} onOpenPalette={vi.fn()} />
            <Dashboard />
          </MemoryRouter>
        </AttentionProvider>
      </Mounted>,
    )
    await flush()
    expect(calls()).toBe(1)

    await act(async () => {
      vi.advanceTimersByTime(SYSTEM_INFO_INTERVAL_MS)
    })
    await flush()
    expect(calls()).toBe(2) // one poller: a second would make this 4
  })

  test('no request is sent while the session is anonymous', async () => {
    const f = stubFetch({ 'GET /api/system/info': res(info('1.0.0')) })
    render(<Mounted status="anon"><Probe /></Mounted>)
    await flush()
    await act(async () => {
      vi.advanceTimersByTime(3 * SYSTEM_INFO_INTERVAL_MS)
    })
    await flush()
    expect(f).not.toHaveBeenCalled()
  })

  test('the hook refuses to run outside the provider, so no private poller can appear', () => {
    // React logs the thrown error; keep the output clean for the rest of the suite.
    const quiet = vi.spyOn(console, 'error').mockImplementation(() => {})
    expect(() => render(<Probe />)).toThrow('useSystemInfo must be used inside <SystemInfoProvider>')
    quiet.mockRestore()
  })
})
