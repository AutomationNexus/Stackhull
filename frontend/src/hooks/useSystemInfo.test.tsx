/* `hooks/useSystemInfo` co-located. The contract: ONE poller per provider, shared by every
   consumer; it starts one fetch, ticks once per interval, pauses while signed out or hidden, keeps a failure as
   state, and stops on unmount. The wider shell-level test (Topbar + Dashboard share one request per tick) stays
   in `components/shell/useSystemInfo.test.tsx`; this file keeps the module's own contract next to the module. */
import { act, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { AuthContext, type AuthStatus } from '../auth/context'
import { auth } from '../test/render'
import { res, stubFetch } from '../test/helpers'
import { SYSTEM_INFO_INTERVAL_MS, SystemInfoProvider, useSystemInfo } from './useSystemInfo'

const INFO = 'GET /api/system/info'
const info = (version: string) => ({
  apps_installed: 2, jobs_interrupted: 0, jobs_oldest_queued_s: null, jobs_queued: 0, jobs_running: 1,
  listeners: { loopback: '127.0.0.1:8800', bridge: null, bridge_up: false },
  network: { exists: true, name: 'cs' }, state_dir: '/srv/cs', version,
})

function Probe({ tag }: { tag: string }) {
  const s = useSystemInfo()
  return <p data-testid={tag}>{`${s.data?.version ?? 'none'}|${s.error ?? ''}`}</p>
}

function Mounted({ status = 'authed', children }: { status?: AuthStatus; children: React.ReactNode }) {
  return <AuthContext.Provider value={auth({ status })}><SystemInfoProvider>{children}</SystemInfoProvider></AuthContext.Provider>
}

const calls = (f: ReturnType<typeof stubFetch>) => f.mock.calls.filter((c) => c[0] === '/api/system/info').length
const flush = () => act(async () => { for (let i = 0; i < 12; i++) await Promise.resolve() })
const tick = async (n = 1) => {
  await act(async () => { vi.advanceTimersByTime(SYSTEM_INFO_INTERVAL_MS * n) })
  await flush()
}
const visibility = (state: 'visible' | 'hidden') =>
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state })
const VISIBILITY = Object.getOwnPropertyDescriptor(document, 'visibilityState')

beforeEach(() => vi.useFakeTimers())
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  if (VISIBILITY) Object.defineProperty(document, 'visibilityState', VISIBILITY)
})

test('two consumers under one provider share one poller', async () => {
  const f = stubFetch({ [INFO]: res(info('1.8.1')) })
  render(<Mounted><Probe tag="a" /><Probe tag="b" /></Mounted>)
  await flush()
  expect(screen.getByTestId('a')).toHaveTextContent('1.8.1|')
  expect(screen.getByTestId('b')).toHaveTextContent('1.8.1|')
  expect(calls(f)).toBe(1)
  await tick()
  expect(calls(f)).toBe(2) // two pollers would make this 4
  expect(screen.getByTestId('a')).toHaveTextContent('1.8.1|')
})

test('unmounting the provider stops the poller', async () => {
  const f = stubFetch({ [INFO]: res(info('1.8.1')) })
  const view = render(<Mounted><Probe tag="a" /></Mounted>)
  await flush()
  expect(calls(f)).toBe(1)
  view.unmount()
  await tick(3)
  expect(calls(f)).toBe(1)
})

test('a signed-out visitor sends no request', async () => {
  const f = stubFetch({ [INFO]: res(info('1.8.1')) })
  render(<Mounted status="anon"><Probe tag="a" /></Mounted>)
  await flush()
  await tick(3)
  expect(calls(f)).toBe(0)
  expect(screen.getByTestId('a')).toHaveTextContent('none|')
})

test('a hidden tab is not polled, and coming back fetches at once', async () => {
  const f = stubFetch({ [INFO]: res(info('1.8.1')) })
  visibility('hidden')
  render(<Mounted><Probe tag="a" /></Mounted>)
  await flush()
  await tick(2)
  expect(calls(f)).toBe(0)
  visibility('visible')
  await act(async () => { document.dispatchEvent(new Event('visibilitychange')) })
  await flush()
  expect(calls(f)).toBe(1)
  expect(screen.getByTestId('a')).toHaveTextContent('1.8.1|')
})

test('a failed poll is state, not a throw, and the last answer survives it', async () => {
  let n = 0
  stubFetch({ [INFO]: () => (++n === 1 ? res(info('1.8.1')) : res({ code: 'internal', message: 'sampler down' }, 500)) })
  render(<Mounted><Probe tag="a" /></Mounted>)
  await flush()
  expect(screen.getByTestId('a')).toHaveTextContent('1.8.1|')
  await tick()
  expect(screen.getByTestId('a')).toHaveTextContent('1.8.1|sampler down')
})

test('the hook refuses to run outside the provider', () => {
  const error = vi.spyOn(console, 'error').mockImplementation(() => undefined)
  expect(() => render(<Probe tag="a" />)).toThrow(/useSystemInfo must be used inside/)
  error.mockRestore()
})
