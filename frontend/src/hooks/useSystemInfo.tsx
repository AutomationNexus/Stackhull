/* The shell's system figures: ONE 10 s `GET /api/system/info` poll for the whole app,
   paused while the tab is hidden, one request in flight at a time, cleaned up on unmount, and a failure
   kept as state instead of thrown — the shell renders without it. The poll only runs while the session
   is authenticated, so `/login` and `/setup` send no request. `SystemInfoProvider` owns it; `useSystemInfo`
   reads the context and refuses to run outside the provider, so a second poller can never come back. */
/* eslint-disable react-refresh/only-export-components -- the provider and the hook that reads it are one unit */
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { api, type Schemas } from '../api/client'
import { useAuth } from '../auth/context'

export const SYSTEM_INFO_INTERVAL_MS = 10_000

export interface SystemInfoState {
  /** The newest successful answer; it survives a later failed poll. */
  data?: Schemas['SystemInfo']
  /** The last failure's message, cleared by the next success. */
  error?: string
}

const SystemInfoContext = createContext<SystemInfoState | null>(null)

function hidden(): boolean {
  // jsdom and any non-browser render have no visibilityState; treat that as visible.
  return typeof document !== 'undefined' && document.visibilityState === 'hidden'
}

export function SystemInfoProvider({ children }: { children: ReactNode }) {
  const { status } = useAuth()
  const [state, setState] = useState<SystemInfoState>({})
  const inFlight = useRef(false)
  const alive = useRef(true)

  useEffect(() => {
    // Nothing to poll before sign-in, and nothing to poll as a signed-out visitor.
    if (status !== 'authed') return
    alive.current = true
    inFlight.current = false

    const poll = async () => {
      if (inFlight.current || hidden()) return // a hidden tab is not polled, and answers never overlap
      inFlight.current = true
      try {
        const data = await api<Schemas['SystemInfo']>('/api/system/info')
        if (alive.current) setState({ data })
      } catch (e) {
        // A failed poll is a state, not an exception: the shell keeps rendering.
        if (alive.current) setState((prev) => ({ data: prev.data, error: e instanceof Error ? e.message : 'request failed' }))
      } finally {
        inFlight.current = false
      }
    }

    void poll()
    const timer = setInterval(() => void poll(), SYSTEM_INFO_INTERVAL_MS)
    // Coming back to the tab fetches at once instead of waiting out the interval.
    const onVisibility = () => {
      if (!hidden()) void poll()
    }
    document.addEventListener('visibilitychange', onVisibility)

    return () => {
      alive.current = false
      clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [status])

  return <SystemInfoContext.Provider value={state}>{children}</SystemInfoContext.Provider>
}

export function useSystemInfo(): SystemInfoState {
  const state = useContext(SystemInfoContext)
  if (!state) throw new Error('useSystemInfo must be used inside <SystemInfoProvider>')
  return state
}
