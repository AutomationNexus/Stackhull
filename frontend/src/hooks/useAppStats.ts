/* One poller for an app's live container figures: a 10 s `GET /api/apps/{id}/stats`, paused while
   the tab is hidden, one request in flight at a time, cleaned up on unmount, and a failure kept as state
   instead of thrown. The route answers from the sampler's cache and never waits on the Docker daemon. */
import { useEffect, useRef, useState } from 'react'
import { api, type Schemas } from '../api/client'

export const APP_STATS_INTERVAL_MS = 10_000

export interface AppStatsState {
  /** The newest successful answer for this app; it survives a later failed poll. */
  data?: Schemas['AppStats']
  /** The last failure's message, cleared by the next success. */
  error?: string
}

function hidden(): boolean {
  // jsdom and any non-browser render have no visibilityState; treat that as visible.
  return typeof document !== 'undefined' && document.visibilityState === 'hidden'
}

/** Poll `appId`'s figures while `enabled` (an app that is not installed has none to read). */
export function useAppStats(appId: string, enabled = true): AppStatsState {
  const [state, setState] = useState<{ app: string; s: AppStatsState }>({ app: appId, s: {} })
  const inFlight = useRef(false)

  useEffect(() => {
    if (!enabled) return
    let alive = true
    inFlight.current = false

    const poll = async () => {
      if (inFlight.current || hidden()) return // a hidden tab is not polled, and answers never overlap
      inFlight.current = true
      try {
        const data = await api<Schemas['AppStats']>(`/api/apps/${encodeURIComponent(appId)}/stats`)
        if (alive) setState({ app: appId, s: { data } })
      } catch (e) {
        const error = e instanceof Error ? e.message : 'request failed'
        if (alive) setState((prev) => ({ app: appId, s: { data: prev.app === appId ? prev.s.data : undefined, error } }))
      } finally {
        inFlight.current = false
      }
    }

    void poll()
    const timer = setInterval(() => void poll(), APP_STATS_INTERVAL_MS)
    // Coming back to the tab fetches at once instead of waiting out the interval.
    const onVisibility = () => {
      if (!hidden()) void poll()
    }
    document.addEventListener('visibilitychange', onVisibility)

    return () => {
      alive = false
      clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [appId, enabled])

  // Never hand one app's figures to another while the new app's first answer is on its way.
  return enabled && state.app === appId ? state.s : {}
}
