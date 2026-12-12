/* One poller for the dashboard's host figures: `GET /api/system/stats` every 10 s, paused while
   the tab is hidden, one request in flight at a time, and a capped in-memory history for the sparklines.
   This is the dashboard's *only* interval — every other panel loads once and refreshes on focus. The
   shell's `useSystemInfo` keeps its own interval and is reused, not duplicated, by the page. */
import { useEffect, useRef, useState } from 'react'
import { api, type Schemas } from '../api/client'

export const HOST_STATS_INTERVAL_MS = 10_000
/** 30 samples at 10 s: five minutes of history, held in memory only, never stored. */
export const HISTORY_POINTS = 30

export interface HostHistory {
  cpu: number[]
  memory: number[]
  /** Per disk root, keyed by `DiskOut.name`. */
  disks: Record<string, number[]>
}

export interface HostStatsState {
  /** The newest successful answer; it survives a later failed poll. */
  data?: Schemas['SystemStats']
  /** The last failure's message, cleared by the next success. */
  error?: string
  history: HostHistory
}

const EMPTY: HostHistory = { cpu: [], memory: [], disks: {} }

function hidden(): boolean {
  // jsdom and any non-browser render have no visibilityState; treat that as visible.
  return typeof document !== 'undefined' && document.visibilityState === 'hidden'
}

/** Append one sample, keeping the newest `HISTORY_POINTS`; a null figure leaves the series alone. */
function push(series: number[], value: number | null | undefined): number[] {
  if (value == null) return series
  return [...series, value].slice(-HISTORY_POINTS)
}

/** The history after one successful sample (exported so its cap and grouping are unit-tested). */
export function grow(history: HostHistory, stats: Schemas['SystemStats']): HostHistory {
  const h = stats.host
  const disks: Record<string, number[]> = { ...history.disks }
  for (const d of h.disks) disks[d.name] = push(disks[d.name] ?? [], d.percent)
  return {
    cpu: push(history.cpu, h.cpu_percent),
    memory: push(history.memory, h.memory?.percent),
    disks,
  }
}

export function useHostStats(): HostStatsState {
  const [state, setState] = useState<HostStatsState>({ history: EMPTY })
  const inFlight = useRef(false)
  const alive = useRef(true)

  useEffect(() => {
    alive.current = true
    inFlight.current = false

    const poll = async () => {
      if (inFlight.current || hidden()) return // a hidden tab is not polled, and answers never overlap
      inFlight.current = true
      try {
        const data = await api<Schemas['SystemStats']>('/api/system/stats')
        if (alive.current) setState((prev) => ({ data, history: grow(prev.history, data) }))
      } catch (e) {
        // A failed poll is a state, not an exception: the page keeps its last good figures.
        if (alive.current) {
          setState((prev) => ({ ...prev, error: e instanceof Error ? e.message : 'request failed' }))
        }
      } finally {
        inFlight.current = false
      }
    }

    void poll()
    const timer = setInterval(() => void poll(), HOST_STATS_INTERVAL_MS)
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
  }, [])

  return state
}
