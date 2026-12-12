/* What needs the operator: ONE `GET /api/system/attention` reader for the whole shell.
   `AttentionProvider` is mounted once in `AppShell`, so `/login` and `/setup` send nothing, and the dashboard
   panel, the `/attention` page and the sidebar badge share one answer and one poller. It is built on `useApi`
   (stale data survives a failed reload; the focus refresh is the debounced one), plus a 30 s timer here:
   skipped while the tab is hidden, never armed while a request is in flight, cleared on unmount.
   `useAttention` refuses to run outside the provider, so a second poller can never come back. */
/* eslint-disable react-refresh/only-export-components -- the provider and the hook that reads it are one unit */
import { createContext, useContext, useEffect, useMemo, type ReactNode } from 'react'
import type { Schemas } from '../api/client'
import { useApi } from '../api/useApi'

export const ATTENTION_INTERVAL_MS = 30_000

type Item = Schemas['AttentionItem']
type Counts = Schemas['AttentionCounts']

export interface AttentionState {
  /** Every item, in the server's order (critical, warning, info; then kind, then id). */
  items: Item[]
  counts: Counts
  generatedAt: string | null
  /** Nothing to show yet and no failure to report yet. */
  loading: boolean
  /** The newest failure's message (error id included); the previous items stay beside it. */
  error: string | undefined
  errorId: string | null
  /** A request is in flight after the first one: a refresh, or the retry of a failed first load. */
  refreshing: boolean
  reload: () => void
  /** Critical and warning items: what the dashboard shows first. */
  urgent: Item[]
  /** The sidebar count: critical plus warning. An info item never raises it. */
  badge: number
}

const NO_COUNTS: Counts = { critical: 0, warning: 0, info: 0 }

const AttentionContext = createContext<AttentionState | null>(null)

function hidden(): boolean {
  return typeof document !== 'undefined' && document.visibilityState === 'hidden'
}

export function AttentionProvider({ children }: { children: ReactNode }) {
  const { data, error, errorId, loading, fetching, reload } =
    useApi<Schemas['Attention']>('/api/system/attention', { focusRefresh: true })
  // `fetching` covers the retry after a failed first load too (no answer on screen, so `refreshing` is false there).
  const busy = loading || fetching
  const refreshing = fetching && !loading

  // The timer is armed only while idle: a request in flight clears it, and its end arms a fresh one, so ticks
  // never overlap a request and never stack up behind a slow one. A hidden tab skips the tick.
  useEffect(() => {
    if (busy) return
    const timer = setInterval(() => {
      if (!hidden()) reload()
    }, ATTENTION_INTERVAL_MS)
    return () => clearInterval(timer)
  }, [busy, reload])

  const state = useMemo<AttentionState>(() => {
    const items = data?.items ?? []
    const counts = data?.counts ?? NO_COUNTS
    return {
      items,
      counts,
      generatedAt: data?.generated_at ?? null,
      loading,
      error,
      errorId,
      refreshing,
      reload,
      urgent: items.filter((i) => i.severity === 'critical' || i.severity === 'warning'),
      badge: counts.critical + counts.warning,
    }
  }, [data, error, errorId, loading, refreshing, reload])

  return <AttentionContext.Provider value={state}>{children}</AttentionContext.Provider>
}

export function useAttention(): AttentionState {
  const state = useContext(AttentionContext)
  if (!state) throw new Error('useAttention must be used inside <AttentionProvider>')
  return state
}
