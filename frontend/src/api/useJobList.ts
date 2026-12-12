/* What the Jobs pages read: the filtered list, newest first, and one job. Both go through `api()` with
   an AbortSignal, keep what they already hold when a request fails (the error shows beside it), and carry the
   key they answered, so a changed filter never shows the old filter's rows. */
import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, api, describeError, isAbortError, type Schemas } from './client'
import { isActive } from '../lib/jobStatus'

export type Job = Schemas['JobOut']

export const PAGE = 50
/** The API's ceiling for `limit`. */
export const MAX_PAGE = 500
export const REFRESH_MS = 10_000

interface Snapshot {
  /** The filter set (a query string) these rows answer. */
  key: string
  rows: Job[]
  /** A full page came back, so an older one may exist. */
  more: boolean
  error: string | null
}

const hidden = (): boolean => typeof document !== 'undefined' && document.visibilityState === 'hidden'

function path(filter: string, limit: number, before?: number): string {
  const q = new URLSearchParams(filter)
  q.set('limit', String(limit))
  if (before !== undefined) q.set('before', String(before))
  return `/api/jobs?${q.toString()}`
}

const oldest = (rows: Job[]): number => Math.min(...rows.map((j) => j.id))

/** Older rows appended below the held ones; an id already held is never added twice. */
function append(held: Job[], page: Job[]): Job[] {
  const have = new Set(held.map((j) => j.id))
  return [...held, ...page.filter((j) => !have.has(j.id))]
}

/** A refreshed head replaces every held row at or above its oldest id; older held rows stay. A short answer
    is the whole result, so nothing older is held. A full page that starts above every held row means a page or
    more of jobs arrived since the last read: ids between it and the held rows would be skipped by Load more
    (`before=<smallest held id>`), so the list starts over from the fresh page and an older one is asked for. */
function mergeHead(held: Job[], fresh: Job[], limit: number, more: boolean): { rows: Job[]; more: boolean } {
  if (fresh.length < limit) return { rows: fresh, more: false }
  const floor = fresh[fresh.length - 1].id
  if (held.every((j) => j.id < floor)) return { rows: fresh, more: true }
  return { rows: [...fresh, ...held.filter((j) => j.id < floor)], more }
}

/** The list for one filter set. First page `PAGE`; `loadMore` asks for `before=<smallest held id>`; while a held
    row is queued or running the head is refreshed every 10 s (not while the tab is hidden). */
export function useJobList(filter: string) {
  const [snap, setSnap] = useState<Snapshot | null>(null)
  const [paging, setPaging] = useState(false)
  const pageCtl = useRef<AbortController | null>(null)
  const rowsRef = useRef<Job[]>([])
  const cur = snap?.key === filter ? snap : null

  useEffect(() => {
    const ctrl = new AbortController()
    pageCtl.current = ctrl
    api<{ jobs: Job[] }>(path(filter, PAGE), { signal: ctrl.signal })
      .then((d) => {
        if (!ctrl.signal.aborted) setSnap({ key: filter, rows: d.jobs, more: d.jobs.length >= PAGE, error: null })
      })
      .catch((e: unknown) => {
        if (!isAbortError(e) && !ctrl.signal.aborted) setSnap({ key: filter, rows: [], more: false, error: describeError(e) })
      })
    return () => ctrl.abort()
  }, [filter])

  useEffect(() => {
    rowsRef.current = cur?.rows ?? []
  })

  const active = cur?.rows.some((j) => isActive(j.status)) ?? false
  useEffect(() => {
    if (!active) return
    const ctrl = new AbortController()
    let flying = false
    const tick = () => {
      if (flying || hidden()) return
      flying = true
      // The head is every held row, so none of them goes stale (at most the API's page ceiling).
      const limit = Math.min(MAX_PAGE, Math.max(PAGE, rowsRef.current.length))
      api<{ jobs: Job[] }>(path(filter, limit), { signal: ctrl.signal })
        .then((d) => setSnap((s) => (s?.key === filter ? { ...s, ...mergeHead(s.rows, d.jobs, limit, s.more), error: null } : s)))
        .catch((e: unknown) => {
          if (!isAbortError(e)) setSnap((s) => (s?.key === filter ? { ...s, error: describeError(e) } : s))
        })
        .finally(() => { flying = false })
    }
    const timer = setInterval(tick, REFRESH_MS)
    return () => {
      ctrl.abort()
      clearInterval(timer)
    }
  }, [active, filter])

  // One page at a time: a second click before the answer would ask for the same cursor twice.
  const loadMore = () => {
    const ctrl = pageCtl.current
    if (!cur || !cur.more || paging || !ctrl) return
    setPaging(true)
    const before = oldest(cur.rows)
    api<{ jobs: Job[] }>(path(filter, PAGE, before), { signal: ctrl.signal })
      // A refresh may have replaced the list while this page was on its way; its rows would then sit below a gap.
      .then((d) => setSnap((s) => (s?.key === filter && oldest(s.rows) === before
        ? { ...s, rows: append(s.rows, d.jobs), more: d.jobs.length >= PAGE, error: null }
        : s)))
      .catch((e: unknown) => {
        if (!isAbortError(e)) setSnap((s) => (s?.key === filter ? { ...s, error: describeError(e) } : s))
      })
      .finally(() => setPaging(false))
  }

  return {
    rows: cur?.rows ?? [],
    loaded: cur !== null,
    more: cur?.more ?? false,
    error: cur?.error ?? null,
    paging,
    loadMore,
  }
}

interface JobState {
  id: number
  job?: Job
  error?: string
  notFound: boolean
}

/** One job, kept on screen when a reload fails. A queued or running job is re-read every 10 s (not while the
    tab is hidden), so the head follows it. `notFound` is the API's 404. */
export function useJob(id: number) {
  const [state, setState] = useState<JobState | null>(null)
  const [nonce, setNonce] = useState(0)
  const cur = state?.id === id ? state : null

  useEffect(() => {
    const ctrl = new AbortController()
    api<Job>(`/api/jobs/${String(id)}`, { signal: ctrl.signal })
      .then((job) => {
        if (!ctrl.signal.aborted) setState({ id, job, notFound: false })
      })
      .catch((e: unknown) => {
        if (isAbortError(e) || ctrl.signal.aborted) return
        setState((s) => ({
          id, job: s?.id === id ? s.job : undefined, error: describeError(e), notFound: e instanceof ApiError && e.status === 404,
        }))
      })
    return () => ctrl.abort()
  }, [id, nonce])

  const active = cur?.job !== undefined && isActive(cur.job.status)
  useEffect(() => {
    if (!active) return
    const timer = setInterval(() => {
      if (!hidden()) setNonce((n) => n + 1)
    }, REFRESH_MS)
    return () => clearInterval(timer)
  }, [active])

  const reload = useCallback(() => setNonce((n) => n + 1), [])
  return { job: cur?.job, error: cur?.error, notFound: cur?.notFound ?? false, loading: cur === null, reload }
}
