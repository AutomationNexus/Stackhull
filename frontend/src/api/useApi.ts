/* The one GET hook: `data` is the last good answer and stays on screen when a
   reload fails — the failure is `error` beside it, never a blank page. A path change still drops it (a
   different resource). Each consumer holds an `AbortController` view of the request it waits on; the
   request is aborted only when its LAST subscriber leaves. Identical in-flight GETs share one `fetch`:
   a module-level map keyed by path, with a reference count per entry, removed as soon as it settles or
   its last subscriber aborts, so it cannot leak. `reload()` drops this consumer's share and starts (or
   joins) a request; it only supersedes an in-flight request nobody else waits on.
   `opts.focusRefresh` is opt-in: after the window regains focus, or the tab becomes visible again, one
   reload after a debounce (`true` = 1000 ms). A hidden tab never schedules one. */
import { useCallback, useEffect, useState } from 'react'
import { api, describeError, errorIdOf, isAbortError } from './client'

export interface UseApiOptions {
  /** Refetch after the window regains focus / the tab becomes visible. `true` = 1000 ms debounce. */
  focusRefresh?: boolean | number
}

const FOCUS_DEBOUNCE_MS = 1000

interface Snapshot<T> {
  path: string
  data?: T
}

interface Failure {
  path: string
  error: string
  errorId: string | null
}

interface Inflight {
  controller: AbortController
  promise: Promise<unknown>
  /** How many hooks wait on this request; the last one out aborts it. Never negative. */
  refs: number
}

/** Module-level: every hook asking for the same path while one request is in flight awaits that request. */
const inflight = new Map<string, Inflight>()

function acquire<T>(path: string): Inflight {
  const found = inflight.get(path)
  if (found) {
    found.refs += 1
    return found
  }
  const controller = new AbortController()
  const promise = api<T>(path, { signal: controller.signal })
  const entry: Inflight = { controller, promise, refs: 1 }
  inflight.set(path, entry)
  // Removed as soon as it settles, before any consumer's continuation runs (this reaction is attached first).
  // Identity-checked so a newer request for the same path is never removed by an older one.
  const done = () => {
    if (inflight.get(path) === entry) inflight.delete(path)
  }
  promise.then(done, done)
  return entry
}

function release(path: string, entry: Inflight): void {
  entry.refs -= 1
  if (entry.refs > 0) return
  if (inflight.get(path) === entry) inflight.delete(path)
  entry.controller.abort()
}

function hidden(): boolean {
  return typeof document !== 'undefined' && document.visibilityState === 'hidden'
}

/** GET `path` and keep the answer; `reload()` fetches again. See the file header for the sharing rules. */
export function useApi<T>(path: string, opts: UseApiOptions = {}) {
  const [res, setRes] = useState<Snapshot<T> | null>(null)
  const [fail, setFail] = useState<Failure | null>(null)
  const [pending, setPending] = useState(false)
  const [nonce, setNonce] = useState(0)
  const focus = opts.focusRefresh

  useEffect(() => {
    let live = true
    const entry = acquire<T>(path)
    // eslint-disable-next-line react-hooks/set-state-in-effect -- a request is now in flight (`refreshing`)
    setPending(true)
    entry.promise
      .then((data) => {
        if (!live) return
        setRes({ path, data: data as T })
        setFail(null)
      })
      .catch((e: unknown) => {
        if (!live || isAbortError(e)) return
        // The previous answer is a snapshot of the same resource, so it stays beside the error.
        setFail({ path, error: describeError(e), errorId: errorIdOf(e) })
      })
      .finally(() => {
        if (live) setPending(false)
      })
    return () => {
      live = false
      release(path, entry)
    }
  }, [path, nonce])

  // Opt-in focus refresh: one reload after a debounce, never while the tab is hidden.
  useEffect(() => {
    if (!focus) return
    const wait = focus === true ? FOCUS_DEBOUNCE_MS : focus
    let timer: ReturnType<typeof setTimeout> | null = null
    const schedule = () => {
      if (hidden()) return
      if (timer !== null) clearTimeout(timer)
      timer = setTimeout(() => {
        timer = null
        setNonce((n) => n + 1)
      }, wait)
    }
    // Coming back to the tab is the same intent as focusing the window; both debounce into one reload.
    const onVisibility = () => {
      if (!hidden()) schedule()
    }
    window.addEventListener('focus', schedule)
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      window.removeEventListener('focus', schedule)
      document.removeEventListener('visibilitychange', onVisibility)
      if (timer !== null) clearTimeout(timer)
    }
  }, [focus])

  const reload = useCallback(() => setNonce((n) => n + 1), [])

  const cur = res?.path === path ? res : null
  const bad = fail?.path === path ? fail : null
  const data = cur?.data
  return {
    data,
    error: bad?.error,
    errorId: bad?.errorId ?? null,
    /** Nothing to show yet and nothing to report yet. */
    loading: data === undefined && !bad,
    /** A request is in flight while an answer is already on screen. */
    refreshing: pending && data !== undefined,
    /** A request is in flight, answer or not: the retry after a failed first load is one too (`refreshing` is not). */
    fetching: pending,
    reload,
  }
}
