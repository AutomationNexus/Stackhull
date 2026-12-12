/* A job's live status and log over the `jobs` SSE stream, with the stream fallback.
   The stream ends two ways without a terminal status: the browser closed it, or the reader gave
   up on unreadable frames. Either way it is reopened up to 3 times (1 s, 2 s, 4 s), then the job
   itself is polled every 2 s until its status is terminal. Every embedded `JobView` gets this.

   A reconnect opens a NEW EventSource and the line list starts over: a native EventSource cannot set a
   `Last-Event-ID` header (the browser sends one only on its own retry, state CONNECTING), and the server
   replays the whole log from the start, so replacing gives the same lines without a header or a duplicate.
   The budget is per view: three reconnects in all, never an endless loop. */
import { useEffect, useState } from 'react'
import { ApiError, api, isAbortError, type Schemas } from './client'
import { TERMINAL, useLogStream, type LogEntry } from '../hooks/useLogStream'
import { RECONNECT_MS } from './sse'

export { TERMINAL } from '../hooks/useLogStream'
export { RECONNECT_MS }
export const POLL_MS = 2000
/** Failed polls in a row before the view stops asking. */
export const POLL_FAILURES = 3

type Job = Schemas['JobOut']

export interface JobEvents {
  status: string | null
  lines: LogEntry[]
  /** Lines the stream dropped from the front of the cap. */
  dropped: number
  progress: number | null
  done: boolean
  /** The stream is gone and the job's state could not be read either; nothing more will arrive. */
  failed: boolean
  /** Why the stream ended badly, when the reader knows more than "closed". */
  problem: string | null
  /** The job's own error text, once the fallback has read the job. */
  error: string | null
  /** The live log is lost and the job is being asked for its state. */
  polling: boolean
}

interface Recovery {
  jobId: number
  /** Manual reconnects made so far. */
  attempt: number
  /** The newest answer of `GET /api/jobs/{id}`. */
  job: Job | null
  /** The check failed for good: three polls in a row, or the session was refused. */
  gaveUp: boolean
}

const base = (s: Recovery | null, jobId: number): Recovery =>
  s?.jobId === jobId ? s : { jobId, attempt: 0, job: null, gaveUp: false }

const refused = (e: unknown): boolean => e instanceof ApiError && (e.status === 401 || e.status === 403)

const hidden = (): boolean => typeof document !== 'undefined' && document.visibilityState === 'hidden'

export function useJobEvents(jobId: number | null): JobEvents {
  const [saved, setSaved] = useState<Recovery | null>(null)
  const rec = jobId === null ? null : base(saved, jobId)
  const attempt = rec?.attempt ?? 0
  const stream = useLogStream(jobId === null ? null : `/api/jobs/${String(jobId)}/events`, { cap: 5000, kind: 'job', attempt })

  const polled = rec?.job ?? null
  const settled = polled !== null && TERMINAL.includes(polled.status)
  const gaveUp = rec?.gaveUp ?? false
  // Lost: the stream ended without a terminal status and the fallback has not answered for it yet.
  const lost = stream.failed && !stream.done && !settled && !gaveUp
  const retrying = lost && attempt < RECONNECT_MS.length
  const polling = lost && !retrying

  // Reconnect after the backoff. Before the first retry the job is read once: an EventSource cannot report a
  // 401/403, but `api()` can, and a refused session is not retried (`api()` has already taken it to the login).
  useEffect(() => {
    if (!retrying || jobId === null) return
    const ctrl = new AbortController()
    if (attempt === 0) {
      api<Job>(`/api/jobs/${String(jobId)}`, { signal: ctrl.signal }).catch((e: unknown) => {
        if (refused(e)) setSaved((s) => ({ ...base(s, jobId), gaveUp: true }))
      })
    }
    const timer = setTimeout(() => setSaved((s) => {
      const cur = base(s, jobId)
      return { ...cur, attempt: cur.attempt + 1 }
    }), RECONNECT_MS[attempt])
    return () => {
      ctrl.abort()
      clearTimeout(timer)
    }
  }, [retrying, attempt, jobId])

  // Poll the job until it ends. Stops on a terminal answer, on three failures in a row, on a refused session
  // and on unmount; a hidden tab is not asked.
  useEffect(() => {
    if (!polling || jobId === null) return
    const ctrl = new AbortController()
    let failures = 0
    let busy = false
    const poll = async () => {
      if (busy || hidden()) return
      busy = true
      try {
        const job = await api<Job>(`/api/jobs/${String(jobId)}`, { signal: ctrl.signal })
        failures = 0
        setSaved((s) => ({ ...base(s, jobId), job }))
      } catch (e) {
        if (isAbortError(e)) return
        failures += 1
        if (refused(e) || failures >= POLL_FAILURES) setSaved((s) => ({ ...base(s, jobId), gaveUp: true }))
      } finally {
        busy = false
      }
    }
    void poll()
    const timer = setInterval(() => void poll(), POLL_MS)
    return () => {
      ctrl.abort()
      clearInterval(timer)
    }
  }, [polling, jobId])

  // `jobs.progress` defaults to 0, so a poll only counts once it says more than that.
  const polledPct = polled?.progress ?? 0
  const failed = stream.failed && !stream.done && !settled && gaveUp
  return {
    status: polled?.status ?? stream.status,
    lines: stream.lines,
    dropped: stream.dropped,
    progress: polledPct > 0 ? polledPct : stream.progress,
    done: stream.done || settled,
    failed,
    problem: failed ? stream.problem : null,
    error: polled?.error ?? null,
    polling,
  }
}
