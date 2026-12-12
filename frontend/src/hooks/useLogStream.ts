/* One reader for both log streams. Frames are parsed by the shared guarded parser,
   batched into one commit per animation frame (with a 250 ms timer for a hidden tab), capped with a count of
   what was dropped, and never keyed by array index. The app log tab, the job view and the Logs page share this
   one hook; a daemon-journal frame also carries a timestamp and a journald priority.

   An app or daemon stream that drops is reopened by the hook itself, with the delays a job stream uses (1 s, 2 s,
   4 s), and shows `reconnecting` meanwhile. The delays are a real budget: a connection must stay up for
   `RECONNECT_STABLE_MS` before it counts as healthy and starts them over, so a proxy that relays the fresh tail
   and then drops every connection ends in the stopped state instead of reopening every second. Only a job
   stream's server replays (`Last-Event-ID`); a freshly constructed native EventSource cannot set that header, as
   the browser resends it only on its own automatic reconnect, so a reopen asks for a fresh tail and the lines
   start over. A stream the route refused on its first connection is not retried:
   the probe says why. */
import { useEffect, useRef, useState } from 'react'
import { RECONNECT_MS, RECONNECT_STABLE_MS, UNREADABLE, guardedParser } from '../api/sse'

export interface LogEntry {
  /** A running counter, never an array index and never reset for the life of the hook. */
  id: number
  text: string
  stream: 'stdout' | 'stderr'
  meta?: string
  /** The daemon journal's ISO-8601 UTC time for the line; app and job lines have none. */
  ts?: string
  /** The journald priority 0 (emerg) to 7 (debug); only the daemon journal sends one. */
  priority?: number
}

export const TERMINAL = ['succeeded', 'failed', 'cancelled', 'interrupted']

/** `daemon` is the manager's own journal: it ends and fails exactly as an `app` stream does. */
export type LogKind = 'app' | 'daemon' | 'job'

export interface LogStreamOptions {
  /** Newest lines kept; older ones drop and count toward `dropped`. */
  cap?: number
  /** While paused, lines are held in a capped buffer and shown on resume. */
  paused?: boolean
  kind?: LogKind
  /** App and daemon streams: ask the route why the EventSource closed (the 429 probe). */
  probe?: (url: string) => Promise<string>
  /** Job streams: a reconnect counter. A new value opens a NEW connection to the same URL and starts the
      line list over; a native EventSource cannot send `Last-Event-ID`, and the server replays from the start. */
  attempt?: number
}

export interface LogStream {
  lines: LogEntry[]
  dropped: number
  status: string | null
  progress: number | null
  done: boolean
  /** An app or daemon stream ended its own way (`end` frame). */
  ended: boolean
  /** A job stream was refused or closed without a terminal state. */
  failed: boolean
  /** What to tell the operator when the stream ended badly. */
  problem: string | null
  /** An app or daemon stream dropped and is being reopened (a fresh tail); cleared by the next frame. */
  reconnecting: boolean
}

interface Event {
  type: string
  status?: string
  line?: string
  message?: string
  stream?: string
  truncated?: boolean
  pct?: number
  meta?: string
  /** Unknown on the wire: copied to a line only when it is a string. */
  ts?: unknown
  /** Unknown on the wire: copied to a line only when it is a number. */
  priority?: unknown
}

interface Snapshot extends Omit<LogStream, 'lines' | 'reconnecting'> {
  url: string
  lines: LogEntry[]
}

const empty = (url: string): Snapshot => ({
  url, lines: [], dropped: 0, status: null, progress: null, done: false, ended: false, failed: false, problem: null,
})

const terminal = (status: string | null): boolean => status !== null && TERMINAL.includes(status)

export function useLogStream(url: string | null, opts: LogStreamOptions = {}): LogStream {
  const { cap = 2000, paused = false, kind = 'app', probe, attempt = 0 } = opts
  // An app or daemon stream reopens itself: `again` counts its reopens for the URL it is on. A job stream is
  // reopened by its caller through `attempt`, so only one of the two is ever above zero.
  const [again, setAgain] = useState<{ url: string | null; n: number }>({ url: null, n: 0 })
  const generation = attempt + (again.url === url ? again.n : 0)
  // The snapshot answers one connection: its URL, and which reconnect of it.
  const id = url === null ? '' : generation > 0 ? `${url}#${String(generation)}` : url
  const [state, setState] = useState<Snapshot>(() => empty(id))
  const [waiting, setWaiting] = useState<string | null>(null) // the URL whose dropped stream waits to reopen
  const budget = useRef<{ url: string | null; used: number }>({ url: null, used: 0 })
  const nextId = useRef(0)
  const pausedRef = useRef(paused)
  const probeRef = useRef(probe)
  const flushRef = useRef<() => void>(() => undefined)

  useEffect(() => {
    probeRef.current = probe
  }, [probe])

  useEffect(() => {
    pausedRef.current = paused
    if (!paused) flushRef.current()
  }, [paused])

  useEffect(() => {
    if (url === null) return
    let live = true
    let finished = false
    let retryTimer: ReturnType<typeof setTimeout> | null = null
    if (budget.current.url !== url) budget.current = { url, used: 0 }
    const buffer: LogEntry[] = []
    let heldDropped = 0
    let raf = 0
    let timer: ReturnType<typeof setTimeout> | null = null

    /** Apply an update to this URL's snapshot; a first event for a new URL starts from empty. */
    const apply = (update: (s: Snapshot) => Snapshot) => {
      if (!live) return
      setState((s) => update(s.url === id ? s : empty(id)))
    }

    const flush = () => {
      if (raf) { cancelAnimationFrame(raf); raf = 0 }
      if (timer !== null) { clearTimeout(timer); timer = null }
      if (!live || pausedRef.current || buffer.length === 0) return
      const batch = buffer.splice(0, buffer.length)
      const extra = heldDropped
      heldDropped = 0
      apply((s) => {
        let lines = s.lines.concat(batch)
        let dropped = s.dropped + extra
        if (lines.length > cap) {
          dropped += lines.length - cap
          lines = lines.slice(-cap)
        }
        return { ...s, lines, dropped }
      })
    }
    flushRef.current = flush

    const schedule = () => {
      if (raf || timer !== null) return
      if (typeof requestAnimationFrame === 'function') raf = requestAnimationFrame(() => { raf = 0; flush() })
      timer = setTimeout(() => { timer = null; flush() }, 250)
    }

    const es = new EventSource(url)
    // A connection counts as healthy only after it has stayed up for RECONNECT_STABLE_MS; until then a frame only
    // ends the reconnecting banner and never refills the budget, so a proxy that relays the tail and drops at once
    // cannot reopen for ever.
    const steady = setTimeout(() => { budget.current.used = 0 }, RECONNECT_STABLE_MS)
    const parse = guardedParser<Event>(() => {
      // A run of unreadable frames ends the stream; closing stops the replay of the same bad frames.
      finished = true
      es.close()
      apply((s) => ({ ...s, problem: UNREADABLE, failed: kind === 'job' ? true : s.failed }))
    })

    const healthy = () => setWaiting(null)
    es.onopen = healthy

    es.onmessage = (e: MessageEvent<string>) => {
      const ev = parse(e.data)
      if (!ev || !live) return
      healthy()
      if (ev.type === 'log') {
        buffer.push({
          id: nextId.current++,
          text: ev.line ?? '',
          stream: ev.stream === 'stderr' ? 'stderr' : 'stdout',
          meta: ev.truncated ? 'truncated' : ev.meta,
          ts: typeof ev.ts === 'string' ? ev.ts : undefined,
          priority: typeof ev.priority === 'number' ? ev.priority : undefined,
        })
        if (pausedRef.current && buffer.length > cap) {
          heldDropped += buffer.length - cap
          buffer.splice(0, buffer.length - cap)
        } else if (!pausedRef.current) schedule()
        return
      }
      if (ev.type === 'progress') {
        apply((s) => ({ ...s, progress: typeof ev.pct === 'number' ? ev.pct : s.progress }))
        return
      }
      if (ev.type === 'status') {
        const status = ev.status ?? null
        const done = terminal(status)
        apply((s) => ({ ...s, status: status ?? s.status, done: s.done || done }))
        if (done) {
          finished = true
          es.close()
        }
        return
      }
      if (kind === 'job') return
      // `end` and `error` finish an app or daemon stream; closing stops the browser reconnecting and replaying the tail.
      finished = true
      es.close()
      if (ev.type === 'end') apply((s) => ({ ...s, ended: true }))
      else if (ev.type === 'error') apply((s) => ({ ...s, problem: ev.message ?? 'The container log could not be read.' }))
    }
    es.onerror = () => {
      if (!live || finished) return
      if (kind === 'job') {
        // CONNECTING means the browser retries by itself; CLOSED without a terminal state is a failure.
        if (es.readyState === EventSource.CLOSED) apply((s) => ({ ...s, failed: true }))
        return
      }
      // CLOSED on the first connection is the route refusing the stream (its 429, say), which a retry only repeats;
      // a drop, or any failure while reopening (a proxy answering 502 as the daemon restarts), is worth a retry.
      const refused = es.readyState === EventSource.CLOSED && id === url
      es.close() // the browser's own retry would replay the tail on top of the lines already shown
      clearTimeout(steady) // this connection is over; it will not become healthy now
      if (!refused && budget.current.used < RECONNECT_MS.length) {
        const delay = RECONNECT_MS[budget.current.used]
        budget.current.used += 1
        setWaiting(url)
        retryTimer = setTimeout(() => {
          retryTimer = null
          setAgain((a) => ({ url, n: (a.url === url ? a.n : 0) + 1 }))
        }, delay)
        return
      }
      finished = true
      setWaiting(null)
      const ask = probeRef.current
      void (ask ? ask(url) : Promise.resolve('The log stream was interrupted.')).then((m) => {
        apply((s) => ({ ...s, problem: m }))
      })
    }
    return () => {
      live = false
      if (raf) cancelAnimationFrame(raf)
      if (timer !== null) clearTimeout(timer)
      if (retryTimer !== null) clearTimeout(retryTimer)
      clearTimeout(steady)
      es.close()
      if (flushRef.current === flush) flushRef.current = () => undefined
    }
  }, [url, id, cap, kind])

  const cur = state.url === id ? state : empty(id)
  return {
    lines: cur.lines,
    dropped: cur.dropped,
    status: cur.status,
    progress: cur.progress,
    done: cur.done,
    ended: cur.ended,
    failed: cur.failed,
    problem: cur.problem,
    reconnecting: waiting !== null && waiting === url,
  }
}
