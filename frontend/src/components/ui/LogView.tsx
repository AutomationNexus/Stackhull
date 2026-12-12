/* LogView: one log pane for the app Logs tab and JobView. Follow with "Jump to latest", stable
   entry ids, 200-line memoised blocks, search over the ANSI-stripped text, ANSI colour, a wrap toggle, a
   download of the loaded lines, and keyboard scrolling. No `innerHTML`: every node is built from strings.
   A line that carries a journal timestamp (the daemon log) shows it as a local `HH:MM:SS` prefix, and its
   journald priority tints the row and names the level in the prefix's title; other lines render as before. */
import { memo, useId, useLayoutEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode, UIEvent } from 'react'
import { ansiToText, parseAnsi, type AnsiSpan } from './ansi'
import { Button } from './Button'
import { downloadLog } from '../../lib/download'
import { Toggle } from './Field'
import { Toolbar } from './Toolbar'
import type { LogEntry } from '../../hooks/useLogStream'

/** The shape stays exported: callers without ids keep working. */
export type LogLine = {
  text: string; stream?: 'stdout' | 'stderr'; meta?: string; id?: number; ts?: string; priority?: number
}

const BLOCK_SIZE = 200
const MAX_QUERY = 200

function noteRowRender(id: number): void {
  (globalThis as { __logRowRender?: (id: number) => void }).__logRowRender?.(id)
}

/** journald's PRIORITY 0-7 by name; the name is the prefix's title, so colour is never the only carrier. */
const LEVELS = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']

/** The journal time in local `HH:MM:SS`; an unreadable value is `--:--:--`, never an exception. */
function clock(iso: string): string {
  const at = new Date(iso)
  if (Number.isNaN(at.getTime())) return '--:--:--'
  const p = (n: number) => String(n).padStart(2, '0')
  return `${p(at.getHours())}:${p(at.getMinutes())}:${p(at.getSeconds())}`
}

/** `log-p0`..`log-p4` (emerg to warning) tint a row; notice, info and debug carry no class. */
const rowPriority = (priority: number | undefined): number | undefined =>
  priority !== undefined && Number.isInteger(priority) && priority >= 0 && priority <= 4 ? priority : undefined

interface Range { start: number; end: number }

/** Case-insensitive substring matches in plain text; literal (no regex), non-overlapping. */
function matchRanges(text: string, query: string): Range[] {
  if (!query) return []
  const hay = text.toLowerCase()
  const needle = query.toLowerCase()
  const out: Range[] = []
  let from = 0
  for (;;) {
    const at = hay.indexOf(needle, from)
    if (at < 0) break
    out.push({ start: at, end: at + needle.length })
    from = at + needle.length
  }
  return out
}

/** Render one line's spans with `<mark>` around matches; colour classes are kept on every segment. */
function renderSpans(spans: AnsiSpan[], matches: Range[]): ReactNode[] {
  const out: ReactNode[] = []
  let offset = 0
  let matchAt = 0
  spans.forEach((span, si) => {
    const start = offset
    const end = offset + span.text.length
    offset = end
    let cursor = 0
    const cls = span.classes.join(' ') || undefined
    while (cursor < span.text.length) {
      while (matchAt < matches.length && matches[matchAt].end <= start + cursor) matchAt += 1
      const m = matches[matchAt]
      if (!m || m.start >= end) break
      const localStart = Math.max(m.start - start, cursor)
      const localEnd = Math.min(m.end - start, span.text.length)
      if (localStart > cursor) out.push(<span key={`${si}-${cursor}`} className={cls}>{span.text.slice(cursor, localStart)}</span>)
      out.push(<mark key={`${si}-${localStart}`} className={cls ? `log-hit ${cls}` : 'log-hit'}>{span.text.slice(localStart, localEnd)}</mark>)
      cursor = localEnd
    }
    if (cursor < span.text.length) out.push(<span key={`${si}-${cursor}`} className={cls}>{span.text.slice(cursor)}</span>)
  })
  return out
}

interface BlockProps { entries: LogEntry[]; query: string; currentId: number | null }

function sameBlock(prev: BlockProps, next: BlockProps): boolean {
  return prev.query === next.query
    && prev.currentId === next.currentId
    && prev.entries.length === next.entries.length
    && prev.entries[0]?.id === next.entries[0]?.id
    && prev.entries[prev.entries.length - 1]?.id === next.entries[next.entries.length - 1]?.id
}

function LogRow({ entry, query, current }: { entry: LogEntry; query: string; current: boolean }) {
  noteRowRender(entry.id)
  const spans = useMemo(() => parseAnsi(entry.text), [entry.text])
  const matches = useMemo(() => (query ? matchRanges(spans.map((s) => s.text).join(''), query) : []), [spans, query])
  const level = rowPriority(entry.priority)
  const name = entry.priority !== undefined ? LEVELS[entry.priority] : undefined
  return (
    <div className={level === undefined ? 'log-row' : `log-row log-p${String(level)}`} data-stream={entry.stream}
      data-log-id={entry.id} data-current={current || undefined} data-priority={level}>
      {entry.ts !== undefined && <time className="log-ts" dateTime={entry.ts} title={name}>{clock(entry.ts)}</time>}
      {renderSpans(spans, matches)}
      {entry.meta && <> <em>({entry.meta})</em></>}
    </div>
  )
}

/** A 200-line block; a full block never re-renders when lines are appended past it. */
const LogBlock = memo(function LogBlock({ entries, query, currentId }: BlockProps) {
  return (
    <div className="log-block">
      {entries.map((entry) => <LogRow key={entry.id} entry={entry} query={query} current={entry.id === currentId} />)}
    </div>
  )
}, sameBlock)

export type LogViewProps = {
  /** New entries (with ids) or the legacy shape without one. */
  lines: readonly (LogEntry | LogLine)[]
  label?: string
  empty?: string
  /** Lines the stream dropped from the front. */
  dropped?: number
  /** Follow new lines until the operator scrolls up (default on). */
  follow?: boolean
  /** Show the search control (default on). */
  search?: boolean
  /** Initial wrap state (default on). */
  wrap?: boolean
  /** The file name; when set, a Download button saves the loaded lines. */
  downloadName?: string
  /** Override the Download action. */
  onDownload?: () => void
}

export function LogView({
  lines, label = 'Log output', empty = 'No output yet.', dropped = 0,
  follow = true, search = true, wrap = true, downloadName, onDownload,
}: LogViewProps) {
  const searchId = useId()
  const pane = useRef<HTMLDivElement>(null)
  const [query, setQuery] = useState('')
  const [index, setIndex] = useState(0)
  const [following, setFollowing] = useState(follow)
  const [wrapped, setWrapped] = useState(wrap)
  const trimmed = query.trim().slice(0, MAX_QUERY)

  const entries = useMemo<LogEntry[]>(() => lines.map((line, i) => ({
    id: line.id ?? i,
    text: line.text,
    stream: line.stream === 'stderr' ? 'stderr' : 'stdout',
    meta: line.meta,
    ts: line.ts,
    priority: line.priority,
  })), [lines])

  // Blocks are anchored to the entry id, not the array position, so dropping old lines never reshuffles
  // the blocks that survive and those rows keep their DOM nodes.
  const blocks = useMemo(() => {
    const byBlock = new Map<number, LogEntry[]>()
    for (const entry of entries) {
      const key = Math.floor(entry.id / BLOCK_SIZE)
      const block = byBlock.get(key)
      if (block) block.push(entry)
      else byBlock.set(key, [entry])
    }
    return [...byBlock.entries()].sort((a, b) => a[0] - b[0])
  }, [entries])

  const hits = useMemo(() => {
    if (!trimmed) return []
    const out: number[] = []
    for (const entry of entries) {
      const plain = ansiToText(entry.text)
      const found = matchRanges(plain, trimmed).length
      for (let i = 0; i < found; i += 1) out.push(entry.id)
    }
    return out
  }, [entries, trimmed])

  const safeIndex = hits.length ? Math.min(index, hits.length - 1) : 0
  const currentId = hits.length ? hits[safeIndex] : null

  const scrollToBottom = () => {
    const el = pane.current
    if (el) el.scrollTop = el.scrollHeight // a direct write: no smooth motion, so reduced-motion is moot
  }

  useLayoutEffect(() => {
    if (following) scrollToBottom()
  }, [entries, following])

  // Keep the current search match on screen (never used by the follow path).
  useLayoutEffect(() => {
    if (currentId === null) return
    pane.current?.querySelector(`[data-log-id="${String(currentId)}"]`)?.scrollIntoView?.({ block: 'nearest' })
  }, [currentId])

  const onScroll = (e: UIEvent<HTMLDivElement>) => {
    const el = e.currentTarget
    setFollowing(el.scrollHeight - el.scrollTop - el.clientHeight < 8)
  }

  const changeQuery = (value: string) => {
    const next = value.slice(0, MAX_QUERY)
    setQuery(next)
    setIndex(0)
    if (next.trim()) setFollowing(false)
  }

  const step = (delta: number) => {
    if (!hits.length) return
    setIndex((i) => (Math.min(i, hits.length - 1) + delta + hits.length) % hits.length)
  }

  const download = () => {
    if (onDownload) onDownload()
    else if (downloadName) downloadLog(downloadName, entries)
  }
  const canDownload = Boolean(onDownload ?? downloadName)

  return (
    <>
      <Toolbar label={`Controls for ${label}`}>
        {search && (
          <label className="log-search" htmlFor={searchId}>Search
            <input id={searchId} type="search" value={query}
              onChange={(e) => changeQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key !== 'Enter') return
                e.preventDefault()
                step(e.shiftKey ? -1 : 1)
              }} />
          </label>
        )}
        {trimmed && (
          <span className="log-count" role="status">{`${hits.length ? safeIndex + 1 : 0} of ${hits.length}`}</span>
        )}
        {trimmed && <Button size="sm" onClick={() => step(-1)} disabled={!hits.length}>Previous</Button>}
        {trimmed && <Button size="sm" onClick={() => step(1)} disabled={!hits.length}>Next</Button>}
        <span className="spacer" />
        {!following && (
          <span role="status">
            <Button size="sm" onClick={() => { setFollowing(true); scrollToBottom() }}>Jump to latest</Button>
          </span>
        )}
        <Toggle label="Wrap lines" checked={wrapped} onChange={(e) => setWrapped(e.target.checked)} />
        {canDownload && <Button size="sm" onClick={download}>Download</Button>}
      </Toolbar>
      {canDownload && <p className="field-help">Downloads the lines loaded here, not the whole log.</p>}
      {dropped > 0 && <p className="log-dropped" role="status">{`${String(dropped)} earlier lines hidden`}</p>}
      <div
        ref={pane}
        className={`logview ${wrapped ? 'log-wrap' : 'log-nowrap'}`}
        role="log"
        aria-label={label}
        aria-live="off"
        tabIndex={0}
        onScroll={onScroll}
      >
        {entries.length === 0 ? <div className="log-empty">{empty}</div> : blocks.map(([blockId, block]) => (
          <LogBlock key={blockId} entries={block} query={trimmed} currentId={currentId} />
        ))}
      </div>
    </>
  )
}
