import { Fragment, type ReactNode } from 'react'
import { safeHref } from '../../lib/safeHref'

/* Release notes are rendered as React elements from a small Markdown subset (paragraphs, `#` headings, `-`/`*`
   bullets, **bold**, *em* or _em_, `code`, `[text](url)`) — never as HTML (no raw-HTML injection API; the repo
   hygiene test bans it): raw HTML in a note stays literal text. A terminal escape or other control character is
   dropped, and only an http(s) URL becomes a link (`safeHref`); any other markdown link stays as its source text.
   The same renderer shows StackHull's own notes (Self-update) and an app's notes read from its GitHub releases.
   */

export type Note = { version: string; text: string }

// C0 controls but tab and newline, DEL and C1.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\x00-\x08\x0b-\x1f\x7f-\x9f]/g
const WARNING = /^\s*(?:[-*>]\s*)*(?:\*\*)?(warning|caution|breaking|important|migration)\b/i
// a breaking change or a required migration reads red; a plain warning stays amber.
const ALERT = /^\s*(?:[-*>]\s*)*(?:\*\*)?(breaking|migration)\b/i

/** Strip control characters (ESC among them) from API text. */
const plain = (s: string) => s.replace(CONTROL, '')

// code | [text](url) | **bold** | *em* | _em_ | bare https URL
const INLINE = /`([^`]+)`|\[([^\]]+)\]\(([^)\s]+)\)|\*\*(.+?)\*\*|\*([^*\s](?:[^*]*[^*\s])?)\*|(?<![\w])_([^_\s](?:[^_]*[^_\s])?)_(?![\w])|(https:\/\/[^\s<>"')\]]+)/g

function anchor(key: number, href: string, text: ReactNode): ReactNode {
  return <a key={key} href={href} target="_blank" rel="noopener noreferrer">{text}</a>
}

/** Inline markdown to elements; `inLink` keeps a link's own text from nesting another anchor. */
function linked(line: string, inLink = false): ReactNode {
  const out: ReactNode[] = []
  let at = 0
  for (const m of line.matchAll(INLINE)) {
    if (m.index > at) out.push(<Fragment key={`t${at}`}>{line.slice(at, m.index)}</Fragment>)
    at = m.index + m[0].length
    const key = m.index
    if (m[1] !== undefined) out.push(<code key={key}>{m[1]}</code>)
    else if (m[2] !== undefined) {
      const href = safeHref(m[3])
      out.push(href && !inLink ? anchor(key, href, linked(m[2], true)) : <Fragment key={key}>{m[0]}</Fragment>)
    } else if (m[4] !== undefined) out.push(<strong key={key}>{linked(m[4], inLink)}</strong>)
    else if (m[5] !== undefined || m[6] !== undefined) out.push(<em key={key}>{linked((m[5] ?? m[6])!, inLink)}</em>)
    else {
      const href = safeHref(m[7])
      out.push(href?.startsWith('https:') && !inLink ? anchor(key, href, m[7]) : <Fragment key={key}>{m[7]}</Fragment>)
    }
  }
  if (at < line.length) out.push(<Fragment key={`t${at}`}>{line.slice(at)}</Fragment>)
  return out
}

const BULLET = /^\s*[-*+]\s+(.*)$/
const HEADING = /^\s*#{1,6}\s+(.*?)\s*#*\s*$/

type Block = { kind: 'p' | 'warn' | 'alert' | 'heading'; text: string } | { kind: 'list'; items: string[] }

function blocks(lines: string[]): Block[] {
  const out: Block[] = []
  for (const line of lines) {
    const bullet = BULLET.exec(line)
    if (ALERT.test(line)) out.push({ kind: 'alert', text: line })
    else if (WARNING.test(line)) out.push({ kind: 'warn', text: line })
    else if (bullet) {
      const last = out[out.length - 1]
      if (last?.kind === 'list') last.items.push(bullet[1])
      else out.push({ kind: 'list', items: [bullet[1]] })
    } else if (HEADING.test(line)) out.push({ kind: 'heading', text: HEADING.exec(line)![1] })
    else out.push({ kind: 'p', text: line })
  }
  return out
}

/** One version's notes: every line is text; a line that starts a warning is highlighted. */
export function NoteText({ note }: { note: Note }) {
  const lines = plain(note.text).split('\n')
  return (
    <section className="su-note" aria-label={`Release notes ${note.version}`}>
      <h4>{note.version}</h4>
      <div className="su-note-text">
        {blocks(lines).map((b, i) => b.kind === 'list'
          ? <ul key={i}>{b.items.map((it, j) => <li key={j}>{linked(it)}</li>)}</ul>
          : b.kind === 'alert'
            ? <p key={i} className="su-note-alert" role="note"><strong>{linked(b.text)}</strong></p>
            : b.kind === 'warn'
              ? <p key={i} className="su-note-warn" role="note"><strong>{linked(b.text)}</strong></p>
              : b.kind === 'heading'
                ? <p key={i} className="su-note-heading"><strong>{linked(b.text)}</strong></p>
                : <p key={i}>{linked(b.text)}</p>)}
      </div>
    </section>
  )
}
