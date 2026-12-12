/* Download the loaded log lines. The daemon's CSP has no `navigate-to` restriction, so a
   blob: URL on an `<a download>` is a navigation/download and is allowed. A `fetch(blob:)` would be a
   `connect-src` (`default-src 'self'`) request and is never made; a data: URL is avoided (length limits). */
import { ansiToText } from '../components/ui/ansi'
import type { LogEntry } from '../hooks/useLogStream'

/** `yyyymmddThhmmssZ`, UTC. */
export function utcStamp(date = new Date()): string {
  const p = (n: number) => String(n).padStart(2, '0')
  return `${String(date.getUTCFullYear())}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}`
    + `T${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`
}

/** The loaded lines, ANSI stripped, one per line with a `\n` ending, UTF-8. No comment line is added. */
export function logFileText(lines: readonly Pick<LogEntry, 'text'>[]): string {
  if (lines.length === 0) return ''
  return `${lines.map((line) => ansiToText(line.text)).join('\n')}\n`
}

/** Save `text` as `name` through a blob: URL and a click on an `<a download>`; the URL is revoked after. */
export function downloadText(name: string, text: string): void {
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = name
  anchor.rel = 'noopener'
  document.body.append(anchor)
  anchor.click()
  anchor.remove()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}

export function downloadLog(name: string, lines: readonly Pick<LogEntry, 'text'>[]): void {
  downloadText(name, logFileText(lines))
}
