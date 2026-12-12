/* What the app tab's Logs and the /logs page share: the line cap, the Tail and Since choices, the
   query a stream adds to its base address, and the one explanation for a refused stream. */
import { ApiError, api } from '../api/client'

/** The most lines kept in the page; older ones are dropped so a long follow cannot grow the DOM. */
export const MAX_LINES = 2000

/** The API clamps the tail at 5000. */
export const TAILS = [100, 200, 500, 1000, 5000].map((t) => ({ value: String(t), label: String(t) }))

/** `''` is Off (no `since`); the others are seconds back from now. The API caps the window at 30 days. */
export const SINCE = [
  { value: '', label: 'Off' },
  { value: '900', label: '15 min' },
  { value: '3600', label: '1 h' },
  { value: '21600', label: '6 h' },
  { value: '86400', label: '24 h' },
]

/**
 * What follows a stream's base address: `&tail=&follow=true`, then `&since=` and `&grep=` only when set. The
 * filter is user text, so it is always percent-encoded, and an empty one is left out.
 */
export function streamQuery({ tail, since = '', grep = '' }: { tail: number; since?: string; grep?: string }): string {
  return `&tail=${String(tail)}&follow=true${since ? `&since=${encodeURIComponent(since)}` : ''}${grep ? `&grep=${encodeURIComponent(grep)}` : ''}`
}

/**
 * An EventSource cannot read a 429, so after a failed stream one request for an empty tail asks the same
 * route what it says; it ends at once and is never retried. `url` is the base address only: the probe never
 * carries the viewer's tail, window or filter.
 */
export async function whyClosed(url: string): Promise<string> {
  try {
    await api(`${url}&tail=0&follow=false`, { mode: 'inline' })
  } catch (e) {
    if (e instanceof ApiError && e.code === 'rate_limited') {
      return `Too many log streams open (limit ${String(e.detail?.limit ?? '?')}). Close one and reload this tab.`
    }
    if (e instanceof ApiError) return e.message
  }
  return 'The log stream was interrupted.'
}
