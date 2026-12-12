import { CSRF_COOKIE } from '../lib/naming'
import type { components } from './types'

export type Schemas = components['schemas']

/** The server's one error body: callers branch on `code`, never on `message`. */
export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly detail: Record<string, unknown> | null
  /** Seconds from `Retry-After` (429). */
  readonly retryAfter: number | null

  constructor(
    status: number,
    code: string,
    message: string,
    detail: Record<string, unknown> | null = null,
    retryAfter: number | null = null,
  ) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.detail = detail
    this.retryAfter = retryAfter
  }
}

/** `public`: login/setup (no session yet). `inline`: the caller shows 401/403 itself. */
export type Mode = 'normal' | 'public' | 'inline'

export interface Options {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  body?: unknown
  mode?: Mode
  /** Aborts the request; it rejects with a `DOMException` named `AbortError`, never an `ApiError`. */
  signal?: AbortSignal
}

/** True for the rejection `fetch` (and therefore `api()`) uses when a signal aborted the request. */
export function isAbortError(e: unknown): boolean {
  return typeof e === 'object' && e !== null && (e as { name?: unknown }).name === 'AbortError'
}

/** What the panel says when a request got no answer at all. */
export const UNREACHABLE = 'Cannot reach the server'

/** True when a request never got an answer: `fetch` rejected (daemon down, connection refused, offline) or the
    reply was not JSON. It is neither an `ApiError` (the server did answer) nor an abort (the caller cancelled). */
export function isTransportError(e: unknown): boolean {
  return !(e instanceof ApiError) && !isAbortError(e)
}

/** The daemon-side id an unexpected failure carries (`detail.error_id`); plain hex only. */
const ERROR_ID = /^[0-9a-f]{6,32}$/

export function errorIdOf(e: unknown): string | null {
  if (!(e instanceof ApiError)) return null
  const id = e.detail?.error_id
  return typeof id === 'string' && ERROR_ID.test(id) ? id : null
}

/** The message a banner shows: the API's own text, with ` (Error id: ...)` when one can be matched to a log. */
export function describeError(e: unknown): string {
  if (!(e instanceof ApiError)) return 'Request failed'
  const id = errorIdOf(e)
  return id ? `${e.message} (Error id: ${id})` : e.message
}

/**
 * The API's own message for one field of a 422: the first `detail.errors` entry whose path names it, a list item
 * counting for its list (`body.ipam_exclude.0` is a message about `ipam_exclude`). Undefined when there is none.
 */
export function fieldMessage(e: unknown, field: string): string | undefined {
  const list = e instanceof ApiError ? e.detail?.errors : undefined
  if (!Array.isArray(list)) return undefined
  const hit = list.find((x: unknown) => {
    const loc = (x as { loc?: unknown } | null)?.loc
    return Array.isArray(loc) && loc.map(String).includes(field)
  }) as { msg?: unknown } | undefined
  return typeof hit?.msg === 'string' ? hit.msg : undefined
}

export interface Handlers {
  onUnauthorized: () => void
  /** Resolves true after a successful re-auth, false when the operator cancelled. */
  requestReauth: () => Promise<boolean>
}

let handlers: Handlers = { onUnauthorized: () => {}, requestReauth: async () => false }

export function configureClient(h: Handlers): void {
  handlers = h
}

/** An in-app path only: one leading `/`, no `//`, no backslash, no whitespace. */
export function safeNext(next: string | null | undefined): string {
  if (!next || !next.startsWith('/') || next.includes('//') || /[\s\\]/.test(next)) return '/'
  return next
}

export function loginUrl(from: string): string {
  return `/login?next=${encodeURIComponent(safeNext(from))}`
}

/** Read on every call: the cookie changes with each login, so it is never cached. */
function csrfCookie(): string | null {
  const hit = document.cookie.split('; ').find((c) => c.startsWith(`${CSRF_COOKIE}=`))
  return hit ? decodeURIComponent(hit.slice(CSRF_COOKIE.length + 1)) : null
}

async function send(path: string, o: Options): Promise<Response> {
  const headers: Record<string, string> = {}
  if (o.body !== undefined) headers['Content-Type'] = 'application/json'
  if ((o.method ?? 'GET') !== 'GET' && o.mode !== 'public') {
    let token = csrfCookie()
    if (!token) {
      await fetch('/api/auth/session', { credentials: 'same-origin' }).catch(() => undefined)
      token = csrfCookie()
    }
    if (token) headers['X-CSRF-Token'] = token
  }
  return fetch(path, {
    method: o.method ?? 'GET',
    headers,
    credentials: 'same-origin',
    signal: o.signal,
    body: o.body === undefined ? undefined : JSON.stringify(o.body),
  })
}

async function toError(res: Response): Promise<ApiError> {
  const body = (await res.json().catch(() => null)) as {
    code?: string
    message?: string
    detail?: Record<string, unknown> | null
  } | null
  const wait = Number(res.headers.get('Retry-After'))
  return new ApiError(
    res.status,
    body?.code ?? 'internal',
    body?.message ?? `request failed (${res.status})`,
    body?.detail ?? null,
    Number.isFinite(wait) && wait > 0 ? wait : null,
  )
}

/** True while the session says a recent sign-in is still inside its window (`reauth_valid_until`, ISO-8601 UTC).
    A call sent before the window was refreshed can answer `reauth_required` after the operator already confirmed;
    this tells that late refusal apart from a window that really has lapsed. Any failure to read the session is
    "no window", which asks for the password, the safe side. */
async function reauthWindowOpen(): Promise<boolean> {
  try {
    const res = await fetch('/api/auth/session', { credentials: 'same-origin' })
    if (!res.ok) return false
    const body = (await res.json()) as { reauth_valid_until?: unknown }
    const until = body.reauth_valid_until
    return typeof until === 'string' && Date.parse(until) > Date.now()
  } catch {
    return false
  }
}

export async function api<T>(path: string, o: Options = {}, retried = false): Promise<T> {
  // An aborted signal rejects here (DOMException `AbortError`) and is passed on untouched: it is not an
  // API failure, so it never becomes an `ApiError` and never triggers the login redirect.
  const res = await send(path, o)
  if (res.ok) return (res.status === 204 ? undefined : await res.json()) as T
  const err = await toError(res)
  if ((o.mode ?? 'normal') === 'normal') {
    if (err.status === 401) {
      handlers.onUnauthorized()
    } else if (err.code === 'reauth_required' && !retried) {
      // The window is already open: this call was sent before the operator confirmed, so it owes a retry, not a
      // second password prompt right after the one just answered.
      if (await reauthWindowOpen()) return api<T>(path, o, true)
      if (!(await handlers.requestReauth())) {
        throw new ApiError(403, 'reauth_cancelled', 'Re-authentication was cancelled')
      }
      return api<T>(path, o, true)
    }
  }
  throw err
}

export const post = <T>(path: string, body?: unknown, mode?: Mode) =>
  api<T>(path, { method: 'POST', body, mode })
