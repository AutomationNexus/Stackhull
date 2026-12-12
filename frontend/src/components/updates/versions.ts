import type { Schemas } from '../../api/client'
import type { Tone } from '../ui/Badge'

type Row = Schemas['UpdateOut']
type Notice = NonNullable<Row['notice']>

export const MAJOR_NOTE = 'This includes a major update — read the release notes'
export const UNVERIFIED_NOTE = 'The running version could not be identified; this may be older than what runs now'
/** the untested tier (above the container's validated ceiling) needs its own acknowledgement. */
export const UNTESTED_NOTE = 'This version is newer than StackHull has tested — confirm it only after reading the release notes'
export const UNTESTED_BADGE = 'not yet validated'
/** Every known-break display points at the way out of it. */
export const BLOCKED_HINT = 'Update StackHull; a release that handles this raises the tested version.'

/** The bump badge text (a floating tag moving onto a pinned release reads as joining a version track). */
export function bumpLabel(bump: string | null): string | null {
  if (!bump) return null
  return bump === 'track' || bump === 'track_manual' ? 'join version track' : `${bump} update`
}

/* The bump ladder: patch is quiet, minor is informational, major is a warning. Red is kept for a
   warning a move actually carries (breaking change, required migration), never for a bump class alone. */
export const bumpTone = (bump: string | null): Tone | undefined =>
  bump === 'major' ? 'warn' : bump === 'minor' ? 'info' : undefined

/** The red banner's label for a version move's warning. */
export const RISK_LABEL: Record<'breaking' | 'migration', string> = {
  breaking: 'Breaking change:',
  migration: 'Migration required:',
}

const TAGS_INFO: Record<string, string> = {
  unidentified: 'versions are not identified for this image, so it updates by digest only',
  truncated: 'the registry tag list was long; only part of it was checked',
}
const TAGS_ERROR: Record<string, string> = {
  rate_limited: 'rate limited',
  series_mismatch: 'version series mismatch',
}

/** `tags_error` as a muted line; `unidentified` and `truncated` are informational, nothing here is a failure. */
export function tagsErrorText(err: string | null): string | null {
  if (!err) return null
  return TAGS_INFO[err] ?? `couldn't check versions: ${TAGS_ERROR[err] ?? err.replace(/_/g, ' ')}`
}

export const REFUSED: Record<string, string> = {
  downgrade_refused: 'Update refused: it would move this app to an older version.',
  blocked: `Update refused: this version is blocked. ${BLOCKED_HINT}`,
  major_requires_allow: 'Update refused: it includes a major update, which needs an explicit confirmation.',
  unidentified: 'Update refused: the version of this image could not be identified.',
  unverified_version: 'Update refused: the running version could not be identified, so it needs an explicit confirmation.',
  untested_requires_allow: 'Update refused: this version is newer than StackHull has tested, so it needs an explicit confirmation.',
}

/** The per-app note for a refused manual apply or a scheduled run that left a version move alone. */
export function noticeText(n: Notice): string {
  return (n.error_class && REFUSED[n.error_class]) || n.message
}

/** True when the row has anything for the summary to say (an offer, a block, a skip, a hold, a quarantine, a notice
    or an offer above the validated ceiling). */
export const hasSummary = (r: Row) =>
  !!(r.available_tag || r.available_digest || r.blocked_reason || r.skipped_tag || r.held_tag ||
    r.quarantined_until || r.notice || r.untested_tag || r.above_ceiling)

export const isMajor = (r: Row) => r.bump === 'major' || r.notice?.error_class === 'major_requires_allow'

/** A move from an unidentified running version (no floor: it may be a downgrade), or one the job refused as such. */
export const isUnverified = (r: Row) => r.bump === 'track_manual' || r.notice?.error_class === 'unverified_version'

/** the row carries an offer above the container's tested ceiling (or was refused as one). */
export const isUntested = (r: Row) => !!(r.untested_tag || r.notice?.error_class === 'untested_requires_allow')

/** The check result as words (`up_to_date` is a state name, not something to show an operator). */
export function resultLabel(result: string | null): string {
  if (!result) return 'no result'
  if (result === 'up_to_date') return 'up to date'
  if (result === 'available') return 'update available'
  if (result.startsWith('error')) return 'check failed'
  return result.replace(/_/g, ' ')
}

/** The row's result badge text, or `null` when it would contradict a version offer ("up to date" next to "v1 → v2"). */
export function resultBadge(r: Row): string | null {
  return r.last_result === 'up_to_date' && r.available_tag ? null : resultLabel(r.last_result)
}

/** An update is pending for the container: a newer digest that was not rolled back (the server's own definition,
    `updates/apply.py`), or a version offer that is not the held one. */
export const hasPending = (r: Row) =>
  (r.available_digest != null && r.available_digest !== r.held_digest) ||
  (!!r.available_tag && r.available_tag !== r.held_tag)

/** Profiles whose offers reach the Attention inbox and the dashboard's "available" figure (the server's ANNOUNCING). */
export const ANNOUNCING_PROFILES: ReadonlySet<string> = new Set(['safe', 'notify'])

/** An app's offer counts toward the "available" figure only when its profile announces and the move is still pending. */
export const countsAsAvailable = (r: Row) => ANNOUNCING_PROFILES.has(r.profile) && hasPending(r)

const offered = (r: Row) => !!(r.available_digest || r.available_tag)

/** Apply is per app: a container whose only version offer is the untested tag moves only with `allow_untested`.
    A digest-only move does not defeat that: with the flag the tag move replaces it, so the confirmation is still due. */
export const appNeedsUntested = (rows: Row[]) => rows.some((r) => !!r.untested_tag && !r.available_tag)

/** Apply is per app: a major (or a refused major) on any container with an offer needs the confirm. */
export const appNeedsMajor = (rows: Row[]) => {
  const untested = appNeedsUntested(rows)
  return rows.some((r) => (offered(r) && isMajor(r)) || (untested && !!r.untested_tag && r.untested_bump === 'major'))
}

/** Apply is per app: an unverified move on any container with an offer needs the confirm too (sent as `allow_major`).
    An untested target reached from an unidentified running tag (`track_manual`: no digest matched the pin) takes the
    backend's `_track_target` path, which also demands `allow_major`; the refusal notice is the same signal. */
export const appUnverified = (rows: Row[]) => {
  const untested = appNeedsUntested(rows)
  return rows.some((r) => (offered(r) && isUnverified(r)) ||
    (untested && !!r.untested_tag &&
      (r.untested_bump === 'track_manual' || r.notice?.error_class === 'unverified_version')))
}

/** The app's only tag offer is an untested version, so its Apply button says what it will actually do. A digest-only
    move does not change that: `allow_untested` makes the untested tag the move. */
export const appOnlyUntested = (rows: Row[]) =>
  rows.some((r) => !!r.untested_tag) && !rows.some((r) => !!r.available_tag)

/** The containers an `allow_untested` acknowledgement moves (the dialog names them: the flag is per app). */
export const untestedContainers = (rows: Row[]) => rows.filter((r) => !!r.untested_tag).map((r) => r.container)

export type ConfirmFlag = 'major' | 'unverified' | 'untested'
/** The set of acknowledgements an apply needs; empty when it needs none. */
export type ConfirmKind = readonly ConfirmFlag[]

/** What the apply confirm says, or `null` when the apply needs none; several flags show each warning. */
export function confirmKind(rows: Row[]): ConfirmKind | null {
  const kinds: ConfirmFlag[] = []
  if (appNeedsMajor(rows)) kinds.push('major')
  if (appUnverified(rows)) kinds.push('unverified')
  if (appNeedsUntested(rows)) kinds.push('untested')
  return kinds.length ? kinds : null
}

/** The apply body the confirm's flags imply (the API reuses `allow_major` for an unverified move too). */
export function applyBody(app: string, kind: ConfirmKind | null) {
  const allowMajor = !!kind?.some((k) => k === 'major' || k === 'unverified')
  const allowUntested = !!kind?.includes('untested')
  return {
    app,
    ...(allowMajor ? { allow_major: true as const } : {}),
    ...(allowUntested ? { allow_untested: true as const } : {}),
  }
}
