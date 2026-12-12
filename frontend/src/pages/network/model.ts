/* The pure side of the network map: the retry rule, the tone and label tables and the groupings. The
   server's vocabularies (`kind`, `via`, `family`, `proto`, `status`, `phase`) are plain strings that later work
   packages extend, so every lookup has a fallback that shows the raw text, and nothing here throws on a value this
   build has not seen or on a null where the schema says there is none. */
import type { Schemas } from '../../api/client'
import type { Tone } from '../../components/ui/Badge'

export type NetworkMapDoc = Schemas['NetworkMapOut']
export type MapSegmentation = Schemas['MapSegmentation']
export type MapApp = Schemas['MapApp']
export type MapNetwork = Schemas['MapNetwork']
export type MapMembership = Schemas['MapMembership']
export type MapPort = Schemas['MapPort']
export type MapHost = Schemas['MapHost']
export type MapVpn = Schemas['MapVpn']

export const JOB_ACTIVE_REASON = 'A network migration is already queued or running.'

/** Whether to offer Retry, whether it can be pressed, and the sentence that goes with the state (the reason a
    shown button is disabled, or the quiet text that stands in for a button that is not offered). */
export interface RetryState {
  show: boolean
  enabled: boolean
  reason: string
}

const NOT_MOVED = new Set(['failed', 'rolled_back'])

/** The one rule for the Retry button. It is never the way to start a first migration or a rollback: those are the
    automatic first run and the CLI's `--rollback`. */
export function retryState(seg: Pick<MapSegmentation, 'phase' | 'job_active' | 'apps'>): RetryState {
  if (seg.job_active) return { show: true, enabled: false, reason: JOB_ACTIVE_REASON }
  const phase: string = seg.phase
  switch (phase) {
    case 'partial':
      return { show: true, enabled: true, reason: 'The migration stopped before every app moved.' }
    case 'done':
      return seg.apps.some((a) => NOT_MOVED.has(a.status))
        ? { show: true, enabled: true, reason: 'The migration finished, but some apps did not move.' }
        : { show: false, enabled: false, reason: 'Every app is on its stack network.' }
    case 'pending':
      return { show: false, enabled: false, reason: 'Not started. It starts by itself once nothing blocks it; `cs net segment` starts it by hand.' }
    case 'running':
      return { show: false, enabled: false, reason: 'The migration is running.' }
    case 'reverting':
    case 'reverted':
      return { show: false, enabled: false, reason: 'A rollback is in progress or has been done; see docs/networking.md.' }
    default:
      return { show: false, enabled: false, reason: `The migration phase is "${phase}"; there is nothing to retry from here.` }
  }
}

const PHASE_TONES: Record<string, Tone> = {
  done: 'ok', partial: 'warn', running: 'info', pending: 'info', reverting: 'warn', reverted: 'warn',
}

/** The badge tone of a migration phase; a phase this build does not know reads as info. */
export function phaseTone(phase: string): Tone {
  return PHASE_TONES[phase] ?? 'info'
}

const STATUS_TONES: Record<string, Tone> = { segmented: 'ok', failed: 'fail', rolled_back: 'warn', pending: 'info' }

export function statusTone(status: string): Tone {
  return STATUS_TONES[status] ?? 'info'
}

/** An app's status as words: `rolled_back` reads "rolled back"; an unknown one keeps its own text. */
export function statusWord(status: string): string {
  return status.replace(/_/g, ' ') || 'unknown'
}

const STATUS_ORDER = ['segmented', 'failed', 'rolled_back', 'pending']

/** "12 segmented, 1 failed, 1 rolled back, 2 pending": a count per status, known ones first, zero ones left out. */
export function statusCounts(apps: readonly { status: string }[]): string {
  if (apps.length === 0) return 'No apps recorded yet'
  const counts = new Map<string, number>()
  for (const a of apps) counts.set(a.status, (counts.get(a.status) ?? 0) + 1)
  const known = STATUS_ORDER.filter((s) => counts.has(s))
  const other = [...counts.keys()].filter((s) => !STATUS_ORDER.includes(s))
  return [...known, ...other].map((s) => `${counts.get(s)} ${statusWord(s)}`).join(', ')
}

const KINDS = new Set(['core', 'stack', 'custom', 'link', 'extra'])

/** A network's kind as a word: the five known ones as they are, anything else as the server wrote it. */
export function kindLabel(kind: string | null | undefined): string {
  if (kind && KINDS.has(kind)) return kind
  return kind ? kind : 'unknown'
}

/** How long a grant has left, in whole minutes. */
export function minutesLeft(seconds: number | null | undefined): string {
  if (seconds == null || Number.isNaN(seconds)) return 'time left not known'
  if (seconds <= 0) return 'expired'
  if (seconds < 60) return 'under 1 min left'
  return `${Math.floor(seconds / 60)} min left`
}

/** One join as words after "<network> via": the known `via` values by name, anything else raw. `when` formats a
    grant's end so this module stays free of date handling. */
export function viaLabel(m: Pick<MapMembership, 'via' | 'provider' | 'expires_at'>, when: (iso: string | null) => string = (x) => x ?? ''): string {
  switch (m.via) {
    case 'link_net': return 'link network'
    case 'extra_hosts': return 'extra_hosts'
    case 'edge': return 'edge'
    case 'tunnel': return 'VPN tunnel'
    case 'provider': return m.provider ? `link to ${m.provider}` : 'link'
    case 'grant': return m.expires_at ? `grant until ${when(m.expires_at)}` : 'grant'
    default: return m.via ? m.via : 'unknown'
  }
}

/** "IPv4" / "IPv6" for the two families the API names; anything else as it came. */
export function familyLabel(family: string | null | undefined): string {
  if (family === 'v4' || family === 'ipv4') return 'IPv4'
  if (family === 'v6' || family === 'ipv6') return 'IPv6'
  return family ? family : 'unknown family'
}

/** "3 ports, IPv4 and IPv6" or "no published ports". */
export function portSummary(ports: readonly Pick<MapPort, 'family'>[]): string {
  if (ports.length === 0) return 'no published ports'
  const families = [...new Set(ports.map((p) => familyLabel(p.family)))]
  const noun = ports.length === 1 ? 'port' : 'ports'
  return `${ports.length} ${noun}, ${families.join(' and ')}`
}

/** `host_ip:host_port/proto -> container_port (family)`, the same line the Networks & ports page prints. */
export function portLine(p: MapPort): string {
  return `${p.host_ip}:${p.host_port}/${p.proto} -> ${p.container_port} (${familyLabel(p.family)})`
}

export const OTHER_HOME = 'Other'

export interface HomeGroup {
  network: string
  apps: MapApp[]
}

/** The apps under the network they live on, in the order the server listed the networks; an app with no home, or a
    home the list does not carry, goes last under "Other". A network nobody lives on has no group. */
export function groupByHome(networks: readonly Pick<MapNetwork, 'name'>[], apps: readonly MapApp[]): HomeGroup[] {
  const known = new Set(networks.map((n) => n.name))
  const by = new Map<string, MapApp[]>()
  const other: MapApp[] = []
  for (const app of apps) {
    const home: string | null = app.home
    if (home && known.has(home)) by.set(home, [...(by.get(home) ?? []), app])
    else other.push(app)
  }
  const groups = networks.filter((n) => by.has(n.name)).map((n) => ({ network: n.name, apps: by.get(n.name) ?? [] }))
  return other.length > 0 ? [...groups, { network: OTHER_HOME, apps: other }] : groups
}

/** The in-app address of an app page; the id is data, so it is encoded. */
export function appPath(id: string): string {
  return `/apps/${encodeURIComponent(id)}`
}

/** On or off for a flag the server reports as a boolean; a missing or text value never prints "null". */
export function flagText(v: unknown): string {
  if (v === true) return 'on'
  if (v === false) return 'off'
  if (typeof v === 'string' && v) return v
  return 'not reported'
}
