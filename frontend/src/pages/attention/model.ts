/* The pure side of "Needs attention" (WP-333): the severity tables, the kind-to-icon lookup and the one gate a
   server-supplied address passes before it becomes a link. The kind list is open-ended (later work packages add
   kinds), so every lookup has a fallback and nothing here throws on a value this build has not seen. */
import { safeNext, type Schemas } from '../../api/client'
import type { Tone } from '../../components/ui/Badge'
import {
  Activity, AlertTriangle, Bell, Box, CircleCheck, ClipboardList, Clock, Database, Download, Globe, HardDrive, Info,
  Network, OctagonAlert, RefreshCw, Route, Search, ShieldCheck,
} from '../../components/ui/icons'
import type { NavIcon } from '../../nav'

export type AttentionItem = Schemas['AttentionItem']
export type Severity = AttentionItem['severity']
export type AttentionAction = Schemas['AttentionAction']

/** Most urgent first; the order the page and the dashboard list them in. */
export const SEVERITIES: readonly Severity[] = ['critical', 'warning', 'info']

export const SEVERITY_LABEL: Record<Severity, string> = { critical: 'Critical', warning: 'Warning', info: 'Info' }
export const SEVERITY_TONE: Record<Severity, Tone> = { critical: 'fail', warning: 'warn', info: 'info' }
/** Three different shapes (octagon, triangle, circle), so severity never rests on colour alone. */
export const SEVERITY_ICON: Record<Severity, NavIcon> = { critical: OctagonAlert, warning: AlertTriangle, info: Info }

/** An item's severity as this build can draw it: a value it does not know reads as info instead of throwing. */
export function severityOf(item: Pick<AttentionItem, 'severity'>): Severity {
  const s: unknown = item.severity
  return s === 'critical' || s === 'warning' ? s : 'info'
}

/** The only gate between a server-supplied `action` and a link: an in-app path with a name, or nothing.
    `safeNext` answers `/` for anything that is not a plain in-app path, so a `/` back for any other input is a no. */
export function safeAction(action: unknown): AttentionAction | null {
  if (typeof action !== 'object' || action === null) return null
  const { label, to } = action as Record<string, unknown>
  if (typeof label !== 'string' || label === '' || typeof to !== 'string') return null
  if (to !== '/' && safeNext(to) === '/') return null
  return { label, to }
}

const GENERIC_KIND_ICON: NavIcon = Bell

// A Map, never an object: a kind of "constructor" or "__proto__" must read as unknown, not as a prototype member.
const KIND_ICONS: ReadonlyMap<string, NavIcon> = new Map<string, NavIcon>([
  ['app.unhealthy', Activity],
  ['app.exited', Box],
  ['docker.unreachable', Box],
  ['vpn.namespace', ShieldCheck],
  ['vpn.tunnel', ShieldCheck],
  ['job.failed', ClipboardList],
  ['jobs.interrupted', ClipboardList],
  ['jobs.stalled', Clock],
  ['jobs.overdue', Clock],
  ['update.available', Download],
  ['update.interrupted', Download],
  ['selfupdate.available', RefreshCw],
  ['selfupdate.failed', RefreshCw],
  ['cert.expiring', Globe],
  ['backup.stale', Database],
  ['doctor.failing', CircleCheck],
  ['disk.low', HardDrive],
  ['net.segment', Network],
  ['exposure.rolled_back', Route],
  ['source.error', Search],
])

/** The glyph for a kind; any kind not in the table (a newer server's) gets the generic one. */
export function kindIcon(kind: string): NavIcon {
  return KIND_ICONS.get(kind) ?? GENERIC_KIND_ICON
}

export interface SeverityGroup {
  severity: Severity
  items: AttentionItem[]
}

/** The non-empty severity groups, critical first; inside a group the server's order is kept. */
export function groupBySeverity(items: readonly AttentionItem[]): SeverityGroup[] {
  return SEVERITIES
    .map((severity) => ({ severity, items: items.filter((i) => severityOf(i) === severity) }))
    .filter((g) => g.items.length > 0)
}
