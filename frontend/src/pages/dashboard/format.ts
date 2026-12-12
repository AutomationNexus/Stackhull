/* Dashboard formatting: timestamps, percentages and the per-app sums. Every string is
   timezone-independent, so a table reads the same in tests as on the operator's host. */
import type { Schemas } from '../../api/client'
import { bytes } from '../system/format'

export { bytes }

/** A UTC stamp with minute precision; an absent one reads `never`, never a locale's guess. */
export function when(iso: string | null | undefined): string {
  if (!iso) return 'never'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`
}

/** A moment as a short relative reading ("just now", "5 min ago", "3 h ago", "2 d ago"); unparsable input reads as nothing.
    Shared by the topbar's recent events and the "Needs attention" rows. */
export function ago(ts: string): string {
  const t = Date.parse(ts)
  if (Number.isNaN(t)) return ''
  const s = Math.max(0, Math.round((Date.now() - t) / 1000))
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86_400) return `${Math.floor(s / 3600)} h ago`
  return `${Math.floor(s / 86_400)} d ago`
}

/** One decimal, or an em dash when the sampler has no figure. */
export function pct(n: number | null | undefined): string {
  return n == null ? '—' : `${n.toFixed(1)}%`
}

/** The figures of one app, summed from the sampler's container rows (one row per container). */
export interface AppUse {
  cpu: number | null
  memory: number
}

/** Group `containers` by `app`, summing CPU and memory; a row with no app is not an app's figure. */
export function useByApp(containers: Schemas['ContainerStats'][] | undefined): Record<string, AppUse> {
  const out: Record<string, AppUse> = {}
  for (const c of containers ?? []) {
    if (!c.app) continue
    const cur = out[c.app] ?? { cpu: null, memory: 0 }
    if (c.cpu_percent !== null) cur.cpu = (cur.cpu ?? 0) + c.cpu_percent
    cur.memory += c.memory_used
    out[c.app] = cur
  }
  return out
}

/** A schedule's trigger as one short phrase; a null trigger only runs when asked (run-now/CLI). */
export function trigger(t: Schemas['ScheduleOut']['trigger']): string {
  if (!t) return 'manual only'
  if (t.kind === 'daily') return `daily at ${t.at}`
  const s = t.seconds
  if (s % 3600 === 0) return `every ${s / 3600} h`
  if (s % 60 === 0) return `every ${s / 60} min`
  return `every ${s} s`
}
