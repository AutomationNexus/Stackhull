/* Fixtures for the "Needs attention" tests: one item with every field present, and the
   `GET /api/system/attention` document built from a list of items so the counts always agree with them. */
import type { Schemas } from '../api/client'

export type AttentionItem = Schemas['AttentionItem']
export type AttentionDoc = Schemas['Attention']

export function attentionItem(over: Partial<AttentionItem> = {}): AttentionItem {
  return {
    id: 'job.failed:app.install:sonarr',
    kind: 'job.failed',
    severity: 'warning',
    title: 'app.install failed',
    detail: '1 failed in the last 24 hours',
    app_id: null,
    since: null,
    action: null,
    ...over,
  }
}

export function attentionDoc(items: AttentionItem[], generatedAt = '2026-01-01T12:00:00Z'): AttentionDoc {
  const count = (s: AttentionItem['severity']) => items.filter((i) => i.severity === s).length
  return {
    generated_at: generatedAt,
    items,
    counts: { critical: count('critical'), warning: count('warning'), info: count('info') },
  }
}

/** The answer of a host with nothing to report. */
export const QUIET_ATTENTION: AttentionDoc = attentionDoc([])

/** `n` items of one severity with distinct ids and titles. */
export function manyItems(n: number, severity: AttentionItem['severity'] = 'warning'): AttentionItem[] {
  return Array.from({ length: n }, (_, i) =>
    attentionItem({ id: `${severity}-${i + 1}`, kind: 'job.failed', severity, title: `${severity} item ${i + 1}`, detail: `detail ${i + 1}` }))
}
