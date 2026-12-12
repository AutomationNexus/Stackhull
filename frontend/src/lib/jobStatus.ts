/* What the job views share: the badge tone of each status, which statuses are still moving, and the
   filters the Jobs list keeps in its address. Plain data, so the list, the detail page and JobView agree. */
import type { Tone } from '../components/ui/Badge'

export const JOB_TONES: Record<string, Tone> = {
  succeeded: 'ok', failed: 'fail', cancelled: 'warn', interrupted: 'warn', running: 'accent',
}

/** Queued or running: the job can still change, and can still be cancelled. */
export const isActive = (status: string): boolean => status === 'queued' || status === 'running'

/** A job that ended without succeeding: the only statuses the retry route accepts (a kind may still refuse). */
export const canRetry = (status: string): boolean =>
  status === 'failed' || status === 'cancelled' || status === 'interrupted'

export const JOB_STATUSES = ['queued', 'running', 'succeeded', 'failed', 'cancelled', 'interrupted'] as const
export const JOB_ACTORS = ['operator', 'scheduler', 'system'] as const

/** The address parameters of the list, named as the API names them. */
export const JOB_FILTERS = ['status', 'kind', 'actor', 'app_id'] as const
export type JobFilter = (typeof JOB_FILTERS)[number]

const ENUMS: Partial<Record<JobFilter, readonly string[]>> = { status: JOB_STATUSES, actor: JOB_ACTORS }

/** The filters an address holds, trimmed, with an unknown status or actor dropped (the API would answer 422). */
export function jobFilters(params: URLSearchParams): URLSearchParams {
  const out = new URLSearchParams()
  for (const name of JOB_FILTERS) {
    const value = params.get(name)?.trim()
    if (value && (ENUMS[name]?.includes(value) ?? true)) out.set(name, value)
  }
  return out
}
