import { useCallback, useEffect, useState } from 'react'
import { api, type Schemas } from '../api/client'

type Plan = Schemas['StackPlan']

/** A plan is live while a job runs or a failed app waits for Retry or Skip. */
export const planLive = (p: Plan | null | undefined) => !!p && (p.job_id != null || p.rows.some((r) => r.status === 'failed'))

/**
 * The stack install plan for a page: read once on mount, then re-read every `pollMs` only while it is
 * live, so an idle page makes no extra request. `show` stays true after the plan ends, until the operator
 * dismisses it, when this page has seen the plan live (or started it with `follow`): the result is worth reading.
 * A dismissal holds even if this hook's own read still says "live" for a moment (the progress view saw the end
 * first): only a read that has seen the plan idle, followed by a live one, is a new plan and shows again.
 */
export function useStackPlan(pollMs = 3000) {
  const [plan, setPlan] = useState<Plan | null>(null)
  const [seen, setSeen] = useState(false)
  // 'stale': dismissed, and no idle read since; 'idle': dismissed, and the plan has been seen idle
  const [dismissed, setDismissed] = useState<false | 'stale' | 'idle'>(false)

  // the read sits in the effect itself, as `useApi` does: a bumped `tick` re-reads, and a late answer is dropped
  const [tick, setTick] = useState(0)
  const reload = useCallback(() => setTick((t) => t + 1), [])
  useEffect(() => {
    let alive = true
    api<Plan>('/api/stacks/plan')
      .then((p) => alive && setPlan(p))
      .catch(() => undefined) // the banner is an extra: a failed read leaves the page as it was
    return () => {
      alive = false
    }
  }, [tick])

  const live = planLive(plan)
  useEffect(() => {
    if (!live) return
    const t = setInterval(reload, pollMs)
    return () => clearInterval(t)
  }, [live, pollMs, reload])

  if (dismissed === 'stale' && !live) setDismissed('idle')
  if (live && (!seen || dismissed === 'idle')) {
    setSeen(true)
    setDismissed(false)
  }

  return {
    plan,
    live,
    show: (live && dismissed !== 'stale') || (seen && !dismissed && (plan?.rows.length ?? 0) > 0),
    /** A start was accepted (or refused with 409): read the plan now, and show its end. */
    follow: () => {
      setSeen(true)
      setDismissed(false)
      reload()
    },
    reload,
    dismiss: () => {
      setDismissed('stale')
      reload()
    },
  }
}
