/* The install plan as a progress view: each app with its dot and status word in
   install order, the live log of the current job, and Retry / Skip on a failure. The setup wizard follows
   `/api/system/setup/install` through it and the stack install follows `/api/stacks/plan`; the routes differ
   only in their URL, so the URLs are props. The manager runs the plan on the server: this view starts it (only
   when `start` is given), watches the current job and moves it on, and a reload or a second browser re-attaches
   to the same plan. */
import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, api, describeError, post, type Schemas } from '../api/client'
import { JobView } from './JobView'
import { StatusDot, type Tone } from './ui/Badge'
import { Button } from './ui/Button'

type Row = Schemas['PlanRow']
/** `SetupInstallPlan` and `StackPlan` both fit: the rows and the job the page follows. */
type Plan = { rows: Row[]; job_id?: number | null }

const TONE: Record<Row['status'], Tone> = { pending: 'info', running: 'accent', succeeded: 'ok', failed: 'fail', skipped: 'warn' }

/** The plan as a progress list: each app with its dot and status word, in install order. */
function PlanList({ rows, nameOf }: { rows: Row[]; nameOf: (id: string) => string }) {
  return (
    <ol className="setup-plan" aria-label="Install plan">
      {rows.map((r) => (
        <li key={r.app} data-status={r.status}>
          <StatusDot tone={TONE[r.status]} />
          <span className="row-name">{nameOf(r.app)}</span>
          <span className="muted">{r.status}</span>
          {r.error && <span className="muted row-detail">{r.error}</span>}
        </li>
      ))}
    </ol>
  )
}

interface Props {
  /** GET: the plan, `{ rows, job_id }`. */
  planUrl: string
  /** Retry and Skip POST to `${actionUrl}/retry` and `${actionUrl}/skip`. */
  actionUrl: string
  /** The wizard's start: an empty plan is started with these apps (POST `url`), and a refused start can be tried again.
      `acknowledge` are the apps whose warning the operator saw; the server refuses a risky one without. */
  start?: { url: string; apps: string[]; acknowledge?: string[] }
  /** App names by id; a row shows its id when the name is not known (an app a ticked one needs). */
  names?: Record<string, string>
  /** The end-of-plan button; without it the finished plan has no button. */
  onDone?: () => void
  doneLabel?: string
  /** The finished plan's text when there were no rows at all. */
  empty?: string
  /** Called when the job of one app ends, so the page behind can reload what the install changed. */
  onJobEnd?: () => void
}

export function PlanProgress({ planUrl, actionUrl, start, names, onDone, doneLabel = 'Done', empty = 'Setup is complete.', onJobEnd }: Props) {
  const [plan, setPlan] = useState<Plan | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [starting, setStarting] = useState(false)
  const alive = useRef(true)
  const started = useRef(false)
  const apps = start?.apps
  const acknowledge = start?.acknowledge
  const startUrl = start?.url
  const nameOf = useCallback((id: string) => names?.[id] ?? id, [names])

  const read = useCallback(async () => {
    const p = await api<Plan>(planUrl)
    if (alive.current) setPlan(p)
    return p
  }, [planUrl])

  // a 409 means another tab or browser already started the plan: follow it instead of reporting a conflict
  const fail = useCallback(async (e: unknown) => {
    if (!alive.current) return
    if (e instanceof ApiError && e.status === 409) {
      await read().catch(() => undefined)
      return
    }
    setError(describeError(e))
  }, [read])

  const begin = useCallback(async () => {
    if (!startUrl) return
    try {
      await post<Schemas['SetupInstallJob']>(startUrl, acknowledge?.length ? { apps, acknowledge } : { apps })
      await read()
    } catch (e) {
      await fail(e)
    }
  }, [startUrl, apps, acknowledge, read, fail])

  useEffect(() => {
    alive.current = true
    const run = async () => {
      try {
        const p = await read()
        if (p.rows.length > 0 || !apps?.length || started.current) return
      } catch (e) {
        await fail(e)
        return
      }
      started.current = true
      await begin()
    }
    void run()
    return () => {
      alive.current = false
    }
  }, [read, fail, begin, apps])

  // a refused start (e.g. a preflight 422) can be tried again once the operator has fixed the host
  const tryAgain = async () => {
    setError(null)
    setStarting(true)
    await begin()
    if (alive.current) setStarting(false)
  }

  const refresh = async () => {
    try {
      const p = await api<Plan>(planUrl)
      if (alive.current) setPlan(p)
    } catch (e) {
      if (alive.current) setError(describeError(e))
    }
  }

  const act = async (action: 'retry' | 'skip') => {
    setError(null)
    try {
      await post<Schemas['SetupInstallJob']>(`${actionUrl}/${action}`)
      await refresh()
    } catch (e) {
      setError(describeError(e))
    }
  }

  if (plan === null) return <p className="loading">Loading...</p>
  const rows = plan.rows
  const running = rows.find((r) => r.status === 'running')
  const failed = rows.find((r) => r.status === 'failed')
  const skipped = rows.filter((r) => r.status === 'skipped').map((r) => nameOf(r.app))
  const current = running ?? failed
  const jobId = plan.job_id ?? null

  if (current) {
    return (
      <section aria-label="Install" className="setup-install">
        <h3>{`Installing ${nameOf(current.app)} (${current.position + 1} of ${rows.length})`}</h3>
        <PlanList rows={rows} nameOf={nameOf} />
        {error && <p role="alert">{error}</p>}
        {jobId !== null && <JobView key={jobId} jobId={jobId} onEnd={() => { void refresh(); onJobEnd?.() }} />}
        {failed && (
          <>
            <p role="alert">{`Installing ${nameOf(failed.app)} failed.`}</p>
            <div className="actions setup-foot">
              <Button onClick={() => void act('skip')}>Skip</Button>
              <Button variant="primary" onClick={() => void act('retry')}>Retry</Button>
            </div>
          </>
        )}
      </section>
    )
  }
  if (rows.length === 0 && apps && apps.length > 0) {
    // the plan never started: say so instead of claiming the setup is complete
    return (
      <>
        <p role="alert">{error ?? 'The install did not start.'}</p>
        <div className="actions setup-foot">
          <Button onClick={onDone}>{doneLabel}</Button>
          <Button variant="primary" busy={starting} onClick={() => void tryAgain()}>Try again</Button>
        </div>
      </>
    )
  }
  return (
    <>
      {rows.length > 0 && <PlanList rows={rows} nameOf={nameOf} />}
      {error && <p role="alert">{error}</p>}
      {skipped.length === 0 ? (
        <p role="status">{rows.length ? 'All selected apps are installed.' : empty}</p>
      ) : (
        <>
          <p role="status">{`Installed ${rows.length - skipped.length} of ${rows.length} apps.`}</p>
          <p role="alert">{`Skipped: ${skipped.join(', ')}. They may be partly installed; retry or remove them from the dashboard.`}</p>
        </>
      )}
      {onDone && (
        <div className="actions setup-foot">
          <Button variant="primary" onClick={onDone}>{doneLabel}</Button>
        </div>
      )}
    </>
  )
}
