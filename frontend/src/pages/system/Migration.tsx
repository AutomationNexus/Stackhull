import { useCallback, useEffect, useRef, useState } from 'react'
import { api, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { JobView } from '../../components/JobView'
import { PhraseDialog } from '../../components/PhraseDialog'
import { Badge, type Tone } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { PageHeader } from '../../components/ui/PageHeader'
import { Panel } from '../../components/ui/Panel'
import { ReportView } from './MigrationReport'

type Status = Schemas['MigrationStatus']
type Report = Schemas['DryRunReportOut']
type Row = Record<string, unknown>
type Ask = 'apply' | 'rollback' | 'finalize'
type Kept = { containers?: Record<string, string[]>; orphan_config_dirs?: string[]; left_behind?: string[] }

const POLL_MS = 3000
const STALE_MS = 3_600_000 // an apply refuses a report older than 1 h
const PHRASES: Record<Ask, string> = { apply: 'migrate stackhull', rollback: 'roll back migration', finalize: 'finalize migration' }
const TITLES: Record<Ask, string> = { apply: 'Apply the migration', rollback: 'Roll back the migration', finalize: 'Finalize the migration' }
const text = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '')
const TONES: Record<string, Tone> = { none: 'info', running: 'accent', stopped: 'warn', applied: 'ok', finalized: 'ok', rolled_back: 'warn' }
/** The step list and the per-app table, straight from `status`. */
function Progress({ status }: { status: Status }) {
  return (
    <Panel title="Progress">
      <ol aria-label="Steps" className="checks mig-steps">
        {(status.steps as Row[]).map((s) => (
          <li key={text(s.id)} data-status={text(s.state)}>{`${text(s.title)}: ${text(s.state)}${s.error ? ` (${text(s.error)})` : ''}`}</li>
        ))}
      </ol>
      <div className="table-wrap" tabIndex={0} role="region" aria-label="Imported apps"><table aria-label="Apps" className="table">
        <thead><tr><th scope="col">App</th><th scope="col">State</th></tr></thead>
        <tbody>
          {(status.apps as Row[]).map((a) => <tr key={text(a.app_id)}><td>{text(a.app_id)}</td><td>{`${text(a.state)}${a.error ? ` (${text(a.error)})` : ''}`}</td></tr>)}
        </tbody>
      </table></div>
    </Panel>
  )
}

function KeptData({ kept }: { kept: Kept }) {
  const rows = [
    ...Object.entries(kept.containers ?? {}).map(([c, d]) => `${c}: ${d.join(', ') || 'no directories'}`),
    ...(kept.orphan_config_dirs ?? []), ...(kept.left_behind ?? []),
  ]
  return (
    <section aria-label="Kept data" className="mig-kept">
      <h3>Kept data (nothing was deleted)</h3>
      <ul className="mig-paths">{rows.map((r) => <li key={r}>{r}</li>)}</ul>
    </section>
  )
}

/** Read-only: what a rollback left behind, or what finalize kept. */
function Summary({ status }: { status: Status }) {
  const rb = status.rollback as { ownership?: Record<string, { changed?: number }>; ownership_list?: string } | null | undefined
  return (
    <section aria-label="Summary" className="panel">
      <div className="panel-head"><h2>{status.state === 'finalized' ? 'Finalized' : 'Rolled back'}</h2></div>
      <div className="panel-body">
        {rb && (
          <>
            <ul className="mig-paths">{Object.entries(rb.ownership ?? {}).map(([k, o]) => <li key={k}>{`${k}: ${o.changed ?? 0} entries stay 911:911`}</li>)}</ul>
            <p>Ownership change list: <code>{rb.ownership_list}</code></p>
          </>
        )}
        {status.kept_data && <KeptData kept={status.kept_data as Kept} />}
      </div>
    </section>
  )
}

/** "Day N of 7", then a warning once overdue. It only informs: nothing here acts by itself. */
function WindowBanner({ w }: { w: NonNullable<Status['window']> }) {
  return (
    <p role={w.overdue ? 'alert' : 'status'} data-tone={w.overdue ? 'warn' : undefined} className="banner">
      {`Rollback window: day ${w.days_since} of ${w.recommended_days}.`}
      {w.overdue && <strong> The recommended window is over: roll back or finalize when you are ready.</strong>}
    </p>
  )
}

/** System -> v1 import: the dry-run report, then apply, rollback and finalize. */
export function Migration() {
  const { error, run } = useAction()
  const runRef = useRef(run) // `run` is a new function each render: the load-once effect reads it through a ref
  useEffect(() => {
    runRef.current = run
  })
  const [status, setStatus] = useState<Status | null>(null)
  const [retired, setRetired] = useState(false) // no run here, but a finished migration's leftover state dir exists
  const probed = useRef(false)
  const [report, setReport] = useState<Report | null>(null)
  const [ask, setAsk] = useState<Ask | null>(null)
  const [movePort, setMovePort] = useState(false)
  const [now, setNow] = useState(() => Date.now()) // the report age is judged against this, ticking each minute
  const [job, setJob] = useState<{ id: number; ended: boolean } | null>(null)
  const load = useCallback(async () => {
    setNow(Date.now())
    const st = await api<Status>('/api/migrate/status')
    if (st.state === 'none' && !probed.current) {
      probed.current = true // once per mount: the busy poll never asks again
      const found = await api<Schemas['V1Detected']>('/api/migrate/v1').catch(() => null) // a failed probe is not "retired"
      setRetired(found?.retired === true)
    }
    setStatus(st)
    setReport(await api<Report>('/api/migrate/dry-run/latest').catch(() => null)) // 404: no report yet
  }, [])
  useEffect(() => {
    void runRef.current(load)
    const t = setInterval(() => setNow(Date.now()), 60_000)
    return () => clearInterval(t)
  }, [load])
  const busy = (job !== null && !job.ended) || status?.state === 'running'
  useEffect(() => {
    if (!busy) return
    const t = setInterval(() => void load().catch(() => undefined), POLL_MS)
    return () => clearInterval(t)
  }, [busy, load])

  // A phrase or 409 failure throws into the dialog, which shows it; a re-auth is asked by `post` itself.
  const send = async (kind: Ask, confirm: string) => {
    const body = kind === 'finalize' ? { confirm, move_panel_port: movePort } : { confirm }
    const out = await post<Schemas['JobAccepted']>(`/api/migrate/${kind}`, body)
    setAsk(null)
    setJob({ id: out.job_id, ended: false })
  }
  const dryRun = () => run(async () => setJob({ id: (await post<Schemas['JobAccepted']>('/api/migrate/dry-run')).job_id, ended: false }))
  const state = status?.state ?? 'none'
  const stale = !!report && now - new Date(report.generated_at).getTime() > STALE_MS
  const fresh = state === 'none' || state === 'rolled_back'
  const used = !!report && state !== 'none' && status?.report_id === report.id // a report starts one run
  const canApply = !!report && report.blockers.length === 0 && !stale && !used && !busy
  const label = ask === 'apply' && state === 'stopped' ? 'Resume' : ask === 'apply' ? 'Apply' : ask === 'rollback' ? 'Roll back' : 'Finalize'
  if (retired && status?.state === 'none') {
    return (
      <div className="migration">
        <PageHeader title="v1 import" />
        <Panel title="Already migrated">
          <p>
            A finished v1 migration left its old state directory behind. It still holds v1 secrets; delete it by hand once
            you are sure you no longer need it. <code>cs doctor --preflight</code> names it.
          </p>
        </Panel>
      </div>
    )
  }
  return (
    <div className="migration">
      <PageHeader title="v1 import" summary={status ? `Import state: ${state}` : undefined}
        actions={status ? <Badge tone={TONES[state] ?? 'info'} dot>{state.replace('_', ' ')}</Badge> : undefined} />
      {error && <p role="alert">{error}</p>}
      {state === 'applied' && status?.window && <WindowBanner w={status.window} />}
      {status && state !== 'none' && <Progress status={status} />}
      {job && <JobView key={job.id} jobId={job.id} onEnd={() => { setJob({ id: job.id, ended: true }); void run(load) }} />}
      {fresh && report && <ReportView report={report} stale={stale} used={used} />}
      {fresh && !report && status && <p className="muted">No dry-run report yet.</p>}
      <div className="actions row">
        {fresh && <Button disabled={busy} onClick={() => void dryRun()}>Run dry-run</Button>}
        {fresh && <Button variant="primary" disabled={!canApply} onClick={() => setAsk('apply')}>Apply</Button>}
        {state === 'stopped' && <Button variant="primary" disabled={busy} onClick={() => setAsk('apply')}>Resume</Button>}
        {(state === 'stopped' || state === 'applied') && <Button variant="danger" disabled={busy} onClick={() => setAsk('rollback')}>Roll back</Button>}
        {state === 'applied' && <Button variant="danger" disabled={busy} onClick={() => setAsk('finalize')}>Finalize</Button>}
      </div>
      {state === 'applied' && status?.kept_data && <KeptData kept={status.kept_data as Kept} />}
      {(state === 'finalized' || state === 'rolled_back') && status && <Summary status={status} />}
      {ask && status && (
        <PhraseDialog title={TITLES[ask]} phrase={PHRASES[ask]} confirmLabel={label} onSubmit={(p) => send(ask, p)} onCancel={() => setAsk(null)}>
          {ask === 'apply' && (
            <>
              <p>Typing the phrase confirms you did these first (the manager cannot check them):</p>
              <ul>{status.operator_precondition.map((p) => <li key={p}>{p}</li>)}</ul>
            </>
          )}
          {ask === 'rollback' && <p>v1 comes back. File ownership stays 911:911 and the config tarballs are not restored.</p>}
          {ask === 'finalize' && (
            <>
              <p>This removes the v1 units, the v1 install and the snapshot. Rollback is gone afterwards.</p>
              <label><input type="checkbox" checked={movePort} onChange={(e) => setMovePort(e.target.checked)} /> Move the panel to port 8800</label>
              <p>The manager must be restarted for a port change to take effect.</p>
            </>
          )}
        </PhraseDialog>
      )}
    </div>
  )
}
