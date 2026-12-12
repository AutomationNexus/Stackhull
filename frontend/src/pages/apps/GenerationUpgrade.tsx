/* The one-way generation upgrade of an app, the dashboard side of `cs app upgrade`: the offered hop with
   what it keeps and loses, a requirements check, a typed-phrase upgrade, and the newest run (rollback window,
   roll back, finalize). Upgrade, rollback and finalize are sensitive: the client asks for the re-auth. The queued
   job is followed by the caller (JobView). Hidden when there is no hop and no run, or when the read fails. */
import { useEffect, useRef, useState } from 'react'
import { useModal } from '../../components/useModal'
import { api, ApiError, post, type Schemas } from '../../api/client'
import { useAction } from '../../api/useAction'
import { useApi } from '../../api/useApi'
import { PhraseDialog } from '../../components/PhraseDialog'
import { safeHref } from '../../lib/safeHref'
import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Panel } from '../../components/ui/Panel'
import { bytes } from '../system/format'

type State = Schemas['GenerationUpgradeState']
type Run = Schemas['LastRun']
type Preflight = Schemas['GenerationPreflight']

/** "Nd Hh left" from a number of seconds; "less than an hour left" under one hour. */
function windowLeft(seconds: number): string {
  if (seconds <= 0) return 'ended'
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  return d === 0 && h === 0 ? 'less than an hour left' : `${d}d ${h}h left`
}

const TONE: Record<string, 'ok' | 'warn' | 'fail' | 'info'> = {
  done: 'ok', rolled_back: 'info', failed: 'fail', restore_needed: 'fail',
}

function RunView({ run, running, onAsk }: { run: Run; running: boolean; onAsk: (k: 'rollback' | 'finalize') => void }) {
  const left = run.window_remaining_seconds
  const label = `${run.from_label} -> ${run.to_label}`
  const state = run.state.replace('_', ' ')
  return (
    <div className="stack" aria-label="Last upgrade run">
      <p>
        <Badge tone={TONE[run.state] ?? 'info'} dot>{state}</Badge>{' '}
        {`${label}: ${state} at ${run.phase}`}
      </p>
      {run.state === 'restore_needed' && (
        <p role="alert">{`The upgrade failed and the app was not restored. Roll back to ${run.from_label} to restore it.`}</p>
      )}
      {run.state === 'failed' && <p role="alert">{`The upgrade to ${run.to_label} failed at ${run.phase}.`}</p>}
      {run.state === 'rolled_back' && <p>{`${run.from_label} is back.`}</p>}
      {run.finalized_at && (
        <p>{`Finalized on ${run.finalized_at.slice(0, 10)}: the pre-upgrade snapshot was released; no rollback.`}</p>
      )}
      {run.state === 'done' && !run.finalized_at && !run.needs_finalize && left != null && (
        <p role="status">{`Rollback window: ${windowLeft(left)}`}</p>
      )}
      {run.needs_finalize && !run.finalized_at && <p role="alert">{`The rollback window has ended. Finalize or roll back ${label}.`}</p>}
      <div className="actions row">
        {run.rollback_available && (
          <Button size="sm" disabled={running} onClick={() => onAsk('rollback')}>{`Roll back to ${run.from_label}`}</Button>
        )}
        {run.finalize_available && (
          <Button size="sm" variant="danger" disabled={running} onClick={() => onAsk('finalize')}>Finalize</Button>
        )}
      </div>
    </div>
  )
}

/** The finalize confirm: a modal, Keep is focused (the safe default), Escape cancels, and one request at a time. */
function FinalizeDialog({ busy, onConfirm, onCancel }: { busy: boolean; onConfirm: () => void; onCancel: () => void }) {
  const ref = useModal()
  return (
    <dialog ref={ref} className="wide app-dialog" aria-modal="true" aria-label="Finalize?" onCancel={onCancel}>
      <h2>Finalize the upgrade?</h2>
      <p>Finalize releases the pre-upgrade snapshot, no rollback after this.</p>
      <div className="actions">
        <Button autoFocus onClick={onCancel}>Keep</Button>
        <Button variant="danger" busy={busy} disabled={busy} onClick={onConfirm}>Confirm finalize</Button>
      </div>
    </dialog>
  )
}

export function GenerationUpgrade({ appId, busy, ended = null, onJob }: {
  appId: string
  /** The id of the job that last ended: the state is re-read (the old data stays until the new arrives). */
  ended?: number | null
  busy: boolean
  onJob: (jobId: number) => void
}) {
  const base = `/api/apps/${appId}/generation-upgrade`
  const st = useApi<State>(base)
  const [pre, setPre] = useState<Preflight | null>(null)
  const [asking, setAsking] = useState<'upgrade' | 'rollback' | 'finalize' | null>(null)
  const [checking, setChecking] = useState(false)
  const [finalizing, setFinalizing] = useState(false)
  const { error, run } = useAction()
  const seen = useRef(ended)
  useEffect(() => {
    if (seen.current === ended) return
    seen.current = ended
    st.reload()
    // eslint-disable-next-line react-hooks/exhaustive-deps -- reload is a fresh closure each render
  }, [ended])
  const s = st.data
  if (!s || (!s.hop && !s.last_run)) return null
  const last = s.last_run ?? null
  const running = busy || s.running_job_id != null || asking !== null
  const stuck = last?.state === 'restore_needed'  // the server refuses only this one (a failed run may be retried)
  const started = (id: number) => { setAsking(null); st.reload(); onJob(id) }

  const check = async () => {
    setChecking(true)
    setPre(null) // a stale answer must never leave Upgrade enabled
    await run(async () => setPre(await api<Preflight>(`${base}/preflight`)))
    setChecking(false)
  }
  const finalize = async () => {
    if (finalizing) return
    setFinalizing(true)
    await run(async () => started((await post<Schemas['JobAccepted']>(`${base}/finalize`)).job_id))
    setFinalizing(false)
    setAsking(null)
  }
  const upgrade = async (confirm: string) => {
    try {
      started((await post<Schemas['JobAccepted']>(base, { confirm })).job_id)
    } catch (e) {
      const refusals = e instanceof ApiError && e.status === 409 ? e.detail?.refusals : null
      if (!Array.isArray(refusals) || refusals.length === 0) throw e
      // The server's own refusals (with their fixes) replace the generic message.
      setPre({ ok: false, refusals: refusals as Preflight['refusals'], data_bytes: pre?.data_bytes ?? 0,
        free_bytes: pre?.free_bytes ?? 0, phrase, rollback_phrase: '', facts: {} })
      setAsking(null)
    }
  }

  const hop = s.hop
  const phrase = s.phrase ?? pre?.phrase ?? ''
  const notesHref = safeHref(s.notes_url)
  const notes = notesHref?.startsWith('https:') ? notesHref : null // https only, as the server's notes_url rule (valid_url)
  return (
    <Panel title="Generation upgrade">
      <div className="stack" aria-label="Generation upgrade">
        {error && <p role="alert">{error}</p>}
        {running && (
          <p role="status" data-tone="neutral">{s.running_job_id != null ? `Upgrade job ${s.running_job_id} is running.` : 'A job is running for this app.'}</p>
        )}
        {hop && (
          <section aria-label="Offered upgrade">
            <h3>{`${hop.from_label} -> ${hop.to_label}`}</h3>
            <p>One-way, manual, never automatic.</p>
            {s.keeps.length > 0 && (
              <><h4>Keeps</h4><ul aria-label="Keeps">{s.keeps.map((k, i) => <li key={i}>{k}</li>)}</ul></>
            )}
            {s.loses.length > 0 && (
              <div role="note" aria-label="Loses">
                <h4>Loses</h4>
                <ul>{s.loses.map((k, i) => <li key={i}>{k}</li>)}</ul>
              </div>
            )}
            {s.notes.length > 0 && <ul aria-label="Notes">{s.notes.map((k, i) => <li key={i}>{k}</li>)}</ul>}
            {notes && <p><a href={notes} target="_blank" rel="noopener noreferrer">Release notes</a></p>}
            <div className="actions row">
              <Button size="sm" busy={checking} disabled={running} onClick={() => void check()}>Check requirements</Button>
              <Button size="sm" variant="primary" disabled={running || stuck || !pre?.ok || !phrase} onClick={() => setAsking('upgrade')}>Upgrade</Button>
            </div>
            {stuck && <p className="muted">Roll back first: a new upgrade is refused until the last run is rolled back.</p>}
            {pre && (
              <section aria-label="Requirements">
                <p role="status" data-tone={pre.ok ? undefined : 'warn'}>{pre.ok ? 'Requirements met.' : 'Requirements not met.'}</p>
                <p>{`Data ${bytes(pre.data_bytes)}, free ${bytes(pre.free_bytes)}.`}</p>
                {pre.refusals.length > 0 && (
                  <ul aria-label="Refusals">
                    {pre.refusals.map((r, i) => (
                      <li key={`${i}-${r.code}`}>{r.message}{r.fix && <> <strong>Fix:</strong> {r.fix}</>}</li>
                    ))}
                  </ul>
                )}
              </section>
            )}
          </section>
        )}
        {last && <RunView run={last} running={running} onAsk={setAsking} />}
      </div>
      {asking === 'upgrade' && hop && (
        <PhraseDialog title={`Upgrade to ${hop.to_label}`} phrase={phrase} confirmLabel="Upgrade" requireExact onCancel={() => setAsking(null)}
          onSubmit={upgrade}>
          <p>{`This moves ${appId} from ${hop.from_label} to ${hop.to_label}. It is one-way: a rollback restores the snapshot and loses data created after the upgrade.`}</p>
        </PhraseDialog>
      )}
      {asking === 'rollback' && last && (
        <PhraseDialog title={`Roll back to ${last.from_label}`} phrase={last.rollback_phrase} confirmLabel="Roll back" requireExact
          onCancel={() => setAsking(null)}
          onSubmit={async (confirm) => started((await post<Schemas['JobAccepted']>(`${base}/rollback`, { confirm })).job_id)}>
          <p>{last.rollback_warning}</p>
        </PhraseDialog>
      )}
      {asking === 'finalize' && last && (
        <FinalizeDialog busy={finalizing} onConfirm={() => void finalize()} onCancel={() => setAsking(null)} />
      )}
    </Panel>
  )
}
