import { useEffect, useRef, useState } from 'react'
import { post, type Schemas } from '../../../api/client'
import { useAction } from '../../../api/useAction'
import { useApi } from '../../../api/useApi'
import { RemoveDialog } from '../../../components/RemoveDialog'
import { useStopConfirm } from '../../../components/useStopConfirm'
import { Button } from '../../../components/ui/Button'
import { Panel } from '../../../components/ui/Panel'
import { Toolbar } from '../../../components/ui/Toolbar'
import { HOLD_NOTE, shortDigest } from '../../../components/updates/digest'
import { MajorDialog } from '../../../components/updates/MajorDialog'
import { OfferSummary } from '../../../components/updates/OfferSummary'
import { applyBody, appOnlyUntested, confirmKind, hasSummary, untestedContainers, type ConfirmKind } from '../../../components/updates/versions'

const VERBS = [['start', 'Start'], ['stop', 'Stop'], ['restart', 'Restart'], ['redeploy', 'Redeploy']] as const

/** Lifecycle and update toolbars; all buttons are disabled while a job runs for the app (it is locked anyway). */
export function Actions({ app, busy, onJob }: {
  app: Schemas['AppDetail']
  busy: boolean
  onJob: (jobId: number) => void
}) {
  const [removal, setRemoval] = useState<Schemas['RemovePreview'] | null>(null)
  const [confirmMajor, setConfirmMajor] = useState(false)
  const [rollback, setRollback] = useState<Schemas['RollbackPreview'] | null>(null)
  const [warning, setWarning] = useState<string | null>(null)
  const [verbError, setVerbError] = useState<string | null>(null)
  const { error, run } = useAction()
  const stop = useStopConfirm({
    appId: app.id, name: app.name,
    onStarted: (jobId) => onJob(jobId),
    onError: setVerbError,
  })
  const updates = useApi<Schemas['UpdateOut'][]>('/api/updates')
  const was = useRef(busy)
  useEffect(() => {
    if (was.current && !busy) updates.reload() // a finished job may have changed the digests
    was.current = busy
    // eslint-disable-next-line react-hooks/exhaustive-deps -- reload is a fresh closure each render
  }, [busy])

  const mine = updates.data?.filter((r) => r.app === app.id) ?? []
  const available = mine.some((r) => r.available_digest || r.available_tag || r.untested_tag)
  const confirmAs = confirmKind(mine)
  const onlyUntested = appOnlyUntested(mine)
  const untested = untestedContainers(mine)
  const held = mine.some((r) => r.held_digest)
  const shown = mine.filter(hasSummary)

  const verb = (v: string) => {
    setVerbError(null) // a stale Stop failure must not sit beside a later Start/Redeploy
    return run(async () => onJob((await post<Schemas['JobAccepted']>(`/api/apps/${app.id}/${v}`)).job_id))
  }
  const guarded = (v: string) => v === 'stop' || v === 'restart'
  const begin = (v: string) => (guarded(v) ? void stop.act(v as 'stop' | 'restart') : void verb(v))
  const previewRemove = () =>
    run(async () => setRemoval(await post<Schemas['RemovePreview']>(`/api/apps/${app.id}/remove/preview`)))
  const update = (kind: ConfirmKind = []) =>
    run(async () => {
      const out = await post<Schemas['ApplyAccepted']>('/api/updates/apply', applyBody(app.id, kind))
      setWarning(out.warning ?? null)
      if (out.job_ids.length) onJob(out.job_ids[0])
    })
  const previewRollback = () =>
    run(async () => setRollback(await post<Schemas['RollbackPreview']>(`/api/updates/rollback/${app.id}/preview`)))
  const confirmRollback = () =>
    run(async () => {
      const id = (await post<Schemas['JobAccepted']>(`/api/updates/rollback/${app.id}`)).job_id
      setRollback(null)
      onJob(id)
    })

  if (!app.installed) return <p>Install this app from the store to manage it.</p>
  return (
    <div className="stack app-actions">
      {error && <p role="alert">{error}</p>}
      {verbError && <p role="alert">{verbError}</p>}
      {busy && <p role="status" data-tone="neutral">A job is running for this app.</p>}
      <Panel title="Lifecycle">
        <Toolbar label="Lifecycle">
          {VERBS.map(([v, label]) => (
            <Button key={v} disabled={busy || (guarded(v) && stop.busy)} onClick={() => begin(v)}>{label}</Button>
          ))}
          <span className="spacer" />
          <Button variant="danger" disabled={busy} onClick={() => void previewRemove()}>Remove</Button>
        </Toolbar>
      </Panel>
      <Panel title="Updates">
        {held && <p role="note">{`This app was ${HOLD_NOTE}.`}</p>}
        <Toolbar label="Updates">
          <Button variant="primary" disabled={busy || !available} onClick={() => { setWarning(null); if (confirmAs) setConfirmMajor(true); else void update() }}>{onlyUntested ? 'Update (not validated)' : 'Update'}</Button>
          <Button disabled={busy} onClick={() => void previewRollback()}>Roll back</Button>
        </Toolbar>
        {warning && <p role="note">{`Warning: ${warning.replace(/\.$/, '')}.`}</p>}
        {shown.map((r) => <OfferSummary key={r.container} r={r} label={mine.length > 1 ? r.container : undefined} />)}
        {!available && !mine.some((r) => r.blocked_reason) && <p className="muted">No update is available.</p>}
        {rollback && (
          <section aria-label="Roll back preview" className="app-rollback">
            <p>{`Restores the snapshot from job ${rollback.snapshot_job}, taken ${Math.round(rollback.age_seconds / 3600)} h ago (${rollback.created_at}).`}</p>
            <ul>
              {Object.keys(rollback.restored).map((c) => (
                <li key={c} className="num">{`${c}: ${shortDigest(rollback.current[c])} -> ${shortDigest(rollback.restored[c])}`}</li>
              ))}
            </ul>
            {rollback.warnings.map((w) => <p key={w} role="note">{w}</p>)}
            <div className="actions row">
              <Button variant="danger" disabled={busy} onClick={() => void confirmRollback()}>Confirm roll back</Button>
              <Button onClick={() => setRollback(null)}>Cancel</Button>
            </div>
          </section>
        )}
      </Panel>
      {confirmMajor && (
        <MajorDialog name={app.name} kind={confirmAs ?? ['major']} untested={untested} notesUrl={mine.find((r) => r.release_notes_url)?.release_notes_url} onCancel={() => setConfirmMajor(false)}
          onConfirm={() => { setConfirmMajor(false); void update(confirmAs ?? []) }} />
      )}
      {removal && (
        <RemoveDialog preview={removal} name={app.name} onClose={() => setRemoval(null)}
          onStarted={(id) => { setRemoval(null); onJob(id) }} />
      )}
      {stop.dialog}
    </div>
  )
}
