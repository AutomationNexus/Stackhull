import { useState } from 'react'
import { api, post, type Schemas } from '../../../api/client'
import { useAction } from '../../../api/useAction'
import { useApi } from '../../../api/useApi'
import { DEFERRED_NOTE, linkStatus } from '../../../components/links/linkStatus'
import { Badge } from '../../../components/ui/Badge'
import { Button } from '../../../components/ui/Button'
import { Select } from '../../../components/ui/Field'
import { Panel } from '../../../components/ui/Panel'
import { Toolbar } from '../../../components/ui/Toolbar'

type Link = Schemas['LinkOut']
const MODES = ['auto', 'manual', 'off'] as const
const TAKE_OVER = ['exists-unmanaged', 'conflict']

interface Props {
  app: Schemas['AppDetail']
  busy: boolean
  onJob: (jobId: number) => void
}

/** The app's links as compact rows: status, mode, Test, Sync and Take over; Re-sync in the toolbar. */
export function Connections({ app, busy, onJob }: Props) {
  const links = useApi<Link[]>(`/api/apps/${app.id}/links`)
  const { error, run } = useAction()
  const [confirm, setConfirm] = useState<Link | null>(null)
  const [tests, setTests] = useState<Record<number, string>>({})

  const started = (r: { job_id: number | null }) => {
    if (r.job_id !== null) onJob(r.job_id)
    links.reload()
  }
  const setMode = (l: Link, mode: string) =>
    run(async () => {
      setConfirm(null)
      started(await api<Schemas['LinkJob']>(`/api/links/${l.id}/mode`, { method: 'PUT', body: { mode } }))
    })
  const job = (path: string, body?: unknown) =>
    run(async () => started(await post<Schemas['JobAccepted']>(path, body)))
  const test = (l: Link) =>
    run(async () => {
      const r = await post<Schemas['TestOut']>(`/api/links/${l.id}/test`)
      setTests((cur) => ({ ...cur, [l.id]: r.checked === false ? `not checked: ${r.message}` : r.ok ? 'ok' : r.message }))
    })

  if (links.error) return <p role="alert">{links.error}</p>
  return (
    <Panel title="Links" loading={!links.data}>
      {error && <p role="alert">{error}</p>}
      {busy && <p role="status" data-tone="neutral">A job is running for this app.</p>}
      <Toolbar label="Links">
        <Button disabled={busy} onClick={() => void job('/api/links/sync-all', { app: app.id })}>Re-sync</Button>
      </Toolbar>
      {links.data?.length === 0 && <p>This app has no connections.</p>}
      {!!links.data?.length && (
        <>
          {/* Column heads for the eye; each row stays a named list item (the selector contract). */}
          <div className="app-links-head" aria-hidden="true">
            <span>Link</span><span>Status</span><span>Last sync</span><span>Mode and actions</span>
          </div>
          <ul className="app-links">
            {links.data.map((l) => {
              const st = linkStatus(l)
              return (
                <li key={l.id} aria-label={`${l.consumer} to ${l.provider}`}>
                  <span><strong>{l.consumer} → {l.provider}</strong> <span className="muted">{l.capability}</span></span>
                  <span>
                    <Badge tone={st.tone} dot>{st.label}</Badge>
                    {l.status === 'exists-unmanaged' && <span className="muted"> Not managed by StackHull</span>}
                    {st.deferred && <span className="muted">{` ${DEFERRED_NOTE}`}</span>}
                  </span>
                  <span className="num">
                    {`${l.last_sync ?? 'never'}, ${l.last_writes} writes`}
                    {l.last_error && !st.deferred && <> — <span role="alert">{l.last_error}</span></>}
                  </span>
                  <span className="actions row">
                    <Select value={l.mode} disabled={busy} aria-label={`Mode of ${l.consumer} to ${l.provider}`}
                      options={MODES.map((m) => ({ value: m, label: m }))}
                      onChange={(e) => (e.target.value === 'off' ? setConfirm(l) : void setMode(l, e.target.value))} />
                    <Button size="sm" onClick={() => void test(l)}>Test</Button>
                    <Button size="sm" disabled={busy} onClick={() => void job(`/api/links/${l.id}/sync`)}>Sync</Button>
                    {TAKE_OVER.includes(l.status) && (
                      <Button size="sm" disabled={busy} onClick={() => void job(`/api/links/${l.id}/take-over`)}>Take over</Button>
                    )}
                  </span>
                  {l.hint && <p className="app-link-note">{l.hint}</p>}
                  {tests[l.id] && <p role="status" className="app-link-note">{`Test ${l.consumer} → ${l.provider}: ${tests[l.id]}`}</p>}
                  {confirm?.id === l.id && (
                    <div role="alertdialog" aria-label="Turn the link off" className="app-link-note app-notice">
                      <p>
                        {l.managed.length === 0
                          ? `Nothing to delete from ${l.consumer}.`
                          : `Will be deleted from ${l.consumer}: ${l.managed.map((r) => r.name).join(', ')}.`}
                      </p>
                      <div className="actions row">
                        <Button onClick={() => setConfirm(null)}>Keep the link</Button>
                        <Button variant="danger" disabled={busy} onClick={() => void setMode(l, 'off')}>Turn off</Button>
                      </div>
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        </>
      )}
    </Panel>
  )
}
